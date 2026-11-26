"""crowdstrike-devices — every device on every fleet host, over RTR.

The fleet counterpart of the local ``devices`` module, and deliberately the same
answer: not "what is plugged in", but **what is plugged in and what ever was**.
On a triage question — did a USB drive touch this machine — the device that is
gone is the one that matters, so a row that is no longer present is a finding
rather than a gap.

It owns no credentials. Auth and the host list come from the ``crowdstrike``
capability; this module only knows how to ask a host what it has.

How it gets there
-----------------
Falcon has no endpoint that answers "the devices on this host", so the question
is asked on the host itself: a batch RTR session over the selected hosts and one
``runscript`` per platform, which prints one device per line. Read-only — the
scripts inspect the registry, ``/sys`` and ``system_profiler`` and change
nothing — but it is still code running on your fleet, which is why the scanning
methods are gated behind consent.

Where "ever connected" comes from, per platform
-----------------------------------------------
* **Windows** — the registry ``Enum`` tree keeps a key for everything ever
  attached, and ``Get-PnpDevice -PresentOnly`` says which of those are there
  now. Complete history, and the reason this module is most useful on Windows.
* **Linux** — ``/sys`` is the live view; history is whatever the kernel journal
  still holds, so it is bounded by journal retention rather than by the machine's
  lifetime.
* **macOS** — ``system_profiler`` reports the present state only. There is no
  comparable store of past attachments, so the note says so rather than letting
  an empty history read as "nothing was ever connected".

Methods
-------
  ui              -> the screen: fetch hosts, tick them, scan
  fetch           -> load the reachable inventory from ``crowdstrike``
  scan_selected   -> enumerate the ticked hosts (consent-gated)
  scan_all        -> enumerate every listed host (consent-gated)
  devices         -> the same data as JSON, for other modules
  filter          -> re-render the last scan against the search box
  about           -> one device, opened in a tab
  make_report     -> the last scan, or one host of it, handed to a report provider
"""

import json
import os
import queue
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from limen_sdk import (
    Button,
    Catalog,
    Checkbox,
    Label,
    MenuItem,
    Module,
    Row,
    Separator,
    Table,
    Text,
    Window,
)

# The module's own strings. `host.locale()` is asked per render rather than once
# at start: the language is the application's setting and can change while the
# module is running.
CAT = Catalog.from_dir(os.path.dirname(os.path.abspath(__file__)), ("en", "uk"))
_lang = {"code": "en"}


def t(key, **args):
    """Translate for the language the host last reported."""
    return CAT.tr(_lang["code"], key, **args)


def _sync_locale():
    """Re-read the host's language before drawing.

    Asked each time rather than once at start, because it is the application's
    setting and the user can change it while the module is open — a module that
    cached it would keep answering in the language the app was launched in. One
    round-trip per render, which is what the Rust modules do too.
    """
    try:
        _lang["code"] = m.host.locale()
    except Exception:  # noqa: BLE001
        pass  # keep the last language rather than failing to draw


CAP = "crowdstrike.devices"
m = Module("crowdstrike-devices", [CAP])

# The fetched inventory. Held so reopening the tab restores the list rather than
# re-querying the fleet.
_hosts = {"rows": None}
_status = {"msg": ""}

# Per-host scan state, the only thing shared between the worker threads and the
# dispatch thread — so every read and write of it takes `_lock`.
#
#   _jobs[host_id] = {hostname, platform, state, devices, error, notes}
#   state: "queued" | "scanning" | "done" | "failed" | "stopped"
_jobs = {}
_lock = threading.Lock()

# Workers must not log through `host`: the SDK's host bridge writes a frame to
# stdout and then reads stdin, and that is the JSON-RPC pipe. A second thread
# using it interleaves a write into the protocol and steals a line of the
# response. So workers put their lines here and the dispatch thread drains them
# on the next poll, where logging is safe.
_logq = queue.Queue()

# The running scan: the pool doing the work, and the flag that calls it off.
_run = {"pool": None, "stop": None, "started": 0.0}

# One host at a time per thread, and few enough threads not to be rate-limited
# off the Falcon API — the aim is that a small fleet finishes quickly, not that a
# large one arrives all at once.
MAX_WORKERS = 8

# A scan of a large fleet returns a lot of rows, and every one of them crosses
# the RTR response, this process, and the UI. Capped per host so one machine with
# a decade of history cannot make the whole scan unreadable (or unrenderable).
MAX_ROWS_PER_HOST = 400

# How long the script itself may run on the endpoint. Falcon caps this at 600.
RTR_TIMEOUT = 600

# How long a poll waits before answering. The host re-invokes an `auto` action as
# soon as the view renders, so without this the progress loop would spin as fast
# as the two processes can exchange frames, for as long as the scan lasts.
POLL_SECONDS = 0.6


class _Stopped(Exception):
    """Raised inside a worker when Stop was pressed — a cancellation, not a
    failure, and shown as one."""


class _UnknownOS(Exception):
    """The host's OS is not one this module can read, so nothing is run on it."""

    def __init__(self, platform):
        super().__init__(f"unsupported OS: {platform}")
        self.platform = platform


# --------------------------------------------------------------------------- #
# Falcon RTR (auth and the inventory come from the crowdstrike capability).
# --------------------------------------------------------------------------- #
def _http(method, url, token, body=None):
    headers = {"Authorization": f"Bearer {token}"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, method=method, headers=headers, data=data)
    # Enumerating a machine's whole device history takes longer than a
    # notification does, so the read timeout is generous where notify's is not.
    with urllib.request.urlopen(req, timeout=120) as resp:
        raw = resp.read().decode("utf-8")
        return resp.status, (json.loads(raw) if raw else {})


def _auth(host):
    """Bearer token + API base from the crowdstrike capability."""
    token = (host.call("crowdstrike", "token", {}) or {}).get("token")
    base = (
        (host.call("crowdstrike", "api", {}) or {})
        .get("base_url", "https://api.crowdstrike.com")
        .rstrip("/")
    )
    if not token:
        raise RuntimeError(
            "no CrowdStrike token — configure the crowdstrike module first"
        )
    return token, base


def _rtr_one(hid, platform, token, base, stop):
    """Enumerate ONE host and return its stdout.

    One RTR session per host rather than one batch across many: a batch returns
    when its slowest member does, and this module's whole point is that a finished
    host is usable while the others are still going. The cost is an init call per
    host, which is what the thread pool is for.

    Raises on failure — the caller turns that into the host's error state. Never
    touches `host`: this runs on a worker thread, and the SDK's host bridge is the
    JSON-RPC pipe on stdio, which only the dispatch thread may write to.
    """
    if stop.is_set():
        raise _Stopped()
    # Chosen first, so a host whose OS we cannot read costs no RTR session and
    # nothing is run on it.
    script = _script_for(platform)
    st, init = _http(
        "POST",
        f"{base}/real-time-response/combined/batch-init-session/v1",
        token,
        {"host_ids": [hid], "timeout": 120},
    )
    batch_id = init.get("batch_id")
    if not batch_id:
        raise RuntimeError(f"no RTR session (RTR enabled for this host?) HTTP {st}")
    resources = init.get("resources") or {}
    if isinstance(resources, dict):
        for r in resources.values():
            for e in r.get("errors") or []:
                raise RuntimeError(str(e.get("message", e)))

    # Checked again: the session init is the slow part, and a Stop pressed during
    # it should not then go on to run a script on the machine.
    if stop.is_set():
        raise _Stopped()

    # The script travels inside a ```...``` block, so it must not contain one.
    # `-Timeout` before `-Raw`: the raw block ends at a fence, and anything
    # after that fence is ambiguous, so no argument goes there. The default is
    # short — walking three registry views on a large machine is not.
    command_string = f"runscript -Timeout={RTR_TIMEOUT} -Raw=```" + script + "```"
    st, res = _http(
        "POST",
        f"{base}/real-time-response/combined/batch-admin-command/v1",
        token,
        {
            "batch_id": batch_id,
            "base_command": "runscript",
            "command_string": command_string,
        },
    )
    per_host = (res.get("combined", {}).get("resources", {}) or {}).get(hid)
    if per_host is None:
        raise RuntimeError(f"host did not answer the command (HTTP {st})")
    stdout = per_host.get("stdout") or ""
    if not stdout.strip():
        stderr = (per_host.get("stderr") or "").strip()
        errs = "; ".join(str(e.get("message", e)) for e in per_host.get("errors") or [])
        raise RuntimeError(errs or stderr or "the script returned nothing")
    return stdout


# --------------------------------------------------------------------------- #
# The enumeration scripts.
#
# Each prints one device per line as
#     category|type|id|vendor|product|serial|connected
# plus `#`-prefixed metadata lines. A flat line format rather than JSON on
# purpose: RTR hands back stdout as loose text and truncates it, and a truncated
# JSON document is worth nothing while a truncated list of lines is worth all but
# the last line.
#
# **No backticks.** The script is sent inside an RTR ```...``` block, and a
# backtick is also PowerShell's escape character — one in here corrupts the
# command on the wire, so the Windows script escapes nothing and quotes with
# single quotes throughout.
# --------------------------------------------------------------------------- #

# Windows: the same two sources the local `devices` module uses. The registry
# `Enum` tree is the history — a key per device ever attached, with no notion of
# what is here now — and `Get-PnpDevice -PresentOnly` is the live view. Matched
# by device instance id.
#
# If presence cannot be resolved at all, that is reported (`#present=unknown`)
# rather than silently leaving every row disconnected: "nothing is plugged in"
# is a much stronger claim than "we could not tell", and the wrong one.
_WIN = r"""
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$VerbosePreference = 'SilentlyContinue'
$DebugPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
function Clean($s) {
  if (-not $s) { return '' }
  $t = [string]$s
  if ($t.StartsWith('@')) {
    $i = $t.IndexOf(';')
    if ($i -ge 0) { $t = $t.Substring($i + 1) } else { $t = '' }
  }
  return ($t -replace '[\r\n\|]', ' ').Trim()
}
$present = @{}
foreach ($p in @(Get-PnpDevice -PresentOnly)) {
  if ($p.InstanceId) { $present[([string]$p.InstanceId).ToUpper()] = 1 }
}
if ($present.Count -eq 0) {
  foreach ($p in @(Get-WmiObject Win32_PnPEntity)) {
    if ($p.DeviceID) { $present[([string]$p.DeviceID).ToUpper()] = 1 }
  }
}
if ($present.Count -eq 0) { Write-Output '#present=unknown' } else { Write-Output '#present=ok' }
try {
$sources = @(
  @('USB','usb','usb'),
  @('USBSTOR','usb','flash'),
  @('PCI','pci','pci'),
  @('DISPLAY','monitor','display'),
  @('SCSI','disk','disk'),
  @('IDE','disk','disk'),
  @('BTHENUM','bluetooth','device')
)
$n = 0
foreach ($s in $sources) {
  $root = 'HKLM:\SYSTEM\CurrentControlSet\Enum\' + $s[0]
  if (-not (Test-Path $root)) { continue }
  foreach ($g in @(Get-ChildItem $root)) {
    foreach ($i in @(Get-ChildItem $g.PSPath)) {
      if ($n -ge __LIMIT__) { Write-Output '#truncated'; exit }
      $n = $n + 1
      $prop = Get-ItemProperty $i.PSPath
      $name = Clean $prop.FriendlyName
      if (-not $name) { $name = Clean $prop.DeviceDesc }
      $inst = $s[0] + '\' + $g.PSChildName + '\' + $i.PSChildName
      $c = '0'
      if ($present.ContainsKey($inst.ToUpper())) { $c = '1' }
      $fields = @($s[1], $s[2], (Clean $g.PSChildName), (Clean $prop.Mfg), $name, (Clean $i.PSChildName), $c)
      Write-Output ($fields -join '|')
    }
  }
}
} catch { Write-Output ('#err=' + ($_.Exception.Message -replace '[\r\n\|]', ' ')) }
"""

# Linux: `/sys` is the live view across buses, and the kernel journal is the only
# history there is — so what "ever connected" means here is bounded by journal
# retention, not by the machine's lifetime. Said out loud in the note, because a
# short retention makes a clean-looking result that has not actually looked far.
#
# History rows are emitted with connected=0 and keyed the same way the local
# module keys them (vid:pid:serial); merging them with the live rows happens on
# our side, so a device that is both in the journal and attached now ends up as
# one row that is connected.
_LINUX = r"""
# Nothing reaches this machine's screen: stderr goes nowhere for the whole
# script, so a missing tool or an unreadable sysfs node is silence rather than a
# line in somebody's terminal. What Limen needs to know travels on stdout, which
# only RTR reads.
exec 2>/dev/null
LIMIT=__LIMIT__
n=0
clean() { printf '%s' "$1" | tr -d '|' | tr -d '\r\n' ; }
emit() {
  n=$((n+1))
  if [ "$n" -gt "$LIMIT" ]; then echo '#truncated'; exit 0; fi
  printf '%s|%s|%s|%s|%s|%s|%s\n' "$1" "$2" "$(clean "$3")" "$(clean "$4")" "$(clean "$5")" "$(clean "$6")" "$7"
}
echo '#present=ok'

# USB attached now.
for d in /sys/bus/usb/devices/*/ ; do
  [ -r "$d/idVendor" ] || continue
  emit usb usb "$(cat "$d/idVendor" 2>/dev/null):$(cat "$d/idProduct" 2>/dev/null)" \
       "$(cat "$d/manufacturer" 2>/dev/null)" "$(cat "$d/product" 2>/dev/null)" \
       "$(cat "$d/serial" 2>/dev/null)" 1
done

# PCI. lspci resolves the numeric ids to names; without it the raw ids are still
# an identity, just not a readable one.
if command -v lspci >/dev/null 2>&1; then
  lspci -mm 2>/dev/null | awk -F'"' '{ printf "pci|pci|%s|%s|%s||1\n", $1, $4, $6 }' \
    | sed 's/  *|/|/' | head -n 300
else
  for d in /sys/bus/pci/devices/*/ ; do
    [ -r "$d/vendor" ] || continue
    emit pci pci "$(basename "$d")" "$(cat "$d/vendor" 2>/dev/null)" "$(cat "$d/device" 2>/dev/null)" "" 1
  done
fi

# Disks (skipping the virtual ones: loop, ram, device-mapper).
for d in /sys/block/*/ ; do
  b=$(basename "$d")
  case "$b" in loop*|ram*|zram*|dm-*|sr*) continue ;; esac
  emit disk disk "$b" "$(cat "$d/device/vendor" 2>/dev/null)" \
       "$(cat "$d/device/model" 2>/dev/null)" "$(cat "$d/device/serial" 2>/dev/null)" 1
done

# Network interfaces.
for d in /sys/class/net/*/ ; do
  b=$(basename "$d")
  [ "$b" = "lo" ] && continue
  emit net nic "$b" "" "" "$(cat "$d/address" 2>/dev/null)" 1
done

# USB history from the kernel journal. The kernel logs the ids on one line and
# the strings on later ones, all tagged with the same bus address, so the lines
# are joined on that address.
if command -v journalctl >/dev/null 2>&1; then
  journalctl -k --no-pager -o cat 2>/dev/null | awk '
    function key(s) { sub(/.*usb /, "", s); sub(/:.*/, "", s); return s }
    /usb [0-9]+-[0-9.]+: New USB device found/ {
      d = key($0); v = ""; p = ""
      if (match($0, /idVendor=[0-9a-fA-F]+/)) v = substr($0, RSTART+9,  RLENGTH-9)
      if (match($0, /idProduct=[0-9a-fA-F]+/)) p = substr($0, RSTART+10, RLENGTH-10)
      V[d] = v; P[d] = p
    }
    /usb [0-9]+-[0-9.]+: Product: / { d = key($0); s = $0; sub(/.*Product: /, "", s); R[d] = s }
    /usb [0-9]+-[0-9.]+: Manufacturer: / { d = key($0); s = $0; sub(/.*Manufacturer: /, "", s); M[d] = s }
    /usb [0-9]+-[0-9.]+: SerialNumber: / { d = key($0); s = $0; sub(/.*SerialNumber: /, "", s); S[d] = s }
    END {
      for (d in V) {
        k = V[d] ":" P[d] "|" M[d] "|" R[d] "|" S[d]
        if (!(k in seen)) { seen[k] = 1; print "usb|usb|" k "|0" }
      }
    }
  ' | head -n 300
fi
"""

# macOS: `system_profiler` reports what is attached, and nothing reports what
# used to be — so this returns the present state and says as much
# (`#history=none`), rather than letting an empty history read as a clean machine.
_MAC = r"""
exec 2>/dev/null
echo '#present=ok'
echo '#history=none'
system_profiler SPUSBDataType 2>/dev/null | awk '
  /^ *[^ ].*:$/ { name = $0; sub(/^ */, "", name); sub(/:$/, "", name) }
  /Product ID:/   { p = $3 }
  /Vendor ID:/    { v = $3; ven = ""; if (match($0, /\(.*\)/)) ven = substr($0, RSTART+1, RLENGTH-2) }
  /Serial Number:/ { s = $3
    gsub(/\|/, " ", name); gsub(/\|/, " ", ven)
    print "usb|usb|" v ":" p "|" ven "|" name "|" s "|1"
    s = "" }
' | head -n 300
system_profiler SPStorageDataType 2>/dev/null | awk '
  /^ *[^ ].*:$/ { name = $0; sub(/^ */, "", name); sub(/:$/, "", name); gsub(/\|/, " ", name) }
  /Physical Drive:/ { print "disk|disk|" name "|||" "|1" }
' | head -n 100
"""


# Falcon's `platform_name`, lowercased, to the script that can read that OS.
# Matched on a prefix because the field is not a closed set: "Windows", "Linux",
# "Mac" and "macOS" have all been seen in the wild.
_SCRIPTS = (("win", "win"), ("mac", "mac"), ("linux", "linux"), ("ubuntu", "linux"),
            ("rhel", "linux"), ("centos", "linux"), ("debian", "linux"),
            ("amazon", "linux"), ("suse", "linux"), ("oracle", "linux"))


def _script_for(platform, limit=MAX_ROWS_PER_HOST):
    """The enumeration script for a Falcon `platform_name`.

    Raises [`_UnknownOS`] rather than guessing. Guessing used to mean falling
    through to the shell script, and on a Windows host that does not fail
    cleanly — it comes back empty or as noise, and that host then reads as a
    machine with nothing attached. Which is the one wrong conclusion this module
    must never invite, so an OS we cannot name is a visible failure instead.
    Falcon also reports iOS, Android and Kubernetes nodes; none can be enumerated
    this way.
    """
    p = (platform or "").strip().lower()
    which = next((kind for prefix, kind in _SCRIPTS if p.startswith(prefix)), None)
    if which is None:
        raise _UnknownOS(platform or "(not reported)")
    body = {"win": _WIN, "mac": _MAC, "linux": _LINUX}[which]
    # This file is checked out with CRLF, so the literals above carry \r on
    # every line. PowerShell copes; /bin/sh does not — `LIMIT=400\r` compares
    # against a value with a carriage return in it and every `done` becomes an
    # unknown command. So the script is normalised to LF whichever platform it is
    # for, rather than leaving it to how this file happens to be checked out.
    return body.replace("__LIMIT__", str(int(limit))).replace("\r\n", "\n")


def _parse(stdout, hostname, host_id):
    """One host's stdout into device rows, plus what the metadata lines said.

    Rows are merged on the local module's key — vendor:product:serial — so a
    device that appears both in the history and in the live list becomes a single
    connected row rather than two rows contradicting each other.
    """
    merged, flags = {}, {"present": "ok", "truncated": False, "history": True, "error": ""}
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            if line == "#truncated":
                flags["truncated"] = True
            elif line == "#present=unknown":
                flags["present"] = "unknown"
            elif line == "#history=none":
                flags["history"] = False
            elif line.startswith("#err="):
                # The endpoint stayed silent and told us instead.
                flags["error"] = line[5:].strip()
            continue
        parts = line.split("|")
        if len(parts) < 7:
            continue
        category, dtype, did, vendor, product, serial, connected = (p.strip() for p in parts[:7])
        key = f"{category}:{did}:{serial}"
        row = merged.get(key)
        if row is None:
            merged[key] = {
                "host": hostname,
                "host_id": host_id,
                "category": category,
                "type": dtype,
                "id": did,
                "vendor": vendor,
                "product": product,
                "serial": serial,
                "connected": connected == "1",
            }
            continue
        # Seen twice: present wins over history, and whichever sighting carried a
        # name keeps it — the journal often has strings the live entry lacks, and
        # the other way round.
        row["connected"] = row["connected"] or connected == "1"
        for field, value in (("vendor", vendor), ("product", product), ("type", dtype)):
            if not row.get(field) and value:
                row[field] = value
    return list(merged.values()), flags


# --------------------------------------------------------------------------- #
# Scanning: one worker per host, so a finished host is usable immediately.
# --------------------------------------------------------------------------- #
def _log(line):
    """Queue a line for the dispatch thread to log. Safe from any thread."""
    _logq.put(line)


def _set(hid, **fields):
    """Update one host's job state under the lock."""
    with _lock:
        job = _jobs.get(hid)
        if job is not None:
            job.update(fields)


def _worker(hid, token, base, stop):
    """Enumerate one host. Runs on a pool thread; touches only `_jobs` (locked),
    `_logq`, and the network."""
    with _lock:
        job = _jobs.get(hid)
        if job is None:
            return
        hostname, platform = job["hostname"], job["platform"]
    if stop.is_set():
        _set(hid, state="stopped")
        return
    _set(hid, state="scanning")
    try:
        stdout = _rtr_one(hid, platform, token, base, stop)
        rows, flags = _parse(stdout, hostname, hid)
        notes = []
        if flags["present"] == "unknown":
            notes.append(t("note.present_unknown"))
        if flags["truncated"]:
            notes.append(t("note.truncated", n=MAX_ROWS_PER_HOST))
        if flags["error"]:
            # The script caught something on the endpoint and reported it here
            # instead of showing it there. Surfaced as a note, not a failure: the
            # rows it did manage to send are still good.
            notes.append(flags["error"])
        if not flags["history"]:
            notes.append(t("note.no_history"))
        _set(hid, state="done", devices=rows, notes=notes)
        now = sum(1 for d in rows if d["connected"])
        _log(f"cs-devices: {hostname} — {len(rows)} device(s), {now} connected now")
    except _Stopped:
        _set(hid, state="stopped")
    except _UnknownOS as exc:
        _set(hid, state="skipped", error=str(exc))
        _log(f"cs-devices: {hostname} skipped — {exc}")
    except Exception as exc:  # noqa: BLE001
        _set(hid, state="failed", error=str(exc))
        _log(f"cs-devices: {hostname} failed — {exc}")


def _start(host, targets):
    """Queue `targets` and start the pool. Returns the status line.

    The token is fetched **here**, on the dispatch thread, and handed to the
    workers: asking for it from a worker would mean using the host bridge off the
    RPC thread.
    """
    if not targets:
        return t("status.none_selected")
    if _busy():
        return t("status.already_running")
    try:
        token, base = _auth(host)
    except Exception as exc:  # noqa: BLE001
        host.log(f"cs-devices: auth failed: {exc}")
        return str(exc)

    stop = threading.Event()
    with _lock:
        _jobs.clear()
        for target in targets:
            _jobs[target["id"]] = {
                "hostname": target.get("hostname") or target["id"],
                "platform": target.get("platform", ""),
                "state": "queued",
                "devices": [],
                "error": "",
                "notes": [],
            }
    pool = ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(targets)))
    _run.update(pool=pool, stop=stop, started=time.time())
    for target in targets:
        pool.submit(_worker, target["id"], token, base, stop)
    # Nothing is waited on: the pool is left running and the view polls it, so
    # the dispatch thread returns to drawing immediately.
    host.log(f"cs-devices: scanning {len(targets)} host(s) on "
             f"{min(MAX_WORKERS, len(targets))} thread(s)")
    return t("status.starting", n=len(targets))


def _busy():
    """Whether any host is still queued or in flight."""
    with _lock:
        return any(j["state"] in ("queued", "scanning") for j in _jobs.values())


def _drain_log(host):
    """Move whatever the workers queued into the host log. Dispatch thread only."""
    while True:
        try:
            host.log(_logq.get_nowait())
        except queue.Empty:
            return


def _tally():
    with _lock:
        states = [j["state"] for j in _jobs.values()]
        devices = sum(len(j["devices"]) for j in _jobs.values())
    return {
        "total": len(states),
        "done": states.count("done"),
        "failed": states.count("failed"),
        "stopped": states.count("stopped"),
        "skipped": states.count("skipped"),
        "running": states.count("scanning") + states.count("queued"),
        "devices": devices,
    }


def _targets_from(rows):
    return [
        {"id": h["id"], "hostname": h.get("hostname", ""),
         "platform": h.get("platform", "")}
        for h in rows
        if h.get("id")
    ]


# --------------------------------------------------------------------------- #
# Methods.
# --------------------------------------------------------------------------- #
@m.method("fetch")
def fetch(params, host):
    """Load the reachable inventory from the crowdstrike capability."""
    try:
        inv = host.call("crowdstrike", "hosts", {})
        # Only reachable hosts: RTR cannot open a session to a host that is
        # offline, so listing them as scannable would only produce failures.
        rows = inv.get("accessible", []) if isinstance(inv, dict) else []
        _hosts["rows"] = rows
        _status["msg"] = t("status.reachable", n=len(rows))
    except Exception as exc:  # noqa: BLE001
        _hosts["rows"] = None
        _status["msg"] = t("status.fetch_failed", err=exc)
        host.log(f"cs-devices: fetch failed: {exc}")
    return m._view_spec()


@m.method("scan_selected")
def scan_selected(params, host):
    """Start scanning the ticked hosts."""
    rows = _hosts["rows"] or []
    selected = [h for h in rows if params.get(f"sel_{h.get('id')}")]
    _status["msg"] = _start(host, _targets_from(selected))
    return m._view_spec()


@m.method("scan_all")
def scan_all(params, host):
    """Start scanning every host in the current list."""
    _status["msg"] = _start(host, _targets_from(_hosts["rows"] or []))
    return m._view_spec()


@m.method("progress")
def progress(params, host):
    """One tick of the progress loop: drain the workers' log lines, wait a beat,
    and re-render.

    The wait is the throttle. The host re-invokes an `auto` action the moment the
    view renders, so answering immediately would spin the loop as fast as the two
    processes can pass frames.
    """
    _sync_locale()
    _drain_log(host)
    if _busy():
        time.sleep(POLL_SECONDS)
    tally = _tally()
    if tally["running"]:
        _status["msg"] = t(
            "status.progress",
            done=tally["done"], total=tally["total"], items=tally["devices"],
        )
    else:
        _shutdown_pool()
        parts = [t("status.scanned", n=tally["done"]),
                 t("status.devices", n=tally["devices"])]
        if tally["failed"]:
            parts.append(t("status.failed", n=tally["failed"]))
        if tally["stopped"]:
            parts.append(t("status.stopped", n=tally["stopped"]))
        if tally["skipped"]:
            parts.append(t("status.unsupported", n=tally["skipped"]))
        _status["msg"] = " · ".join(parts)
    return m._view_spec()


def _shutdown_pool():
    """Let the finished pool go. Not blocking: every worker has already left."""
    pool = _run.get("pool")
    if pool is not None:
        pool.shutdown(wait=False)
        _run["pool"] = None


@m.method("stop")
def stop(params, host):
    """Call off the scan.

    A host already in flight finishes its current HTTP call — there is no way to
    un-ask a request that is out — but nothing new is started, and anything still
    queued is marked stopped rather than left looking as though it is coming.
    """
    ev = _run.get("stop")
    if ev is not None:
        ev.set()
    with _lock:
        for job in _jobs.values():
            if job["state"] == "queued":
                job["state"] = "stopped"
    host.log("cs-devices: stop requested")
    _status["msg"] = t("status.stopping")
    return m._view_spec()


# --------------------------------------------------------------------------- #
# One host's devices, in its own tab.
# --------------------------------------------------------------------------- #
def columns():
    """Column headings, in the current language.

    A function rather than a constant: the headings are translated, and a
    constant would freeze whichever language the module was imported in.
    """
    return [t("col.category"), t("col.type"), t("col.id"),
            t("col.vendor"), t("col.product"), t("col.serial")]


def _cells(d):
    return [d.get(k, "") for k in ("category", "type", "id", "vendor", "product", "serial")]


# Devices shown in a host tab, by row id, so `about` can resolve one. Keyed
# "<host id>:<index>" rather than by index alone: several host tabs are open at
# once, and row 3 means a different device in each.
_shown = {}


@m.method("open_host")
def open_host(params, host):
    """A finished host's devices, opened in a tab. The double-click target."""
    _sync_locale()
    hid = str(params.get("id", ""))
    with _lock:
        job = dict(_jobs.get(hid) or {})
    if not job:
        return Window(t("ui.col_host"), [Label(t("host.unknown"))]).to_spec()
    name = job["hostname"]
    if job["state"] != "done":
        return Window(name, [
            Label(name, style="heading"),
            Label(state_text(job["state"]), style="weak"),
            Label(job["error"], style="weak") if job["error"] else Separator(),
        ]).to_spec()

    devices = job["devices"]
    now, before, now_ids, before_ids = [], [], [], []
    for i, d in enumerate(devices):
        rid = f"{hid}:{i}"
        _shown[rid] = d
        if d["connected"]:
            now_ids.append(rid)
            now.append(_cells(d))
        else:
            before_ids.append(rid)
            before.append(_cells(d))

    menu = [MenuItem(t("device.about"), capability=CAP, method="about",
                     open_in_tab=True)]
    widgets = [
        Label(name, style="heading"),
        Label(t("host.summary", n=len(devices), now=len(now), before=len(before)),
              style="weak"),
    ]
    for note in job["notes"]:
        widgets.append(Label("! " + note, style="weak"))
    if _has_reports():
        # This host alone. Not `open_in_tab`: the report provider answers with a
        # pop-up, and one opened into a tab of its own leaves that tab empty.
        widgets.append(Row([Button(t("report.make"), calls="make_report",
                                   args={"id": hid})]))

    # Connected first: it is the smaller and the more certain of the two.
    widgets += [Separator(), Label(t("host.connected", n=len(now)), style="strong")]
    widgets.append(
        Table(columns(), now, row_ids=now_ids, menu=menu, on_activate=(CAP, "about"))
        if now else Label(t("host.nothing_attached"), style="weak")
    )
    widgets += [Separator(), Label(t("host.previously", n=len(before)), style="strong")]
    widgets.append(
        Table(columns(), before, row_ids=before_ids, menu=menu, on_activate=(CAP, "about"))
        if before else Label(t("host.nothing_history"), style="weak")
    )
    return Window(name, widgets).to_spec()


@m.method("about")
def about(params, host):
    """One device, opened in a tab."""
    _sync_locale()
    d = _shown.get(str(params.get("id", "")))
    if not d:
        return Window(t("device.window"), [Label(t("device.gone"))]).to_spec()

    def field(name, value):
        return Label(f"{name}: {value}" if value else f"{name}: —")

    return Window(d.get("product") or d.get("id") or t("device.window"), [
        Label(d.get("product") or t("device.unnamed"), style="heading"),
        Label(t("device.is_connected") if d["connected"] else t("device.was_connected"),
              style="weak"),
        Separator(),
        field(t("device.host"), d.get("host")),
        field(t("device.category"), d.get("category")),
        field(t("device.type"), d.get("type")),
        field(t("device.id"), d.get("id")),
        field(t("device.vendor"), d.get("vendor")),
        field(t("device.serial"), d.get("serial")),
        Separator(),
        field(t("device.falcon_id"), d.get("host_id")),
    ]).to_spec()


# --------------------------------------------------------------------------- #
# The report, when a provider is installed.
# --------------------------------------------------------------------------- #
def _has_reports():
    """Whether a report provider is installed right now.

    Asked each draw rather than cached: `report.build` is optional, and a module
    installed while this tab is open should make the button appear.
    """
    try:
        return m.host.has_capability("report.build")
    except Exception:  # noqa: BLE001
        return False


def _counted(rows, key, most=None):
    """How many rows each value of `key` accounts for, most first — a chart.
    `most` keeps the head of it, where the tail would be a bar per row."""
    counts = {}
    for r in rows:
        name = r.get(key) or "—"
        counts[name] = counts.get(name, 0) + 1
    data = [{"label": k, "value": v}
            for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]
    return data[:most] if most else data


def _host_report(hid, job):
    """One host as a report: the two tables its tab shows — what is connected
    now, and what was before."""
    name, devices = job["hostname"], job["devices"]
    now = [d for d in devices if d["connected"]]
    before = [d for d in devices if not d["connected"]]
    sections = []
    # Connected first: it is the smaller and the more certain of the two.
    for title, rows in ((t("host.connected", n=len(now)), now),
                        (t("host.previously", n=len(before)), before)):
        if rows:
            sections.append({"heading": title, "columns": columns(),
                             "rows": [_cells(d) for d in rows]})
    chart = _counted(devices, "category")
    return {
        "title": t("report.title_host"),
        "subtitle": t("report.subtitle_host", host=name, n=len(devices)),
        # Filed under the machine it is about. The report module adds the date; a
        # folder of files all called "devices" is one nobody can find anything in.
        "file_name": f"{name}_devices",
        "summary": [t("report.line_items", n=len(devices)),
                    t("report.line_a", n=len(now)),
                    t("report.line_b", n=len(before))] + list(job["notes"]),
        "charts": [{"title": t("report.by_category"), "data": chart}] if chart else [],
        "sections": sections,
    }


def _fleet_report(jobs):
    """The fleet as a report: a line per host that was read — how much is on it,
    as the fleet screen lists it — and the hosts that were not. A host's every
    device is its own report, from its tab: here it would be hundreds of pages
    nobody asked for."""
    done = sorted((j for j in jobs.values() if j["state"] == "done"),
                  key=lambda j: j["hostname"].lower())
    # Listed rather than counted: an absent host is the one case where an empty
    # result means nothing at all.
    bad = sorted([j["hostname"], j["error"]] for j in jobs.values()
                 if j["state"] in ("failed", "skipped"))
    rows, everything, notes = [], [], []
    for j in done:
        now = sum(1 for d in j["devices"] if d["connected"])
        rows.append([j["hostname"], str(len(j["devices"])), str(now),
                     str(len(j["devices"]) - now)])
        everything += j["devices"]
        notes += [f"{j['hostname']}: {note}" for note in j["notes"]]
    chart = _counted(everything, "category")
    sections = []
    if rows:
        sections.append({"heading": t("report.hosts", n=len(rows)),
                         "columns": [t("ui.col_host"), t("ui.col_devices"), t("ui.col_now"),
                                     t("ui.col_before")],
                         "rows": rows})
    if bad:
        sections.append({"heading": t("ui.not_scanned", n=len(bad)),
                         "columns": [t("ui.col_host"), t("ui.col_why")], "rows": bad})
    summary = [t("report.line_hosts", n=len(done)),
               t("report.line_items", n=len(everything))]
    if bad:
        summary.append(t("report.line_not_read", n=len(bad)))
    return {
        "title": t("report.title"),
        "subtitle": t("report.subtitle_fleet", hosts=len(done), n=len(everything)),
        "file_name": "fleet_devices",
        "summary": summary + notes,
        "charts": [{"title": t("report.by_category"), "data": chart}] if chart else [],
        "sections": sections,
    }


def report_spec(hid=None):
    """The last scan as a report spec — with `hid`, one host of it — or `None`
    when there is nothing to report."""
    with _lock:
        jobs = {k: dict(j) for k, j in _jobs.items()}
    if hid is not None:
        job = jobs.get(hid)
        if not job or job["state"] != "done":
            return None
        spec = _host_report(hid, job)
    else:
        if not any(j["state"] in ("done", "failed", "skipped") for j in jobs.values()):
            return None
        spec = _fleet_report(jobs)
    # Always the provider's preview. What the document is — a PDF — the ground
    # it is printed on, and whether it is signed are decided there, beside the
    # thing being saved, by the module that owns the question.
    spec["format"] = "view"
    return spec


@m.method("make_report")
def make_report(params, host):
    """Hand the last scan — or, with ``{"id"}``, one host of it — to whatever
    report provider is installed."""
    _sync_locale()
    spec = report_spec(str(params.get("id") or "") or None)
    if spec is None:
        return Window(t("report.title"), [
            Label(t("report.nothing"), style="strong"),
        ]).to_spec()
    try:
        built = host.call("report.build", "build", spec)
    except Exception as exc:  # noqa: BLE001
        return Window(t("report.title"), [
            Label(t("report.failed"), style="strong"),
            Label(str(exc), style="weak"),
        ]).to_spec()
    # The provider answers with a screen of its own — it is the report.
    if isinstance(built, dict) and built.get("widgets") is not None:
        return built
    # A provider that writes a file and acknowledges with nothing. The one
    # shipped with Limen always answers with a screen; this is for any other.
    return Window(t("report.title"), [
        Label(t("report.written"), style="strong"),
    ]).to_spec()


@m.method("devices")
def devices(params, host):
    """The capability method: every scanned device as data, for other modules.

    Reports the last scan rather than starting one — a scan runs on the fleet and
    takes minutes, which is not something another module should trigger by asking
    a question. ``{"connected": true|false}`` narrows to one side of the divide.
    """
    with _lock:
        if not _jobs:
            return {"error": "nothing scanned yet", "total": 0, "devices": []}
        rows = [d for j in _jobs.values() for d in j["devices"]]
        failed = {j["hostname"]: j["error"] for j in _jobs.values() if j["state"] == "failed"}
        # Computed here rather than by calling `_busy()`: that takes `_lock`
        # too, and `_lock` is a plain Lock, not an RLock — so asking it from
        # inside this block deadlocks the module on the first scan that has
        # actually produced rows.
        pending = any(j["state"] in ("queued", "scanning") for j in _jobs.values())
    want = params.get("connected")
    if want is not None:
        rows = [d for d in rows if d["connected"] == bool(want)]
    now = sum(1 for d in rows if d["connected"])
    return {
        "note": "Devices across CrowdStrike fleet hosts, enumerated over RTR. "
                "`connected` = attached to that host right now; the rest were seen "
                "before. Windows history is the registry Enum tree (complete); "
                "Linux history is the kernel journal (bounded by its retention); "
                "macOS reports the present state only.",
        "scanning": pending,
        "total": len(rows),
        "connected": now,
        "was_connected": len(rows) - now,
        "failed_hosts": failed,
        "devices": rows,
    }


# --------------------------------------------------------------------------- #
# The screen.
# --------------------------------------------------------------------------- #
# What each job state says, and which `Step` icon it gets. "pending" is the idle
# dot, "loading" the spinner, "done" the check — so a failed or stopped host
# reads as finished-and-not-ok rather than as still going, which is the one thing
# it must never look like.
def state_text(state):
    """What a host's row says it is doing, in the current language."""
    return t("state." + state) if state in (
        "queued", "scanning", "done", "failed", "stopped", "skipped") else state
_STATE_ICON = {
    "queued": "pending",
    "scanning": "loading",
    "done": "done",
    "failed": "pending",
    "stopped": "pending",
    "skipped": "pending",
}


class Step:
    """A progress step: an animated spinner that morphs into a check.

    Built as a raw spec rather than imported, because the Python SDK has no `Step`
    even though the host renders one. Same for the view's `auto` below.
    """

    def __init__(self, label="", state="pending"):
        self.label, self.state = label, state

    def to_spec(self):
        return {"kind": "step", "label": self.label, "state": self.state}


def _host_lines(widgets, rows):
    """One line per host: the tick box that selects it, and — once a scan has
    touched it — the live state beside it."""
    with _lock:
        jobs = {hid: dict(j) for hid, j in _jobs.items()}
    for h in rows:
        hid = h.get("id", "")
        job = jobs.get(hid)
        line = [Checkbox(f"sel_{hid}", label=h.get("hostname", "?"))]
        if job:
            text = state_text(job["state"])
            if job["state"] == "done":
                text = t("state.done_count",
                         n=len(job["devices"]),
                         now=sum(1 for d in job["devices"] if d["connected"]))
            elif job["state"] == "failed" and job["error"]:
                text = t("state.failed_why", why=job["error"][:60])
            line.append(Step(label=text, state=_STATE_ICON.get(job["state"], "pending")))
        widgets.append(Row(line))
        detail = "   ·   ".join(p for p in [
            h.get("os", ""),
            f"SN {h['serial']}" if h.get("serial") else "",
            h.get("tags", ""),
        ] if p)
        if detail:
            widgets.append(Label("      " + detail, style="weak"))


def _finished_table(widgets):
    """The hosts that have finished, double-click to open one.

    Separate from the lines above because a table row is what carries a
    double-click, and because it is the natural place to be told which hosts are
    ready to look at while the rest are still running.
    """
    with _lock:
        done = [(hid, dict(j)) for hid, j in _jobs.items() if j["state"] == "done"]
    if not done:
        return
    done.sort(key=lambda kv: kv[1]["hostname"].lower())
    rows, ids = [], []
    for hid, j in done:
        now = sum(1 for d in j["devices"] if d["connected"])
        rows.append([j["hostname"], str(len(j["devices"])), str(now),
                     str(len(j["devices"]) - now)])
        ids.append(hid)
    widgets += [
        Separator(),
        Label(t("ui.scanned", n=len(rows)), style="strong"),
        Table([t("ui.col_host"), t("ui.col_devices"), t("ui.col_now"),
               t("ui.col_before")], rows,
              row_ids=ids, on_activate=(CAP, "open_host"),
              menu=[MenuItem(t("ui.open_devices"), capability=CAP,
                             method="open_host", open_in_tab=True)]),
    ]


def _failed_table(widgets):
    """Hosts that were not read, listed rather than counted.

    An absent host is the one case where an empty result means nothing at all, so
    the operator has to know which machine to go and look at by hand. Hosts whose
    OS this module cannot read are in here too: they are not failures, but they
    are equally not answers, and leaving them out would quietly shrink the fleet.
    """
    with _lock:
        bad = [dict(j) for j in _jobs.values() if j["state"] in ("failed", "skipped")]
    if not bad:
        return
    widgets += [
        Separator(),
        Label(t("ui.not_scanned", n=len(bad)), style="strong"),
        Table([t("ui.col_host"), t("ui.col_why")], sorted([[j["hostname"], j["error"]] for j in bad])),
    ]


@m.ui
def ui():
    _sync_locale()
    widgets = [
        Label(t("ui.title"), style="heading"),
        Label(t("ui.subtitle"), style="weak"),
    ]

    rows = _hosts["rows"]
    running = _busy()
    toolbar = [Button(t("ui.fetch_hosts"), calls="fetch", primary=rows is None,
                      enabled=not running)]
    if rows:
        toolbar.append(Button(t("ui.scan_selected"), calls="scan_selected",
                              primary=True, enabled=not running))
        toolbar.append(Button(t("ui.scan_all"), calls="scan_all", enabled=not running))
        # Only offered while there is something to stop, so it is never a button
        # that does nothing.
        if running:
            toolbar.append(Button(t("ui.stop"), calls="stop", danger=True))
    # Offered once a scan has something to say, and not while one is running:
    # a report of half a fleet reads like a report of the fleet.
    with _lock:
        scanned = any(j["state"] in ("done", "failed", "skipped") for j in _jobs.values())
    if scanned and _has_reports():
        toolbar.append(Button(t("report.make"), calls="make_report", enabled=not running))
    widgets.append(Row(toolbar))

    if _status["msg"]:
        widgets.append(Label(_status["msg"], style="weak"))

    if rows is not None:
        widgets.append(Separator())
        widgets.append(Label(t("ui.reachable", n=len(rows)), style="strong"))
        if not rows:
            widgets.append(Label(t("ui.no_reachable"), style="weak"))
        _host_lines(widgets, rows)

    _finished_table(widgets)
    _failed_table(widgets)

    spec = Window(t("ui.title"), widgets).to_spec()
    # While anything is still running, ask the host to call `progress` as soon as
    # this has drawn — that loop is what makes the spinners move and the finished
    # hosts appear one at a time. It stops being emitted the moment the work is
    # done, which is what ends the loop.
    if running:
        spec["auto"] = {"capability": CAP, "method": "progress", "args": {}}
    return spec


if __name__ == "__main__":
    m.run()
