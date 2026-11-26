# limen-crowdstrike-devices

Every device on every CrowdStrike fleet host — **what is attached now, and what
ever was** — read from each host over Real Time Response.

The fleet counterpart of the local [`devices`](https://github.com/CRC-BARRACUDA/limen-devices)
module, and deliberately the same answer. On a triage question — *did a USB drive
touch this machine* — the device that is **gone** is the one that matters, so a
row that is no longer present is a finding rather than a gap.

## How it works

Falcon has no endpoint that answers "the devices on this host", so the question is
asked on the host itself: one RTR session **per host**, running a read-only
enumeration script, on a small thread pool.

One session per host rather than one batch across many is the whole point of the
screen: a batch returns when its slowest member does, while here each host lands
on its own. Tick the hosts, press Scan, and the list fills in as answers arrive —
a spinner beside each host while it runs, and a double-click on any finished host
opens its devices in a tab **while the rest are still scanning**. Stop calls off
whatever has not started.

## Where "ever connected" comes from

| Platform | Present now | History | Completeness |
|---|---|---|---|
| Windows | `Get-PnpDevice -PresentOnly` | registry `Enum` tree | everything ever attached |
| Linux | `/sys` across buses | `journalctl -k` | bounded by journal retention |
| macOS | `system_profiler` | — | present state only |

Each is stated on screen rather than assumed, because an empty history means
something different on each: on Windows it means nothing was attached, on Linux it
can mean the journal has rotated, and on macOS there was never anything to read.
A note says which you are looking at.

## Nothing shows on the endpoint

The scripts are silent by construction: every PowerShell output stream is set to
`SilentlyContinue`, the body is wrapped so an unforeseen throw cannot surface, and
on Unix `stderr` is closed for the whole script. No files are written and no
window is opened. Anything that went wrong travels back to Limen as data — a note
on that host's row — instead of appearing on somebody's screen.

They are read-only: the registry, `/sys` and `system_profiler` are inspected and
nothing is changed. But read-only is a property of the script, not of the
permission, so the permission stays the honest one — `run_hosts`. **This executes
code on your fleet**, and that is what you approve when you trust the module.

## It needs no privileges on your own machine

The module declares `network` and `run_hosts`, and nothing else. No `admin`, no
`elevate`, no `may_require_admin`, no per-method consent gate: Limen's own process
only makes HTTPS calls to the Falcon API, so running Limen as an administrator
changes nothing about what this module can do.

The privilege it does need is **remote and Falcon-side** — the RTR admin tier, for
`runscript` — which is a scope on your API client, granted in the Falcon console.
That is a property of your credentials, not of your workstation.

## Requires

* The [`crowdstrike`](https://github.com/CRC-BARRACUDA/limen-crowdstrike) module,
  configured. It owns the credentials; this module owns none, and asks it for a
  token and the host list.
* RTR enabled, and the **admin tier** on the API client — `runscript` is an
  admin-tier RTR command. Granted in the Falcon console; nothing to do with
  administrator rights on the machine running Limen.

## Capability

Provides `crowdstrike.devices`.

```
devices                      -> the last scan as data
devices {"connected": true}  -> only what is attached now
```

It reports the last scan rather than starting one: a scan runs across the fleet
and takes minutes, which is not something another module should set off by asking
a question.

## Reports

With a report provider installed — the
[`report`](https://github.com/CRC-BARRACUDA/limen-report) module — a **Make
Report** button appears: on the fleet screen
for the last scan, with a line per host that was read — how many devices,
connected now and before — and a list of the hosts that were not; and in a
host's tab for that host alone, both of its tables.

The button opens the provider's preview. What the document is, the ground it is
printed on and whether it is signed with your OpenPGP key are chosen there. A
host's report is filed under the host's name.

## Licence

GPL-3.0-or-later.
