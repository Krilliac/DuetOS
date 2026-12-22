# Driver and Fault Domains

> **Audience:** Driver authors, runtime-resilience reviewers
>
> **Execution context:** Kernel — domains register at boot; a restart runs
> on the heartbeat thread or in the caller's context (shell)
>
> **Maturity:** v0 — registry, manual restart, heartbeat restart, throttle
> and dependency cascade wired; no production driver has a domain-bound
> recovery region

## Overview

DuetOS's "**fault domain**" is a small contract every restartable
subsystem signs:

- "Here is my **init** function."
- "Here is my **teardown** function."
- "I am safe to bring down + bring back up without rebooting the kernel."

The kernel keeps a registry of these contracts. When a driver faults,
the recovery taxonomy
([Runtime Recovery](Runtime-Recovery.md)) can classify the fault as
Class B (driver restart) and the runtime calls into the registry to
do exactly that — teardown, init, optional state reload. The rest of
the kernel keeps running.

Sources:

- [`fault_domain.h`](../../kernel/security/fault_domain.h) — generic
  registry + watchdog
- [`driver_domain.h`](../../kernel/security/driver_domain.h) — thin
  wrapper for drivers
- [`broker.h`](../../kernel/security/broker.h) /
  [`grace.h`](../../kernel/security/grace.h) — adjacent topic, lives
  here because elevation grants flow through similar lifecycle hooks
- [`canary.h`](../../kernel/security/canary.h) — adjacent topic (canary
  walls and the persistence-drop detector) — see below

The unifying principle: **graceful restart is a first-class kernel
operation**, not an "implementation detail of each driver." Every
registered driver is restartable through one common API.

## The Domain Registry

The registry is a fixed-size table of `FaultDomain` entries
([`fault_domain.h`](../../kernel/security/fault_domain.h)).

```cpp
enum class ModuleState : u8 { Stopped, Running, Crashed };

struct FaultDomain {
    const char*    name;
    Result<void> (*init)();
    Result<void> (*teardown)();
    util::SatU32   restart_count;
    u64            last_restart_ticks;
    bool           alive;
    bool           restart_pending;     // set by FaultDomainMarkRestart
    ModuleState    state;
    u64            restart_history[kRestartHistoryDepth];
    u32            restart_history_next;
    u32            restart_throttle_count;
    u32            restarting;          // atomic transition guard
    u32            status_seq;          // seqlock for status readers
};

FaultDomainId FaultDomainRegister(const char* name, Result<void> (*init)(),
                                  Result<void> (*teardown)());
Result<void>  FaultDomainRestart(FaultDomainId id);
void          FaultDomainTick();                          // heartbeat
void          FaultDomainMarkRestart(FaultDomainId id);   // trap-safe
bool          FaultDomainAddDependency(FaultDomainId parent,
                                       FaultDomainId dependent);
```

A registered domain starts as `Running`.

Capacity: 48 domains. Each driver class (audio, MEI, virtio,
wireless, networking, …) registers one or more. The init + teardown
functions are stable callbacks supplied by the driver at boot.

## Rate Throttle

A driver that immediately faults again after restart isn't restartable
in any useful sense — restarting it in a tight loop just spins CPU
on a known-bad path. The registry keeps the last 5 restart times of each
domain:

- The throttle applies only to the automatic restart in `FaultDomainTick`.
  With 5 restarts already inside 60 s, the domain is parked in `Stopped`
  until `module start <name>`.
- Manual restarts are never refused, but they count toward the history.
- The window slides: an old restart stops counting 60 s after it ran.

Both limits are global constants (`kRestartHistoryDepth`,
`kRestartThrottleWindowTicks`).

## Driver Wrapper

[`driver_domain.h`](../../kernel/security/driver_domain.h) is the thin
convenience wrapper drivers use:

```cpp
RegisterDriverDomain("audio.hda", &HdaInit, &HdaTeardown);
```

Under the hood it forwards to `FaultDomainRegister` and counts the
registration (`DriverDomainCount`).

The driver's responsibilities:

- `Init()` must be idempotent — calling it twice on a stopped domain
  must produce the same end state as calling it once on an unregistered
  domain.
- `Teardown()` must release every resource the driver acquired during
  `Init()`. If it returns an error the restart stops there: `Init()` is
  not called and the domain is left `Stopped`. The one exception is
  `ErrorCode::Busy`, which means "nothing was touched": the domain keeps
  its previous state, and a pending automatic restart is tried again on
  the next heartbeat.

## Manual vs Automatic Restart

**Manual** restart goes through the shell. Every form needs an admin line:

```
module list                 # list every registered domain
module status  <name>       # state, restart and throttle counts
module restart <name>       # call teardown then init
module stop    <name>       # take a domain down
module start   <name>       # bring it up; also re-enables a throttled domain
```

`domain list` and `domain restart <name>` still work but are deprecated.

**Automatic** restart runs in three steps:

1. A trap inside an exception-table row that is bound to a domain reports
   through `FaultReactReportFromTrap` and resumes at the row's fixup.
2. The fault dispatcher calls `FaultDomainMarkRestart`, which only sets
   `restart_pending` and is safe in a trap handler.
3. `FaultDomainTick` runs on the heartbeat (every 5 s) and performs the
   restart.

`FaultDomainAddDependency(parent, dependent)` declares that a restart of
`parent` also restarts `dependent`. The dependent is marked, and the same
or the next heartbeat restarts it.

Today no production driver has a domain-bound exception-table row; the
only such rows are test fixtures. An ordinary driver fault therefore still
panics. No production dependency edges are registered either.

## Driver Trust Surfaces

Domains are the **isolation primitive**. They aren't a security
boundary — a driver runs in the kernel's address space and can in
principle scribble anywhere. The domain primitive isolates *failure*,
not *trust*.

For trust, two adjacent primitives complement domains:

- **`guard.h`** — image loading gate. Inspects native ELF and Windows
  PE images for suspicious patterns (W+X sections, name-denylist,
  injection-family imports, an empty or unreadable import directory).
  Modes: `Enforce` (default: Warn and Deny verdicts open a prompt that
  denies on timeout), `Advisory` (logs and loads) and `Off`. An operator
  selects Advisory with `guard=advisory` at boot, the admin commands
  `guard advisory` or `policy set lab`, or the Control Center toggle in a
  local admin session. Only the admin command `guard off` selects Off. See
  [Security Exceptions](Security-Exceptions.md).
  A PE over 16 MiB is loaded with only a 64 KiB prefix in memory; its
  import and delay-import tables are read from the file
  (`guard_pe_imports.h`), so an ordinary program is
  judged the same at any size. The walk stops after 16 MiB of reads, 65536
  functions or 4 Mi section-header look-ups and the tables then count as
  unreadable (Warn): it runs before the guard has decided anything, and
  descriptors can share one table. A table or a name that runs from one
  section into the next is unreadable too. The loader binds names from the
  mapped image, which relocations have changed by then, so it reports the
  injection-family names it bound; when the file did not show one of them the
  guard judges and reports the image again before any code of it runs
  (`GateBoundPeImports`), whatever the admin answered to the first question.
  "Allow always" is stored only after that step. With the guard off, or for a
  program that had an exception before this start, the tables are not read and
  there is no second question. GAP: an exception covers whatever the file binds,
  also names that depend on the load address and were not on the screen when it
  was given. GAP: names such a file holds only as strings
  (for `GetProcAddress`) are not seen; in a smaller file they are.
- **`canary.h`** — filesystem self-defense walls. Registered canary
  paths + per-boot randomised honeypot file names. Touches fire
  `CanaryTouch` events into the security event ring. The
  ransomware-detection signal.
- **`canary.h`** (`PersistenceCheck`) — persistence-drop detector.
  Creating or changing a file under `/etc/init.d/`, `/etc/rc.d/`,
  `/etc/systemd/`, `/.duetos/autostart/`, `/.duetos/services/` or
  `/duetos/run/`, or `/init.cfg`, `/boot.ini` or a system-reserved file,
  fires a `PersistenceDrop` event. Default mode: Advisory. Registry Run
  keys are not detected today, and neither is an in-place overwrite of an
  existing file. (`persistence.h` is a different thing: the
  secrets-at-rest envelope, see [Persistence](Persistence.md).)

All three live in `kernel/security/` and feed the same security event
ring as auth.

## Event Stream

Domain transitions are visible as serial lines and in `module status`.
Nothing goes to the security event ring.

- `[fault-domain] restart begin` and `[fault-domain] restart ok`
- `[fault-domain] teardown failed`, `teardown busy` and `init failed`
- `[fault-domain-tick] draining pending restart`, `THROTTLED` and
  `restart FAILED`

`secevents` does not show them.

## Per-Domain Crash Dump

When a domain faults but the kernel keeps running, the recovery path
emits a **non-fatal** crash record through
[`domain_dump.cpp`](../../kernel/security/domain_dump.cpp) — the
parallel, non-halting shape of `core::BeginCrashDump`. Reusing the panic
path here would dilute panic semantics and force it to grow a
non-halting branch, so this is a separate emitter:

- `BeginDomainDump(id, evidence)` writes the leading
  `=== DUETOS DOMAIN DUMP <name> BEGIN ===` block plus the dump header
  (state-before, `restart_count`, fault kind/RIP).
- The body emits the optional trap frame and a klog tail filtered to the
  domain's `LogArea`.
- `EndDomainDump()` writes the closing marker and records the finished
  record into an in-kernel "recent dumps" ring so a shell
  `module dumps <name>` can replay it after the fact.

The schema markers mirror `core::BeginCrashDump` so host-side tooling
greps both, but the `DOMAIN DUMP` (vs `CRASH DUMP`) banner lets tools
disambiguate a survivable domain fault from a kernel-dead panic.

## Boot Self-Test

`FaultDomainSelfTest` uses toy domains and checks:

- a direct restart: teardown and init run once each and the count goes up
- lookup by name
- mark plus tick: the tick performs the marked restart once
- the dependency cascade from one domain to another
- the throttle: after 5 restarts the next automatic one parks the domain
  in `Stopped`

It panics on a mismatch. A domain whose `init` fails is not covered here.

## Threading and Locking

- The registry has no lock. An atomic per-domain guard (`restarting`)
  serialises restart, start and stop: a concurrent restart of the same
  domain returns `ErrorCode::Busy`. Status readers use a seqlock
  (`status_seq`, `FaultDomainReadStatus`).
- A manual restart runs in the caller's context. An automatic restart
  runs on the **heartbeat thread**, never in the trap handler.
- Init / teardown callbacks run without any registry lock held, so they
  can allocate, sleep or use IPC.

## Known Limits / GAPs

- **No production driver is bound to a recovery region**, so the
  trap-driven restart has no production user yet.
- **No production dependency edges.** The cascade works, but if `pci` is
  restarted, dependent drivers (`virtio`, `nvme`, …) are not.
- **No state reload.** A restarted driver loses any in-memory
  state. For drivers that need to survive restart (e.g. a queued
  packet), the state has to be parked in a structure that outlives
  the domain — typically the network stack itself.
- **Rate-throttle window** is fixed at 60 s and 5 restarts. Adaptive
  thresholds based on observed MTTF are a future enhancement.
- **No live driver upgrade.** Restart = teardown + init of the same
  code. Replacing the code itself goes through
  [Live Updates](../tooling/Live-Updates.md).

## Related Pages

- [Runtime Recovery](Runtime-Recovery.md) — taxonomy that picks Class
  B driver-restart
- [Diagnostics](../kernel/Diagnostics.md) — fault_react dispatcher
  that classifies the recovery
- [Auth and Login](Auth-and-Login.md) — broker / grace cache live in
  the same tree
- [Live Updates](../tooling/Live-Updates.md) — replacing the code
  rather than restarting it
- [Driver Overview](../drivers/Driver-Overview.md) — what gets
  registered as a domain
- [Capabilities](Capabilities.md) — what a process may ask the kernel to do
