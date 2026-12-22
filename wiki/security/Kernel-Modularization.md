# Kernel Modularization

The DuetOS kernel is structured as a set of **fault domains** —
named subsystems that can be started, stopped, restarted, and
crash-dumped independently of the rest of the kernel. The goal:
when one driver scribbles a bad pointer or trips an internal
invariant, only that subsystem's state is torn down and (typically)
re-initialised; the kernel and every other driver keep running.

Today no production driver has a domain-bound recovery region, so an
ordinary driver fault still panics. Restarts come from an operator or from
code that reports a fault itself.

This page is the design doc for the operator-visible side of
that story. The synchronous trap path that catches faults is
covered separately in [Runtime-Recovery](Runtime-Recovery.md).

## What's a module

A "module" is a `core::FaultDomain` in `kernel/security/fault_domain.h` —
a registry row carrying a `(name, init, teardown)` triple, a
restart counter, and a lifecycle state. Modules are registered
via `RegisterDriverDomain` (or `core::FaultDomainRegister` for
non-driver subsystems).

The registry has capacity for **48 modules**. The registrations are in
`kernel/core/boot_bringup.cpp` and in the driver files themselves (NVMe,
GPU, net, virtio, audio, PS/2 keyboard, power, backlight, FAT32, ramfs).
`module list` prints what a given boot registered.

## Lifecycle states

Three states, written to the operator-visible `ModuleState` field
in the registry. Transient `Starting` / `Stopping` are not
modeled because `init` / `teardown` are non-yielding under the
single-writer registry — they're never observable to a reader.

```
   ┌──────────┐  ModuleStart       ┌─────────┐
   │ Stopped  │ ─────────────────▶ │ Running │
   └──────────┘                    └────┬────┘
        ▲                               │
        │ teardown ok                   │ ModuleStop
        │                               ▼
        │                          ┌─────────┐
        └──── ModuleStart ──────── │ Stopped │
                                   └─────────┘

   ┌─────────┐  trap → MarkRestart ┌─────────┐
   │ Running │ ─────────────────▶ │ Crashed │
   └─────────┘  (heartbeat tick)   └────┬────┘
        ▲                               │ FaultDomainRestart
        │                               │ (teardown + init ok)
        └───────────────────────────────┘
```

- **Stopped** — operator stopped the module, or init failed.
  No teardown work pending; a subsequent `module start` re-runs
  init.
- **Running** — init has succeeded; subsystem is live.
- **Crashed** — a trap landed inside an `EXTABLE_BIND` region
  for this domain. The heartbeat hasn't drained the restart yet
  (up to about 5 s, one heartbeat). Operators see this state after a
  fault for a brief window before the heartbeat restores
  Running.

The trap path writes `restart_pending` (single-bit, trap-safe);
the heartbeat-side `FaultDomainTick` projects that onto
`ModuleState::Crashed` before draining. Operator-driven
transitions go through `ModuleStart` / `ModuleStop` /
`ModuleRestart` in `kernel/security/module.h`.

Every state flip fires the `kModuleStateChange` probe — set
`b duetos::debug::ProbeFire` in GDB to break on every transition.

## Per-domain crash dump

When a fault domain trips, `FaultReactDrainPending` (running on
the heartbeat thread, up to about 5 s after the trap) emits a structured
record on serial **and** stores a copy in an in-kernel
recent-dumps ring (last 8 records, replayable via `module dumps
<name>`).

The record format mirrors `core::BeginCrashDump`'s schema markers
so host-side tooling can grep both:

```
=== DUETOS DOMAIN DUMP BEGIN ===
  version       : 0x0000000000000001
  domain        : drivers/net
  state         : crashed
  restart_count : 0x0000000000000003 (3)
  alive         : false
  fault_kind    : internal-invariant
  faulting_rip  : 0xffffffff80a4321b drivers/net::Tx+0x4b
  --- trap frame ---
  vector        : 0x000000000000000e
  ...
  --- klog tail (filtered by area) ---
  [W] drivers/net : tx queue stalled
  ...
=== DUETOS DOMAIN DUMP END ===
```

The dump is **non-fatal**: serial output goes through a normal
spinlock (no panic-mode), no NMI broadcast, no halt. The
heartbeat carries on, drains the restart, and the module
returns to Running on the next tick.

Operators can also fire a dump on demand from a Running module:
`module dump drivers/net` emits a snapshot record without
disturbing the subsystem.

## Foundation vs restartable

Not every kernel area is a module. Tearing down paging or the
heap mid-flight isn't recovery — it's "rewrite the kernel mid-
boot." Foundational pieces stay non-restartable; their faults
go through `core::Panic` instead.

The table classifies what *could* be restarted. "Restartable" does not mean
the area is registered: the loaders, the net stack above the drivers, the
Win32 and Linux subsystems, ext4, NTFS, exFAT, auth, the shell and the apps
have no fault domain today. `module list` shows the registered ones.

| Area | Classification | Why |
|------|----------------|-----|
| `arch/x86_64/` (paging, GDT, IDT, traps, APIC) | Foundational | The very state needed to recover. |
| `core/` (entry, panic, init) | Foundational | The recovery code itself. |
| `cpu/` (per-CPU data) | Foundational | Hosts `current_task`. |
| `mm/` (frame allocator, paging, slab, kheap) | Foundational | Tearing down heap leaks every prior alloc. |
| `sched/` (scheduler core) | Foundational | Restart orphans every kernel thread. |
| `sync/` (spinlock, RW, RCU) | Foundational | Pure code; no state to restart. |
| `syscall/` (gate + native syscalls) | Foundational | Gate is part of CPU MSR state. |
| `log/` (klog) | Foundational | The dump path uses it. |
| `ipc/` (handle table, KMutex, KEvent, …) | Foundational | Userland holds handles by index. |
| `proc/` (process model) | Foundational | Restart = murder every process. |
| `time/` HPET + tick | Foundational | Tick drives the heartbeat that drains restarts. |
| `time/` NMI watchdog | Restartable | Already a domain (`nmi-watchdog`). |
| `acpi/` AML parser | Restartable | Already a domain (`acpi/aml`). |
| `fs/` VFS root | Foundational | Mediates every other FS module. |
| `fs/` ramfs / fat32 / ext4 / NTFS / exFAT | Restartable | Per-backend. |
| `loader/` (ELF, PE, DLL, firmware) | Restartable | Pure code + parse caches. |
| `net/` Layer 3+ stack | Restartable | TCP / IP / ARP. |
| `drivers/*/` | Restartable | The whole point. |
| `subsystems/win32/`, `subsystems/linux/` | Restartable | Pure thunks; in-kernel side small. |
| `subsystems/graphics/`, `subsystems/audio/` | Restartable | |
| `security/` auth + pentest + attack_sim | Restartable | |
| `security/` fault_domain itself | Foundational | Recovery infrastructure. |
| `shell/` | Restartable | Kernel app. |
| `apps/` | Restartable | Kernel apps. |
| `debug/` extable | Foundational | Trap recovery table. |
| `debug/` breakpoints, probes | Restartable | |
| `diag/` (most) | Restartable | |
| `power/` reboot, shutdown | Restartable but pointless | One-shot ops; no live state. |

Roughly 14 foundational, 30+ restartable.

## Shell verbs

Operator surface, all gated by `RequireAdmin("MODULE")`:

```
shell> module list
shell> module status <name>
shell> module start <name>
shell> module stop <name>
shell> module restart <name>
shell> module dump <name>
shell> module dumps <name>
```

`module list` enumerates every registered domain with its state
and restart count. `module status <name>` shows the same fields
plus how many records the domain currently has in the recent-
dumps ring. `module dump` emits a fresh snapshot; `module dumps`
replays every stored record.

The legacy `domain` verb (`domain list`, `domain restart <name>`)
remains as a deprecated alias — a one-line warning is logged on
each invocation. The alias will be removed in a future slice.

## EXTABLE_BIND — wiring driver code into auto-restart

A trap that lands in a driver's address range turns into a
domain restart only if the kernel exception table maps that
range to the driver's domain id. `EXTABLE_BIND_REGISTER_LABEL`
in `kernel/debug/extable_bind.h` installs that row.

The fixup is a **resume label, not a function**. The trap
dispatcher only rewrites `frame->rip`; it does not build a call
frame. A C++ fixup function would run its epilogue on the bound
function's stack and `ret` to whatever sits there. So the begin
label, the instruction(s) that may fault, the end label and the
fixup label are emitted from ONE `asm volatile` statement in one
function, where the compiler can neither move other code into
the range nor assume any register state at the fixup:

```cpp
[[gnu::noinline]] bool ProbeDevice(const volatile u64* p, u64* out)
{
    u64 v = 0;
    u64 faulted = 0;
    asm volatile(".local _extbind_probe_begin, _extbind_probe_end, _extbind_probe_fixup\n"
                 "_extbind_probe_begin:\n"
                 "movq (%2), %0\n"
                 "_extbind_probe_end:\n"
                 "xorl %k1, %k1\n"
                 "jmp 1f\n"
                 "_extbind_probe_fixup:\n"
                 "movl $1, %k1\n"
                 "1:\n"
                 : "=&r"(v), "=&r"(faulted)
                 : "r"(p)
                 : "memory");
    *out = v;
    return faulted == 0;
}

bool DriverInit()
{
    g_dom = duetos::security::RegisterDriverDomain("drivers/foo", &Init, &Teardown);
    return g_dom != duetos::core::kFaultDomainInvalid &&
           EXTABLE_BIND_REGISTER_LABEL(probe, g_dom, "drivers/foo.probe");
}
```

`EXTABLE_BIND_REGISTER_LABEL(name, domain, tag)` resolves
`_extbind_<name>_begin/_end/_fixup` and evaluates to the
`ExtableBindRegion` result. When it is false the row was refused
(table full or a bad range): never execute the region then, a
fault inside it would be an unrecoverable kernel trap.

A kernel-mode #PF / #GP whose RIP lands inside `[begin, end)` is
logged (`[extable] recovered kernel trap vec=... tag=...`),
resumed at the fixup label, and reported through
`FaultReactReportFromTrap` + `FaultDomainMarkRestart`; the
heartbeat then emits the `=== DUETOS DOMAIN DUMP BEGIN ===` block
and restarts the domain (teardown, then init).

The earlier `EXTABLE_BIND_BEGIN` / `EXTABLE_BIND_END` /
`EXTABLE_BIND_REGISTER(..., fixup_fn, ...)` macros put the
labels in separate asm statements and took a fixup function, so
they could not work; they had no user and were removed.

The production extable rows are `CopyFromUser`, `CopyToUser`,
`SafeReadKernel`, and the safe MSR accessors (`rdmsr_safe`,
`wrmsr_safe`). None of them is bound to a domain, so none restarts a
module. Wiring drivers requires per-driver
fault models — what's the right fixup return value, what's
held when the fault trips, what state needs cleanup. That's
slice-by-slice work.

## Synthetic fault injection (build-flag-gated)

`kernel/test/inject_domain_fault.cpp`, built with
`-DDUETOS_INJECT_DOMAIN_FAULT=ON` (OFF by default and in every
preset, so no shipped image carries a deliberate fault),
registers the synthetic domain `selftest.inject`. Only under
`smoke=domain-fault` does it load from a non-canonical address
inside a bound region (kernel #GP, whatever the page tables map)
and then wait up to 20 s for the heartbeat restart. It prints
`[inject-domain] PASS (fixup + dump + heartbeat restart)` once
the load was fixed up in-frame, teardown ran before init exactly
once and the domain is `Running` again with `restart_count`
advanced, or an
`[inject-domain] FAIL (...)` line plus a `kBootSelftestFail`
probe otherwise. The verdict waits for `FaultDomainRestart` to
return, not just for the hooks to run: the init hook runs inside
`init()`, while the heartbeat still holds the domain in `Crashed`,
so on SMP the hook counters advance before the state flips. The
fixture's init dwells three poll periods so a verdict that only
checked the hook counters fails on every run. A kernel built
without the flag prints a FAIL line for that profile.

CI job `qemu-smoke-domain-fault` builds `x86_64-debug` with the
flag in `build/x86_64-debug-inject` and runs
`tools/test/profile-boot-smoke.sh domain-fault`, which requires
the `[extable] recovered kernel trap` line, the domain dump and
the PASS line, with no `PANIC` and no `] FAIL`.
`tools/test/test-inject-domain-fault-contract.py` pins the
wiring. The shell `fault-inject` verb (the `diag/fault_inject`
harness) has no `domain` class and none was added: a
shell-reachable deliberate kernel fault is not worth its surface
for a test that the boot profile already drives.

## Supervisor — restart-rate throttle

A buggy driver that crashes every few milliseconds shouldn't
loop forever in the watchdog → restart → crash cycle. Each
domain keeps a rolling history of its last
`kRestartHistoryDepth` (= 5) restart timestamps; when that many
restarts land inside `kRestartThrottleWindowTicks` (≈ 60 s at
the 100 Hz tick rate), the watchdog **refuses** the next
restart and parks the domain in `Stopped`. An operator must
explicitly `module start <name>` once they've decided the
underlying issue is fixed.

Throttle hits are counted on each domain (`restart_throttle_count`)
and globally (`FaultDomainThrottleCount()`) so an audit can
spot misbehaving subsystems across boots. The throttle is the
kernel-owned escalation rule a buggy driver can never demote.

## Cross-domain dependency cascade

Drivers can declare dependencies via
`FaultDomainAddDependency(parent, dependent)`. After a
successful restart of `parent`, every registered dependent is
`MarkRestart`-ed and drained on the same heartbeat tick. The
cascade is one level deep — a dependent that is itself a
parent fires its own dependents on its own restart, propagating
the cascade through the graph without explicit recursion.

Edge capacity is fixed (`kMaxFaultDomainDeps = 64`); self-deps
are refused; cycles are not detected (the cascade is naturally
fixed-depth: a domain can be in `Crashed` once per beat).

## /proc/dumps — userland-visible dump records

The in-kernel recent-dumps ring is mirrored to `/proc/dumps`
in ramfs, refreshed every heartbeat. A process needs `kCapDiag` to
open it. Userland tools can `cat /proc/dumps` (or read it through the
VFS) to see the same serialised records the shell emits via
`module dumps`. Updates are bounded: at most about 5 s stale (one
heartbeat, 500 ticks at 100 Hz). Buffer is 32 KiB — enough for ~16
records of average size; the formatter truncates oversized records.

Disk persistence (writing dumps to a partition that survives
reboot) remains out of scope: the FS module needed to host the
file is itself a managed module, and the bootstrap ordering
problem isn't worth solving until a real disk-installer story
lands.

## Wave-1 KERNEL_INITCALL migration — pattern + status

The fault-domain registry started life as inline
`RegisterDriverDomain(...)` calls in `kernel/core/boot_bringup.cpp`.
The `KERNEL_INITCALL(Drivers, "<name>.module", fn)` macro lets
each driver self-register from its own TU; `RunPhase(Drivers)`
in kernel_main fires every registered callback.

**Migrated so far** (all wave-1 modules):
- `fs/ramfs` (kernel/fs/ramfs.cpp:RegisterRamfsModule)
- `nvme` (kernel/drivers/storage/nvme.cpp:RegisterNvmeModule)
- `drivers/gpu` (kernel/drivers/gpu/gpu.cpp:RegisterGpuModule)
- `drivers/net` (kernel/drivers/net/net.cpp:RegisterNetModule)
- `drivers/audio` (kernel/drivers/audio/audio.cpp:RegisterAudioModule)
- `fs/fat32` (kernel/fs/fat32.cpp:RegisterFat32Module)

**Pattern for further migrations** (each driver TU):

```cpp
namespace
{
::duetos::core::Result<void> RegisterFooModule()
{
    ::duetos::security::RegisterDriverDomain(
        "drivers/foo",
        []() -> ::duetos::core::Result<void> { FooInit(); return {}; },
        []() -> ::duetos::core::Result<void> { return FooShutdown(); });
    return {};
}
} // namespace

KERNEL_INITCALL(Drivers, "drivers/foo.module", RegisterFooModule)
```

Then delete the matching inline block in
`kernel/core/boot_bringup.cpp`, if there is one.

**Wave-1 migration is complete.** All six wave-1 modules now
self-register from their own TUs. The previous concern about
ordering — that late drivers' inline registrations ran AFTER
`RunPhase(Drivers)` — turned out not to apply: the
KERNEL_INITCALL constructor just queues the callback in a
global registry, and the Drivers RunPhase fires every queued
callback regardless of when the corresponding driver's Init
runs. Registration only stores function pointers; the lambdas
fire on RESTART, not at registration time, so the timing
mismatch is benign.

**Future migrations** can follow the same template: add a
`RegisterFooModule()` constructor in the driver's TU and
declare it via `KERNEL_INITCALL(Drivers, ...)`. Candidates
include drivers/usb/xhci, drivers/storage/ahci,
drivers/pci, and any future driver class. The shrinking inline
block in `kernel_main` is a useful proxy for "what's left."

## Out of scope (deferred — large enough to be their own slices)

- **Per-domain memory arenas / heap partitions.** Real
  isolation needs a per-domain frame ledger + slab allocator
  routing through it. A driver that scribbles past its own
  slab still corrupts kernel-shared heap today. Phase-C work;
  blocked on the broader memory-management slab redesign.
- **Hot upgrade / live patch.** Loading new code under a
  running kernel is a different problem class — module
  restart only re-runs the same code. Needs symbol versioning,
  text patching, and a careful kABI definition. Not on the
  near-term roadmap.
- **Rust subsystem port.** The toolchain and FFI shape are
  documented in `wiki/reference/Roadmap.md`. Modularization
  works for C++ today; Rust is orthogonal and waits for the
  rust-toolchain.toml + ABI-translation slice.
- **Userland-driven module supervisor (PID 1).** A long-term
  goal is for `init` to own module lifecycle policy (start
  order, dependencies, restart strategies) the way systemd /
  launchd does. Today the kernel registry is the only
  surface. Blocked on userland bringup.
- **Per-CPU domain isolation.** Restarts serialise on the BSP
  today via the heartbeat thread. SMP runqueues + per-CPU
  restart paths would let a domain's teardown run on the CPU
  that tripped its fault. Blocked on SMP runqueue work.
- **Disk persistence of dump records.** Covered by the
  /proc/dumps section above — needs a writable FS module
  before it's solvable.
