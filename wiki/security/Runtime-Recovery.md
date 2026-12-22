# Runtime Recovery Strategy — Halt vs. Restart vs. Retry vs. Reject

_Last updated: 2026-12-21_

> **See also:** [Kernel Modularization](Kernel-Modularization.md) —
> the operator-visible side of the recovery story (lifecycle states,
> per-domain crash dumps, the `module` shell verb).

## Purpose

Decide, **per category of fault**, whether the kernel should:

1. **Halt** the CPU (unrecoverable integrity violation),
2. **Restart** a contained subsystem (driver / process / service),
3. **Retry** with backoff (transient hardware or peer error),
4. **Reject** and return an error (bad input crossing a trust boundary),
5. **Quarantine** (mark-bad + isolate for later analysis).

Without a written taxonomy, every new subsystem re-argues this from
first principles and the kernel slowly drifts into either "panics all
the time for non-panic-worthy things" or — far worse for an
anti-malware-aware OS — "silently heals corrupted state and masks
live bugs / active attacks."

This doc is the **source of truth** for the question "when X happens,
what does the kernel do?" Individual subsystems may defer to it with
a one-line reference; deviations must be justified per-subsystem and
logged in [Design-Decisions](../reference/Design-Decisions.md).

## Governing principles

1. **Kernel-integrity violations halt.** If the frame allocator's
   freelist is corrupt, we do not know what else is corrupt. Silent
   reset = silent compromise. Halt, dump state, let the watchdog /
   operator intervene. This is consistent with Linux, BSD, and
   Windows `KeBugCheck`.

2. **Corruption is rarely bounded to one object.** If a heap header's
   `size` field is nonsensical, the memory it came from was likely
   written by code that doesn't respect heap invariants — and that
   code is still running. Resetting the header doesn't fix the
   writer.

3. **Security posture beats availability posture at the kernel
   boundary.** This kernel has anti-malware hard-stop as a stated
   goal (see [Malware-Hard-Stop-Plan](Malware-Hard-Stop-Plan.md)).
   Permissive state is never adopted: descriptor tables, syscall MSRs and
   protection bits are restored from the boot baseline and logged, and a
   failed restore escalates. A tamper that was healed does not halt the
   machine; see "What the runtime checker does" below.

4. **Recovery is appropriate at fault-isolation boundaries we
   already trust.** Process ≠ kernel. Driver ≠ kernel (future). A
   device ≠ the driver (device flakes, driver doesn't have to die).
   Recover across boundaries, not inside them.

5. **Every recovery emits an audit event.** Silent recovery is worse
   than loud panic — operations/security teams need to know
   something went wrong even if the system kept running. Tie into
   `klog` `Error`-level at minimum; future security subsystem will
   hook a structured event sink.

6. **Retry is bounded.** Infinite retry masks stuck hardware as
   infinite latency. Every retry has a finite attempt count and a
   terminal "give up and propagate" state.

## Fault taxonomy

### Class A — Kernel integrity (HALT)

**Scope:** anything a kernel invariant depends on.

- Frame allocator bitmap consistency.
- Kernel heap chunk header sanity (`size`, `next` pointer in-pool).
- Page-table walker hitting an unexpected large-page or null entry.
- Scheduler runqueue / sleepqueue / wait-queue link corruption.
- Mutex held by a task that is `Dead`, or held by a CPU that isn't
  currently executing.
- Spinlock released by a CPU that doesn't own it.
- Capability table entries with invalid types (future).
- IOAPIC / LAPIC MMIO writes that don't round-trip (hardware lying).

**Response:** `core::Panic(subsystem, message)`. Serial dump of
relevant state, halt the CPU. On SMP, the panic path also halts the peer
CPUs by NMI.

**Rationale:** We cannot prove corruption is bounded. Continuing
risks cascading failure and masks the root cause. A halt captures
the state when the invariant first broke, which is the only
debuggable moment.

### What the runtime checker does

The periodic runtime checker (`kernel/diag/runtime_checker.cpp`) picks one
response per finding:

| Response | Findings |
|----------|----------|
| Heal: restore from the boot baseline, log, keep running | IDT modified, GDT modified, syscall MSRs changed, CR0.WP cleared, CR4.SMEP cleared, CR4.SMAP cleared, EFER.NXE cleared |
| Isolate the task | task stack overflow, task RSP out of range |
| Panic | stack canary zero, kernel text modified, feature-control MSR unlocked, heap pool mismatch, heap underflow, frame-count overflow |
| Log only | everything else, including a changed kernel function table, a corrupt saved RIP on a task stack, and a kernel page that lost its W^X bits |

### Class B — Driver fault (RESTART)

**Scope:** in-kernel device drivers that misbehave.

- Driver probes a device and the device never responds (timeout).
- Driver gets an unexpected error status from its device (bus
  parity, DMA abort, etc.).
- Driver's own internal invariant violated (but the kernel's
  isn't — e.g. a driver state machine entered an unreachable
  state).
- Driver hangs (watchdog fires on its IRQ handler).

**Response:**
1. Capture the driver's name, the fault reason, and any device
   register snapshot it wants to archive.
2. Call driver's `Teardown()` to mask IRQs, abandon in-flight DMAs,
   free driver-private memory.
3. Mark the driver suspect — N strikes per device before we stop
   auto-restarting.
4. Call `Probe()` again if retries remain; else leave the device
   offline and emit a `klog::Error` event.
5. Kernel continues normally.

**Critical invariant:** the driver must NOT be holding any kernel
lock when it faults. If it is, that's a Class-A violation — the
kernel lost an invariant — and it escalates to Panic. This is why
drivers must document what locks they hold in each code path (see
`CLAUDE.md` "Thread safety rules").

Today there are two ways to restart. `module restart` runs teardown and
init at once in the caller's context. Code that reports a fault itself
only marks the domain, and the heartbeat performs that restart. No
production driver recovers from a trap automatically. See
[Kernel Modularization](Kernel-Modularization.md).

### Class C — Process / task fault (KILL)

**Scope:** user-mode processes that crash.

- Page fault on a user address with no valid mapping.
- Illegal instruction in ring 3.
- Syscall with out-of-range arguments that the handler rejects.
- Explicit `exit()` with a nonzero status.
- Process quota exceeded (memory / file handles / etc.).

**Response:**
1. Deliver a fatal signal equivalent or record crash reason.
2. Release every kernel-side resource owned by the task (file
   descriptors, memory mappings, IPC handles, wait queues it was
   parked on).
3. Mark the task `Dead` + enqueue on the reaper list.
4. Reaper frees the task struct + stack asynchronously.
5. If the task was a system service: init (PID 1, future) decides
   whether to respawn.
6. Kernel continues normally.


### Class D — Transient hardware / peer error (RETRY)

**Scope:** I/O paths that talk to hardware or (future) network peers.

- AHCI / NVMe command completion with a retriable status.
- NIC packet drop on the transmit ring.
- Serial port busy / full.
- ACPI event register read-back mismatch (rare — usually indicates
  a glitch, not persistent).

**Response:**
1. Retry with exponential backoff — N attempts, caps on both attempt
   count and total wait time.
2. On final failure, escalate one level up: driver sees "device
   offline," fs sees "I/O error," net sees "link down."
3. `klog::Warn` on every retry, `klog::Error` on final give-up.

**Policy:** default 3 retries / 100 ms total timeout for latency-
sensitive paths; 10 retries / 1 s total for background work.
Specific subsystems override per known device characteristics.

`RetryWithBackoff(Fn, Policy)` in `kernel/diag/recovery.h` implements
this. It has no caller today; drivers that retry do so in their own code.

### Class E — Bad input across trust boundary (REJECT)

**Scope:** anything crossing into the kernel from a less-trusted
caller — user-mode syscalls, untrusted IPC peers, parsing
external data.

- Syscall argument out of range.
- Capability handle doesn't refer to the claimed object.
- Untrusted-source file header fails validation.
- PE loader rejects a malformed import table.

**Response:**
1. Reject at the boundary. Never touch the invalid value past
   validation.
2. Return an error to the caller.
3. `klog::Warn` (not Error — bad input is normal at this boundary).
4. Rate-limit identical errors to avoid log flooding by a hostile
   caller.
5. For an executable, the image guard is this gate; see
   [Security Exceptions](Security-Exceptions.md).

This is active at the syscall boundary and in the image loaders.

### Class F — Well-bounded object state (RESET + AUDIT)

**Scope:** specific object instances where we can **prove**
corruption is isolated to that one object.

- A connection struct in a future TCP stack, where the struct is
  reachable only from a per-connection hash table entry.
- A cache entry where the underlying data is re-fetchable.
- A per-file lease / lock that can be dropped and re-acquired.

**Response:**
1. Drop the object. Return the entry to its pool / free the memory.
2. Notify any watcher that depended on it ("connection reset,"
   "cache miss").
3. `klog::Error` with as much detail as we can without touching the
   suspect bytes.
4. Metric: count of "object-reset" events per subsystem — a spike
   is a red flag that the bug isn't bounded after all.

**Case-by-case review required.** The "well-bounded" claim is
usually wrong — an assumption that the bug is local when in fact the
cause wrote through a bad pointer from elsewhere. When in doubt,
escalate to Class A. Subsystems that opt into Class F recovery must
document the bounded-ness argument in their knowledge file.

## Decision flow

When a fault is detected, the code at the detection point answers
**four questions** in order:

```
1. Does this violate a kernel-wide invariant (heap / paging /
   scheduler / locks / capabilities)?
   YES → Class A (HALT). Stop here.
   NO  → continue.

2. Is this a fault within a subsystem that has a documented
   fault-isolation boundary (driver / process / cache) AND the
   fault hasn't yet crossed that boundary?
   YES → Class B (driver) / C (process) / F (object): RESTART.
   NO  → continue.

3. Is the failing operation idempotent or retriable, with a known
   transient cause?
   YES → Class D (RETRY with bounded backoff).
   NO  → continue.

4. Is this bad input crossing a trust boundary from a less-trusted
   caller?
   YES → Class E (REJECT + audit event).
   NO  → Class A (HALT) — we don't have a category for it, which
         means it's unexpected, which means kernel integrity may be
         compromised.
```

"Unexpected fault defaults to halt" is the secure default. New
categories get added deliberately, with their bounded-ness argument
written down first.

## Today's state

| Class | Status | Notes |
|-------|--------|-------|
| A HALT | **Active** | `core::Panic` + `KASSERT` landed. |
| B Driver RESTART | **Active** | Operator and heartbeat restart; no production driver has automatic trap recovery. |
| C Process KILL | **Active** | A ring-3 fault ends the process; the reaper frees its tasks. |
| D RETRY | **API only** | `RetryWithBackoff` has no caller. |
| E REJECT | **Active** | At the syscall boundary and in the image loaders. |
| F Object RESET | **Deferred** | Case-by-case; no subsystem opted in yet. |

## Anti-patterns to avoid

- **"Reset the freelist head to null if it looks bad."** The
  corruption wrote through the head pointer; resetting it loses
  every free chunk AND doesn't fix the writer. Halt.
- **"Retry the mutex lock if Unlock detects wrong owner."** The
  wrong-owner condition is a scheduler or memory invariant violation.
  Retrying hides the bug. Halt.
- **"Catch and swallow a fault in a driver so the kernel stays up."**
  If the driver held a lock when it faulted, the kernel's state is
  already inconsistent. Escalate. Driver restart only works when the
  driver's fault boundary is enforced by the driver model.
- **"Silently restart a process that keeps crashing."** Without a
  rate limit + root-cause investigation, the restart loop masks a
  repeated bug and, if that bug is security-relevant, masks an
  attack. Every restart is an audit event; a rising rate triggers
  operator visibility.
- **"Return a default value when parse fails."** The default is a
  trust decision — the caller should make it, with full context.
  Return an error; let the caller decide.

## Revisit when

- A driver gets a domain-bound recovery region — write down its fault
  model and tune the restart counts.
- An I/O path adopts `RetryWithBackoff` — set its Class D policy from real
  numbers.
- A subsystem proposes Class F recovery — review the bounded-ness
  argument before accepting.

## Incident-response runbook

Governing principle 5 ("every recovery emits an audit event") has an
operator-facing companion: the blue-team incident-response runbook in
[`kernel/security/ir_runbook.cpp`](../../kernel/security/ir_runbook.cpp).
When the image guard, the canary and persistence detectors, or the
sandbox-denial and FS-write-rate kills in `process.cpp` report an event,
it emits a short
"what just happened + what to check next + escalation lever" stanza to
the serial console and publishes an `IrRunbookEmitted` event so the
purple-team scorecard (see
[Attack Simulation](Attack-Simulation.md)) can confirm the runbook
actually ran.

The data is a `constexpr` table indexed by `EventKind`; each entry
carries a one-line summary, a forensic narrative, an ordered list of
shell commands to run (`secevents`, `imagelog`, `guard show`, …), and a
policy escalation lever. Adding a new `EventKind` without a matching
runbook entry trips `IrRunbookSelfTest` in a self-test build. Not every
detector calls the runbook yet. Bookkeeping kinds
(`PolicyChanged`, `AttackSimRun`, `IrRunbookEmitted`, …) are explicitly
opted out, since emitting a runbook for them would be circular.

## See also

- [Malware-Hard-Stop-Plan](Malware-Hard-Stop-Plan.md) — the security
  posture Class A / E / F defend.
- [Design-Decisions](../reference/Design-Decisions.md) — logged deviations.
