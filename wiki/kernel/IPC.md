# Inter-Process Communication (IPC)

> **Audience:** Kernel hackers, ABI thunk authors
>
> **Execution context:** Kernel — process context primarily; refcount
> and handle-table operations are spinlock-protected and safe from any
> context that doesn't sleep
>
> **Maturity:** v0 — KObject base + handle table + concrete primitives
> (Mutex / Event / Semaphore / Mailbox / Waitable / File / IOCP) +
> kernel-owned pipe pool live; named-kobject + named-pipe namespaces wired

## Overview

DuetOS's IPC is **capability- and handle-based**. Every kernel-side
IPC primitive derives from a refcounted, type-tagged base
(`KObject`); every process gets a private 64-slot handle table that
maps an opaque `Handle` (u32) to a `KObject*`. ABI front-ends (Win32
NT, Linux POSIX, native) translate their own handle shapes
(`HANDLE`, `int fd`, …) to and from `Handle` — the kernel-internal
name for an IPC object is its `KObject*` plus its handle in the
owning process's table.

This is the design plank that lets the kernel be hybrid: microkernel-
shaped IPC objects keep the surface auditable, while monolithic
drivers keep their hot paths.

## When to Read This Page

- Adding a new ABI-shared primitive (the next "thing" that maps to
  both a Win32 `HANDLE` and a Linux `fd`).
- Migrating an open-coded per-type handle array on `Process` onto
  the unified handle table.
- Reviewing a slice that touches refcounts, handle duplication, or
  cross-process object sharing.
- Investigating an `inspect ipc` report that doesn't match what a
  process should hold.

## Architecture

```
ABI syscall (SYS_MUTEX_CREATE / SYS_EVENT_WAIT / SYS_NAMED_PIPE_OPEN …)
        ↓
HandleTableLookupRef(table, h, expected_type)     — refcounted lookup
        ↓
KMutex / KEvent / KSemaphore / KMailbox / KWaitable / KMessagePort / KFile / IocpPort
        ↓
KObject base (refcount + type tag + destroy callback)
        ↓
g_kobject_lock (spinlock)                          — global refcount lock
```

A handle's lifetime is independent of its underlying KObject's
lifetime: closing the last handle releases the table's reference;
the KObject is destroyed only when *all* references drop, including
those held by named-kobject registrations and in-flight blocking
syscalls.

## Concrete Kernel Objects

| Type            | File                                                 | Maps to (Win32 / POSIX)                                  | What it gives you                                                            |
|-----------------|------------------------------------------------------|----------------------------------------------------------|------------------------------------------------------------------------------|
| `KMutex`        | [`ipc/kmutex.h`](../../kernel/ipc/kmutex.h)          | `CreateMutex` / `pthread_mutex_t`                        | Reentrant lock; owner-aware release; wait-queue blocks on contention.        |
| `KEvent`        | [`ipc/kevent.h`](../../kernel/ipc/kevent.h)          | `CreateEvent` / eventfd                                  | Binary signal, manual-reset or auto-reset; Wait / Set / Reset (Reset clears either mode, as Win32 `ResetEvent`). |
| `KSemaphore`    | [`ipc/ksemaphore.h`](../../kernel/ipc/ksemaphore.h)  | `CreateSemaphore` / POSIX `sem_t`                        | Counting semaphore; `Acquire` blocks, `Release(n)` broadcasts once and count admits at most n waiters. |
| `KMailbox`      | [`ipc/kmailbox.h`](../../kernel/ipc/kmailbox.h)      | `PostThreadMessage` / POSIX message queues               | Bounded FIFO of 32-byte typed messages; `not_full`/`not_empty` condvars.     |
| `KWaitable`     | [`ipc/kwaitable.h`](../../kernel/ipc/kwaitable.h)    | (kernel-internal)                                        | Composite "wait on any of N predicates"; up to 64 predicates per Waitable.   |
| `KMultiWait`    | [`ipc/kwait_multi.h`](../../kernel/ipc/kwait_multi.h) | `WaitForMultipleObjects` / `NtWaitForMultipleObjects`   | Not an object: the blocking wait-any / wait-all call over the types above.   |
| `KMessagePort`  | [`ipc/kmessage_port.h`](../../kernel/ipc/kmessage_port.h) | Native framed message channel                         | Fixed-storage message ring with a level-triggered readable wait.              |
| `KFile`         | [`ipc/kfile.h`](../../kernel/ipc/kfile.h)            | NT file handle / POSIX `fd`                              | Open-file abstraction; per-kind release callback routes destroy → fd-pool.   |
| `IocpPort`      | [`ipc/iocp.h`](../../kernel/ipc/iocp.h)              | `CreateIoCompletionPort` / `GetQueuedCompletionStatus`   | Fixed-capacity I/O completion ring with retained-handle blocking removal.    |

Every concrete type embeds `KObject base` as its **first member** so
a `KObject*` from the handle table can be `reinterpret_cast`'d back
to the concrete type after a `KObjectType` check.

## Waiting on Several Objects

`SYS_WAIT_MULTI` (`subsystems/win32/wait_syscall.cpp`) turns handles into
`KWaitItem`s and calls `KMultiWait`, the only multi-object wait in the kernel.
It blocks once; nothing polls.

- **Waitable:** events, semaphores, mutexes, threads (own and foreign),
  processes, and console input. File handles and stdout/stderr are always
  ready. IOCP, registry, section, job and directory handles, and stale
  handles, fail the call.
- **Wait-any** consumes the lowest-index ready object only. **Wait-all**
  consumes every object in one step or none, and never holds part of the set
  while it sleeps. The same object twice in a wait-all is refused.
- **Order:** a ready object wins over a pending APC, an APC over a timeout.
- **Close during the wait** is harmless: the call holds a reference on every
  object. A killed task leaves the wait as `Cancelled`.

Each waitable object embeds a `KWaitList` (`ipc/kwait_list.h`). A source
changes its state first and calls `KWaitListSignal` second; a waiter links
itself first and reads the state second. **A new way to make an object ready
must signal its list**, otherwise an INFINITE wait on it never ends. There is
no periodic re-check that would hide the mistake.

| Lock order | Held while |
|------------|------------|
| event / semaphore `inner` mutexes, by address | testing and consuming a wait-all |
| one `inner` -> `KWaitList::lock` | signalling an event or a semaphore |
| `KWaitList::lock` -> `g_sched_lock` | linking, unlinking, signalling |

`KEventSet` and `KSemaphoreRelease` do not touch the object after they unlock
`inner`, so a caller may signal an object whose last reference belongs to the
waiter. Every other source holds a reference across `KWaitListSignal`.

## Handle Table

[`handle_table.h`](../../kernel/ipc/handle_table.h) exposes a small
surface:

- `HandleTableInsert(table, obj, requested_rights)` — installs `obj`
  with explicit rights and adopts the caller's reference on success
  (no extra `KObjectAcquire`).
- `HandleTableLookupRef(table, h, type, required_rights = 0)` —
  refcounted lookup; pairs with `KObjectRelease`, so a parallel close
  can't free the object out from under you.
- `HandleTableRemove(table, h)` — closes the handle; calls
  `KObjectRelease`.
- `HandleTableDuplicate(src, dst, h)` — duplicates into `dst`. It takes a
  reference under the source lock, drops the lock, then inserts under the
  destination lock; the two locks are never held together.
- `HandleTableDrain(table)` — used by process tear-down to release
  every live handle.

Win32 handles carry a type band in the low 12 bits (`HandleEncodeTagged`).
Event handles step by two, so **bit 0 of an event handle is always clear**:
`OVERLAPPED.hEvent` uses that bit to say "signal, but post no completion
packet". Any code may therefore clear bit 0 of an `hEvent` to get the handle.

`kHandleInvalid = 0` is reserved so a zeroed `HandleTable` is in the
"all-empty" state and any code that mistakenly treats `0` as valid
hits the invalid-handle return path.

Capacity is **fixed at 64 slots per process**
(`kHandleTableCapacity`). Bumping the limit is a one-line change;
the "10 000-handle stress test" item on the
[Roadmap](../reference/Roadmap.md) is gated on a real workload
demanding it.

## Named Namespaces

Two namespaces let processes find each other's objects by name —
matching the Win32 contract where `CreateMutexW(NULL, FALSE, L"Global\\Foo")`
in process A and `OpenMutexW` in process B must return handles to the
same kernel object.

### Named kernel objects ([`named_kobjects.h`](../../kernel/ipc/named_kobjects.h), [`named_kobject_policy.h`](../../kernel/ipc/named_kobject_policy.h))

- 256-slot, single-spinlock, scope- and type-aware table mapping
  `(NamedKObjectScope, KObjectType, canonical_name) → KObject*`.
- Unprefixed and `Local\` names canonicalize to the caller's
  `ResourceDomainKey` (with `process_identity` fallback) and are bounded
  to `kNamedKObjectPerDomainCap = 64` names per domain; `Global\`
  names resolve in the shared global scope when `kCapDebug` is held, and
  `kNamedKObjectGlobalReserve = 32` places are kept for them.
- A name lives as long as its object has open handles. The registry hooks
  `KObject::last_handle_closed`; `KObjectDropHandle` (every close in
  `handle_table.cpp`) runs it when `handle_count` reaches 0, and the name goes
  if the count is still 0 under the registry lock. A closed name never comes
  back with its old state.
- Names in use are never evicted. A quota or table that is full refuses the new
  name; the create call fails.
- `NamedKObjectFind`, and `NamedKObjectRegister` when the name was taken first,
  return the object with a reference **and** a handle count, so no close in
  between can end the name. `HandleTableInsertHeld` adopts both.
- The DLLs keep no names: a refused create fails in both kernel32 builds (no
  unnamed object in its place), and every Open returns its own handle.
- Host coverage: `test_named_kobj_isolation` pins the pure table policy;
  `test_named_kobjects_threads` links the real registry
  (`DUETOS_HOST_TEST` leaves out `NamedKObjectSelfTest`) and pins, under
  concurrency, that Register takes one reference (none for an existing
  name), Find takes its reference and handle count under the table lock, the
  last close releases the registry reference outside the lock, a full table
  fails closed without
  taking a reference, and a racing open-or-create converges on one object
  with refcount = handles + 1. Its shims count any `KObjectAcquire` made
  without the table lock, any `KObjectRelease` made with it held, and any
  acquire of a destroyed object; all three must stay 0.
  `test_named_kobj_lifetime` joins the real registry and the real handle table;
  `test_kernel32_32_named_sync` covers the PE32 DLL.

- **"Was it there already?"** A create that passes type flag `0x100` gets bit 31
  of the handle set when the name existed; the DLLs turn that into
  `ERROR_ALREADY_EXISTS` / `STATUS_OBJECT_NAME_EXISTS`. Every successful Win32
  create sets the last error (0 for a new object), because programs use it to
  find out whether they are the first instance. Unprefixed names belong to one
  spawn tree, so two programs started separately do not see each other.

### Kernel Pipe Pool ([`pipe_pool.h`](../../kernel/ipc/pipe_pool.h))

- Kernel-owned 256-slot pool of 4 KiB byte-stream ring buffers under
  `namespace duetos::ipc` (`kernel/ipc/pipe_pool.{h,cpp}`), shared by
  Linux `pipe(2)` / `pipe2(2)` / `splice(2)` / `tee(2)` / `vmsplice(2)`,
  Win32 `CreatePipe` / `CreateNamedPipe`, kernel VFS pipe routing
  (`kernel/fs/file_route.cpp`), named pipes (`kernel/ipc/named_pipes.cpp`),
  and loopback stream sockets (`kernel/net/socket.cpp`).
- Satisfies [Subsystem Isolation](Subsystem-Isolation.md) Rules 5 & 6:
  neither Win32 nor Linux reaches into the other subsystem's pipe code;
  both call `duetos::ipc::Pipe*` directly (enforced by
  `tools/test/test-subsystem-isolation-pipe-contract.py`).
- Guarded by `g_pipe_lock` (IRQ-save `sync::SpinLock`, lockdep class
  `sync::kLockClassPipePool`). Canonical lock order:
  `named_pipes::g_table_lock → kLockClassPipePool → kLockClassSched`;
  never held across heap allocation/free, user copies, or blocking waits.
- Quotas: 32 pipes per process, 64 per spawn tree (resource domain), 8 slots
  kept for the kernel. The slot is reserved before the ring is allocated, so a
  refused caller never reaches the heap; the scan of 256 small records runs only
  when a pipe is made. A loopback TCP connection takes two pipes.
- `PipeAlloc` initialises `read_refs = 1` and `write_refs = 1`. Blocking
  and copy paths acquire an internal `PipePin` so slot teardown waits
  until in-flight operations unwind; waits use monotonic predicate epochs
  (`read_sequence` / `write_sequence`) paired with sequence-linearized
  cancellable waits (enforced by
  `tools/test/test-linux-pipe-wait-cancellation-contract.py`).
- **Wake cascade.** Every transfer goes through `PipeSignalLocked`: it wakes
  one reader while bytes remain and one writer while space remains. A woken
  task moves only its own request, so a bare wake-one stranded every parked
  reader (or writer) after the first; e.g. two parked 1-byte readers and one
  2-byte write left the second reader parked with a byte in the ring
  (triage B6, fixed 2026-12-13). Splice signals both pipes. A peek, and a
  tee on its source, take nothing out: they wake the next reader and leave
  `read_sequence` / `write_sequence` alone (`PipePassReadWakeLocked`), because
  those are also the change tokens of `EPOLLET` watches (`PipePollTokens`) and
  a program that peeks at an incomplete message would be woken by its own
  peek. A blocking splice/tee that is woken on one pipe but cannot use the wake
  (it then parks on the other pipe, or returns EOF / -EPIPE) passes that
  wake on first (`PipePassBatonLocked`), so a plain reader or writer
  queued behind it on the same queue is not stranded. Re-parking on the
  queue that woke it passes nothing, so the hand-off cannot ping-pong.
- **Non-blocking I/O is decided under `g_pipe_lock`.** `PipeTryRead` /
  `PipeTryWrite` / `PipeTryReadKernel` / `PipeTryWriteKernel` /
  `PipeTrySpliceFromPipe` / `PipeTryTeeFromPipe` return
  `kPipeErrWouldBlock` (-EAGAIN) exactly where the blocking twin would park;
  EOF and EPIPE still win. `PipeReadKernelTimeout` returns it when no byte came
  within its tick limit; the kernel shell reads a child's output with it, so
  that it can look for Ctrl+C in between. Linux O_NONBLOCK `read`/`write`/`sendfile`,
  `splice`/`tee`/`vmsplice` with `SPLICE_F_NONBLOCK`, and non-blocking
  loopback stream sockets use them. `PipeReadReady` / `PipeWriteReady` are
  advisory poll/epoll snapshots only: probing them and then calling a
  blocking op let a competitor drain or fill the ring in the gap and park the
  O_NONBLOCK caller (triage B26, fixed 2026-12-13).
- **Splice/tee into a full pipe park on `dst`** (the Try variants return
  -EAGAIN). They used to return 0, which a `splice(2)` caller reads as EOF.
- **A user read commits only after its copy-out succeeds** (triage S14,
  fixed 2026-12-19). `PipeRead` / `PipeTryRead` peek up to 256 bytes into a
  kernel stack stage and set the pipe's `read_busy` reservation, copy to the
  user with `g_pipe_lock` dropped, then consume the bytes on success or
  leave them at the ring head on -EFAULT, so a fault no longer loses data
  (Linux likewise consumes only what `copy_page_to_iter` copied). While a
  reservation is held, other consumers (kernel reads, user reads, splice)
  treat the ring as unavailable: the blocking forms park on `read_wq`, the
  Try forms return -EAGAIN even when `PipeReadReady` said ready. Tee does
  not consume and may copy reserved bytes. Ending a reservation passes the
  wake on through the cascade, and wakes every reader at EOF.
- Host coverage: `tests/host/test_pipe_pool.cpp` (including S14: a faulted
  read keeps its bytes, and two user readers under toggled copy faults get
  every byte exactly once),
  `tests/host/test_pipe_wake_nonblock.cpp` (cascade, Try semantics, full-dst
  splice, the splice/tee wake hand-off, calls that are parked across a disconnect,
  every call with a slot number, a live and an ended client token). The O_NONBLOCK call sites are
  compiled verbatim against a fake pool whose readiness probe lets a
  competitor drain or fill the ring before the transfer (the B26 window), and
  each must return -EAGAIN or move bytes without a blocking call:
  `tests/host/test_linux_tty_serial_cap_deep.cpp` (`DoWrite`, `sendfile`),
  `tests/host/test_linux_pipe_try_callsites.cpp` (`DoRead`, `DoSplice`,
  `DoTee`, `DoVmsplice` both directions) and
  `tests/host/test_net_loopback_pipe_try.cpp` (the real `socket.cpp`
  non-blocking loopback stream send/recv).

### Named pipes ([`named_pipes.h`](../../kernel/ipc/named_pipes.h))

- Translates `\\.\pipe\<name>` registrations to a slot in the
  kernel-owned pipe pool ([`pipe_pool.h`](../../kernel/ipc/pipe_pool.h)),
  reusing the shared pipe primitive for the data path.
- One instance per name in v0, so one client at a time; duplex access
  rejected at the syscall boundary (would need two pool slots).
- Server-side close clears the registry entry so future
  `CreateFile` opens on the same name miss cleanly.
- **The registry's hold on the slot is no end of the pipe.** It keeps the slot
  for the next client, but it is neither reader nor writer: until the first
  client connects a server's read or write waits, and once the client has
  gone the server gets end of file or a broken pipe (`WritersGone` /
  `ReadersGone` in `pipe_pool.cpp`).
- **What is in the ring belongs to one session.** `PipeConnect` starts a session
  and gives the client a token for it instead of the bare slot number. Until the
  server calls `DisconnectNamedPipe`, another open gets `ERROR_PIPE_BUSY`, also
  when the client has already closed. A disconnect empties the ring and ends the
  session: a client that is still open sees end of file or a broken pipe, and can
  neither wait for ever nor touch the next session. Its handles count in
  `stale_refs`, which only keep the slot.
- **A call belongs to the session in which it started.** The server's end is a
  plain slot number without a token, so every pool call remembers the pipe's
  count of disconnects when it pins the slot (`PipePin::start`, checked by
  `CutOff`). A write, splice or tee that is parked on the server's end while the
  server disconnects (a child can hold that end as a std handle) gets a broken
  pipe, a parked read gets end of file, and neither touches what the next client
  reads or writes. A Win32 call can wait before it gets to the pool: for the
  handle's operation mutex, behind another thread's parked call, and in the
  copy-in of `WriteFile`. So `HandleOperation` and `DoFileWrite` take a
  `PipeMark` before they wait (`PipeCallStart`, `file_route.cpp`), and the
  system calls for a read, a write and a flush pass it on.
  `ReadFile` and `WriteFile` can make other system calls before that one: what
  the handle is (every call of the PE32 DLL), a transfer at the offset of an
  `OVERLAPPED`, the size for an append, a seek for the `ByteOffset` of
  `NtReadFile`. For a pipe the kernel answers all of these without the
  operation mutex (`LiveRowKind`), so the transfer does not start later because
  another thread's call is parked. `PeekNamedPipe` does not wait for it either.
  A system call that starts after the disconnect belongs to the next session.
  That also holds for the next piece of a transfer, when the disconnect falls
  between two pieces: `WriteFile` goes on in further calls when it has more than
  4 KiB, and with any size above one byte when the ring has room for only a part
  of it; `vmsplice` and `sendfile` also move their data in pieces.
- **`FlushFileBuffers` on the write end waits** until the other side has read what
  was in the pipe at the call (`PipeFlush`, `SYS_WIN32_EXT_OP` op 18), so that
  write, flush, disconnect does not lose the reply. It fails with
  `ERROR_BROKEN_PIPE` when the reader leaves some of it, when a disconnect throws
  some of it away and for a client whose session has ended; a kill ends the wait.
- `WaitNamedPipe` asks for the state of the name (op 17) and does not connect, so
  it cannot look like a client that came and went. While the server is busy the
  DLL asks again every 10 ms until the timeout (`ERROR_SEM_TIMEOUT`).
- On target: `userland/apps/pipe_smoke` in the `pe-hello` smoke profile checks
  anonymous and named pipes from a PE (peek, partial read, peer close, a flushed
  reply before a disconnect, a busy pipe).
- **Registry ownership is per-handle and non-transferable.** Only
  the `Win32FileHandle` that `CreateNamedPipe` stamped carries a
  `named_pipe_registry_slot`; every other reference to the same
  pipe (a client open, a handle inherited across `CreateProcess`)
  is an ordinary pipe-pool end. A second owner would run the whole
  teardown — unregistering a name whose server is still serving,
  and giving back the listener hold that the server still needs.
- **Closes are identity-checked, not index-checked.** The registry
  hands back a `(slot, generation)` pair; `FindFreeSlot` returns
  the lowest free index, so a torn-down slot is recycled by the
  very next `CreateNamedPipe`. `NamedPipeOnServerClose` ignores any
  pair whose generation has moved on — a bare slot index alone is
  never safe to act on. Pinned by the `aba-replay` leg of
  `NamedPipeSelfTest`.

## Syscall Surface

Each primitive has a matching syscall band; numbers are fixed in
[`syscall/syscall_names.def`](../../kernel/syscall/syscall_names.def).
Adding a syscall is an ABI change — review the contract in
[`specifications/Syscall-ABI.md`](../specifications/Syscall-ABI.md).

| Object        | Syscall band         | Notes                                                        |
|---------------|----------------------|--------------------------------------------------------------|
| `KMutex`      | `SYS_MUTEX_*` (25–27)| Create / Wait / Release; reentrant; FIFO wakeup via wait-queue. |
| `KEvent`      | `SYS_EVENT_*` (30–33)| Create / Set / Reset / Wait; manual-reset vs. auto-reset.    |
| `KMultiWait`  | `SYS_WAIT_MULTI` (48)| Wait for any or all of up to 64 handles, optionally alertable. |
| `KSemaphore`  | `SYS_SEM_*` (51–53)  | Create / Release / Wait.                                     |
| Named pipes   | `SYS_NAMED_PIPE_*` (202–203) | Create on server side; Open on client side.           |
| `KFile`       | (no direct syscall)  | Backing object for POSIX `fd` and NT file handle migrations. |
| `IocpPort`    | `SYS_IOCP_*` (159–162), `SYS_IOCP_POST` (213) | Create / post / cancellable remove / close. |

## Capability / Privilege Surface

Unnamed IPC objects are not gated by capability — anyone can create a
`KMutex`. Named objects and handle rights are checked:

- `HandleTableDuplicate` checks the per-handle Duplicate right. There is
  no capability for duplication.
- `SYS_NAMED_KOBJ_OPEN_OR_CREATE` (`DoNamedKObjOpenOrCreate`) enforces:
  - `Global\` namespace access requires `kCapDebug` (logged via
    `RecordSandboxDenial(kCapDebug)` on denial); unprefixed and `Local\`
    names resolve strictly within the caller's `ResourceDomainKey`
    (or `process_identity` fallback).
  - Creating a mutex with initial ownership (`bInitialOwner != 0`)
    requires `kCapSpawnThread` (matching `kHandleRightSignal` in
    `HandleRightsForProcess`).

No ABI syscall reaches `HandleTableDuplicate` today. Win32
`DuplicateHandle` reference-counts aliases inside kernel32, and Linux
`dup` / `dup2` use the fd table. Cross-process duplication is not
available. `kernel32!DuplicateHandle` does not refuse such a request: it
returns TRUE with the source value, which is not valid in the target
process.

## Refcount Semantics

```
KObjectInit(obj, type, destroy)                 refcount = 1, caller owns
HandleTableInsert(table, obj, rights)           table takes the +1 (no extra acquire)
HandleTableDuplicate(src, dst, h)               KObjectAcquire (refcount += 1)
HandleTableRemove(table, h)                     KObjectRelease (refcount -= 1; destroy if 0)
NamedKObjectRegister(scope, type, name, obj)    KObjectAcquire on register; release on the last handle close
HandleTableLookupRef(table, h, type)            KObjectAcquire; caller must KObjectRelease
```

`destroy` runs **outside** the spinlock — concrete types free their
backing storage (KMalloc'd mailbox ring, KEvent struct, pool slot
release for KFile) at this point. A `destroy` that needs to call
`KObjectRelease` on another object must defer the work to a
fault-domain helper, not recurse.

## Threading & Locking Model

- **Refcount lock**: a single global spinlock (`g_kobject_lock` in
  `kobject.cpp`) wraps every `Acquire` / `Release`. v0 chose the
  global form for auditability; if SMP profiling shows contention,
  the obvious upgrade is a per-object atomic counter.
- **Handle-table lock**: each `HandleTable` carries its own
  `SpinLock`. Duplicate takes a reference under the source lock, drops
  it, then inserts under the destination lock; the two locks are never
  held together.
- **Pipe-pool lock**: `g_pipe_lock` (`kernel/ipc/pipe_pool.cpp`,
  `sync::kLockClassPipePool`) serialises the 256-slot shared pipe pool.
  `named_pipes::g_table_lock → kLockClassPipePool → kLockClassSched` is
  the only legal nesting order.
- **Object-internal locks**: each primitive owns its own mutex /
  condvar pair (KMutex's `wait_queue`, KMailbox's `not_full` /
  `not_empty`, KSemaphore's `cond`). Use the object API; do **not**
  reach past the public functions to touch internal state.

### Cooperative cancellation at blocking objects

`KMutex`, `KEvent`, `KSemaphore`, `KMailbox`, `KWaitable`, `KMessagePort`,
and `IocpPort` expose
result-bearing waits. Their blocked paths use the scheduler's cancellable
mutex/condvar operations and never terminate another task's live kernel
frame. On `Cancelled`, the scheduler first reacquires the object's companion
mutex and the object unwinds guarded state before unlocking. Each self-pinning
object then drops its explicit wait pin before returning. IOCP also supports a
stack-local boot-test form, and message-port operations use a caller-owned
lifetime contract, so their retained syscall/handle lookup instead spans the
wait and is dropped immediately after the result returns.

The result types intentionally cannot blur cancellation into a normal outcome:

- event and semaphore waits distinguish signaled/acquired, timed out,
  cancelled, and failure;
- mailbox post/receive return completed, cancelled, or failure, and a cancelled
  receive does not modify its output buffer;
- wait-for-any returns `{status,index}`, with a non-ready result carrying
  `kWaitableInvalidIndex` rather than a plausible predicate index;
- IOCP removal distinguishes dequeued, timed out, closed, cancelled, and
  failure; its finite path computes one wrap-safe deadline, and only dequeued
  writes the completion output. The Win32 adapter fail-fast probes every
  stable output range before blocking/dequeue, but those snapshots are not
  page pins, so the later fault-recoverable copies still handle a racing unmap;
- message-port readable wait returns `Cancelled` without consuming a frame.
  Its hosted-test branch deliberately keeps `std::condition_variable` behavior.

Win32 event, semaphore, and IOCP adapters translate a cancelled wait to `-1` only as
an internal unwind sentinel. The syscall dispatcher's outer cancellation guard
terminates the task after all lookup references and dispatcher-local guards
have unwound, before ring 3 can observe that sentinel. Native or Linux adapters
must preserve the same rule when they expose these objects: return an explicit
cancellation/EINTR-shaped result to the dispatcher and let its outer boundary
finalize the current task.

Per-object self-tests (`KObjectSelfTest`, `HandleTableSelfTest`,
`KMutexSelfTest`, …) run from boot before any user code and panic
the kernel on invariant violation. If you add a new concrete type,
add its self-test to the boot list — it pays for itself the first
time a refactor introduces a regression.

## Shell / Diagnostic Surface

- `inspect ipc` (`shell_debug.cpp::CmdInspectIpc`) — lists six
  `KObjectType` values and their names (Mutex, Event, Semaphore,
  Mailbox, Waitable, File). `Iocp`, `MessagePort` and `ServiceEndpoint`
  are missing from the list. It shows no live counts.
- Per-object self-tests are not user-callable but emit a serial
  `PASS` line during boot; absence is a failure signal.

## Known Limits / GAPs / STUBs

- **IOCP is consolidated onto `IocpPort` + `kobj_handles`.** The
  `SYS_IOCP_CREATE/SET/REMOVE/CLOSE` syscalls (159–162) route
  through the KObject-shaped `IocpPort`
  (`kernel/subsystems/win32/iocp_syscall.cpp`) — handles are
  `0xB00 + slot`, per-process, reclaimed by handle-table drain at
  teardown; the legacy 8-port global pool (`iocp_job.cpp`) is
  deleted. `SYS_IOCP_POST` (213) is the Win32-shaped
  `PostQueuedCompletionStatus` wrapper over `IocpTryPost`,
  exported from ntdll. kernel32 completion ports are kernel IOCP
  objects; its in-process ring (0x8000-range handles) is only the
  fallback when `SYS_IOCP_CREATE` is denied.
- **No per-object ACLs.** Named objects are gated by scope and
  capability in `named_kobj_syscall.cpp` (see
  [`security/Capabilities.md`](../security/Capabilities.md)).
- **A named object in flight in an object transfer** holds a reference but no
  handle count: its name ends if the sender closes its last handle before the
  receiver accepts.
- **Per-process handle-table capacity is 64.** Workloads that need
  thousands of handles need the `kHandleTableCapacity` bump and a
  matching stress test before it can land.
- **Hierarchical named-pipe paths** (`Global\` vs `Local\` prefix
  semantics) flatten into a single table.
- **Named pipes**: PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE framing,
  and async `ConnectNamedPipe` are all sub-GAPs documented inline
  in [`named_pipes.h`](../../kernel/ipc/named_pipes.h).
- **KFile per-instance seek lock** is not yet present; callers that
  share an fd across threads must serialise externally.

## Related Pages

- [Synchronization](Synchronization.md) — the underlying spinlock /
  mutex / wait-queue primitives.
- [Process Model](Process-Model.md) — where `HandleTable` lives on
  `Process`.
- [Capabilities](../security/Capabilities.md) — gate definitions.
- [Subsystem Isolation](Subsystem-Isolation.md) — why ABI front-ends
  must route through the kernel handle table rather than mutating
  state directly.
- [Sandboxing](../security/Sandboxing.md) — capability profiles.
- [Syscall ABI](../specifications/Syscall-ABI.md) — fixed numbers
  for the IPC syscall bands.
