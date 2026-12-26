# Linux ABI

> **Audience:** Kernel hackers, ELF/Linux thunk authors
>
> **Execution context:** Userland (Linux ELF) -> `syscall` -> `LinuxSyscallDispatch` -> kernel APIs
>
> **Maturity:** active — ~360 effective syscalls; the Linux ELF self-tests do not run on a default QEMU boot

## Overview

`kernel/subsystems/linux/` is a **guest ABI translator** — the same
shape as `kernel/subsystems/win32/`. A second entry ABI into the
DuetOS kernel so a Linux ELF binary can issue `syscall` and have it
served by DuetOS kernel APIs. Linux numbers are not remapped to native
numbers, and no second `int 0x80` is issued.

```
[ Linux ELF binary ]
        |  SYSCALL (NR in rax, args in rdi/rsi/rdx/r10/r8/r9)
[ syscall_entry.S ]
        |
[ LinuxSyscallDispatch ]          switch on the Linux number
        |
[ Do<Name> handler ]              capability check in the handler
        |
[ mm / sched / fs / net kernel APIs ]
```

## Why a Translator and Not a Linux Kernel

DuetOS has one kernel. The Linux subsystem is **not** a guest Linux
kernel — it's an ABI shim that lets Linux binaries reach the same
DuetOS subsystems a native binary would. Same TCP stack, same VFS,
same registry. See [Subsystem Isolation](../kernel/Subsystem-Isolation.md).

## Status

The auto-generated coverage header
[`linux_syscall_table_generated.h:7-15`](../../kernel/subsystems/linux/linux_syscall_table_generated.h)
records 374 x86_64 syscalls in the source CSV, 269 with a `Do<Name>`
body, 91 dispatched inline — **360 effective (96% effective
coverage)**. Handlers are split across 22 `syscall_*.cpp` TUs.

Linux ELF spawn is not a sketch: the self-test spawners in
`kernel/subsystems/linux/ring3_smoke.cpp` (`SpawnSynxTestElf`,
`SpawnSynfsElf`, `SpawnSynprocElf`, `SpawnSynetElf`, `SpawnSynfullElf` and
`SpawnRing3LinuxElfSmoke`) call `SpawnElfLinux`. `synxtest`, `synfs`,
`synproc`, `synet` and `synfull` run with `smoke=linux` (for example
`DUETOS_SMOKE_PROFILE=linux tools/qemu/run.sh`) or on bare metal with no
smoke profile; `linux-elf-smoke` runs only in the bare-metal case. A
default QEMU boot starts none of them. Real signal delivery is wired —
`LinuxSignalCheckAndDeliver` walks the pending set on the way back to
user mode and `LinuxSignalRestoreFrame` restores the trap frame on
`rt_sigreturn`. A `SIG_DFL` signal whose default action is fatal terminates the thread group at send time only when the target does not block it (`SIGKILL` always). A blocked one stays pending for `sigwait` / `signalfd`, and the return path applies the default action if it is unblocked while still pending (`LinuxClassifyUnblockedSignal`, `linux_exit_work.h`). The return path, `signalfd` and `rt_sigtimedwait` share one claim primitive (`LinuxClaimSignal`, thread set first).

See
[Linux Networking Port Opportunities](../advanced/Linux-Networking-Port-Opportunities.md)
for a sample of code that could be lifted from the Linux kernel into
DuetOS's net stack (with full attribution + license-compatible
rewrites).

## Threading & Locking Model

A Linux ELF runs as an ordinary DuetOS process/thread. Its syscalls
enter through `syscall_entry.S` on the SYSCALL/SYSRET path and run in
**process context** on the calling thread — no global Linux lock. The
handlers route through the same kernel primitives (`mm::*`, `sched::*`,
`fs::routing::*`) a native syscall would, so the locking discipline is
the kernel's, not the subsystem's. Signal delivery
(`LinuxSignalCheckAndDeliver`) runs on the return-to-user edge of the
delivering thread, not from an IRQ handler.

## Capability / Privilege Surface

The Linux thunks do **not** carry their own privilege model. Every
effect a Linux binary can have on the system goes through the same
kernel capability checks, made by each handler — file writes against
`kCapFsWrite`, thread creation against `kCapSpawnThread`, and so on. Linux
credential calls are honest facades over a single modelled identity
(uid = gid = 0, no Linux capability bits): `setuid` / `setgid` /
`setre*id` / `setres*id` succeed only when the request changes nothing
(the modelled id 0, or -1 "unchanged" for the `re`/`res` forms), and
return `-EPERM` for any other id (`setuid(-1)` / `setgid(-1)` is
`-EINVAL`, as on Linux). `setgroups`
accepts only an empty list (`-EINVAL` above `NGROUPS_MAX`, else
`-EPERM`). `capset` returns `-EPERM` for any non-zero bit (it used to
report success for drops it never applied) and `capget` reports the
empty set. For `_LINUX_CAPABILITY_VERSION_2` and `_3` both calls use two
`__user_cap_data_struct` entries (24 bytes, bits 32+ included); v1 uses
one (12 bytes). So a program that drops privilege and checks the result
is never told a change happened when it did not
(`kernel/subsystems/linux/syscall_cred.cpp`).

**COM1 output is cap-gated.** fd 1/2 start as the reserved tty, which is
COM1 (the kernel log). Writing there needs `kCapSerialConsole`, like
native `SYS_WRITE`; the check is shared by `write` / `writev` on fd 1/2,
`sendfile` to a reserved-tty fd (refused before any input is read) and
`open("/dev/tty")` + `write`. A denial returns `-EACCES`, logs
`[linux] denied tty-write`, and counts toward the sandbox denial
threshold. When fd 1/2 have been redirected (pipe, regular file),
`write` and `sendfile` follow the fd's real target. The Linux boot smoke
workloads that print their results hold `kCapSerialConsole`
(`ring3_smoke.cpp`); `linux-devtty-deny` / `linux-devtty-allow` exercise
the `/dev/tty` path with and without it.

**Socket fd data is cap-gated.** Every socket-family syscall number needs `kCapNet` at the dispatcher, and so do `read` / `write` on a socket fd. `readv` / `writev` and io_uring `READ` / `WRITE` use the same `DoRead` / `DoWrite` arms, so they are covered (`LinuxSocketFdIoAllowed`, `syscall_io.cpp`). A socket fd carries no authority of its own: one opened under an expired lease, or received over `SCM_RIGHTS`, moves no data without the live cap. A denial returns `-EACCES` and logs `[linux] denied socket-fd-io`.

**Sockets in flight.** A descriptor sent with `SCM_RIGHTS` is owned by the receiving socket's queue (`scm_rights_queue.h`), and it can be a socket with a queue of its own. Three rules keep that bounded (`syscall_socket.cpp`):
- Release is iterative. The outermost `SocketFdRelease` on a task works nested releases off in a loop, so `close()` uses the same stack for one socket and for a chain of 60.
- Sockets that only queued messages still refer to, and that no reachable socket leads to, are released (a socket sent to itself, a cycle, a listener queued in its own pending connection). The check runs when a reference to a socket is dropped while that socket is itself queued somewhere, and after a send that queues a socket. For every other socket it costs one load.
- Sending a socket with more than 4 levels of sockets queued below it fails with `-ETOOMANYREFS`, as in Linux. The payload is not sent.
Host test: `test_linux_scm_rights_lifetime`.

**Waits that a signal ends** (`LinuxWaitOnObject`, `signal_deliver.cpp`). `wait4`, `waitid`, a futex wait, `semop`, `semtimedop`, `msgsnd`, `msgrcv` and the mq calls sleep on the queue of their object. A caught signal, a due alarm or a kill ends the sleep with `-EINTR`.
- Before it sleeps, the thread registers the queue and its event sequence with its process (`ProcessLinuxSignalWaitRegister`) and then looks for a pending signal. Every published signal moves the registered sequences and wakes those queues. A signal is therefore seen by that look, by the sequence check under the scheduler lock, or by the wake; none falls between the check and the sleep.
- The object comes first: a child that exited before its `SIGCHLD` is returned, not `-EINTR`.
- `pipe`, `eventfd`, `timerfd` and `inotify` reads still end only by a kill.

Host test: `test_linux_wait_signals`. Boot test: `synproc` `wait-signal`.

**Receive flags** (`RecvToUser`, `syscall_socket.cpp`; the same for `recvfrom`, `recvmsg` and `recvmmsg`).
- `MSG_PEEK` copies and leaves the data queued. On a stream it shows everything queued, up to the length asked for.
- `MSG_WAITALL` on a stream returns early only at end of stream, on an error, a receive timeout or a caught signal, and then with the bytes so far. A caught signal ends a sleeping receive (also `read` on a socket) at once: with the bytes so far, or `-EINTR` when there are none.
- `accept` and `accept4` sleep the same way: a caught signal or a kill ends the wait with `-EINTR`, `SO_RCVTIMEO` with `-EAGAIN`.
- Restart after a signal (`SyscallRestartRule`, `LinuxRestart`): a signal for the process ends the sleep of every thread that does not block it, and one thread runs the handler. The delivery decides, with the signal the thread really claimed. No handler here: `read`, `readv`, `recvfrom`, `recvmsg`, `accept`, `accept4`, `wait4`, `waitid`, a futex wait without a timeout, `mq_timedsend`, `mq_timedreceive`, `semop`, `msgsnd` and `msgrcv` run again. A handler with `SA_RESTART`: the same calls without the last three. A socket with `SO_RCVTIMEO`, a timed futex wait and `semtimedop` are never restarted, because their relative time would start again; there a sibling's signal still gives `-EINTR`.
- `SO_RCVTIMEO` ends a wait with `-EAGAIN`.
- `MSG_TRUNC` returns the real datagram length. On TCP it discards the bytes instead of storing them, as in `tcp(7)`.
- `recvmsg` always writes `msg_controllen` and `msg_flags`: `MSG_TRUNC` for a cut datagram, `MSG_CTRUNC` when the control buffer or the fd table had no room for every descriptor. Those that fit are delivered; the rest are closed.
- `MSG_OOB` gives `-EOPNOTSUPP`. `MSG_ERRQUEUE` gives `-EAGAIN`, because nothing is ever queued there. Other flags are ignored.

Known gaps (`GAP:` markers): `MSG_PEEK | MSG_WAITALL` does not wait for more than what is queued, `SO_RCVTIMEO` bounds each wait of a `MSG_WAITALL` call and not the whole call, a peek does not show queued `SCM_RIGHTS` descriptors (they arrive with the consuming receive), and no other call is restarted. Host tests: `test_linux_recv_flags`, `test_linux_signal_frame_from_rsp` (restart decision). Boot tests: `synproc` `recv-flags` and `recv-signal`.

**Path policy.** `readlink` / `readlinkat` narrow `bufsiz` to 32-bit signed `int` (matching Linux `do_readlinkat`), reject `<= 0` with `-EINVAL` before copying the path or resolving `dirfd`, and bound the copy by the narrowed count; reading a real filesystem symlink needs `kCapFsRead` (non-symlinks return `-EINVAL` regardless of caps so glibc `realpath` works capless; a capless caller also gets `-EINVAL` for missing paths without probing the backing store); the process's own virtual links (`/proc/self`, `/proc/self/exe`, `/proc/self/fd/N`, `/dev/std*`) do not need `kCapFsRead`. `chdir` resolves its argument the way `open` does, stats it through the same `kCapFsRead` gate (`-ENOENT` / `-ENOTDIR` / `-EACCES`; `chdir("/")` is ungated), and stores the canonical absolute path. `openat2` checks every field of `struct open_how`:
- `size < 24` gives `-EINVAL`; `size > 4096`, or any nonzero byte past byte 24, gives `-E2BIG`.
- Unknown `O_*` bits, unknown `RESOLVE_*` bits, `BENEATH|IN_ROOT` together, or a `mode` without `O_CREAT` / `O_TMPFILE` give `-EINVAL`.
- `RESOLVE_CACHED` always gives `-EAGAIN`, meaning "retry without it".

Scoped resolution walks the path one component at a time on a single kernel copy (`Openat2Walk`, `syscall_file.cpp`). `..` follows the real directory, not the text of the path.
- `RESOLVE_BENEATH`: an absolute path or symlink, or `..` at the dirfd, gives `-EXDEV`.
- `RESOLVE_IN_ROOT`: the dirfd acts as `/`.
- `RESOLVE_NO_SYMLINKS`: any symlink gives `-ELOOP`.
- Magic links (fd / exe) give `-ELOOP` under `NO_MAGICLINKS`, `NO_SYMLINKS`, `BENEATH` and `IN_ROOT`.

Linux `prctl` security-narrowing controls (`PR_CAPBSET_READ`,
`PR_CAPBSET_DROP`, `PR_GET/SET_SECUREBITS`, `PR_SET/GET_NO_NEW_PRIVS`,
`PR_CAP_AMBIENT`) are **kernel-authoritative** (`kernel/subsystems/linux/linux_caps.h`,
`kernel/proc/process.{h,cpp}`, `kernel/security/broker.cpp`): `no_new_privs`
latches monotonically on `core::Process` (inherited across spawn/fork, preserved
across in-place `execve`), lowers `cap_ceiling` to durable caps, and causes
`BrokerRequestElevation` to return `CeilingDenied`; `PR_CAPBSET_DROP` permanently
lowers DuetOS `cap_ceiling` via `ProcessCapsDropMask` upon group exhaustion
(`CAP_NET_BIND_SERVICE`+`CAP_NET_RAW` → `kCapNet`; `CAP_DAC_OVERRIDE`+`CAP_FOWNER`
→ `kCapFsWrite`; 1:1 for `CAP_DAC_READ_SEARCH`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE`,
`CAP_SYS_ADMIN`, `CAP_SYS_NICE`); and `PR_SET_SECUREBITS` enforces `SECBIT_*_LOCKED`
immutability. The kernel's locked effective Process capability
snapshot is the source of truth. See
[Subsystem Isolation](../kernel/Subsystem-Isolation.md)
and [Capabilities](../security/Capabilities.md).

**Cross-process signal delivery is cap-gated.** `LinuxSignalDeliver`
(`syscall_sig.cpp`) — the chokepoint for `kill`/`tgkill`/`tkill`/
`pidfd_send_signal` — requires `kCapDebug` when the target is not the
caller itself, mirroring the native `SYS_PROCESS_TERMINATE` gate. A
sandboxed ELF cannot send a fatal signal to an arbitrary pid; self-
signalling (`raise`/`abort`) stays ungated. (Security audit SEC-001,
CWE-862, 2026-06-07.)

## Feature Families

Beyond the file/process/memory/socket core, the subsystem ships
several Linux facility families that are easy to miss in the flat
syscall table:

| Family | Source | What it covers |
|--------|--------|----------------|
| inotify | [`inotify.cpp`](../../kernel/subsystems/linux/inotify.cpp) | `inotify_init1` / `add_watch` / `rm_watch` filesystem-event watches. A watch is resolved like the caller's `open()` (namespace root, cwd, symlinks; `IN_DONT_FOLLOW` honoured) and keyed on the backend volume plus backend path, so a jailed process never sees events from outside its jail and a watch on one volume never sees another volume's events. A missing path is `-ENOENT`. Every Linux and Win32 FS-mutation publisher (including `syscall_fs_mut.cpp` unlink / mkdir / rmdir / rename / symlink) sends its volume with the event, and FAT32 event paths carry their leading `/` like the watch keys. `IN_MODIFY` fires for `write`/`pwrite`/`copy_file_range`/`fallocate`/`truncate`/`ftruncate` (not `O_TRUNC` opens or writable mmap); `IN_CLOSE_WRITE` (and `FAN_CLOSE_WRITE`) fires when the last descriptor of a description opened for writing goes, by close, dup2, exec, exit or a dropped `SCM_RIGHTS` message (GAP: not for Win32 or native handles; `IN_CLOSE_NOWRITE` is never sent); `IN_MOVED_FROM`/`IN_MOVED_TO` carry one shared non-zero pairing cookie; an event identical to the newest unread one is merged, as Linux does. |
| fanotify | [`fanotify.cpp`](../../kernel/subsystems/linux/fanotify.cpp) | `fanotify_init` / `fanotify_mark` access-notification surface. Notification-only: permission classes and `FAN_*_PERM` masks fail with `EINVAL`. |
| keyrings | [`keyrings.cpp`](../../kernel/subsystems/linux/keyrings.cpp) | `add_key` / `request_key` / `keyctl` key-management calls. They need no capability, so nothing the caller chose is logged: a new key leaves a debug-level line with its id, never its type or description (`test_dp_sec_linux`). |
| SysV IPC | [`sysv_ipc.cpp`](../../kernel/subsystems/linux/sysv_ipc.cpp) | `shmget`/`shmat`, `semget`/`semop`, `msgget`/`msgsnd` System V IPC. |
| POSIX mqueues | [`msg_queues.cpp`](../../kernel/subsystems/linux/msg_queues.cpp) | `mq_open` / `mq_timedsend` / `mq_timedreceive` message queues. |
| epoll, timerfd, signalfd | [`syscall_async_io.cpp`](../../kernel/subsystems/linux/syscall_async_io.cpp) | `epoll_ctl` / `epoll_wait` (see "epoll modes" below), `timerfd_*`, `signalfd4`. |
| io_uring | [`extra_syscalls.cpp`](../../kernel/subsystems/linux/extra_syscalls.cpp) → [`fs/io_uring.cpp`](../../kernel/fs/io_uring.cpp), engine in [`fs/io_uring_engine.h`](../../kernel/fs/io_uring_engine.h) | `io_uring_setup` / `io_uring_enter` / `io_uring_register` (425-427); contract below. |
| pidfd / splice | [`pidfd_splice.cpp`](../../kernel/subsystems/linux/pidfd_splice.cpp) | `pidfd_open` / `pidfd_send_signal` / `pidfd_getfd` plus `splice` / `tee` / `vmsplice`. |

**A pidfd holds the process, not its number.** The fd's `KFile` owns one
strong `Process` reference; `dup` and `fork` share that open-file
description, so the reference is counted once. No pidfd operation looks a
pid up again, so a reused or ended pid cannot redirect a signal. This makes
no reference cycle: the fd table is drained by
`TeardownProcessRuntimeResources` when the last task exits, before and
independent of the final `Process` reference, so `pidfd_open(getpid())` or
two processes that open each other release their resources normally. What
stays until the last pidfd closes is the small exited header.

**`pidfd_getfd` copies fds through `core::LinuxFdCopyAcrossProcesses`**,
the same helper `fork` inheritance uses — never a raw slot copy.
`LinuxFd::kf_handle` is a dense index into the *source's* handle table,
so a verbatim copy names an unrelated object in the destination's
table; and `LinuxFd::ofd` is a refcounted kernel-wide open-file
description that must be retained, not just copied. The duplicated
KFile reference *is* the per-pool reference, so no explicit `*Retain`
belongs at the call site. `flags` must be zero and the returned
descriptor is close-on-exec, matching `pidfd_getfd(2)`. States 2
(regular file), 11 (dirfd) and 14 (memfd) stay unshareable.

**A directory fd stays in its process.** Its snapshot is a slot of the
process that opened it, so `sendmsg(SCM_RIGHTS)` refuses it with `EINVAL`
before sending anything (Linux would pass it), and `epoll_ctl` refuses it
with `EPERM`, as Linux does. The check is `ipc::KFileIsOwnerBound`. The
`KFile` also holds a reference on its owner, so a short hold elsewhere can
be the last one to let go.

**SysV shm isolation.** An `IPC_PRIVATE` (`key == 0`) shared-memory segment
carries no sharing token, so `shmat` refuses attach from any pid other than
the creator — a co-resident ELF can no longer brute-force `shmid` 1..8 to map
another process's private segment. **Keyed** segments are shareable to any
process **in the same ResourceDomain** that `shmget`s the same key: SysV
shm/sem/msg keys and POSIX mq names are per spawn-tree domain
(`linux_ipc_scope.h`), so the same key in two domains names two objects. An
id from another domain looks like a missing id (`-EINVAL`, counted as a
sandbox denial) unless the caller holds `kCapDebug`, and then the object's
other-class mode bits decide (`-EACCES` when they refuse); `IPC_SET` across
domains is always `-EACCES`, so a debugger cannot widen the mode itself.
Removing an object the caller did not create (`IPC_RMID`, `mq_unlink`)
needs `kCapServiceControl` in any domain; `kCapDebug` is not enough. Each domain may hold
4 of the 8 slots per family (`-ENOSPC`). Two independently kernel-started ELFs
no longer rendezvous on a key; a parent and its forked or spawned children do `shmat` also now honors
`SHM_RDONLY` (a read-only attach no longer gets a writable mapping).
(Security audit ML-01, CWE-281, 2026-06-07.)

**io_uring contract.** The Linux thunk parses the ABI (the
`io_uring_getevents_arg` of `IORING_ENTER_EXT_ARG`, the sigset) and the
portable `IoUringEngine` runs the ring:

- *IORING_FEAT_NODROP is real.* An SQE is admitted only while the CQ has a
  free slot and the deferred-completion backlog is empty. A full CQ stops
  submission (`-EBUSY` when nothing could be consumed, a short count
  otherwise) instead of dropping CQEs, and the unconsumed SQEs stay offered
  and are re-driven by the next enter, even one with `to_submit = 0`. Armed
  `POLL_ADD` / `TIMEOUT` requests and parked link successors reserve no CQ
  slot, so an empty CQ never returns `-EBUSY` and a `POLL_REMOVE` can always
  cancel. A completion that meets a full CQ waits in a bounded per-ring FIFO
  backlog (41 CQEs: one per request that can be armed or parked at once, plus
  one synchronous CQE) with `IORING_SQ_CQ_OVERFLOW` set, and is flushed in
  order as the CQ drains. `cq_overflow` would count only CQEs lost past that
  bound, which the admission rule rules out.
- *Links and drain wait for deferred requests.* `IOSQE_IO_LINK` /
  `IOSQE_IO_HARDLINK` successors of a request that defers are consumed into a
  16-entry park and start only when it posts; a failed `IO_LINK` predecessor
  (including a `TIMEOUT` that expires with `-ETIME` and a poll canceled by
  `POLL_REMOVE`) cancels them with `-ECANCELED`. Independent SQEs submitted
  meanwhile are not held. `IOSQE_IO_DRAIN` waits, unconsumed in the SQ ring,
  until nothing is in flight, and holds everything after it while it is
  itself in flight.
- *Fixed files check descriptor identity.* `IORING_REGISTER_FILES` records
  each descriptor's slot generation; a fixed-file SQE fails with `-EBADF` once
  the fd number names a different descriptor (close+reopen, `dup2`).
- *GETEVENTS honours its arguments.* It waits until `min_complete` CQEs
  (capped at `cq_entries`) are ready, the ext-arg timeout expires (`-ETIME`),
  a handled signal is pending (`-EINTR`) or the ring closes; an idle ring keeps
  waiting. The ring's exclusive-enter ownership is dropped while sleeping so
  other submitters run. The caller's sigmask is installed for the call through
  the `rt_sigsuspend` saved-mask slot (restored by the handler frame or at
  syscall exit).
- *NO_MMAP publication order.* `IORING_SETUP_NO_MMAP` copies the CQE array
  first, then only kernel-owned header fields, with `cq_tail` last; user-owned
  `sq_tail`, `cq_head` and `cq_flags` are never overwritten.
- *munmap of a ring mapping honours mseal.* `DoMunmap` checks the seal,
  tears down the ring's borrowed mapping (`IoUringUnmapRange`) and releases
  the remaining pages inside one VM transaction (`ScopedProcessRuntimeAccess`,
  the lock `DoMseal` records under), seal check first. A sibling thread's
  `mseal(2)` therefore lands either wholly before (munmap gets `-EPERM`, ring
  intact) or wholly after (ring already gone); the dispatcher does no
  pre-check of its own. Lock order: `vm_transaction_lock` ->
  `g_io_uring_lock` (dropped before every address-space edit).
- *Ring frames are freed only after their PTEs are gone.* If the address space
  refuses to unmap a ring (a kernel write lease covers one of its pages), the
  mapping, its `map_refs` and the frames stay as they were and `munmap` returns
  `-EBUSY`, as it does for a memfd mapping. At process exit such a mapping is
  dropped after the address space is destroyed. `execve` unmaps every ring of the
  caller together with its memfd mappings, and so does the native `SYS_EXECVE`
  (which refuses to run with memfd mappings).

Host coverage: `tests/host/test_iouring_nodrop_link_w3be.cpp`,
`test_iouring_b2_wave16.cpp`, `test_iouring_refused_unmap.cpp` (refused unmap,
exit, execve) and `test_linux_munmap_uring_seal_w3s.cpp`
(munmap/mseal transaction, with the source contract in
`tools/test/test-linux-mmap-vm-receipt-contract.py`); boot coverage: `[io-uring-selftest] PASS`
(deferred link, GETEVENTS `-ETIME`, `-EINTR`, and a wait that outlives the
entry sweep).

### Memory ranges

- *Range calls cost what is mapped, not what is asked for.* `munmap`,
  `MAP_FIXED`, a shrinking `mremap` and the search for a free mapping address
  step from one present page to the next (`AddressSpaceNextPresentPage`,
  `mm/sparse_pte_walk.h`: an empty page-table subtree is one step). A
  `munmap` of any length works. Owned pages leave in one pass over the page
  ledger (`AddressSpaceUnmapOwnedRange`). `mprotect` takes up to 65534 pages
  per call and does the same work for each, however large the address space is.
  An anonymous `mmap` or a growing `mremap` larger than the free part of the
  frame budget is `-ENOMEM` before a page is allocated. A `MAP_FIXED` mapping
  counts as free what clearing its target gives back: the anonymous pages
  there and the resident pages of file mappings (a loader maps `.bss` over
  one).
- *Shared pages belong to every mapping.* Anonymous `MAP_SHARED` pages carry
  `kPageUserShared`, so `fork` shares them instead of copying them.
  Pages of a memfd, a System V segment or an io_uring ring carry
  `kPageUserBorrowed`. Both are PTE bits, so asking costs no ledger scan, and
  `mprotect` keeps them.
  `MADV_DONTNEED` leaves a shared page (anonymous, memfd or System V) as it is,
  `MADV_FREE` on one is `-EINVAL`, and `MADV_REMOVE` clears a writable shared
  page for all mappings (`-EINVAL` on private memory, `-EACCES` when read-only).
  GAP: an `mremap` that has to move shared pages is `-EINVAL`, because the move
  copies; `MADV_REMOVE` punches no hole into a mapped regular file.
- *`brk` gives memory back.* Lowering the break unmaps the pages above it,
  returns their cgroup charge and zeroes the rest of the last kept page, so a
  heap that grows again reads zeros. A sealed (`mseal`) page in the way leaves
  the break where it was.

Host tests: `test_linux_vm_range_walks`, `test_mm_protect_ledger_cost`,
`test_linux_shared_pages`, `test_linux_brk_shrink` (the whole `syscall_mm.cpp` on a model address space,
`linux_mm_rig.h`).

### Threads, signals and children

- *Thread end.* The `clear_child_tid` pointer lives in the `Task`. The
  cancellation boundary every ring-3 exit and kill passes
  (`FinalizeCurrentCancellation`) zeroes the word, wakes one futex waiter and
  drops the thread's `sigaltstack` row (`LinuxOnThreadExitClearTid`), so a
  killed thread can be joined. The last thread of a process writes nothing.
- *Futex words.* A word in a shared page (`kPageUserShared`, files included, or
  `kPageUserBorrowed`) is known by its physical address, so a wake reaches every
  process that maps it, at any address. Any other word, and every word used
  with `FUTEX_PRIVATE_FLAG`, belongs to one address space. A waiter whose shared
  page is unmapped or replaced returns 0 like a spurious wake. `FUTEX_REQUEUE`
  wakes waiters of other processes instead of moving them.
- *Signal frames.* `rt_sigreturn` finds its frame from the user stack pointer.
  The kernel keeps no list of live frames, so a handler may leave with
  `siglongjmp`, fork, or nest without a limit. The frame must be 16-byte
  aligned user memory with the frame magic, and its register, flag and FPU
  values are validated; otherwise the process is killed.
- *Children nobody waits for.* With `SIGCHLD` set to `SIG_IGN`, or
  `SA_NOCLDWAIT`, an exiting child leaves no zombie: its row is freed at once,
  `wait4` returns `-ECHILD` when none is left, and its CPU time is not added to
  the parent's children totals. A handler with `SA_NOCLDWAIT` still runs.

Host tests: `test_linux_futex_shared`, `test_linux_clear_tid_per_task`, `test_linux_signal_frame_from_rsp`,
`test_linux_sigchld_ignore`. Boot test: `synproc` (`linux` smoke profile).

## vDSO

Every Linux ELF process gets a one-page vDSO blob mapped at a
fixed VA (`0x50000000` today) at spawn time, painted from
`kernel/subsystems/linux/vdso/vdso.S`. Current exports:

- `__kernel_rt_sigreturn` — trampoline that issues Linux
  SYS_rt_sigreturn (nr 15). Used by `LinuxSignalCheckAndDeliver` when the
  caller's `sigaction` omitted `SA_RESTORER`, the same fallback real
  Linux takes when libc didn't supply its own restorer.
- `__vdso_clock_gettime`
- `__vdso_gettimeofday`
- `__vdso_time`
- `__vdso_getcpu`

The blob is an ELF image; symbol offsets come from generated constants.

`Process::linux_vdso_base` / `linux_vdso_rt_sigreturn_va` hold
the per-process VA. PE / native processes leave them zero (the
mapping is Linux-ABI specific). Frame OOM during spawn leaves
the fields zero and logs a `[linux/signal] no SA_RESTORER and no
vDSO` warning at the first signal delivery on that process.

The blob is a real ELF shared object (`linux-vdso.so.1`, one PT_LOAD,
DT_HASH + DT_GNU_HASH, symbol version `LINUX_2.6`) built by
`tools/build/build-linux-vdso.sh`. Spawn passes its base as
`AT_SYSINFO_EHDR` whenever the page is really mapped, and it exports
`__kernel_rt_sigreturn`, `__vdso_clock_gettime`, `__vdso_gettimeofday`,
`__vdso_time` and `__vdso_getcpu`.

`__vdso_clock_gettime` answers CLOCK_REALTIME(_COARSE) and
CLOCK_MONOTONIC(_RAW/_COARSE) from the vvar page; **CLOCK_BOOTTIME (7) is a
real syscall** (mask `0x52`; GAP: no BOOTTIME fast path because the vvar
page carries no S3 sleep offset). The syscall composes it as the coherent
MONOTONIC read plus `time::BoottimeOffsetNs()` (the RTC-measured S3 sleep),
so BOOTTIME is never behind MONOTONIC. The Linux `NowNs()` is
`time::MonotonicNs()` (it read the raw HPET counter, which restarts at 0 on S3
and reads 0 without an HPET), and `mm::VvarResumeRebase` re-anchors the vvar
page after S3 so vDSO CLOCK_MONOTONIC continues (from the larger of the
pre-sleep vvar reading, `mm::VvarSuspendSample`, and the kernel clock, so it
never steps back) and CLOCK_REALTIME advances by the time asleep. POSIX timers
on CLOCK_BOOTTIME keep their own kind (`kLinuxTimerClockBoottime`): their
deadlines live on the monotonic axis and a `TIMER_ABSTIME` value (read from
`clock_gettime(CLOCK_BOOTTIME)`) has `BoottimeOffsetNs()` subtracted
(`LinuxTimerAbsBoottimeToMono`), so `clock_gettime(7) + X` fires X later. Every
`TIMER_ABSTIME` value is converted from the reading `clock_gettime` gives
(`LinuxClockAxisNowNs`), not from `time::MonotonicNs()` or the RTC, when the timer is
armed. GAP: drift between the two while the timer runs is not followed. Host test:
`linux_posix_timer_clock`.
GAP: a BOOTTIME timer still pending across an S3 sleep is not pulled earlier
by that sleep (relative arms, and absolute arms converted before it).
`clock_nanosleep(CLOCK_BOOTTIME, TIMER_ABSTIME)` re-reads the BOOTTIME clock
on every wake and is not affected.

## Key Difference from Win32 Path

- **No DLL preload set.** Linux ELFs use `glibc` / `musl` statically
  linked, or a small set of `.so`s the loader maps on demand.
- **`syscall` instruction**, not `int 0x80`. Linux binaries use a
  SYSCALL/SYSRET entry path; arg ordering is the same SysV
  convention, but the syscall *numbers* are Linux's, not ours.
- **Linux syscall numbers** are dispatched by the switch in
  `kernel/subsystems/linux/syscall.cpp`. They are not mapped to native
  DuetOS syscall numbers.

## What Will Run

Static-linked simple Linux binaries run today — the
`synfull`-class self-tests are exactly this shape. Dynamic binaries: the
kernel honours `PT_INTERP` and maps the interpreter (see
"Dynamic linking" in the limits list below).

## File Mutation Semantics

`kernel/subsystems/linux/syscall_fs_mut.cpp` (plus the write path in
`syscall_io.cpp`):

| Call | Behaviour |
|------|-----------|
| `renameat2` flags | Checked before either path is read. Unknown bits, `RENAME_EXCHANGE` combined with `RENAME_NOREPLACE` or `RENAME_WHITEOUT`, and `RENAME_WHITEOUT` itself (no backend has overlay whiteouts) are `-EINVAL`. A flag a backend cannot honour fails; it never falls back to the replacing rename. |
| `rename*` across mounts | `-EXDEV` when the two paths are on different mounted file systems: RamVol against anything else, two DuetFS mounts, two FAT32 volumes, or a FAT32 volume and an exFAT / NTFS / ext4 mount. `mv` copies and deletes on that answer. It is decided before the source name is looked up, as in Linux `do_renameat2`. |
| `renameat2` RamVol (`/tmp`, `/run`) | `RENAME_NOREPLACE` and `RENAME_EXCHANGE` are both native and atomic (`RamVolRenameEx`, one hold of the RamVol lock). An exchange publishes a move each way. Each refusal has Linux's errno (`RamVolRenameStatus`): missing source, destination parent or exchange target `-ENOENT`; directory over a non-empty directory `-ENOTEMPTY`; file over directory `-EISDIR`; directory over file `-ENOTDIR`; directory into its own subtree (or exchanged with its descendant) `-EINVAL`; a sealed node `-EPERM`; the RamVol root `-EBUSY`. |
| `renameat2` DuetFS | `RENAME_NOREPLACE` is atomic (`duetfs_rename_noreplace`, one call under the DuetFS metadata lock). `RENAME_EXCHANGE`: `-ENOENT` if either name is missing, else GAP `-EINVAL` (no atomic swap in DuetFS yet). |
| `renameat2` FAT32 | `RENAME_NOREPLACE`: an existence pre-check, then the guarded rename (`Fat32RenameAtPathOverwriteIf`) vetoes any regular file that appeared at the target after it, inside the volume-guard hold; a directory that appeared there makes the rename fail, reported as `-EEXIST`. `RENAME_EXCHANGE`: `-ENOENT` if either name is missing, else GAP `-EINVAL`. |
| `truncate` / `ftruncate` | A negative length is `-EINVAL`; a length above 4 GiB - 1 is `-EFBIG` (the fd size mirror and the FAT32 / DuetFS size fields are u32). Before this check, `truncate(path, 4 GiB)` reached the backends as `truncate(path, 0)`. A DuetFS size the file cannot hold is `-EFBIG` (extent table full) or `-ENOSPC` (volume full). `ftruncate` on a description opened `O_RDONLY` is `-EINVAL` (Linux: no `FMODE_WRITE`). memfd keeps its own sizing. |
| `memfd_create` / memfd `fcntl` | Flags follow Linux `mm/memfd.c` (`MemfdCreateFlagsError`, `extra_syscalls.cpp`). The argument is an `unsigned int`. Unknown bits, and `MFD_EXEC` together with `MFD_NOEXEC_SEAL`, are `-EINVAL`. `MFD_HUGETLB` (no hugetlbfs), `MFD_NOEXEC_SEAL` and `MFD_EXEC` (no exec seals) are also `-EINVAL`, which is what a pre-6.3 kernel returns; callers retry without the flag. `MFD_CLOEXEC` and `MFD_ALLOW_SEALING` are accepted. The fd is always `O_RDWR`; the MFD bits used to be passed through as O_* status flags, so `MFD_CLOEXEC` read back as `O_WRONLY`. Names of up to 249 characters (`MFD_NAME_MAX_LEN`) are accepted and kept truncated to 31 for diagnostics; a longer name is `-EINVAL`. A fresh memfd is empty (`st_size` 0, one zeroed backing page). `F_ADD_SEALS` / `F_GET_SEALS` enforce `F_SEAL_SEAL`, `F_SEAL_SHRINK`, `F_SEAL_GROW`, `F_SEAL_WRITE`, and `F_SEAL_FUTURE_WRITE` across `write`, `ftruncate`, `MAP_SHARED` `mmap`, `mprotect`, `munmap`, `fork`, and `execve` (a memfd created without `MFD_ALLOW_SEALING` starts with `F_SEAL_SEAL`; `F_SEAL_EXEC` stays `-EINVAL`). Host tests: `test_linux_memfd_create_w3sb3`, `test_linux_memfd_lifetime_deep`, `test_linux_memfd_seal_rules_l10`, `test_linux_memfd_seal_state_l10`. The name is never logged: it is the caller's bytes, and COM1 takes those only from a holder of `kCapSerialConsole`. |
| `write` / `pwrite64` | Linux limit semantics against the 4 GiB - 1 file ceiling (DuetFS included): a write starting at or past it is `-EFBIG`; one crossing it is shortened to end there (checked without wrapping for offsets past 4 GiB). A DuetFS write the volume cannot hold is `-EFBIG` (extent table full) or `-ENOSPC`. Reads past a DuetFS file's u32 range return 0 (end of file). |
| `O_APPEND` writes | The live-size probe, the write and the size commit run as one step under `g_linux_append_mutex` (`linux_append_section.h`), so two open file descriptions appending to one RamVol / FAT32 / DuetFS file or memfd never pick the same end of file. The end is the live one: RamVol `RamVolStat`, the FAT32 slot entry, DuetFS a lookup of the fd's path that must still name the fd's node (`LinuxDuetFsLiveSize`; `SEEK_END` uses the same live sizes). GAP: Win32 and native writers do not take the mutex; a DuetFS file renamed or unlinked while open falls back to the fd's size mirror. Host test: `test_linux_file_io_w3ubc`. |
| `writev` | On a file (RamVol, ramfs, FAT32, DuetFS, ext4, NTFS, exFAT) or a memfd the vector is gathered into one 4 KiB unit per `WriteRegularAcquired` / `WriteMemfdAcquired` call (one OFD guard hold, one append section), so a record of up to 4 KiB spread over several elements lands contiguously. GAP: a longer vector is committed in 4 KiB units. Pipes, sockets, ptys, `/dev` devices (including `/dev/tty`) and cgroup control files go element by element through `write` (a cgroup file takes one command per write). |
| `preadv2` / `pwritev2` | Offset -1 means the current file position, which advances (readv / writev). Accepted flags: `RWF_HIPRI` (no-op), `RWF_DSYNC` / `RWF_SYNC` (the fsync path runs before return; a flush error replaces the count), `RWF_APPEND` (written at the live end whatever the offset; the position moves only for offset -1; a pipe at an explicit offset is `-ESPIPE`). `RWF_NOWAIT`, `RWF_NOAPPEND`, `RWF_ATOMIC`, `RWF_DONTCACHE` and unknown bits are `-EOPNOTSUPP`. |
| `fsync` / `fdatasync` / `sync_file_range` | Flush the device holding the file: FAT32 `Fat32SyncStatus`, DuetFS `BlockDeviceFlush` on the fd's block handle (a device with no flush command is not an error). A directory fd flushes the FAT32 or DuetFS volume its path maps to in the caller's namespace, so `fsync(dirfd)` after a rename makes the rename durable (GAP: a directory renamed or removed while open is judged by what its path names now). RamVol, ramfs and memfd return 0; ext4, NTFS and exFAT are read-only through this ABI and return 0 without a flush. Only a caller holding `kCapFsWrite` flushes; without it there is nothing of its own to flush and the call returns 0, so a sandboxed ELF cannot issue device flushes. A tty, pipe, eventfd, socket or virtual `/dev`, `/proc`, cgroup file is `-EINVAL` (`sync_file_range`: `-ESPIPE` for streams and devices, unknown flags or a negative range `-EINVAL`, and only `SYNC_FILE_RANGE_WRITE` flushes). GAP: dirty `MAP_SHARED` pages reach the backend at `msync` / `munmap`, not `fsync`. `sync` flushes every writable FAT32 volume (`Fat32SyncStatus`) and every registered on-disk DuetFS mount (`DiskMountFlush`) through the fs layer when the caller holds `kCapFsWrite` and always returns 0; `syncfs(fd)` is `fsync(fd)`'s per-volume flush, with `-EINVAL` (pipe, tty, virtual file) mapped to 0 (`syscall_stub.cpp`). `NtFlushBuffersFile` forwards to `fsync` and treats `-EINVAL` (a pipe) as success, as `FlushFileBuffers` does. Host test: `test_linux_file_io_w3ubc`. |
| `chmod` / `fchmod` / `fchmodat` / `fchmodat2`, `chown` / `fchown` / `lchown` / `fchownat` | Need `kCapFsWrite` and an existing target. RamVol stores the permission bits (`IN_ATTRIB`), and Linux `stat` / `fstat` report the stored RamVol mode. FAT32 / exFAT: silent no-op whatever the mode or owner (vfat `quiet`), `-EROFS` on a read-only volume or mount; exFAT is read-only through the Linux ABI, so today it answers `-EROFS`. Ext4, NTFS and SMB2 / NFS shares are read-only tiers through the Linux ABI and always answer `-EROFS` (even for the reported mode or unchanged owner). The quiet rule needs the `stat` answer itself to come from FAT32 / exFAT (`StatIsFat32Node` checks st_dev / st_ino), so the virtual `/dev`, `/proc` and cgroup objects and `/proc/self/fd/N` links never take it. DuetFS stores the bits too (owner decision 2026-12-13): chmod writes `mode & 07777` (permission, setuid, setgid, sticky; the file type never changes) into the node, publishes `IN_ATTRIB`, and `stat` / `fstat` / `statx` report it; a read-only mount or device is `-EROFS`. The path form resolves and stores in one locked DuetFS call; the fd form addresses the node by id and refuses (`-EIO`) a node id the fd no longer owns (check and store are one call under the node-retirement lock); a directory fd is judged by the path it was opened with, and one whose directory was removed succeeds without effect, as Linux succeeds on the orphaned inode. The DuetFS arm needs the `stat` identity (st_dev 5, st_ino the node) to match, so virtual paths under a DuetFS root are never claimed. ramfs / virtual objects: only the mode `stat` reports succeeds, anything else is `-EPERM`; chown accepts only uid/gid 0 or -1 on every backend except FAT32 / exFAT (quiet) and ext4 / NTFS (`-EROFS`); DuetFS stores no owner. `fchmodat2(AT_SYMLINK_NOFOLLOW)` on a symlink is `-EOPNOTSUPP`. Mode bits are metadata only: nothing enforces them, authority stays capability-based. GAP: chmod through a `/proc/self/fd/N` link to a DuetFS file is judged by the reported mode. Host tests: `test_w3u_bd_fs_metadata`, `test_w3u_bd_ramvol_wiring`, DuetFS crate `mode_tests.rs`. |
| `open(O_CREAT)` / `openat2` / `creat`, `mkdir`, `mknod` create modes | On DuetFS the new node carries the create mode from the start: `mode & 07777 & ~umask` for files and `mknod`, `mode & 01777 & ~umask` for `mkdir` (setuid / setgid dropped, as Linux does). `mknod` creates a regular file (type `S_IFREG` or 0) on DuetFS; FIFO, char, block and socket nodes and regular files on other backends stay `-EPERM` (GAP). RamVol and FAT32 ignore the create mode. On a read-only DuetFS mount or device the creates fail in Linux's order (`filename_create` / `lookup_open`): the parent walk's `-ENOENT` / `-ENOTDIR` / `-ELOOP` first, then `-EEXIST` for an existing name (`mkdir`, `mknod`; `open` leaves it to `O_EXCL`), then `-EROFS`; a `mkdir` whose parent is a file is `-ENOTDIR`. `umask(2)` stores `mask & 0777` per process (default `0022`, inherited on `fork`, preserved across `execve`) and returns the previous mask; DuetFS creates apply it. GAP: threads without `CLONE_FS` still share process umask and RamVol creates ignore umask. Boot probe: synfs `[duetfs-mode-selftest]` (create 0767 -> 0745, fchmod 0700, chmod 0755 then stat 0755, mkdir 0750 -> 0750, directory chmod 0711 then stat 0711, mknod `S_IFREG` 0640 -> 0640). Host tests: `test_w3u_bd_fs_metadata`, `test_w2j_rename_fswatch`. |
| `utimensat` / `utimes` / `futimesat` / `utime` | Validated as Linux does before any lookup: flags other than `AT_SYMLINK_NOFOLLOW` / `AT_EMPTY_PATH` are `-EINVAL`, `tv_nsec` must be `UTIME_NOW`, `UTIME_OMIT` or in [0, 1e9) (timevals: `tv_usec` in [0, 1e6)), an unreadable array is `-EFAULT`, and futimens with `AT_SYMLINK_NOFOLLOW` is `-EINVAL`. The request is stored in the `fs::file_times` overlay (rows keyed by fork-stable process root identity and canonical path, `linux_stat_times.h`), which `stat` / `fstat` / `newfstatat` / `statx` read back (including `AT_FDCWD` + `""` + `AT_EMPTY_PATH` for CWD): an omitted time (`UTIME_OMIT`) keeps its value (two `UTIME_OMIT` entries leave ctime untouched), `UTIME_NOW` and a NULL array are the vDSO-coherent clock, ctime becomes now, and futimens (`path == NULL`, or `AT_EMPTY_PATH` with `""`) stores under the fd's canonical open path (`LinuxFd::times_path`, including FAT32 and custom-root RamVol fds); NULL path with `AT_FDCWD` is `-EFAULT`, with flags `-EINVAL`. Read-only mounts and devices (including DuetFS device-level `read_only`, FAT32 RO volumes, ext4/NTFS) return `-EROFS`. A successful write, truncate, `chmod`/`fchmod`, create (`O_CREAT`, `O_TRUNC`, `mkdir`, `mknod`, `symlink`) and rename advance or carry the times; unlink and rmdir drop the row; a FAT32 file with no row reports its on-disk write time. GAP: times are boot-session only (no per-backend persistence), ctime mirrors the stamp rather than a separate change time on FAT32, Win32 `GetFileTime` and Linux rows are separate (Linux rows are path-keyed), open fds retain their open-time canonical path across rename, hard links and directory renames do not carry rows, and copy_file_range, sendfile, splice, fallocate, io_uring writes and MAP_SHARED writeback do not advance mtime. |
| `/dev/ptmx` + `/dev/pts/<N>` `read` / `write` / `poll` / `TCSETSF` | The line discipline (`kernel/drivers/tty/pty.cpp`) keeps canonical input as records. A slave `read` returns one line (or up to the buffer size, the rest stays for the next read); a `VEOF` typed on an empty line reads as a 0-byte result in the position it was typed, and a `VEOF` after a partial line ends that read without a second empty one. `FIONREAD` counts data bytes only. Committed input is never dropped: when the 2048-byte slave ring cannot take the pending line plus its delimiter, a master `write` is short (or `-EAGAIN`) and master `POLLOUT` clears until the slave reads. With `ISIG`, one master `write` delivers at most 16 signals; it stops before the 17th signal character and the caller retries. `TCSETSF` discards all unread input (committed lines, queued `VEOF`s, the partial line) before it applies the termios. Leaving `ICANON` turns a queued `VEOF` into the literal byte, as Linux does; entering it makes bytes buffered in raw mode one record. `LinuxDevPtsRead` does one line-discipline read per slave `read`, so a raw slave `read` returns at most 512 bytes per call (a short read). GAP: no `VMIN`/`VTIME`, `VEOL`, `IEXTEN`/`VLNEXT`/`VWERASE`, `TCFLSH`, `TIOCPKT` or flow control (`IXON`); a canonical line longer than 511 bytes has its excess discarded (Linux keeps 4095). Host test `tests/host/test_pty_line_discipline_lg.cpp`. |
| `sendfile` | Both descriptors are judged by what they are, not by number: a file `dup2`'d onto fd 0..2 works as input or output. The input is a regular file, a memfd or a readable device; the output is any of these, a pipe or a socket (`kCapNet`, `O_NONBLOCK` and `EPIPE` / `SIGPIPE` as for `write`; a blocking stream takes the whole chunk). With a NULL offset a seekable input is read at its file position and the position moves by the bytes the output accepted, so a short write to a full pipe loses nothing on the retry. One call moves at most `0x7ffff000` bytes (`kLinuxMaxRwCount`, Linux `MAX_RW_COUNT`). A pending kill or a deliverable signal ends it after the current 4 KiB chunk with the count so far, and it yields the CPU every 16 chunks: a syscall runs with interrupts off, so an endless source (`/dev/zero`) would otherwise hold the CPU. |
| `st_dev` / `st_ino` | One pair per file, the same from path stat, `fstat` and a directory descriptor (`linux_file_id.h`): RamVol the node id of any kind of node, a FAT32 file its directory slot and the slot's generation (so an empty file has one, the first write keeps it, and a new file that takes a freed slot gets another), a FAT32 directory its first cluster, a built-in file a hash of its path, DuetFS / ext4 / NTFS the node number. `cp`, `tar`, `find` and `rm -r` compare them. For a FAT32 file renamed while open, `fstat` reports the number `stat` gives for the new name; one unlinked while open keeps its number and no new file gets it, so log followers that compare the two see a rotation. GAP: a rename changes a FAT32 file's number, and a remount may; DuetFS frees the node of a file unlinked while open, so a new file can get its number; exFAT reports the first cluster (0 for an empty file); `getdents64` `d_ino` is not the same number. Host tests: `test_w3u_bd_ramvol_wiring`, `test_linux_fat32_create_open`. |
| `open(O_CREAT)` on FAT32 | The empty file exists when the call returns (`Fat32CreateEmptyAtPath`: check, create and read-back in one volume-lock hold), so `close` without a write leaves it, of two `O_EXCL` openers one gets `-EEXIST`, and a missing parent is `-ENOENT` from `open`, a full volume `-ENOSPC`, a name FAT32 cannot store `-EINVAL`. The descriptor names it by slot identity from the start; `IN_CREATE` is published there. Host test: `test_linux_fat32_create_open`; smoke: `[synfs] creat PASS`. |
| `open` without a free descriptor | `-EMFILE` (16 per process, or `RLIMIT_NOFILE`) and `-ENFILE` (kernel-wide description pool) change nothing: `LinuxFdClaim` (`linux_fd_claim.h`) reserves the slot and the description right before `O_CREAT` creates or `O_TRUNC` empties a FAT32, `/tmp` or DuetFS file, and no sibling thread can take them (`LinuxFdReserve`). A `dup2` onto the last promised slot is `-EMFILE` (Linux: `-EBUSY`). Unlike Linux, an error found before the create or truncate step is reported before `-EMFILE`; one that the create itself finds, such as a missing parent directory, is not reached with a full table. Host tests: `test_linux_fat32_create_open`, `test_ramvol_vfs_quota_lg`, `test_w3u_bd_ramvol_wiring`. |
| `copy_file_range` | Copies between two files of one FAT32 volume, any volume, each named by its slot identity (a rename does not redirect it). GAP: every other pair, `/tmp` and DuetFS included, is `-EXDEV`, on which callers fall back to read + write. A write-only input, a read-only output or an `O_APPEND` output is `-EBADF`; an output offset past the end is `-EINVAL` (no holes on FAT32, as for `write`). Overlapping ranges of one file copy tail first, also when the two descriptors were opened on either side of a rename (`Fat32SameFileAtSlots`). Mappings of the output see the new bytes. Host test: `test_linux_copy_file_range`. |
| `ioctl` on any fd | `FIONBIO` sets or clears `O_NONBLOCK` on the open file description, `FIOCLEX` / `FIONCLEX` the close-on-exec flag. `FIONREAD` is the bytes a read could return now: pipe ring count, live file or memfd size minus the position, inotify record sizes. A descriptor without a count (eventfd, timerfd, epoll, directory, `/dev/null`) is `-ENOTTY`. GAP: a socket is `-ENOTTY` too, never a false 0. Host test: `test_linux_ioctl_generic`. |
| `exit` / `exit_group` | `exit` ends only the calling thread; `exit_group` ends the whole process through the native process-wide kill (`sched::SchedKillByProcess`). The group exit status is write-once: the first group termination fixes it. |

## Known Limits / GAPs / STUBs

- **io_uring limits** (`GAP:` markers in `kernel/fs/io_uring_engine.h`; the
  saved-mask one is in `kernel/subsystems/linux/extra_syscalls.cpp`):
  a registered file is identity-checked, not retained, so it does not
  outlive `close()` of its fd (Linux keeps it open) and the backend still
  re-resolves the fd number for the I/O; a deferred request whose link chain
  tail exceeds the 16-entry park fails with `-ENOMEM`; `IOSQE_IO_DRAIN` on a
  parked chain member is not re-applied when the chain resumes; signal
  publication does not wake a GETEVENTS wait, which re-checks every 10 ticks
  (100 ms); a masked GETEVENTS wait reports `-EINTR` before submitting when a
  sibling thread already holds the process's saved-mask slot.

- **Mount-aware file routing** — a path under a mount belongs to that mount
  (`kernel/subsystems/linux/linux_mount_gate.h`). `DoOpenat` tries the virtual
  files, the VFS mounts and ramfs first. FAT32 volume 0 is the
  fallback only for a path no visible mount covers, which is how `/HELLO.TXT`,
  `/fat/...` and `/lib64/...` reach the system disk. `unlink`, `rmdir`,
  `mkdir`, `rename` and `truncate` on a backend without a Linux write arm
  answer `-EROFS` (ext4, NTFS, exFAT) or `-EOPNOTSUPP` (a writable SMB2 / NFS
  share); a FAT32, DuetFS or network mount with the read-only flag is
  `-EROFS`, for `open` with any access mode but `O_RDONLY` too, and for
  `symlink` on DuetFS. `mkdir` of an existing name is `-EEXIST` and `truncate`
  of a missing one `-ENOENT` first; a rename between two different mounts is
  `-EXDEV`, also between `/tmp` and `/run`, which share one RamVol. Two names of
  one FAT32 or DuetFS volume (`/docs/x` and `/disk/0/docs/x`) are not two mounts
  in this sense: the rename moves the file. `write` on a descriptor of a tier
  without a write arm is `-EROFS` whatever its access mode. `copy_file_range`
  copies only between two files on FAT32 volume 0; with any other backing or
  volume at either end it is `-EXDEV` (GAP), on which callers copy with `read`
  and `write`. An input not open for reading, or an output not open for writing
  or opened with `O_APPEND`, is `-EBADF`. A length of 0 answers 0 before these
  checks. `name_to_handle_at` makes handles for
  files on FAT32 volume 0; any path that ends on a mount, relative ones
  included, is `-EOPNOTSUPP`. GAP: a read-only flag on a RamVol mount is ignored
  (no boot or shell path sets one). GAP: mount points are compared byte for
  byte while FAT32 ignores case, so with a mount at `/docs` the path `/DOCS/x`
  still reaches a `docs` directory on volume 0. A mount whose backing went away
  answers `-EIO`. `chmod` / `chown` / `utimensat` on a share are `-EROFS`.
  Shares can be listed and `stat`ed (`st_dev` 11 SMB2, 12 NFS; `st_ino` is a
  hash of the path). GAP: opening a regular file on a share is `-EOPNOTSUPP`
  until Linux fds get a network backing.
  Host tests: `test_linux_mount_gate_rofs`, `test_w3u_bd_ramvol_wiring`,
  `test_linux_file_io_w3ubc`.
  Wave 22 wired `/dev/ptmx` + `/dev/pts/<N>` PTY syscalls
  (`kernel/subsystems/linux/devpts_linux.{h,cpp}`,
  `[devpts-linux-selftest] PASS`, `tests/host/test_linux_devpts_wave22.cpp`)
  and `/sys/fs/cgroup` v2 pseudo-FS + Linux `SCHED_FIFO`/`SCHED_RR`
  `sched_*` syscalls (`kernel/subsystems/linux/cgroup_linux.{h,cpp}`,
  `syscall_sched.cpp`, `[cgroup-linux-selftest] PASS`,
  `tests/host/test_linux_cgroup_rt_wave22.cpp`) cleanly through the Linux
  FD layer.
- **cgroup v2 controllers, RT priority ordering & per-thread signal masks (L11)** —
  - `pids.max` counts tasks: a `CLONE_THREAD` thread is admitted like a fork child (`LinuxCgroupReserveThreadCharge` before `SchedCreateUserPrepared`, the tid bound to its ledger row in the private-Task initializer, released by `LinuxSchedOnTaskExit`, rolled back by `LinuxCgroupCancelThreadCharge` when creation fails, refusals counted in `pids.events`). All `g_thread_charges` mutations funnel through `SetThreadChargeRowLocked` maintaining an atomic `g_bound_thread_charges` count so `LinuxCgroupOnTaskExit` returns lock-free when no thread charge is bound. Process detach and `cgroup.procs` migration move the process together with every charged thread (`CgroupPidEntry::extra_tasks`). `getdents64` on a cgroup directory lists `memory.events`, `pids.events` and `io.max` alongside the 12 core control files.
  - `memory.max` / `memory.high` are enforced on `brk`, `mmap`, `mremap`, `munmap`, and `execve` teardown (`syscall_mm.cpp`, `syscall.cpp`): over-limit allocations fail `-ENOMEM` (`memory.events` `max`), `memory.high` sets pressure (`memory.events` `high`), and every operation reconciles against observed `mm::AddressSpaceUserPageCount(p->as)` deltas so unmapping holes or borrowed frames never drains `memory.current`.
  - `io.max` (`rbps`, `wbps`, `riops`, `wiops`) is enforced on `ReadRegularAcquired` and `WriteRegularAcquired` (`syscall_io.cpp`, before `LinuxAppendSection`) using per-device (`LinuxCgroupBackingToDev`, matching `st_dev`) 1-second windows with a lock-free atomic fast-skip when zero `io.max` rules are active.
  - Membership is inherited on every way a process is made: `fork`/`clone` (`LinuxCgroupAttachChildOnFork`) and the native / Win32 spawn calls (`SYS_SPAWN`, `SYS_PROCESS_SPAWN`, `SYS_PROCESS_SPAWN_EX`), whose three loaders end in `SpawnPublishPrimaryTask` (`kernel/proc/spawn.cpp`): the child joins its creator's cgroup while still private, a full `pids.max` refuses the spawn (also checked before the image is loaded), and a failed task creation gives the row back. A spawn from a kernel thread (boot, shell, service manager) has no creator and places nothing. GAP: a refused native spawn is counted in the table's `pids_limit_rejects`, not in `pids.events`. Host test: `test_linux_cgroup_rt_wave22` (`TestNativeSpawnStaysInCreatorCgroup`).
  - A `cgroup.procs` write re-checks its target after the attach: the pin from `SchedFindProcessByPidRetained` keeps the Process header, not a table row, and the reaper's exit hook (`LinuxCgroupOnProcessExit`) runs once. A target that is no longer `Published` is detached again and the write answers `-ESRCH`, so a process that exits during the write cannot keep one of the 128 pid slots or hold `pids.current` above zero (`TestCgroupProcsAttachRacesProcessExit`).
  - The sidecar state (`io.max` rules, `memory.events` / `pids.events` counters) is keyed by table slot, and a removed cgroup's slot is the first one the next `mkdir` gets. `g_tree_lock` (`cgroup_linux.cpp`, taken before the table lock and `g_ext_lock`) therefore covers `mkdir`, `rmdir` from the removal to the sidecar reset, and an `io.max` write from its path lookup (repeated under the lock, `-ENOENT` if the path now names another cgroup, also one that took the same slot: `g_slot_removals`) to the store: a cgroup created during an `rmdir` neither starts with the old rules nor loses its new ones (`TestCgroupRmdirDoesNotClearSuccessorIoLimits`).
  - `cpu.max` (period `1000..1000000` us, finite quota `>= 1000` us) is enforced by `ChargeCgroupCpuTick` on BSP + AP timer ticks (gated by `CgroupCpuAccountingArmed`) and `SchedCgroupCpuThrottleCheckpoint` at all three return-to-ring-3 boundaries (`traps.cpp`, `linux/syscall.cpp`, `syscall/syscall.cpp`). `g_cgroup_lock` and `g_sidecar_lock` carry dedicated lockdep classes (`kLockClassCgroup`, `kLockClassCgroupSidecar`).
  - `SCHED_FIFO`/`SCHED_RR` static priorities `1..99` order `kSchedBandHigh` descending via `rt::RtOrderKey` / `RtOrderedInsertAfter` (`kernel/sched/rt_policy.h`, `sched.cpp`), with PI RT-key inheritance, kernel-only task precedence (key `100`), a per-CPU 950 ms / 1000 ms RT runtime budget, `SCHED_RR` quantum rotation, and preempted-`SCHED_FIFO` head re-queue (`[sched-rt-order-selftest] PASS`).
  - Linux blocked signal masks and `rt_sigsuspend` saved masks live per-thread on `sched::Task` (`SchedLinuxSigBlocked*`, `SchedLinuxSignalTarget`), inherited by `fork`/`clone` inside `SchedCreateUserPrepared`, thread-directed for `ForceSigsegv`, and retargeted to siblings on unblock or thread exit (`ProcessLinuxSignalWakeWaiters`).
  - Still `GAP:`-marked: `cpu.weight` proportional dispatch shares, `cgroup_linux.cpp` extended control-file (`io.max`/`memory.events`/`pids.events`) delegation filtering, threads that existed before a process's first `cgroup.procs` attach, cross-CPU RT push/pull migration, RT policy inheritance across `fork`/`clone` (matches tid-keyed `g_linux_rt_rq`), and narrowing `mkdir`/`rmdir` / empty-cgroup limit writes for `kCapDebug`-only callers. Core `cgroup.subtree_control` delegation is enforced in `kernel/proc/cgroup_fs.cpp`: root delegates `cpu memory pids` by default (depth-1 compatibility), non-root defaults empty, lookup/stat/listdir/`cgroup.controllers` reflect ancestor masks (`-ENOENT` when disabled), enabling unavailable controllers returns `-ENOENT`, and disabling cascades down descendants. Write permission: `kCapServiceControl`, or `kCapDebug` narrowed by `ProcessMayDebug`: without `kCapServiceControl`, a `cgroup.procs` target and every process attached to the target cgroup's subtree (`cpu.weight`: the parent's subtree) must be ones the caller may debug, else `-EACCES` (also on the `sendfile`/`copy_file_range` path). For `cgroup.procs` the destination counts too: every process in the destination subtree and in the subtree of each ancestor that carries a limit must be debuggable, so a debugger cannot spend a budget shared with a stronger process.
- **Dynamic linking** — the kernel honours `PT_INTERP`: spawn loads the
  interpreter from the guest filesystem and maps it with `AT_BASE` set
  (`kernel/proc/spawn.cpp`, `ElfLoadEx` in `kernel/loader/elf_loader.cpp`).
  The stock image does not carry a libc yet: `tools/build/build-linux-dyn-test.sh`
  builds a guest tree (musl 1.2.4 `libc.so` as `/lib/ld-musl-x86_64.so.1`,
  `/etc/ld-musl-x86_64.path`, a dynamically linked `/usr/bin/dyn_main` that uses
  `printf`, `malloc`, `pthread_create`/`join` and `dlopen`s
  `/usr/lib/libdynplugin.so`) and `tools/test/linux-dyn-smoke.sh` stages it with
  `DUETOS_STAGE_DIRS="=<tree>"`, boots with `elfexec=usr/bin/dyn_main` and greps
  `[linux-dyn] RESULT PASS` (run in CI by build.yml `tool-smokes`). Before spawning, `ElfexecDeferredTask` and
  `PeexecDeferredTask` in `kernel/core/boot_bringup.cpp` share one bounded wait
  (`WaitForBootExecMounts`). It waits until `BootBringupDevices` has finished
  its one-shot `/disk/N` mount loop (a release/acquire flag), FAT volume 0
  exists and `/tmp` is the RamVol mount. It then checks once that `/disk/0`
  names FAT volume 0. A volume that registered after the loop never gets a
  `/disk/0` mount, so the check logs a WARN and the spawn goes ahead rather
  than stalling. The wait is bounded at about 180 s, which covers a debug TCG
  boot, and running out also logs a WARN naming the missing condition, then
  goes ahead. With the disk already probed, the spawn follows the mount loop
  within one 100 ms poll. Both runners arm only in a Debug-flavour kernel
  built with them (`DUETOS_BOOT_RUNNERS`, off in the images `release.yml`
  publishes), under an emulator, on a boot with no `smoke=` profile
  (`kernel/core/boot_exec_gate.h`, else
  `[elfexec] refused`), and spawn with `CapSetUserLaunch()` as caps and grant
  ceiling, never `CapSetTrusted()`. `elfexec` keeps the boot namespace, since
  the interpreter and libraries are read from `/disk/0`, which the sandbox
  root does not graft. Licence and version notes for the staged musl:
  `third_party/musl/README.md`. glibc closures still load through
  `tools/test/run-elf.sh`. A missing interpreter fails the spawn. GAP: the
  tree is staged on the FAT32 root and found through the `/disk/0` fallback in
  `ReadLinuxElfFile`; a DuetFS root layout and a `/usr` mount are not built yet.
- **musl runtime findings (fixed)** — `clone` used to refuse any child stack
  that was not 16-byte aligned (`LinuxValidateCloneStack`), but musl's `__clone`
  passes `(top & -16) - 8`, so every `pthread_create` failed with `-EINVAL`.
  Linux has no alignment demand; only null and non-user addresses are refused
  (`tests/host/test_linux_security_hardening.cpp`).
- **Advisory file locks (L10b)** — `flock(2)` and `fcntl` `F_GETLK` /
  `F_SETLK` / `F_SETLKW` share one kernel-global 64-row table in
  `kernel/fs/locks.{h,cpp}` (`namespace duetos::fs::locks`), wrapped by
  `kernel/subsystems/linux/linux_file_locks.{h,cpp}`. `flock` locks are owned
  by a monotonic non-zero OFD incarnation id (`linux_ofd::OpenFileDescription::lock_gen`),
  so `dup` and `fork` share them, recycled OFD slots never alias, and the
  final release hook in `OfdReleaseAndReap` drops them on last close / `dup2`
  displacement / `close_range` / cloexec / exit. POSIX byte-range locks are
  owned by thread-group `pid`, drop on `F_UNLCK`, `close()` of any fd on the
  file, eagerly in `ProcessCompleteExitFromReaper` (so zombies never block live
  callers before `wait4`), or via lazy dead-owner reaping (requiring
  `ProcessLifecycleState::Published`, so `Exiting`/`Exited` tasks still in
  `g_all_tasks_head` are treated as dead). Files are keyed by
  `(st_dev, st_ino)` (with volume disambiguation, path hash for Ramfs constant
  inode / `ino == 0` with non-empty path, and OFD key for anonymous objects;
  a FAT32 file by the `(slot_pos, slot_gen)` its descriptor was opened with,
  which `open(O_CREAT)` already gives an empty file; a directory by the number
  and volume it had when the descriptor was opened, so a rename strands no
  lock). `F_OFD_*` (36/37/38)
  return `-EINVAL` explicitly without warning. A full table returns `-ENOLCK`
  atomically. GAP: waiters poll once per tick, no `EDEADLK`, no adjacent-range
  coalescing, `dup2` and exec-cloexec do not drop POSIX locks, and
  locks on a FAT32 file do not exclude between a descriptor opened before a
  rename of the file and one opened after it.
  Host tests: `test_linux_file_locks`, `test_linux_file_locks_handlers`.
  Smoke: `[synfs] flock PASS`.
- **clone flags that are not implemented are refused** — `clone` and `clone3`
  answer `-EINVAL` for every `CLONE_NEW*` namespace flag, `CLONE_PIDFD`,
  `CLONE_PARENT` and `CLONE_PTRACE` (no child in the caller's own namespaces
  behind a success code, no pidfd nobody wrote, no child where a sibling was
  asked for), as `unshare` / `setns` do. `CLONE_IO`, `CLONE_UNTRACED` and
  `CLONE_DETACHED` are accepted without effect. `clone3` also refuses
  `CLONE_INTO_CGROUP`, `CLONE_CLEAR_SIGHAND`, `CLONE_NEWTIME`,
  `CLONE_DETACHED` (Linux does too), an exit signal
  in `flags`, an `exit_signal` above 64 or with `CLONE_THREAD`, undefined bits
  and `set_tid`. GAP: a child's end always raises `SIGCHLD`, whatever exit
  signal was asked for; `size` above 4096 or a non-zero
  byte past the 88 known bytes of `struct clone_args` is `-E2BIG`
  (`test_linux_clone_w3ubh`).
- **vfork and membarrier (L10b)** — `vfork(2)` and `clone(CLONE_VFORK)` create
  a copy-on-write child; the calling thread sleeps (killable, not
  signal-interruptible) until the child commits an `execve` or exits
  (`LinuxVforkRelease` called from exec commit in `syscall.cpp` and
  authoritative exit in `process.cpp`, with `SchedFindProcessByPidRetained` as
  fallback). GAP: the vfork child still uses a COW copy rather than shared
  memory (glibc `posix_spawn` exec-errno handoff reads 0). `membarrier(2)`
  supports `QUERY` (mask `25`), `GLOBAL`, `REGISTER_PRIVATE_EXPEDITED`, and
  `PRIVATE_EXPEDITED` (`-EPERM` unless registered; registration is inherited
  across `fork` and reset on `exec`); other commands return `-EINVAL`. The
  barrier is a 3-tick scheduler grace period (~20-30 ms), not an IPI. GAP:
  dynamic-musl smoke does not yet cover `dlopen` TLS install with a live
  second thread. Host tests: `test_linux_membarrier_rules`,
  `test_linux_membarrier_handler_l10b`. Smokes: `VFORK-OK`, `MEMBAR-OK`.
- **Clocks, sleeps, signal waits (w3u-bh)** — clock ids are classified once (`linux_time_rules.h`, `LinuxClassifyPosixClock`): ids 10, 12 and up, clock fds and the alarm clocks (8, 9; no RTC wake alarm) are `-EINVAL` for `clock_gettime` / `clock_getres`; `CLOCK_TAI` reads `CLOCK_REALTIME` plus the adjtimex TAI offset; per-thread CPU clocks work only inside the caller's thread group (a foreign tid is `-EINVAL`, like a missing one). `clock_nanosleep` follows upstream: no nsleep op (`MONOTONIC_RAW`, the `COARSE` clocks, `THREAD_CPUTIME_ID`, clock fds, the alarm clocks) is `-EOPNOTSUPP` before the request is read; a dynamic per-thread clock naming pid 0 or the caller's own tid is `-EINVAL`; `PROCESS_CPUTIME_ID` and valid dynamic process / sibling-thread CPU clocks sleep in rate-bounded wall steps (`LinuxCpuSleepLoop`), re-reading terminal process counters after observing `Exited` and registering active sibling-thread CPU sleepers in an intrusive stack-owned scheduler waiter list (`exited_task_cpu_table.h`, backed by a 64-entry recent-exit ring) so a deadline met right before exit still returns 0 even across ring wrap with no fixed waiter cap. GAP: a forward `CLOCK_REALTIME` step during an absolute sleep is seen only when the current tick step ends. `TIMER_ABSTIME` is honoured (a passed deadline returns 0 at once, `rem` is never written). Requests saturate instead of wrapping. `rt_sigaction` / `rt_sigprocmask` / `rt_sigsuspend` / `epoll_pwait` / `ppoll` / `pselect6` need sigsetsize 8; `rt_sigpending` copies up to 8 bytes. `rt_sigtimedwait` takes one pending signal of the set (thread set first, never `SIGKILL` / `SIGSTOP`) with its siginfo, `-EAGAIN` on timeout, `-EINTR` for a handled signal outside the set. `epoll_pwait` / `epoll_pwait2` / `ppoll` / `pselect6` install the sigmask for the wait (GAP: one saved-mask slot per process); `epoll_wait` returns `-EINTR` for a pending handled signal, and a sent signal wakes poll / select / epoll waiters at once. `syslog` is `-EPERM` (`dmesg_restrict` model; GAP: no privileged reader), `acct` is `-ENOSYS`, `seccomp(GET_ACTION_AVAIL)` is `-EOPNOTSUPP` (no filter engine). Host tests: `test_linux_time_sig_w3ubh`, `test_linux_clone_w3ubh`.
- **epoll modes** (`epoll_trigger.h`, `syscall_async_io.cpp`): level-triggered by default, `EPOLLET`,
  `EPOLLONESHOT` and `EPOLLRDHUP`. `EPOLLEXCLUSIVE` is `-EINVAL`. An edge is a change of the object's poll
  tokens (`ipc::PipePollTokens`, `net::SocketPollStateRead`, `EventfdPollTokens`, `InotifyPollState`, the
  timerfd expiry count, the process signal sequence) or a newly set ready bit, so data that arrives on an
  already readable descriptor is a new event and an idle writable connection is reported once. Differs from
  Linux: a read or write that leaves the descriptor ready reports it once more, because one call moves at
  most a staging buffer (256 bytes on a pipe, 1500 on a stream socket) and a short count does not mean
  "drained". Of several threads in `epoll_wait` one gets the event. GAP: a pty has no token of its own; any
  poll event in the system lets a ready one report again. Inotify, fanotify and
  message-queue descriptors are pollable (`PosixMqPollState`, `FanotifyPollState`), a memfd or directory is always
  ready. GAP: an io_uring descriptor never polls ready.
  Host tests: `linux_epoll_trigger_modes`, `linux_poll_queues`, `net_socket_w3u_d2`, `net_loopback_pipe_try`.
- **eventfd** (`syscall_pipe.cpp`): a write wakes every reader (a semaphore read takes one token, so one write can
  serve many), a read wakes every writer. A write that would pass `0xfffffffffffffffe` waits, or is `-EAGAIN`; it is
  never cut off. `O_NONBLOCK` is read from the open file description at each call, so `fcntl` and `FIONBIO` count.
  Host test (also under tsan): `linux_eventfd_wait`.
- **close_range**: `CLOSE_RANGE_CLOEXEC` marks the descriptors and closes none; unknown flags are `-EINVAL`. The boot
  tty on 0, 1 and 2 stays open, as with `close`. GAP: `CLOSE_RANGE_UNSHARE` acts on the shared table. Host test:
  `linux_close_range`.
- **epoll and close()**: closing the last descriptor of an open file description (close, dup2, close-on-exec,
  exit, a dropped `SCM_RIGHTS` message) takes it out of every epoll set, so a pipe or socket peer sees the end;
  a dup, a forked copy or a message in flight keeps the watch. The description counts its watch references
  (`OpenFileDescription::watch_refs`) apart from the rest; when only those are left the release funnel calls
  `EpollForgetDescription`. Releasing a watch never starts that search again, so the stack depth does not depend
  on the number of watches. No lock is held then; the order elsewhere is `g_async_lock`, then `g_ofd_lock`.
  GAP: a dup of a boot tty has no description, so its watch stays. Host test (also under tsan): `linux_epoll_close`.
- **timerfd clocks** (`LinuxTimerfdScheduleAbs`, `linux_time_rules.h`): `timerfd_create` takes
  `CLOCK_REALTIME`, `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME`; every other id is `-EINVAL`, also the two alarm
  clocks (no RTC wake alarm; `timer_create` answers the same). A `TFD_TIMER_ABSTIME` value is a time of that
  clock; one that has passed is readable at once, with every missed period counted. Setting the wall clock
  re-maps armed absolute `CLOCK_REALTIME` timers (`LinuxTimerfdClockWasSet`). The time is the one
  `clock_gettime` reports (`LinuxClockAxisNowNs`; the vDSO page and `time::MonotonicNs()` drift apart), read
  before `g_async_lock` is taken (without a TSC it comes from the RTC, which takes milliseconds); a count of
  clock changes shows whether the reading is still good. When the tick of an absolute timer comes, the clock is
  read again (`TimerfdAskClock`), so it never expires before its clock has reached the time. Before the wall
  clock is set, the timers it has reached expire (`LinuxTimerfdClockWillBeSet`); ticks could not tell, they drift.
  GAP: ticks stand still in S3, so a pending `CLOCK_BOOTTIME` or absolute `CLOCK_REALTIME` timerfd is late by the
  time asleep; a clock that runs faster than the ticks makes an absolute one late by the drift. A relative timer
  counts ticks, the running one included, and can be up to a tick short, like `nanosleep`.
  `TFD_TIMER_CANCEL_ON_SET` is `-EINVAL`. Expiry has the resolution of the 10 ms scheduler tick. Host test: `linux_timerfd_clock`.
  An expiring timerfd wakes nobody: `epoll_wait`, `poll` and `select` shorten their 100 ms step to the nearest
  watched timer (`LinuxFdPollStepTicks`), and an io_uring wait with polls looks every tick.
  Host test: `linux_timerfd_poll_latency`.
- **Extended attributes** (`syscall_xattr.cpp`): the twelve calls resolve the file like `open` does (root,
  working directory, symlinks; the `l` forms take the link itself) and keep the attributes in DuetFS, one 4 KiB
  block per file and 1024 bytes per value (`-ENOSPC` above). GAP: every other backend answers `-EOPNOTSUPP` and
  lists nothing. Programs get `user.*` names on regular files and directories; `trusted.*` and `security.*`
  are `-EPERM` to write and `-ENODATA` to read, any other name is `-EOPNOTSUPP`, and foreign names on a disk
  are not listed. GAP: the `f` forms answer `-EOPNOTSUPP` for a directory descriptor and for a file renamed or
  unlinked since the open; ctime is not updated. When the descriptor's path leads to another disk in the same
  block slot, the `f` forms answer `-EIO`. Host test: `linux_xattr_identity`.
- **openat2 `RESOLVE_NO_XDEV`** (`GAP:` in `syscall_file.cpp` `DoOpenat2`): refused with `-EINVAL`, the answer of a kernel that predates the flag, until the VFS exposes a mount identity per path component. The `RESOLVE_*` walk expands the same symlink set as the VFS resolver (RamVol and DuetFS).
- Re-derive the live per-handler inventory with
  `git grep -nE "// (STUB|GAP):" kernel/subsystems/linux`.

## Related Pages

- [Win32 PE Subsystem](Win32-PE-Subsystem.md) — peer ABI
- [Subsystem Isolation](../kernel/Subsystem-Isolation.md) — the rules
  the Linux thunks must respect
- [Syscalls](../kernel/Syscalls.md) — the kernel side both ABIs
  converge on
- [Linux Networking Port Opportunities](../advanced/Linux-Networking-Port-Opportunities.md)
