#pragma once

#include "util/types.h"

/*
 * DuetOS — lockdep-lite, v0 (plan D1 infra).
 *
 * WHAT
 *   A locking-order validator. Maintains a directed graph
 *   `(class A) -> (class B)` recording every "lock A was held when
 *   lock B was acquired" pairing observed at runtime. If both
 *   `A -> B` and `B -> A` ever appear, the order is inverted —
 *   under SMP this is a latent deadlock waiting to happen.
 *
 * WHY THIS, NOT FULL LOCKDEP
 *   Linux's lockdep is a beast: per-class state, recursion, RCU
 *   tracking, irqs-enabled context flags. v0 captures the 90%
 *   case (cycle detection between primary classes) at <300 lines.
 *   Class identification is by u16 ID assigned at the call site;
 *   per-instance disambiguation lands when there's a workload
 *   that needs it.
 *
 * SCOPE
 *   - Graph storage + edge recording + cycle detection.
 *   - Per-CPU held-class stack (`acpi::kMaxCpus` slots, indexed
 *     by `cpu::CurrentCpuIdOrBsp()` inside `Cli`) for spinlock
 *     classes; per-task held-class stack threaded through
 *     `Task` + the context-switch boundary for sleeping mutex
 *     classes (so a mutex held across a yield-and-resume on a
 *     different CPU stays attributed to the holding task).
 *   - Self-test that synthesises `A then B` followed by `B then A`
 *     and asserts an inversion is reported.
 *
 *   NOT IN SCOPE (tracked as D1 follow-ups in the plan):
 *   - Hooking every SpinLock / Mutex / RwLock instance — class
 *     IDs are wired at the primary acquire/release sites; per-
 *     instance disambiguation arrives when a workload needs it.
 *   - Promoting warnings to panics after a stabilisation window.
 *
 * USAGE PATTERN (once primitives are hooked up)
 *
 *     // In some early init code, after the lockdep module is up:
 *     LockdepRegisterClass(kLockClassFrameAllocator, "frame_allocator");
 *     LockdepRegisterClass(kLockClassKHeap,           "kheap");
 *     LockdepRegisterClass(kLockClassSched,           "sched");
 *
 *     // In SpinLockAcquire (future):
 *     LockdepBeforeAcquire(lock.class_id);
 *     /// hardware acquire here ///
 *     LockdepAfterAcquire(lock.class_id);
 *
 *     // In SpinLockRelease (future):
 *     LockdepBeforeRelease(lock.class_id);
 *     /// hardware release here ///
 *
 * THREADING
 *   Hooks run with interrupts disabled (`arch::Cli`) and a per-CPU
 *   `in_lockdep` re-entrancy flag. Edge bits are set with atomic
 *   `fetch_or`; class names/kinds are published with release stores.
 *   Held sets are per-CPU for spin classes and per-task for sleep
 *   classes.
 */

namespace duetos::sync
{

using LockClass = u16;

/// WITNESS-style lock-kind taxonomy. A class registration tags each
/// lock with the execution context it lives in so the cross-kind
/// rule below can flag "you are about to do something that would
/// be unsafe to do while holding what you already hold."
///
/// The RULE (enforced in `LockdepBeforeAcquire`):
///
///   While holding a Spin lock, acquiring a Sleep lock is a BUG
///   — the Sleep acquire may yield, but the CPU has interrupts
///   off and another task cannot run on it, so the yield path
///   is unsafe / will deadlock.
///
///   While holding a Sleep lock, acquiring a Spin lock is FINE
///   — a spin acquire never yields, so a Sleep-then-Spin nesting
///   is legal.
///
///   An Irq-kind class is the strictest: held only inside an
///   IRQs-off section. Holding an Irq lock and acquiring a Sleep
///   lock has the same problem as holding a Spin lock and
///   acquiring a Sleep lock, AND the IRQs-off invariant means
///   acquiring another Spin lock under it is fine only if that
///   Spin lock is similarly IRQs-off-safe.
///
/// Concretely, the violation `LockdepBeforeAcquire` reports is:
///
///   - new kind = Sleep AND any held class is Spin or Irq, OR
///   - new kind = Sleep AND held context implies we cannot yield.
///
/// All other combinations are legal. The violation is non-fatal in
/// v0 (just like the existing inversion detector) — bumps the
/// `g_kind_violations` saturating counter and emits one WARN line
/// per occurrence. Non-fatal because the cross-kind discipline is
/// new and the steady-state code may surface latent violations we
/// want to triage before promoting to panic.
enum class LockKind : u8
{
    Spin = 0, // SpinLock — held with IRQs off, must not yield.
    Sleep,    // sched::Mutex / RwLock — may yield.
    Irq,      // strictly hardirq-safe spinlock (subset of Spin).
};

/// Sentinel: locks with this class ID are skipped entirely. Default
/// for any uninitialised lock — the cost of unclassified locks is
/// zero overhead in the lockdep hooks (single compare-and-skip).
inline constexpr LockClass kLockClassUnclassified = 0;

/// Maximum number of distinct lock classes. Sized as 256 → graph
/// storage of 256 × 32 bytes = 8 KiB BSS. Way more than realistic
/// kernel needs; raising it doubles graph memory.
inline constexpr LockClass kLockClassMax = 256;

/// Canonical class IDs for the kernel's hot global locks. Tagging
/// is opt-in: a lock declared without `class_id` set stays
/// unclassified and bypasses the lockdep hooks. IDs in the
/// 0x01..0x3F range are reserved for hot globals; the self-test
/// uses 0x40..0xFF for scratch classes (see lockdep.cpp).
///
/// ==========================================================
/// CANONICAL KERNEL LOCK HIERARCHY (acquire-top-down only)
/// wiki/security/Linux-CVE-Audit.md class GG.
/// ==========================================================
///
/// Acquire in this order when nested. Releasing is LIFO (any
/// order that respects "no lock outlives a lock acquired after
/// it"). Lockdep flags any inversion against this graph as a
/// "deadlock waiting to happen" — fix the code, not the rule.
///
///   1.  kLockClassSched         (scheduler runqueue / wait-queue)
///   1a. kLockClassServiceLifecycle (managed-service publication state)
///   2.  kLockClassCompositor    (UI compositor — runs from kernel task)
///   2a. kLockClassGuiSendService (GUI send endpoint/call/wait state)
///   2b. kLockClassGuiSendTransaction (nested GUI send transition table)
///   2c. kLockClassNamedKObjects (named-object namespace; acquired BEFORE
///       kLockClassKObject: Find/Register retain under it)
///   3.  kLockClassKObject       (IPC object refcount ledger)
///   3a. kLockClassPipePool      (IPC shared pipe pool)
///   4.  kLockClassKStack        (kernel-stack arena)
///   5.  kLockClassFat32         (FAT32 driver mutex)
///   5a. kLockClassExfat         (exFAT driver mutex)
///   6.  kLockClassWifi          (WiFi driver mutex)
///   6a. kLockClassNetSocket     (socket pool spinlock; never nests above TCP)
///   6b. kLockClassNetTcb        (TCP TCB table spinlock)
///   6c. kLockClassNetInterface  (netif publication metadata spinlock)
///   6d. kLockClassNetArp        (ARP cache spinlock; leaf)
///   7.  kLockClassBreakpoints   (kernel-debug breakpoint table)
///   8.  kLockClassCleanroomTrace (cleanroom-mode trace ring)
///   9.  kLockClassPciConfig     (PCI configuration access)
///
///   Sleep classes: kLockClassProcDllLoad, kLockClassProcWin32Heap,
///   kLockClassWorkPoolLane -> kLockClassWorkPoolInner (nested in that
///   order only). No sleep class is ever acquired with a spin class held.
///   Spin IPC/ingress classes (provisional order: service-control-ingress
///   > service-endpoint-ingress > service-directory > service-endpoint-owner
///   > channel-core > object-transfer > message-ring > handle-table >
///   named-kobjects > kobject): HandleTable (never nests KObject),
///   ObjectTransfer, ChannelCore, ChannelEpoch, MessageRing,
///   ServiceDirectory, ServiceEndpointOwner, ServiceEndpointIngress,
///   ServiceControlIngress.
///   Leaves: Job, Cgroup, ThreadGroup, ResourceDomain, ProcLinuxSigqueue,
///   ProcLinuxCwd, ProcSecurityState.
///
/// ABSOLUTE RULES (do not violate even with lockdep off):
///
///   - **No sleeping with a spinlock held.** The scheduler's
///     `WaitQueueBlock` already requires interrupts off (Cli);
///     a spinlock held across a wake-or-block can deadlock the
///     CPU. Locks 1..9 above are spinlocks or mutexes; the
///     mutex variants (Fat32, Compositor) MAY sleep but the
///     spinlock variants (Sched, KObject) MUST NOT be held
///     across a sleep.
///
///   - **No lock held across CR3 switch.** `AddressSpaceActivate`
///     flips CR3; any lock whose backing data lives in the
///     outgoing AS becomes inaccessible immediately. Drop every
///     lock before the switch.
///
///   - **No lock held across TlbShootdownAddr / Range.** The
///     shootdown spins waiting for peer-CPU acks; if those
///     peers are blocked on the same lock, you deadlock. See
///     wiki/security/Linux-CVE-Audit.md class FF.
///
/// PRE-LANDING FOR PER-CPU RUNQUEUES (B2-followup):
/// The single-CPU sched lock today is conservative — every wake
/// serialises through it. When `g_sched_lock` splits per-CPU,
/// inter-CPU wakes will need to acquire a SECOND CPU's
/// runqueue lock, and the rule "always lower-cpu-id first"
/// gets added to this list. Until then, hold at most one
/// runqueue lock at a time.
inline constexpr LockClass kLockClassSched = 0x01;
inline constexpr LockClass kLockClassKObject = 0x02;
inline constexpr LockClass kLockClassKStack = 0x03;
inline constexpr LockClass kLockClassPciConfig = 0x04;
inline constexpr LockClass kLockClassBreakpoints = 0x05;
inline constexpr LockClass kLockClassCleanroomTrace = 0x06;
inline constexpr LockClass kLockClassWifi = 0x07;
/// FAT32 driver mutex (`fs/fat32.cpp::g_fat32_mutex`). Serialises
/// every block-IO + path-walk; held across reads/writes to the
/// underlying storage device. Acquire ordering: BELOW the
/// scheduler / kobject classes (FAT32 ops can run on a worker
/// task and may want to allocate KObjects mid-call), ABOVE any
/// future per-NVMe-queue lock. Tagged D1-followup, 2026-04-27.
inline constexpr LockClass kLockClassFat32 = 0x08;
/// Compositor mutex (`drivers/video/widget.cpp::g_compositor_mutex`).
/// Serialises the per-frame widget tree walk + dirty-region
/// accumulation. Held during framebuffer flushes. Acquire
/// ordering: ABOVE the scheduler / kobject classes (compositor
/// runs from a kernel task and never holds another global lock
/// across a flush). Tagged D1-followup, 2026-04-27.
inline constexpr LockClass kLockClassCompositor = 0x09;
/// Per-CPU runqueue locks (`sched/sched.cpp::g_runq_locks[]`, one
/// per possible CPU, all sharing this class). B2 lock-split bridge
/// phase: acquired briefly INSIDE the runqueue funnels while
/// g_sched_lock is still held everywhere, validating the
/// sched → sched-runq ordering before the global lock narrows.
/// Ordering rules (enforced by construction, recorded here for the
/// split's later steps): g_sched_lock → runq is the only legal
/// blocking order; at most one runq lock held at a time via
/// blocking acquire (two runq locks = sequential or try-lock only,
/// never nested blocking — a nested pair would be a same-class
/// edge lockdep treats as a cycle).
inline constexpr LockClass kLockClassSchedRunq = 0x0A;
/// AMD System Management Network index/data pair
/// (`arch/x86_64/thermal.cpp::g_smn_lock`). The SMN aperture is
/// reached by writing an address to PCI config 0x60 and then reading
/// PCI config 0x64 on device 0:0.0 — two separate config accesses
/// that must not interleave with another CPU's pair. Acquire
/// ordering: ABOVE `kLockClassPciConfig`, which each of those two
/// accesses takes internally. smn -> pci-config is the only legal
/// direction and is enforced by construction: nothing under
/// pci-config reaches back into an SMN read.
inline constexpr LockClass kLockClassSmn = 0x0B;
/// Managed-service lifecycle broker.  The scheduler publication gate acquires
/// this briefly while already holding the scheduler lock; lifecycle code never
/// calls back into the scheduler while holding it.
inline constexpr LockClass kLockClassServiceLifecycle = 0x0C;
/// Same-process synchronous GUI send service state. A compositor snapshot may
/// be held outside this lock; the service never calls the compositor while
/// holding it. The private transaction-table lock is the only allowed nested
/// GUI-send lock.
inline constexpr LockClass kLockClassGuiSendService = 0x0D;
/// GUI send transaction transitions nested strictly inside the owning
/// GuiSendService lock. Transaction code never calls back into its service.
inline constexpr LockClass kLockClassGuiSendTransaction = 0x0E;
/// exFAT driver mutex (`fs/exfat.cpp::g_exfat_mutex`). Serialises the
/// shared block-IO scratch buffer (`g_write_scratch`) across the read
/// path (`ExfatReadAt`) and the root-dir mutation API
/// (`ExfatWriteInPlace` / `ExfatAppendInRoot` / `ExfatCreateInRoot` /
/// `ExfatTruncateInRoot`) now that exFAT is reachable concurrently
/// through the VFS (`VfsBackend::Exfat`). Mirrors `kLockClassFat32`
/// exactly — same recursive-reentry + pre-scheduler-bypass guard
/// shape, same acquire ordering (BELOW scheduler / kobject, ABOVE any
/// future per-device queue lock).
inline constexpr LockClass kLockClassExfat = 0x0F;
/// Shared kernel pipe pool (`ipc/pipe_pool.cpp::g_pipe_lock`). Serialises
/// pool slot allocation, read/write end refcounts, ring buffer transfers,
/// readiness probes, and splice/tee. Acquire ordering: BELOW
/// `ipc/named_pipes.cpp::g_table_lock` (`NamedPipeConnectClient` retains an
/// opposite end while holding the registry lock) and ABOVE `kLockClassSched`
/// (`WaitQueueWake*` runs while `g_pipe_lock` is held). Never held across
/// heap allocation/free, user copies, or blocking waits.
inline constexpr LockClass kLockClassPipePool = 0x10;
/// Network stack spinlocks (all LockKind::Spin, IRQ-save). Lock ordering:
///   - `kLockClassNetSocket` (`net/socket.cpp::g_sock_lock`) is never held
///     across TCP, pipe, or interface-layer calls; only `kLockClassSched`
///     (wait-queue wakes) nests inside it.
///   - `kLockClassNetTcb` (`net/tcp.cpp::internal::g_tcb_lock`) may call
///     `NetStackTransmit` (`kLockClassNetInterface`) and wait-queue wakes
///     (`kLockClassSched`), establishing `net-tcb -> net-interface`.
///   - `kLockClassNetInterface` (`net/stack.cpp::g_interface_lock`) is a
///     leaf metadata lock; unbind drops it before calling `tcp::RetireInterface`
///     or `ArpRetireBinding`.
///   - `kLockClassNetArp` (`net/stack.cpp::g_arp_lock`) is a leaf table lock,
///     never nested with `g_interface_lock` or `g_tcb_lock`.
inline constexpr LockClass kLockClassNetSocket = 0x11;
inline constexpr LockClass kLockClassNetTcb = 0x12;
inline constexpr LockClass kLockClassNetInterface = 0x13;
inline constexpr LockClass kLockClassNetArp = 0x14;
/// FAT32 mount-table mutex (`fs/fat32.cpp::g_mount_lock.mutex`). Serialises
/// volume slot allocation, BPB probe, unmount (`Fat32ForgetVolume`), shutdown
/// (`Fat32Shutdown`), and unmounted formatting (`Fat32Format`).
/// Acquire ordering: strictly ABOVE `kLockClassFat32` (`fat32-mount -> fat32`
/// when draining/initializing/retracting a volume slot; never reverse — no
/// code holding a per-volume `kLockClassFat32` lock ever acquires
/// `Fat32MountGuard`).
inline constexpr LockClass kLockClassFat32Mount = 0x15;
/// Kernel page-table / MMIO arena spinlock (`mm/paging.cpp::g_paging_lock`).
/// Serialises intermediate table creation (`WalkToPte`), leaf installs/unmaps,
/// PS-page splits, and `g_mmio_cursor`. Acquire ordering: strictly ABOVE
/// `g_frame_lock`, NEVER held across `KernelTlbReclaimBarrier`, `KLOG_*`, or
/// `MePspGuardIsForbiddenMmio`.
inline constexpr LockClass kLockClassPaging = 0x16;
/// Kernel io_uring pool spinlock (`fs/io_uring.cpp::g_io_uring_lock`).
/// Leaf pool/metadata lock guarding ring slot refcounts, fixed buffer/file
/// tables, shared-map tracking, and pending poll/timeout tables. Never held
/// across VFS/Linux syscall execution, frame allocation/free, CopyFrom/ToUser,
/// wait-queue blocks, or logging.
inline constexpr LockClass kLockClassIoUring = 0x17;
/// Kernel shell command-history spinlock (`shell/shell_state.cpp::g_history_lock`).
/// Leaf lock guarding the live history ring, recall/wipe updates to the live
/// edit buffer, per-session saved rings/edit buffers accessed via `ShellMux*`,
/// serial-origin marks, and `g_history_wipe_gen`. Acquire ordering: strictly
/// BELOW `kLockClassCompositor` (`CompositorLock -> g_history_lock` on GUI
/// logout / Ctrl+Alt+K). Never held across `ConsoleWrite*`, `KLOG_*`,
/// `SerialWrite`, `Auth*`, or sleeping calls.
inline constexpr LockClass kLockClassShellHistory = 0x18;
/// HTTP keep-alive connection pool table lock (`net/http_pool.h`).
/// Leaf spinlock: never held across network I/O, on_connect, or on_close.
inline constexpr LockClass kLockClassNetHttpPool = 0x19;
/// HTTP RFC 9111 response cache table lock (`net/http_pool.h`).
/// Leaf spinlock: never held across network I/O, HttpResult zeroing, or body_sink.
inline constexpr LockClass kLockClassNetHttpCache = 0x1A;
/// Browser HTTP session-generation / pool-init latch (`apps/browser.cpp`).
/// Leaf spinlock: released before acquiring pool or cache locks.
inline constexpr LockClass kLockClassBrowserHttpGen = 0x1B;
/// Global cgroup v2 hierarchy lock (`proc/cgroup.cpp::g_cgroup_lock`).
/// Leaf relative to `g_sched_lock`, runqueue locks, process locks, and
/// `g_ext_lock`: acquired from the scheduler tick (outside `g_sched_lock`) and
/// may only nest `kLockClassCgroupSidecar` inside it.
inline constexpr LockClass kLockClassCgroup = 0x1C;
/// Virtual cgroupfs subtree-control sidecar lock (`proc/cgroup_fs.cpp`).
/// Pure leaf spinlock: may be acquired inside `kLockClassCgroup`, never calls out.
inline constexpr LockClass kLockClassCgroupSidecar = 0x1D;
/// ---- IPC / process / service-ingress / workpool locks -------------
/// Per-instance locks share ONE class per lock TYPE. lockdep skips
/// same-class nesting (lockdep.cpp `held == id`), so ordering against
/// OTHER classes is validated, but two instances of one type nested
/// together are not; the owning subsystems forbid that nesting by
/// contract (e.g. handle_table.h: no two table locks held together).
/// Per-process HandleTable::lock. Never nests KObject (handle_table.h).
inline constexpr LockClass kLockClassHandleTable = 0x1E;
/// ObjectTransferTable::lock (ipc/object_transfer.cpp).
inline constexpr LockClass kLockClassObjectTransfer = 0x1F;
/// ChannelCore::lock (ipc/channel_core.cpp).
inline constexpr LockClass kLockClassChannelCore = 0x20;
/// ipc/channel_core.cpp g_channel_epoch_lock (leaf).
inline constexpr LockClass kLockClassChannelEpoch = 0x21;
/// MessageRing::lock (ipc/message_ring.cpp).
inline constexpr LockClass kLockClassMessageRing = 0x22;
/// ServiceDirectory::lock (core/service_directory.cpp).
inline constexpr LockClass kLockClassServiceDirectory = 0x23;
/// ServiceEndpointOwner::lock (core/service_endpoint.cpp).
inline constexpr LockClass kLockClassServiceEndpointOwner = 0x24;
/// ServiceEndpointIngressState::lock (syscall/service_endpoint_ingress.cpp).
inline constexpr LockClass kLockClassServiceEndpointIngress = 0x25;
/// ServiceControlIngressState::lock (syscall/service_control_ingress.cpp).
inline constexpr LockClass kLockClassServiceControlIngress = 0x26;
/// proc/job.cpp g_job_lock.
inline constexpr LockClass kLockClassJob = 0x27;
/// proc/thread_group.cpp g_thread_group_lock.
inline constexpr LockClass kLockClassThreadGroup = 0x28;
/// proc/resource_domain.cpp g_resource_domain_lock.
inline constexpr LockClass kLockClassResourceDomain = 0x29;
/// ipc/named_kobjects.cpp g_table_lock. Nests ABOVE kLockClassKObject.
inline constexpr LockClass kLockClassNamedKObjects = 0x2A;
/// Process::dll_load_lock (sched::Mutex, may sleep).
inline constexpr LockClass kLockClassProcDllLoad = 0x2B;
/// Process::win32_heap_lock (sched::Mutex, may sleep).
inline constexpr LockClass kLockClassProcWin32Heap = 0x2C;
/// Process::linux_sigqueue_lock (leaf SpinLock).
inline constexpr LockClass kLockClassProcLinuxSigqueue = 0x2D;
/// Process::linux_cwd_lock (leaf SpinLock).
inline constexpr LockClass kLockClassProcLinuxCwd = 0x2E;
/// Process::security_state_lock (leaf SpinLock).
inline constexpr LockClass kLockClassProcSecurityState = 0x2F;
/// sched::WorkPool per-lane ring lock (sched::Mutex). Nests ABOVE inner.
inline constexpr LockClass kLockClassWorkPoolLane = 0x30;
/// sched::WorkPool::inner (sched::Mutex). Never takes a lane lock.
inline constexpr LockClass kLockClassWorkPoolInner = 0x31;
/// Per-volume VFS quota mutation mutex buckets (`fs/vfs.cpp::g_vfs_quota_locks`).
/// Acquires strictly BELOW `position_lock` / `g_linux_append_mutex` and ABOVE
/// backend / quota leaf locks (`LockKind::Sleep`).
inline constexpr LockClass kLockClassVfsQuota = 0x32;
/// Global advisory file-lock table spinlock (`fs/locks.cpp::g_file_lock_lock`).
/// Pure leaf spinlock (`LockKind::Spin`): never nests any other lock.
inline constexpr LockClass kLockClassFileLocks = 0x33;
/// Linux `CLONE_VFORK` completion table spinlock
/// (`subsystems/linux/syscall_clone.cpp::g_vfork_lock`). Pure leaf spinlock
/// (`LockKind::Spin`): never nests any other lock.
inline constexpr LockClass kLockClassLinuxVfork = 0x34;
static_assert(kLockClassLinuxVfork < 0x40,
              "canonical lock classes must stay below the lockdep self-test scratch range");
static_assert(kLockClassVfsQuota != kLockClassUnclassified);
static_assert(kLockClassFileLocks != kLockClassUnclassified);
static_assert(kLockClassLinuxVfork != kLockClassUnclassified);

static_assert(kLockClassGuiSendService != kLockClassGuiSendTransaction);
static_assert(kLockClassGuiSendService != kLockClassUnclassified);
static_assert(kLockClassGuiSendTransaction != kLockClassUnclassified);
static_assert(kLockClassPipePool != kLockClassUnclassified);
static_assert(kLockClassNetSocket != kLockClassUnclassified);
static_assert(kLockClassNetTcb != kLockClassUnclassified);
static_assert(kLockClassNetInterface != kLockClassUnclassified);
static_assert(kLockClassNetArp != kLockClassUnclassified);
static_assert(kLockClassFat32Mount != kLockClassUnclassified);
static_assert(kLockClassFat32Mount != kLockClassFat32);
static_assert(kLockClassPaging != kLockClassUnclassified);
static_assert(kLockClassIoUring != kLockClassUnclassified);
static_assert(kLockClassIoUring != kLockClassPaging);
static_assert(kLockClassShellHistory != kLockClassUnclassified);
static_assert(kLockClassShellHistory != kLockClassIoUring);
static_assert(kLockClassShellHistory != kLockClassCompositor);
static_assert(kLockClassNetHttpPool != kLockClassUnclassified);
static_assert(kLockClassNetHttpCache != kLockClassUnclassified);
static_assert(kLockClassBrowserHttpGen != kLockClassUnclassified);
static_assert(kLockClassNetHttpPool != kLockClassNetHttpCache);
static_assert(kLockClassNetHttpCache != kLockClassBrowserHttpGen);
static_assert(kLockClassNetHttpPool != kLockClassBrowserHttpGen);
static_assert(kLockClassNetSocket != kLockClassNetTcb);
static_assert(kLockClassNetTcb != kLockClassNetInterface);
static_assert(kLockClassNetInterface != kLockClassNetArp);

/// Maximum simultaneous holders per CPU. A code path that acquires
/// more than this many locks at once trips a warning and lockdep
/// degrades to "skip the deepest lock" — once a push is dropped,
/// the matching release later finds nothing on the held stack and
/// emits "release with no matching held entry" once per orphaned
/// release.
///
/// The original v0 cap of 8 matched the panic-dump snapshot cap,
/// but steady-state DuetOS already reaches a deeper nest in
/// production paths: fs/fat32 path resolution holds fs/vfs +
/// fs/fat32 + handle-table + sched + several mutexes (kmutex,
/// kfile pool, compositor flush). Once the late Phase::Userland
/// self-tests (ELF/DLL/Win32-custom/load-balance) populate the
/// heap, the steady-state fs/compositor pump can hit 30+ levels
/// on long-running boots, especially during compositor↔fat32
/// inversion-warning storms where every detected inversion adds
/// to the held-stack churn. 128 gives ~10× the observed real
/// maximum so the lockdep view stays accurate without inflating
/// the per-CPU memory footprint meaningfully (128 × 1 byte =
/// 128 B per CPU).
inline constexpr u32 kLockdepHeldMax = 128;

/// Optional metadata: associate a stable name with a class ID so
/// inversion reports can print something readable. Multiple
/// registrations with the same ID are allowed (the last
/// (name, kind) wins; useful for late-binding tags during driver
/// load). IDs at or beyond `kLockClassMax` are silently ignored.
///
/// `kind` declares which execution context the lock lives in;
/// see `LockKind` for the cross-kind rule lockdep enforces.
/// Defaults to `LockKind::Sleep` because that's the strictest
/// "no special context required" choice — a Sleep lock can be
/// taken from anywhere a real lock can be taken — so leaving the
/// kind argument off NEVER turns a clean call site into a kind-
/// cross violation. Spin / Irq sites pass their kind explicitly.
void LockdepRegisterClass(LockClass id, const char* name, LockKind kind = LockKind::Sleep);

/// Returns the registered name for `id`, or "?" if unregistered /
/// out of range.
const char* LockdepClassName(LockClass id);

/// Returns the registered kind for `id`. Defaults to
/// `LockKind::Sleep` if `id` was never explicitly registered with
/// a kind (matches the `LockdepRegisterClass` default).
LockKind LockdepClassKind(LockClass id);

/// True iff the edge `from -> to` ("from was held while to was acquired")
/// has been recorded this boot. Unclassified / out-of-range ids return
/// false. Lock-free read; for self-tests and diagnostics.
bool LockdepHasEdge(LockClass from, LockClass to);

/// Call BEFORE acquiring a lock with class `id`. Walks the held
/// stack:
///   - For each currently-held class `H`, sets the graph edge
///     `H -> id` (we now know "H was held when id was acquired").
///   - If the reverse edge `id -> H` already exists, an inversion
///     is recorded: increments the detected-inversions counter
///     and logs one line via klog. Continues — does NOT panic, so
///     a known-good kernel boot can still complete with a noisy
///     graph.
///
/// `id == kLockClassUnclassified` is a no-op.
void LockdepBeforeAcquire(LockClass id);

/// Call AFTER successfully acquiring a lock with class `id`.
/// Pushes `id` onto the held stack. Pairs with
/// `LockdepBeforeRelease`. `kLockClassUnclassified` is a no-op.
void LockdepAfterAcquire(LockClass id);

/// Call BEFORE releasing a lock with class `id`. Removes one
/// occurrence of `id` from the held stack. v0 finds the topmost
/// matching entry (LIFO with skipping); a "release in the middle"
/// is allowed because some patterns release one lock while still
/// holding another. `kLockClassUnclassified` is a no-op.
void LockdepBeforeRelease(LockClass id);

/// Per-task held-set support. A sleeping `sched::Mutex` is held
/// ACROSS context switches; with a single global held stack, two
/// tasks independently and correctly holding two different
/// mutexes get reported as a lock-order inversion (the classic
/// compositor↔fat32 false positive — see wiki Roadmap). The
/// scheduler snapshots the running task's held stack into the
/// outgoing Task immediately before `ContextSwitch`, and restores
/// the resumed task's on the way back in (in `SchedFinishTaskSwitch`,
/// AFTER the fresh-AP guard and only for a Running task — attempt 1
/// restored at the very top, before that guard, and an
/// intermittent AP-bringup race dereferenced a not-yet-armed
/// `Current()`). Spinlocks are never live across a switch except
/// the scheduler-lock handoff, which is symmetric and absorbed by
/// `LockdepBeforeRelease`'s not-found no-op, so no per-class tag
/// is needed. Both run under lockdep's own cli critical section;
/// a fresh task's zero-initialised buffer (depth 0) is the
/// correct empty held-set.
///
/// `LockdepHeldSnapshot` copies up to `cap` entries into `out`
/// and returns the depth written. `LockdepHeldRestore` overwrites
/// the global held stack with `in[0..depth)`.
u32 LockdepHeldSnapshot(LockClass* out, u32 cap);
void LockdepHeldRestore(const LockClass* in, u32 depth);

/// Clamp a raw CPU id into a valid per-CPU lockdep slot (`[0, max_cpus)`).
/// Out-of-range IDs fail safe to slot 0 (BSP).
inline constexpr u32 LockdepClampCpuSlot(u32 cpu_id, u32 max_cpus)
{
    return (max_cpus > 0 && cpu_id < max_cpus) ? cpu_id : 0u;
}

/// Diagnostic read of a specific CPU slot's current held-stack depth
/// (clamped `< acpi::kMaxCpus`). Used by SMP verification and panic dumps.
u32 LockdepHeldDepthForCpu(u32 cpu_id);

/// Diagnostic snapshot of a specific CPU slot's held-class stack (clamped
/// `< acpi::kMaxCpus`). Copies up to `cap` entries and returns count written.
u32 LockdepHeldSnapshotForCpu(u32 cpu_id, LockClass* out, u32 cap);

/// Total inversions detected since boot. Cheap to read (one u64
/// load). The runtime checker / `inspect locks` (future) reports
/// this; non-zero is a kernel bug to triage.
u64 LockdepInversionsDetected();

/// Total cross-kind violations detected since boot (e.g. trying
/// to acquire a Sleep lock while a Spin lock is held). Cheap to
/// read; saturating counter. Non-zero indicates either a real
/// bug or a misclassified kind tag — investigate the first
/// occurrence's WARN line for the offending pair.
u64 LockdepKindViolations();

/// Total `LOCKDEP_ASSERT_HELD` failures since boot — i.e. how
/// many times an assertion ran and the class was NOT on the
/// current CPU's spin stack or the current task's sleep stack.
/// Cheap to read; saturating counter. Non-zero indicates a real
/// "we expected the caller to hold this lock" assertion fired.
u64 LockdepAssertHeldFailures();

/// Set the promote-to-panic policy (plan D1-followup). When
/// true, any subsequent inversion is a hard panic instead of a
/// klog warning. Default false — a boot under instrumentation
/// can complete with a noisy graph so the operator can collect
/// evidence first. The shell `lockdep panic on|off` command
/// flips this; CI eventually pins it to ON. Past inversions
/// (already detected) are unchanged; only new detections are
/// affected.
void LockdepSetPromoteToPanic(bool enabled);

/// Read the current promote-to-panic policy. Cheap bool load;
/// useful for the shell to print "panic-on-inversion: on/off"
/// in `inspect lockdep`.
bool LockdepPromoteToPanic();

/// Total edges currently recorded. Stabilises after a few seconds
/// of normal kernel operation; a steadily-growing edge count past
/// the warm-up phase indicates a code path is acquiring locks in
/// orders never previously seen.
u64 LockdepEdgesRecorded();

/// Register the canonical names for the kLockClass* constants
/// declared above (sched / kobject / kstack / pci-config /
/// breakpoints). Called from `kernel_main` after the lockdep
/// self-test so any subsequent SpinLock acquire that crosses a
/// tagged class fires its hooks against named classes — inversion
/// reports become readable instead of "class 0x01 vs class 0x03".
/// Idempotent; safe to call more than once.
void LockdepRegisterCanonicalClasses();

/// Reset all lockdep state — held-class stack on every CPU, the
/// edge-graph, the inversion counter, the promote-to-panic
/// knob. Pairs with `LockdepRegisterCanonicalClasses` so the
/// lockdep subsystem can be a driver fault domain (E3-followup):
/// teardown calls `LockdepReset`, init re-registers the
/// canonical class names + carries on. Used to re-baseline the
/// graph after triaging a noisy inversion run.
void LockdepReset();

/// Assert that the calling context holds the lock identified by
/// `class_id`. Walks the current CPU's spin held-stack and the
/// current task's sleep held-stack (which is the same per-CPU
/// stack — sched::Schedule snapshots into Task on switch-out and
/// restores on switch-in, so at any given moment the per-CPU
/// stack covers BOTH kinds for the running task). If `class_id`
/// is absent from both, emits one WARN line, fires the
/// `kLockdepAssertHeldFailed` probe, and bumps
/// `g_assert_held_failures`. Non-fatal — caller carries on with
/// the wrong assumption, which is no worse than they would have
/// without the assert.
///
/// Use `LOCKDEP_ASSERT_HELD(class_id)` at function entry to
/// document "my callers must already hold this lock"; lockdep
/// then verifies the contract on every entry.
void LockdepAssertHeld(LockClass class_id, const char* file, int line);

/// Dump the current CPU's spinlock held stack + the current
/// task's sleeping-lock held stack to the serial console. The
/// two halves merge in the per-CPU stack (see `LockdepAssertHeld`
/// above), so this is one walk under the lockdep re-entry guard.
/// Safe in panic context — uses `arch::SerialWrite` directly so
/// it doesn't take klog locks. Safe to call before lockdep is
/// initialised (empty stacks → empty output).
void LockdepDumpHeldSets();

/// Boot-time self-test. Registers two scratch classes, simulates
/// `acquire(A); acquire(B); release(B); release(A)` (the good
/// order), then `acquire(B); acquire(A); release(A); release(B)`
/// (the inversion), asserts the inversion counter went up by
/// exactly 1. Also exercises the unclassified-skip path and
/// the held-stack overflow guard. Panics on mismatch.
void LockdepSelfTest();

/// Boot-time self-test for the kind taxonomy and the
/// `LOCKDEP_ASSERT_HELD` macro. Exercises (a) a legal
/// Sleep-then-Spin acquire (no violation), (b) an illegal
/// Spin-then-Sleep acquire (one violation), (c) the assert macro
/// against a held vs not-held class. Panics on mismatch. Called
/// from boot_bringup after `LockdepSelfTest`.
void LockdepKindClassSelfTest();

} // namespace duetos::sync

// `DUETOS_LOCKDEP` is the compile-time presence gate for the
// lockdep macros. Lockdep itself is always compiled in (the
// `lockdep.cpp` TU is unconditionally part of the kernel), so
// this is currently always defined. Kept as a macro so the
// `LOCKDEP_ASSERT_HELD` callsite compiles to `((void)0)` if a
// future build flavour strips lockdep (e.g. an extremely-tight
// space-constrained variant).
#define DUETOS_LOCKDEP 1

#if DUETOS_LOCKDEP
#define LOCKDEP_ASSERT_HELD(class_id) ::duetos::sync::LockdepAssertHeld((class_id), __FILE__, __LINE__)
#else
#define LOCKDEP_ASSERT_HELD(class_id) ((void)0)
#endif
