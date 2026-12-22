#pragma once

/*
 * DuetOS — Kernel io_uring asynchronous I/O ring (Wave 16).
 *
 * Implements the Linux x86_64 io_uring ABI (syscalls 425/426/427):
 *   - io_uring_setup(entries, params)     -> kSysIoUringSetup    = 425
 *   - io_uring_enter(fd, submit, min, ..) -> kSysIoUringEnter    = 426
 *   - io_uring_register(fd, op, arg, nr)  -> kSysIoUringRegister = 427
 *
 * Layout:
 *   - Ring backing memory (IORING_OFF_SQ_RING = 0 / IORING_OFF_CQ_RING = 0x8000000):
 *       Page 0:      IoUringRingHeader (64 B) + u32 sq_array[sq_entries] (at +64)
 *       Pages 1..2:  IoUringCqe cqes[cq_entries] (at +4096; 256 CQEs per 4 KiB page)
 *     Because SQ and CQ share one backing range, IORING_FEAT_SINGLE_MMAP is
 *     honoured while separate mmap(IORING_OFF_CQ_RING) also maps the exact
 *     same physical frames cleanly.
 *   - SQE backing memory (IORING_OFF_SQES = 0x10000000):
 *       Pages 0..3:  IoUringSqe sqes[sq_entries] (64 SQEs per 4 KiB page)
 *   - Non-mmap fallback (IORING_SETUP_NO_MMAP): user supplies ring/SQE VA
 *     buffers in params.sq_off.user_addr / params.cq_off.user_addr; the kernel
 *     copies SQ state in and CQE/head state out via CopyFromUser/CopyToUser.
 *
 * Lifetime & locking:
 *   - Pool metadata, refcounts, fixed buffer/file tables, shared-map records,
 *     and ring cursor mutations are guarded by `g_io_uring_lock`
 *     (`sync::kLockClassIoUring`).
 *   - Backing frames are reclaimed only when `fd_refs == 0 && map_refs == 0 &&
 *     active_ops == 0`. Frame allocation/free, VFS/Linux I/O callbacks, user
 *     memory copies, wait-queue blocks, and logging NEVER run while holding
 *     `g_io_uring_lock`.
 *
 * Portability:
 *   - All UAPI structs, constants, ring-sizing helpers, and probe population
 *     live in this header; the core `IoUringEngine` state machine lives in
 *     `fs/io_uring_engine.h`. Both are freestanding C++23 so the x86_64 kernel
 *     and the host tests (CI: Clang ASan+UBSan and TSan lanes; the tests
 *     also build under MSVC /W4 /WX) exercise the exact same logic.
 */

#include "util/types.h"

namespace duetos::core
{
struct Process;
} // namespace duetos::core

namespace duetos::fs
{

// =========================================================================
// Constants & Linux x86_64 UAPI definitions
// =========================================================================

inline constexpr u8 kLinuxFdStateIoUring = 16;

inline constexpr u32 kIoUringPoolCap = 8;
inline constexpr u32 kIoUringMapCap = 32;
inline constexpr u32 kIoUringPageBytes = 4096;

inline constexpr u32 kIoUringMinEntries = 1;
inline constexpr u32 kIoUringMaxEntries = 256;
inline constexpr u32 kIoUringMaxCqEntries = 512;
inline constexpr u32 kIoUringMaxRingPages = 3; // 1 header+sq_array page + up to 2 CQE pages
inline constexpr u32 kIoUringMaxSqePages = 4;  // 256 * 64 B = 16 KiB = 4 pages

inline constexpr u32 kIoUringMaxRegBuffers = 16;
inline constexpr u32 kIoUringMaxRegFiles = 16;
inline constexpr u64 kIoUringMaxRegBufBytes = 1024ULL * 1024ULL; // 1 MiB per fixed buffer
inline constexpr u32 kIoUringMaxPendingPolls = 16;
inline constexpr u32 kIoUringMaxPendingTimeouts = 8;
inline constexpr u32 kIoUringMaxProbeOps = 256;

// Distinct non-page-aligned positive sentinel returned by IoUringTryMmap when
// `fd` is not an io_uring descriptor (so syscall.cpp falls through to DoMmap).
inline constexpr i64 kIoUringMmapNotMine = 1;

// mmap(2) magic offsets (Linux include/uapi/linux/io_uring.h).
inline constexpr u64 kIoUringOffSqRing = 0ULL;
inline constexpr u64 kIoUringOffCqRing = 0x8000000ULL;
inline constexpr u64 kIoUringOffSqes = 0x10000000ULL;

// io_uring_setup() flags.
inline constexpr u32 kIoUringSetupCqSize = 1u << 3;
inline constexpr u32 kIoUringSetupClamp = 1u << 4;
inline constexpr u32 kIoUringSetupNoMmap = 1u << 14;
inline constexpr u32 kIoUringSetupSupportedFlags = kIoUringSetupCqSize | kIoUringSetupClamp | kIoUringSetupNoMmap;

// io_uring_params::features bits.
inline constexpr u32 kIoUringFeatSingleMmap = 1u << 0;
inline constexpr u32 kIoUringFeatNodrop = 1u << 1;
inline constexpr u32 kIoUringFeatSubmitStable = 1u << 2;
inline constexpr u32 kIoUringFeatRwCurPos = 1u << 3;
inline constexpr u32 kIoUringFeatCurPersonality = 1u << 4;
inline constexpr u32 kIoUringFeatures = kIoUringFeatSingleMmap | kIoUringFeatNodrop | kIoUringFeatSubmitStable |
                                        kIoUringFeatRwCurPos | kIoUringFeatCurPersonality;

// SQ ring flags.
inline constexpr u32 kIoUringSqCqOverflow = 1u << 1;

// SQE flags (io_uring_sqe::flags).
inline constexpr u8 kIoSqeFixedFile = 1u << 0;
inline constexpr u8 kIoSqeIoDrain = 1u << 1;
inline constexpr u8 kIoSqeIoLink = 1u << 2;
inline constexpr u8 kIoSqeIoHardlink = 1u << 3;
inline constexpr u8 kIoSqeAsync = 1u << 4;
inline constexpr u8 kIoSqeSupportedMask =
    kIoSqeFixedFile | kIoSqeIoDrain | kIoSqeIoLink | kIoSqeIoHardlink | kIoSqeAsync;

// io_uring_enter() flags.
inline constexpr u32 kIoUringEnterGetEvents = 1u << 0;
inline constexpr u32 kIoUringEnterSqWakeup = 1u << 1;
inline constexpr u32 kIoUringEnterSqWait = 1u << 2;
inline constexpr u32 kIoUringEnterExtArg = 1u << 3;
inline constexpr u32 kIoUringEnterSupportedMask =
    kIoUringEnterGetEvents | kIoUringEnterSqWakeup | kIoUringEnterSqWait | kIoUringEnterExtArg;

// SQE opcodes (exact Linux enum io_uring_op values).
inline constexpr u8 kIoUringOpNop = 0;
inline constexpr u8 kIoUringOpReadv = 1;
inline constexpr u8 kIoUringOpWritev = 2;
inline constexpr u8 kIoUringOpFsync = 3;
inline constexpr u8 kIoUringOpReadFixed = 4;
inline constexpr u8 kIoUringOpWriteFixed = 5;
inline constexpr u8 kIoUringOpPollAdd = 6;
inline constexpr u8 kIoUringOpPollRemove = 7;
inline constexpr u8 kIoUringOpTimeout = 11;
inline constexpr u8 kIoUringOpOpenat = 18;
inline constexpr u8 kIoUringOpClose = 19;
inline constexpr u8 kIoUringOpStatx = 21;
inline constexpr u8 kIoUringOpRead = 22;
inline constexpr u8 kIoUringOpWrite = 23;
inline constexpr u8 kIoUringOpLast = 24;

// io_uring_register() opcodes.
inline constexpr u32 kIoUringRegisterBuffers = 0;
inline constexpr u32 kIoUringUnregisterBuffers = 1;
inline constexpr u32 kIoUringRegisterFiles = 2;
inline constexpr u32 kIoUringUnregisterFiles = 3;
inline constexpr u32 kIoUringRegisterProbe = 8;

// Opcode-specific flags.
inline constexpr u32 kIoUringFsyncDatasync = 1u << 0;
inline constexpr u32 kIoUringTimeoutAbs = 1u << 0;
inline constexpr u16 kIoUringOpSupported = 1u << 0;

// Linux errno values surfaced in return codes and CQE res fields.
inline constexpr i32 kIoUringErrPerm = -1;
inline constexpr i32 kIoUringErrNoent = -2;
inline constexpr i32 kIoUringErrSrch = -3;
inline constexpr i32 kIoUringErrIntr = -4;
inline constexpr i32 kIoUringErrIo = -5;
inline constexpr i32 kIoUringErrNxio = -6;
inline constexpr i32 kIoUringErrBadf = -9;
inline constexpr i32 kIoUringErrAgain = -11;
inline constexpr i32 kIoUringErrNomem = -12;
inline constexpr i32 kIoUringErrAcces = -13;
inline constexpr i32 kIoUringErrFault = -14;
inline constexpr i32 kIoUringErrBusy = -16;
inline constexpr i32 kIoUringErrExist = -17;
inline constexpr i32 kIoUringErrInval = -22;
inline constexpr i32 kIoUringErrNfile = -23;
inline constexpr i32 kIoUringErrMfile = -24;
inline constexpr i32 kIoUringErrTime = -62;
inline constexpr i32 kIoUringErrOpNotSupp = -95;
inline constexpr i32 kIoUringErrCanceled = -125;

// =========================================================================
// Linux x86_64 UAPI structs (exact byte sizes & field layout)
// =========================================================================

struct IoSqringOffsets
{
    u32 head;
    u32 tail;
    u32 ring_mask;
    u32 ring_entries;
    u32 flags;
    u32 dropped;
    u32 array;
    u32 resv1;
    u64 user_addr;
};
static_assert(sizeof(IoSqringOffsets) == 40, "IoSqringOffsets must match Linux 40-byte ABI");

struct IoCqringOffsets
{
    u32 head;
    u32 tail;
    u32 ring_mask;
    u32 ring_entries;
    u32 overflow;
    u32 cqes;
    u32 flags;
    u32 resv1;
    u64 user_addr;
};
static_assert(sizeof(IoCqringOffsets) == 40, "IoCqringOffsets must match Linux 40-byte ABI");

struct IoUringParams
{
    u32 sq_entries;
    u32 cq_entries;
    u32 flags;
    u32 sq_thread_cpu;
    u32 sq_thread_idle;
    u32 features;
    u32 wq_fd;
    u32 resv[3];
    IoSqringOffsets sq_off;
    IoCqringOffsets cq_off;
};
static_assert(sizeof(IoUringParams) == 120, "IoUringParams must match Linux 120-byte ABI");

struct IoUringSqe
{
    u8 opcode;
    u8 flags;
    u16 ioprio;
    i32 fd;
    u64 off;
    u64 addr;
    u32 len;
    u32 op_flags;
    u64 user_data;
    u16 buf_index;
    u16 personality;
    i32 splice_fd_in;
    u64 addr3;
    u64 _pad2[1];
};
static_assert(sizeof(IoUringSqe) == 64, "IoUringSqe must match Linux 64-byte ABI");

struct IoUringCqe
{
    u64 user_data;
    i32 res;
    u32 flags;
};
static_assert(sizeof(IoUringCqe) == 16, "IoUringCqe must match Linux 16-byte ABI");

struct IoUringProbeOp
{
    u8 op;
    u8 resv;
    u16 flags;
    u32 resv2;
};
static_assert(sizeof(IoUringProbeOp) == 8, "IoUringProbeOp must match Linux 8-byte ABI");

struct IoUringProbe
{
    u8 last_op;
    u8 ops_len;
    u16 resv;
    u32 resv2[3];
};
static_assert(sizeof(IoUringProbe) == 16, "IoUringProbe must match Linux 16-byte ABI");

struct IoUringIovec
{
    u64 base;
    u64 len;
};
static_assert(sizeof(IoUringIovec) == 16, "IoUringIovec must match Linux 16-byte struct iovec");

struct IoUringTimespec
{
    i64 tv_sec;
    i64 tv_nsec;
};
static_assert(sizeof(IoUringTimespec) == 16, "IoUringTimespec must match Linux 16-byte __kernel_timespec");

// struct io_uring_getevents_arg (IORING_ENTER_EXT_ARG). `pad` is
// min_wait_usec on Linux 6.12+; DuetOS does not advertise
// IORING_FEAT_MIN_TIMEOUT, so a non-zero value is rejected with -EINVAL.
struct IoUringGeteventsArg
{
    u64 sigmask;
    u32 sigmask_sz;
    u32 pad;
    u64 ts;
};
static_assert(sizeof(IoUringGeteventsArg) == 24, "IoUringGeteventsArg must match Linux 24-byte ABI");

// Shared ring header at byte offset 0 of page 0 of `ring_frames`.
// `sq_array[sq_entries]` begins at byte offset 64 of page 0.
// `cqes[cq_entries]` begins at byte offset 4096 (page 1).
struct IoUringRingHeader
{
    u32 sq_head;
    u32 sq_tail;
    u32 sq_ring_mask;
    u32 sq_ring_entries;
    u32 sq_flags;
    u32 sq_dropped;
    u32 cq_head;
    u32 cq_tail;
    u32 cq_ring_mask;
    u32 cq_ring_entries;
    u32 cq_overflow;
    u32 cq_flags;
    u32 _reserved[4];
};
static_assert(sizeof(IoUringRingHeader) == 64, "IoUringRingHeader must be 64 bytes");

inline constexpr u32 kIoUringSqArrayOffset = sizeof(IoUringRingHeader);
inline constexpr u32 kIoUringCqesOffset = kIoUringPageBytes;
inline constexpr u32 kIoUringCqesPerPage = kIoUringPageBytes / static_cast<u32>(sizeof(IoUringCqe));
inline constexpr u32 kIoUringSqesPerPage = kIoUringPageBytes / static_cast<u32>(sizeof(IoUringSqe));

// =========================================================================
// Portable pure helpers (shared by kernel and host unit tests)
// =========================================================================

/// Round `requested` up to the next power of two in `[1, max_entries]`.
/// Returns 0 if `requested == 0`, or if `requested > max_entries` and
/// `clamp == false`.
inline constexpr u32 IoUringRoundPow2(u32 requested, u32 max_entries, bool clamp)
{
    if (requested == 0 || max_entries == 0)
    {
        return 0;
    }
    if (requested > max_entries)
    {
        if (!clamp)
        {
            return 0;
        }
        requested = max_entries;
    }
    u32 p = 1;
    while (p < requested && p <= (max_entries >> 1))
    {
        p <<= 1;
    }
    if (p < requested)
    {
        return clamp ? max_entries : 0;
    }
    return p;
}

/// Exact predicate for the 14 supported io_uring SQE opcodes.
inline constexpr bool IoUringOpcodeSupported(u8 op)
{
    switch (op)
    {
    case kIoUringOpNop:
    case kIoUringOpReadv:
    case kIoUringOpWritev:
    case kIoUringOpFsync:
    case kIoUringOpReadFixed:
    case kIoUringOpWriteFixed:
    case kIoUringOpPollAdd:
    case kIoUringOpPollRemove:
    case kIoUringOpTimeout:
    case kIoUringOpOpenat:
    case kIoUringOpClose:
    case kIoUringOpStatx:
    case kIoUringOpRead:
    case kIoUringOpWrite:
        return true;
    default:
        return false;
    }
}

/// Populate `IoUringProbe` + up to `nr_ops` `IoUringProbeOp` slots.
inline void IoUringFillProbe(IoUringProbe* hdr, IoUringProbeOp* ops, u32 nr_ops)
{
    if (hdr == nullptr)
    {
        return;
    }
    *hdr = IoUringProbe{};
    hdr->last_op = kIoUringOpWrite; // highest supported opcode (23)
    const u32 count = (nr_ops < kIoUringOpLast) ? nr_ops : static_cast<u32>(kIoUringOpLast);
    hdr->ops_len = static_cast<u8>(count);
    if (ops == nullptr)
    {
        return;
    }
    for (u32 i = 0; i < count; ++i)
    {
        ops[i] = IoUringProbeOp{};
        ops[i].op = static_cast<u8>(i);
        ops[i].flags = IoUringOpcodeSupported(static_cast<u8>(i)) ? kIoUringOpSupported : static_cast<u16>(0);
    }
}

/// Overflow-safe bounds check verifying `[addr, addr + len)` lies inside
/// registered buffer `[reg.base, reg.base + reg.len)`.
inline constexpr bool IoUringValidateFixedBufferRange(const IoUringIovec& reg, u64 addr, u32 len)
{
    if (reg.len == 0 || reg.base > (~u64{0} - reg.len))
    {
        return false;
    }
    const u64 reg_end = reg.base + reg.len;
    if (addr < reg.base || addr > reg_end)
    {
        return false;
    }
    return static_cast<u64>(len) <= (reg_end - addr);
}

/// Convert a `__kernel_timespec` to a 100 Hz (10 ms/tick) deadline tick.
/// Returns false on negative fields or `tv_nsec >= 1_000_000_000`.
inline constexpr bool IoUringTimespecToTicks(const IoUringTimespec& ts, u64 now_ticks, bool abs_time,
                                             u64* deadline_tick_out)
{
    if (deadline_tick_out == nullptr)
    {
        return false;
    }
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1000000000LL)
    {
        return false;
    }
    constexpr u64 kNsPerTick = 10000000ULL;
    constexpr u64 kTicksPerSec = 100ULL;
    const u64 sec = static_cast<u64>(ts.tv_sec);
    const u64 nsec = static_cast<u64>(ts.tv_nsec);
    const u64 nsec_ticks = (nsec == 0) ? 0ULL : ((nsec + kNsPerTick - 1ULL) / kNsPerTick);
    u64 total_ticks = 0;
    if (sec > (~u64{0} / kTicksPerSec))
    {
        total_ticks = ~u64{0};
    }
    else
    {
        const u64 sec_ticks = sec * kTicksPerSec;
        total_ticks = (sec_ticks > (~u64{0} - nsec_ticks)) ? ~u64{0} : (sec_ticks + nsec_ticks);
    }
    if (abs_time)
    {
        *deadline_tick_out = total_ticks;
    }
    else
    {
        *deadline_tick_out = (total_ticks > (~u64{0} - now_ticks)) ? ~u64{0} : (now_ticks + total_ticks);
    }
    return true;
}

/// Compute ring and SQE page counts for validated power-of-two ring sizes.
inline constexpr u32 IoUringRingPageCount(u32 cq_entries)
{
    const u32 cqe_pages = (cq_entries + kIoUringCqesPerPage - 1u) / kIoUringCqesPerPage;
    return 1u + cqe_pages;
}

inline constexpr u32 IoUringSqePageCount(u32 sq_entries)
{
    return (sq_entries + kIoUringSqesPerPage - 1u) / kIoUringSqesPerPage;
}

/// Identity token of a live Linux descriptor slot, captured when a file is
/// registered with IORING_REGISTER_FILES and re-checked on every
/// IOSQE_FIXED_FILE use. The slot generation advances on every publish and
/// detach (never 0 while published), so close+reopen or dup2 over the same fd
/// number yields a different token. 0 means "no live descriptor".
inline constexpr u64 IoUringFdIdentityToken(u32 slot_generation, u8 state)
{
    return (slot_generation == 0) ? 0ULL : ((static_cast<u64>(slot_generation) << 8) | state);
}

// =========================================================================
// Backend ops callback table (consumed by IoUringEngine, fs/io_uring_engine.h)
// =========================================================================

struct IoUringBackendOps
{
    void* ctx = nullptr;
    i64 (*read)(void* ctx, i32 fd, u64 addr, u32 len, u64 off) = nullptr;
    i64 (*write)(void* ctx, i32 fd, u64 addr, u32 len, u64 off) = nullptr;
    i64 (*readv)(void* ctx, i32 fd, u64 addr, u32 len, u64 off) = nullptr;
    i64 (*writev)(void* ctx, i32 fd, u64 addr, u32 len, u64 off) = nullptr;
    i64 (*fsync)(void* ctx, i32 fd, u32 fsync_flags) = nullptr;
    i64 (*openat)(void* ctx, i32 dirfd, u64 path_addr, u32 open_flags, u32 mode) = nullptr;
    i64 (*close_fd)(void* ctx, i32 fd) = nullptr;
    i64 (*statx)(void* ctx, i32 dirfd, u64 path_addr, u32 flags, u32 mask, u64 buf_addr) = nullptr;
    i64 (*poll_probe)(void* ctx, i32 fd, u32 interest_mask) = nullptr;
    bool (*copy_timespec)(void* ctx, u64 addr, IoUringTimespec* out) = nullptr;
    u64 (*now_ticks)(void* ctx) = nullptr;
    // Current IoUringFdIdentityToken of `fd`, or 0 if `fd` is not open.
    // nullptr = registered-file identity is not checked (kernel self-test).
    u64 (*fd_identity)(void* ctx, i32 fd) = nullptr;
    // True when a pending, deliverable signal must end a GETEVENTS wait
    // with -EINTR. nullptr = the wait is only ended by CQEs, timeout, close.
    bool (*interrupted)(void* ctx) = nullptr;
};

// =========================================================================
// Kernel runtime pool & syscall-bridge entry points (implemented in io_uring.cpp)
// =========================================================================

/// Allocate a kernel io_uring pool slot, back its SQ/CQ/SQE pages, and populate
/// `params`. On success writes the pool slot index to `*slot_out` and returns 0;
/// on error returns a negative Linux errno.
i64 IoUringCreateRing(core::Process* owner, u32 entries, IoUringParams* params, u32* slot_out);

/// KFile destroy callback wired at fd installation time. Marks the ring closing,
/// wakes blocked `GETEVENTS` waiters, and reclaims backing frames once all
/// active ops and shared mmaps have drained.
void IoUringCloseFd(u32 slot_idx);

/// Process-teardown hook (`ProcessDestroy` / `exit_group`). Unmaps any live
/// borrowed ring mmaps owned by `pid`, marks owned rings closing, wakes waiters,
/// and reclaims drained slots. A mapping the address space refuses to remove
/// keeps its frames until the process has exited.
void IoUringDetachProcess(u64 pid);

/// Drain up to `to_submit` SQEs; with `IORING_ENTER_GETEVENTS` wait until at
/// least `min_complete` (capped at cq_entries) CQEs are ready, `wait_ts`
/// (relative; nullptr = no timeout) expires (-ETIME), a signal is pending
/// (`ops.interrupted`, -EINTR) or the ring closes. The ring's exclusive-enter
/// ownership is dropped while sleeping so other submitters make progress.
/// Returns the number of SQEs consumed (at most `to_submit`) when non-zero,
/// otherwise the wait's error; -EBUSY when nothing could be submitted because
/// the CQ has no free credit (IORING_FEAT_NODROP backpressure). Linux ABI
/// parsing (io_uring_getevents_arg, the sigmask) belongs to the caller.
i64 IoUringEnterRing(core::Process* caller, u32 slot_idx, u32 to_submit, u32 min_complete, u32 flags,
                     const IoUringTimespec* wait_ts, const IoUringBackendOps& ops);

/// Execute `io_uring_register` opcodes (`REGISTER/UNREGISTER_BUFFERS`,
/// `REGISTER/UNREGISTER_FILES`, `REGISTER_PROBE`) with full user-pointer checks.
i64 IoUringRegisterRing(core::Process* caller, u32 slot_idx, u32 opcode, u64 user_arg, u32 nr_args);

/// Handle `mmap(2)` on a Linux io_uring fd (`IORING_OFF_SQ_RING`,
/// `IORING_OFF_CQ_RING`, `IORING_OFF_SQES`). Returns `kIoUringMmapNotMine` if
/// `fd` is not a state-16 io_uring fd so `syscall.cpp` falls through to `DoMmap`.
i64 IoUringTryMmap(core::Process* p, u64 addr, u64 len, u64 prot, u64 flags, u64 fd, u64 off);

/// Unmap any borrowed io_uring ring mappings falling within `[addr, addr + len)`
/// and drop their `map_refs`. Returns the number of pages unmapped, or
/// `kIoUringErrBusy` when the address space refuses one of the mappings (a
/// kernel write lease covers a page): that mapping and its frames stay as they
/// were, mappings handled before it are gone.
/// Called from Linux `DoMunmap`, after its mseal check, and from the execve
/// commit, both with `p`'s `vm_transaction_lock` held. Must never take
/// `vm_transaction_lock` itself: the order is vm_transaction_lock ->
/// g_io_uring_lock, and `g_io_uring_lock` is dropped before every
/// address-space edit.
i64 IoUringUnmapRange(core::Process* p, u64 addr, u64 len);

/// Boot-time kernel self-test (`[io-uring-selftest] PASS ...`).
void IoUringSelfTest();

} // namespace duetos::fs
