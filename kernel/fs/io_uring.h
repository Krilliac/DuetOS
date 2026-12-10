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
 *   - All UAPI structs, constants, ring-sizing helpers, probe population, and
 *     the core `IoUringEngine` state machine live in this header in freestanding
 *     C++23 so both the x86_64 kernel and dual-compiler host tests (Clang-18
 *     ASan+UBSan and MSVC /W4 /WX) exercise the exact same logic.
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

// =========================================================================
// Backend ops callback table & portable freestanding IoUringEngine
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
};

struct IoUringMemoryView
{
    u8* ring_pages[kIoUringMaxRingPages] = {};
    u32 ring_page_count = 0;
    u8* sqe_pages[kIoUringMaxSqePages] = {};
    u32 sqe_page_count = 0;
};

struct IoUringPollReq
{
    bool active = false;
    u8 _pad[3] = {};
    i32 fd = -1;
    u32 events = 0;
    u32 _pad2 = 0;
    u64 user_data = 0;
};

struct IoUringTimeoutReq
{
    bool active = false;
    u8 _pad[7] = {};
    u64 deadline_tick = 0;
    u64 target_cqe_total = 0; // 0 = pure timer; >0 = also complete once cqe_posted >= target
    u64 user_data = 0;
};

/// Portable freestanding io_uring ring engine. Operates on a caller-provided
/// `IoUringMemoryView` (page-sized backing slices) and dispatches I/O through
/// `IoUringBackendOps`. Used directly by both the kernel and host unit tests.
class IoUringEngine
{
  public:
    bool Init(u32 sq_entries, u32 cq_entries, const IoUringMemoryView& mem)
    {
        if (sq_entries < kIoUringMinEntries || sq_entries > kIoUringMaxEntries ||
            (sq_entries & (sq_entries - 1u)) != 0 || cq_entries < sq_entries || cq_entries > kIoUringMaxCqEntries ||
            (cq_entries & (cq_entries - 1u)) != 0)
        {
            return false;
        }
        const u32 need_ring = IoUringRingPageCount(cq_entries);
        const u32 need_sqe = IoUringSqePageCount(sq_entries);
        if (mem.ring_page_count < need_ring || mem.sqe_page_count < need_sqe || need_ring > kIoUringMaxRingPages ||
            need_sqe > kIoUringMaxSqePages)
        {
            return false;
        }
        for (u32 i = 0; i < need_ring; ++i)
        {
            if (mem.ring_pages[i] == nullptr)
            {
                return false;
            }
        }
        for (u32 i = 0; i < need_sqe; ++i)
        {
            if (mem.sqe_pages[i] == nullptr)
            {
                return false;
            }
        }

        m_mem = mem;
        m_sq_entries = sq_entries;
        m_cq_entries = cq_entries;
        m_reg_buffer_count = 0;
        m_reg_file_count = 0;
        m_cqe_posted_total = 0;
        for (u32 i = 0; i < kIoUringMaxRegBuffers; ++i)
        {
            m_reg_buffers[i] = IoUringIovec{};
        }
        for (u32 i = 0; i < kIoUringMaxRegFiles; ++i)
        {
            m_reg_files[i] = -1;
        }
        for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
        {
            m_polls[i] = IoUringPollReq{};
        }
        for (u32 i = 0; i < kIoUringMaxPendingTimeouts; ++i)
        {
            m_timeouts[i] = IoUringTimeoutReq{};
        }

        IoUringRingHeader* hdr = Header();
        *hdr = IoUringRingHeader{};
        hdr->sq_ring_mask = sq_entries - 1u;
        hdr->sq_ring_entries = sq_entries;
        hdr->cq_ring_mask = cq_entries - 1u;
        hdr->cq_ring_entries = cq_entries;
        return true;
    }

    void PopulateParams(IoUringParams* p, u32 flags) const
    {
        if (p == nullptr)
        {
            return;
        }
        p->sq_entries = m_sq_entries;
        p->cq_entries = m_cq_entries;
        p->flags = flags;
        p->features = kIoUringFeatures;
        p->sq_off = IoSqringOffsets{};
        p->sq_off.head = 0;
        p->sq_off.tail = 4;
        p->sq_off.ring_mask = 8;
        p->sq_off.ring_entries = 12;
        p->sq_off.flags = 16;
        p->sq_off.dropped = 20;
        p->sq_off.array = kIoUringSqArrayOffset;
        p->cq_off = IoCqringOffsets{};
        p->cq_off.head = 24;
        p->cq_off.tail = 28;
        p->cq_off.ring_mask = 32;
        p->cq_off.ring_entries = 36;
        p->cq_off.overflow = 40;
        p->cq_off.cqes = kIoUringCqesOffset;
        p->cq_off.flags = 44;
    }

    IoUringRingHeader* Header() { return reinterpret_cast<IoUringRingHeader*>(m_mem.ring_pages[0]); }
    const IoUringRingHeader* Header() const { return reinterpret_cast<const IoUringRingHeader*>(m_mem.ring_pages[0]); }

    u32* SqArray() { return reinterpret_cast<u32*>(m_mem.ring_pages[0] + kIoUringSqArrayOffset); }
    const u32* SqArray() const { return reinterpret_cast<const u32*>(m_mem.ring_pages[0] + kIoUringSqArrayOffset); }

    IoUringSqe* SqeAt(u32 idx)
    {
        if (idx >= m_sq_entries)
        {
            return nullptr;
        }
        const u32 pg = idx / kIoUringSqesPerPage;
        const u32 off = (idx % kIoUringSqesPerPage) * static_cast<u32>(sizeof(IoUringSqe));
        return reinterpret_cast<IoUringSqe*>(m_mem.sqe_pages[pg] + off);
    }

    IoUringCqe* CqeAt(u32 idx)
    {
        if (idx >= m_cq_entries)
        {
            return nullptr;
        }
        const u32 pg = 1u + (idx / kIoUringCqesPerPage);
        const u32 off = (idx % kIoUringCqesPerPage) * static_cast<u32>(sizeof(IoUringCqe));
        return reinterpret_cast<IoUringCqe*>(m_mem.ring_pages[pg] + off);
    }

    u32 SqEntries() const { return m_sq_entries; }
    u32 CqEntries() const { return m_cq_entries; }
    u32 CqReadyCount() const
    {
        const IoUringRingHeader* hdr = Header();
        return hdr->cq_tail - hdr->cq_head;
    }
    u32 RegBufferCount() const { return m_reg_buffer_count; }
    u32 RegFileCount() const { return m_reg_file_count; }

    i32 RegisterBuffers(const IoUringIovec* iovs, u32 nr_args)
    {
        if (m_reg_buffer_count != 0)
        {
            return kIoUringErrBusy;
        }
        if (iovs == nullptr || nr_args == 0 || nr_args > kIoUringMaxRegBuffers)
        {
            return kIoUringErrInval;
        }
        for (u32 i = 0; i < nr_args; ++i)
        {
            if (iovs[i].base == 0 || iovs[i].len == 0 || iovs[i].len > kIoUringMaxRegBufBytes ||
                iovs[i].base > (~u64{0} - iovs[i].len))
            {
                return kIoUringErrFault;
            }
        }
        for (u32 i = 0; i < nr_args; ++i)
        {
            m_reg_buffers[i] = iovs[i];
        }
        m_reg_buffer_count = nr_args;
        return 0;
    }

    i32 UnregisterBuffers()
    {
        if (m_reg_buffer_count == 0)
        {
            return kIoUringErrNxio;
        }
        for (u32 i = 0; i < kIoUringMaxRegBuffers; ++i)
        {
            m_reg_buffers[i] = IoUringIovec{};
        }
        m_reg_buffer_count = 0;
        return 0;
    }

    i32 RegisterFiles(const i32* fds, u32 nr_args)
    {
        if (m_reg_file_count != 0)
        {
            return kIoUringErrBusy;
        }
        if (fds == nullptr || nr_args == 0 || nr_args > kIoUringMaxRegFiles)
        {
            return kIoUringErrInval;
        }
        for (u32 i = 0; i < nr_args; ++i)
        {
            m_reg_files[i] = fds[i];
        }
        m_reg_file_count = nr_args;
        return 0;
    }

    i32 UnregisterFiles()
    {
        if (m_reg_file_count == 0)
        {
            return kIoUringErrNxio;
        }
        for (u32 i = 0; i < kIoUringMaxRegFiles; ++i)
        {
            m_reg_files[i] = -1;
        }
        m_reg_file_count = 0;
        return 0;
    }

    bool PushCqe(u64 user_data, i32 res, u32 flags = 0)
    {
        IoUringRingHeader* hdr = Header();
        const u32 used = hdr->cq_tail - hdr->cq_head;
        if (used >= m_cq_entries)
        {
            ++hdr->cq_overflow;
            hdr->sq_flags |= kIoUringSqCqOverflow;
            return false;
        }
        const u32 idx = hdr->cq_tail & (m_cq_entries - 1u);
        IoUringCqe* slot = CqeAt(idx);
        slot->user_data = user_data;
        slot->res = res;
        slot->flags = flags;
        hdr->cq_tail = hdr->cq_tail + 1u;
        ++m_cqe_posted_total;
        return true;
    }

    bool HasPendingAsync() const
    {
        for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
        {
            if (m_polls[i].active)
            {
                return true;
            }
        }
        for (u32 i = 0; i < kIoUringMaxPendingTimeouts; ++i)
        {
            if (m_timeouts[i].active)
            {
                return true;
            }
        }
        return false;
    }

    bool HasPendingPolls() const
    {
        for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
        {
            if (m_polls[i].active)
            {
                return true;
            }
        }
        return false;
    }

    bool EarliestTimeoutDeadline(u64* out_tick) const
    {
        bool found = false;
        u64 best = ~u64{0};
        for (u32 i = 0; i < kIoUringMaxPendingTimeouts; ++i)
        {
            if (m_timeouts[i].active)
            {
                if (!found || m_timeouts[i].deadline_tick < best)
                {
                    best = m_timeouts[i].deadline_tick;
                    found = true;
                }
            }
        }
        if (found && out_tick != nullptr)
        {
            *out_tick = best;
        }
        return found;
    }

    /// Evaluate armed POLL_ADD and TIMEOUT requests, posting CQEs for any
    /// ready or expired entries. Returns count of newly posted CQEs.
    u32 PollPending(const IoUringBackendOps& ops)
    {
        u32 completed = 0;
        for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
        {
            if (!m_polls[i].active)
            {
                continue;
            }
            if (ops.poll_probe == nullptr)
            {
                continue;
            }
            const i64 revents = ops.poll_probe(ops.ctx, m_polls[i].fd, m_polls[i].events);
            if (revents != 0)
            {
                const u64 ud = m_polls[i].user_data;
                m_polls[i] = IoUringPollReq{};
                (void)PushCqe(ud, static_cast<i32>(revents), 0);
                ++completed;
            }
        }
        const u64 now = (ops.now_ticks != nullptr) ? ops.now_ticks(ops.ctx) : 0ULL;
        for (u32 i = 0; i < kIoUringMaxPendingTimeouts; ++i)
        {
            if (!m_timeouts[i].active)
            {
                continue;
            }
            const bool count_met =
                (m_timeouts[i].target_cqe_total != 0 && m_cqe_posted_total >= m_timeouts[i].target_cqe_total);
            const bool expired = (now >= m_timeouts[i].deadline_tick);
            if (count_met || expired)
            {
                const u64 ud = m_timeouts[i].user_data;
                m_timeouts[i] = IoUringTimeoutReq{};
                (void)PushCqe(ud, count_met ? 0 : kIoUringErrTime, 0);
                ++completed;
            }
        }
        return completed;
    }

    /// Drain up to `to_submit` SQEs in ring order and execute each via `ops`.
    /// Honours `IOSQE_IO_LINK` (short-circuiting subsequent linked SQEs with
    /// `-ECANCELED` after an error), `IOSQE_IO_HARDLINK`, `IOSQE_IO_DRAIN`,
    /// and `IOSQE_FIXED_FILE`.
    u32 DrainAndExecute(u32 to_submit, const IoUringBackendOps& ops)
    {
        IoUringRingHeader* hdr = Header();
        const u32 available = hdr->sq_tail - hdr->sq_head;
        u32 limit = (to_submit < available) ? to_submit : available;
        if (limit > m_sq_entries)
        {
            limit = m_sq_entries;
        }

        u32 submitted = 0;
        bool link_failed = false;

        for (u32 step = 0; step < limit; ++step)
        {
            const u32 ring_idx = hdr->sq_head & (m_sq_entries - 1u);
            const u32 sqe_idx = SqArray()[ring_idx];
            hdr->sq_head = hdr->sq_head + 1u;
            if (sqe_idx >= m_sq_entries)
            {
                ++hdr->sq_dropped;
                continue;
            }
            const IoUringSqe sqe = *SqeAt(sqe_idx);
            ++submitted;

            const bool has_link = (sqe.flags & kIoSqeIoLink) != 0;
            const bool has_hardlink = (sqe.flags & kIoSqeIoHardlink) != 0;
            const bool continues_chain = has_link || has_hardlink;

            if (link_failed)
            {
                (void)PushCqe(sqe.user_data, kIoUringErrCanceled, 0);
                if (!continues_chain)
                {
                    link_failed = false;
                }
                continue;
            }

            if ((sqe.flags & kIoSqeIoDrain) != 0)
            {
                // Flush any already-ready poll/timeout completions before
                // executing this drain-ordered SQE.
                (void)PollPending(ops);
            }

            bool deferred = false;
            const i32 res = ExecuteOneSqe(sqe, ops, &deferred);
            if (!deferred)
            {
                (void)PushCqe(sqe.user_data, res, 0);
                if (has_link && res < 0)
                {
                    link_failed = true;
                }
                else if (!continues_chain)
                {
                    link_failed = false;
                }
            }
            else if (!continues_chain)
            {
                link_failed = false;
            }
        }
        return submitted;
    }

  private:
    i32 ResolveFd(const IoUringSqe& sqe, i32* out_fd) const
    {
        if ((sqe.flags & kIoSqeFixedFile) != 0)
        {
            if (sqe.fd < 0 || static_cast<u32>(sqe.fd) >= m_reg_file_count)
            {
                return kIoUringErrBadf;
            }
            const i32 mapped = m_reg_files[static_cast<u32>(sqe.fd)];
            if (mapped < 0)
            {
                return kIoUringErrBadf;
            }
            *out_fd = mapped;
            return 0;
        }
        *out_fd = sqe.fd;
        return 0;
    }

    i32 ExecuteOneSqe(const IoUringSqe& sqe, const IoUringBackendOps& ops, bool* deferred_out)
    {
        *deferred_out = false;
        if ((sqe.flags & ~kIoSqeSupportedMask) != 0)
        {
            return kIoUringErrInval;
        }
        switch (sqe.opcode)
        {
        case kIoUringOpNop:
            return 0;

        case kIoUringOpRead:
        {
            i32 fd = -1;
            const i32 rrc = ResolveFd(sqe, &fd);
            if (rrc < 0)
            {
                return rrc;
            }
            if (ops.read == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.read(ops.ctx, fd, sqe.addr, sqe.len, sqe.off));
        }

        case kIoUringOpWrite:
        {
            i32 fd = -1;
            const i32 rrc = ResolveFd(sqe, &fd);
            if (rrc < 0)
            {
                return rrc;
            }
            if (ops.write == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.write(ops.ctx, fd, sqe.addr, sqe.len, sqe.off));
        }

        case kIoUringOpReadv:
        {
            i32 fd = -1;
            const i32 rrc = ResolveFd(sqe, &fd);
            if (rrc < 0)
            {
                return rrc;
            }
            if (ops.readv == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.readv(ops.ctx, fd, sqe.addr, sqe.len, sqe.off));
        }

        case kIoUringOpWritev:
        {
            i32 fd = -1;
            const i32 rrc = ResolveFd(sqe, &fd);
            if (rrc < 0)
            {
                return rrc;
            }
            if (ops.writev == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.writev(ops.ctx, fd, sqe.addr, sqe.len, sqe.off));
        }

        case kIoUringOpReadFixed:
        {
            i32 fd = -1;
            const i32 rrc = ResolveFd(sqe, &fd);
            if (rrc < 0)
            {
                return rrc;
            }
            if (sqe.buf_index >= m_reg_buffer_count ||
                !IoUringValidateFixedBufferRange(m_reg_buffers[sqe.buf_index], sqe.addr, sqe.len))
            {
                return kIoUringErrFault;
            }
            if (ops.read == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.read(ops.ctx, fd, sqe.addr, sqe.len, sqe.off));
        }

        case kIoUringOpWriteFixed:
        {
            i32 fd = -1;
            const i32 rrc = ResolveFd(sqe, &fd);
            if (rrc < 0)
            {
                return rrc;
            }
            if (sqe.buf_index >= m_reg_buffer_count ||
                !IoUringValidateFixedBufferRange(m_reg_buffers[sqe.buf_index], sqe.addr, sqe.len))
            {
                return kIoUringErrFault;
            }
            if (ops.write == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.write(ops.ctx, fd, sqe.addr, sqe.len, sqe.off));
        }

        case kIoUringOpFsync:
        {
            if ((sqe.op_flags & ~kIoUringFsyncDatasync) != 0)
            {
                return kIoUringErrInval;
            }
            i32 fd = -1;
            const i32 rrc = ResolveFd(sqe, &fd);
            if (rrc < 0)
            {
                return rrc;
            }
            if (ops.fsync == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.fsync(ops.ctx, fd, sqe.op_flags));
        }

        case kIoUringOpPollAdd:
        {
            i32 fd = -1;
            const i32 rrc = ResolveFd(sqe, &fd);
            if (rrc < 0)
            {
                return rrc;
            }
            if (ops.poll_probe == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            const u32 mask = sqe.op_flags;
            const i64 revents = ops.poll_probe(ops.ctx, fd, mask);
            if (revents != 0)
            {
                return static_cast<i32>(revents);
            }
            for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
            {
                if (!m_polls[i].active)
                {
                    m_polls[i].active = true;
                    m_polls[i].fd = fd;
                    m_polls[i].events = mask;
                    m_polls[i].user_data = sqe.user_data;
                    *deferred_out = true;
                    return 0;
                }
            }
            return kIoUringErrNomem;
        }

        case kIoUringOpPollRemove:
        {
            const u64 target = sqe.addr;
            for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
            {
                if (m_polls[i].active && m_polls[i].user_data == target)
                {
                    m_polls[i] = IoUringPollReq{};
                    (void)PushCqe(target, kIoUringErrCanceled, 0);
                    return 0;
                }
            }
            return kIoUringErrNoent;
        }

        case kIoUringOpTimeout:
        {
            if ((sqe.op_flags & ~kIoUringTimeoutAbs) != 0 || sqe.len != 1 || sqe.addr == 0)
            {
                return kIoUringErrInval;
            }
            if (ops.copy_timespec == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            IoUringTimespec ts{};
            if (!ops.copy_timespec(ops.ctx, sqe.addr, &ts))
            {
                return kIoUringErrFault;
            }
            const u64 now = (ops.now_ticks != nullptr) ? ops.now_ticks(ops.ctx) : 0ULL;
            u64 deadline = 0;
            if (!IoUringTimespecToTicks(ts, now, (sqe.op_flags & kIoUringTimeoutAbs) != 0, &deadline))
            {
                return kIoUringErrInval;
            }
            if (deadline <= now && sqe.off == 0)
            {
                return kIoUringErrTime;
            }
            for (u32 i = 0; i < kIoUringMaxPendingTimeouts; ++i)
            {
                if (!m_timeouts[i].active)
                {
                    m_timeouts[i].active = true;
                    m_timeouts[i].deadline_tick = deadline;
                    m_timeouts[i].target_cqe_total = (sqe.off > 0) ? (m_cqe_posted_total + sqe.off) : 0ULL;
                    m_timeouts[i].user_data = sqe.user_data;
                    *deferred_out = true;
                    return 0;
                }
            }
            return kIoUringErrNomem;
        }

        case kIoUringOpOpenat:
        {
            if ((sqe.flags & kIoSqeFixedFile) != 0)
            {
                return kIoUringErrInval;
            }
            if (ops.openat == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.openat(ops.ctx, sqe.fd, sqe.addr, sqe.op_flags, sqe.len));
        }

        case kIoUringOpClose:
        {
            if ((sqe.flags & kIoSqeFixedFile) != 0)
            {
                return kIoUringErrInval;
            }
            if (ops.close_fd == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.close_fd(ops.ctx, sqe.fd));
        }

        case kIoUringOpStatx:
        {
            if ((sqe.flags & kIoSqeFixedFile) != 0)
            {
                return kIoUringErrInval;
            }
            if (ops.statx == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.statx(ops.ctx, sqe.fd, sqe.addr, sqe.op_flags, sqe.len, sqe.off));
        }

        default:
            return kIoUringErrInval;
        }
    }

    IoUringMemoryView m_mem{};
    u32 m_sq_entries = 0;
    u32 m_cq_entries = 0;
    IoUringIovec m_reg_buffers[kIoUringMaxRegBuffers]{};
    u32 m_reg_buffer_count = 0;
    i32 m_reg_files[kIoUringMaxRegFiles]{};
    u32 m_reg_file_count = 0;
    IoUringPollReq m_polls[kIoUringMaxPendingPolls]{};
    IoUringTimeoutReq m_timeouts[kIoUringMaxPendingTimeouts]{};
    u64 m_cqe_posted_total = 0;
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
/// and reclaims drained slots.
void IoUringDetachProcess(u64 pid);

/// Drain up to `to_submit` SQEs and optionally wait boundedly for `min_complete`
/// CQEs when `IORING_ENTER_GETEVENTS` is set.
i64 IoUringEnterRing(core::Process* caller, u32 slot_idx, u32 to_submit, u32 min_complete, u32 flags, u64 user_sig,
                     u64 sigsz, const IoUringBackendOps& ops);

/// Execute `io_uring_register` opcodes (`REGISTER/UNREGISTER_BUFFERS`,
/// `REGISTER/UNREGISTER_FILES`, `REGISTER_PROBE`) with full user-pointer checks.
i64 IoUringRegisterRing(core::Process* caller, u32 slot_idx, u32 opcode, u64 user_arg, u32 nr_args);

/// Handle `mmap(2)` on a Linux io_uring fd (`IORING_OFF_SQ_RING`,
/// `IORING_OFF_CQ_RING`, `IORING_OFF_SQES`). Returns `kIoUringMmapNotMine` if
/// `fd` is not a state-16 io_uring fd so `syscall.cpp` falls through to `DoMmap`.
i64 IoUringTryMmap(core::Process* p, u64 addr, u64 len, u64 prot, u64 flags, u64 fd, u64 off);

/// Unmap any borrowed io_uring ring mappings falling within `[addr, addr + len)`
/// and drop their `map_refs`. Returns number of pages unmapped.
u64 IoUringUnmapRange(core::Process* p, u64 addr, u64 len);

/// Boot-time kernel self-test (`[io-uring-selftest] PASS ...`).
void IoUringSelfTest();

} // namespace duetos::fs
