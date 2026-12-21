#include "subsystems/graphics/d2d_syscall.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "mm/paging.h"
#include "proc/process.h"
#include "sync/adaptive_mutex.h"
#endif

namespace duetos::subsystems::graphics::d2d
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define D2D_SYSCALL_NOINLINE __declspec(noinline)
#else
#define D2D_SYSCALL_NOINLINE __attribute__((noinline))
#endif

inline constexpr u64 kD2dHandleMagicShift = 32u;
inline constexpr u64 kD2dHandleMagic = 0x44324454ULL; // 'D2DT'
inline constexpr u32 kD2dHandleGenShift = 8u;
inline constexpr u32 kD2dHandleGenMask = 0x00FFFFFFu;
inline constexpr u32 kD2dHandleSlotMask = 0x000000FFu;

inline constexpr u32 kD2dWireValidFlags = kD2dWireFlagMonospace | kD2dWireFlagAlignMask | kD2dWireFlagLinearGradient;

struct D2dTargetSlot
{
    bool active;
    u32 generation;
    u64 owner_pid;
    u32 width;
    u32 height;
    u32 slab_offset;
    u32 slab_count;
    bool kernel_owned; // created by a kernel-mode caller; not charged against the user cap
    u64 total_pixels_blended;
};

struct SlabRange
{
    u32 offset;
    u32 count;
};

// Static BSS state — zero heap allocation, < 2 KiB stack frames.
constinit D2dTargetSlot g_target_slots[kMaxD2dSyscallTargets] = {};
u32 g_pixel_slab[kD2dSyscallPixelSlabPixels];
u8 g_readback_staging[kMaxD2dSyscallPixels * 4u];
D2dCommandList g_cmd_list;
D2dBridgeScratch g_bridge_scratch;
char g_wire_text_buf[kD2dMaxTextPool];
DWriteFontMetrics g_measure_metrics;
DWriteTextLayout g_measure_layout;
D2dSyscallLineMetrics g_measure_lines[kMaxLines];

// Static BSS self-test buffers so D2dSyscallSelfTest keeps stack frames tiny.
constexpr u32 kStW = 32u;
constexpr u32 kStH = 24u;
D2dWireCmd g_st_cmds[16];
u8 g_st_bgra_out[kStW * kStH * 4u];
u8 g_st_rgba_out[kStW * kStH * 4u];
D2dSyscallLineMetrics g_st_line_out[kMaxLines];

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)

struct D2dMutex
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

// Strict 2-level acyclic lock hierarchy:
//   Level 1 (staging, never nested with each other):
//     g_d2d_batch_mutex    -> g_wire_text_buf, g_cmd_list, g_bridge_scratch
//     g_d2d_readback_mutex -> g_readback_staging
//     g_d2d_text_mutex     -> g_measure_metrics, g_measure_layout, g_measure_lines
//   Level 2 (leaf target-table lock, NEVER held across CopyIn/CopyOut uaccess):
//     g_d2d_target_mutex   -> g_target_slots, g_pixel_slab
constinit D2dMutex g_d2d_target_mutex = {};
constinit D2dMutex g_d2d_batch_mutex = {};
constinit D2dMutex g_d2d_readback_mutex = {};
constinit D2dMutex g_d2d_text_mutex = {};
constinit u64 g_host_current_pid = 1ULL;
constinit bool g_host_fail_copy_from_user = false;
constinit bool g_host_fail_copy_to_user = false;

class D2dLockGuard
{
  public:
    explicit D2dLockGuard(D2dMutex& mutex) noexcept : m_mutex(mutex)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_mutex.state, 1L) != 0L)
        {
        }
#else
        while (__atomic_exchange_n(&m_mutex.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
        }
#endif
    }

    ~D2dLockGuard() noexcept
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_mutex.state, 0L);
#else
        __atomic_store_n(&m_mutex.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    D2dLockGuard(const D2dLockGuard&) = delete;
    D2dLockGuard& operator=(const D2dLockGuard&) = delete;

  private:
    D2dMutex& m_mutex;
};

#else

// Strict 2-level acyclic lock hierarchy (all sleeping AdaptiveMutexes, IF=1):
//   Level 1 (staging, never nested with each other):
//     g_d2d_batch_mutex    -> g_wire_text_buf, g_cmd_list, g_bridge_scratch
//     g_d2d_readback_mutex -> g_readback_staging
//     g_d2d_text_mutex     -> g_measure_metrics, g_measure_layout, g_measure_lines
//   Level 2 (leaf target-table lock, NEVER held across CopyIn/CopyOut uaccess):
//     g_d2d_target_mutex   -> g_target_slots, g_pixel_slab
// Request header CopyIn/CopyOut always runs completely unlocked on small
// (< 512 B) stack frames; D2dReapByOwner/CreateTarget/DestroyTarget acquire
// only Level 2 and never wait on unrelated ReadPixels/MeasureText uaccess.
constinit sync::AdaptiveMutex g_d2d_target_mutex{};
constinit sync::AdaptiveMutex g_d2d_batch_mutex{};
constinit sync::AdaptiveMutex g_d2d_readback_mutex{};
constinit sync::AdaptiveMutex g_d2d_text_mutex{};

class D2dLockGuard
{
  public:
    explicit D2dLockGuard(sync::AdaptiveMutex& mutex) noexcept : m_mutex(mutex) { sync::AdaptiveMutexLock(m_mutex); }
    ~D2dLockGuard() noexcept { sync::AdaptiveMutexUnlock(m_mutex); }

    D2dLockGuard(const D2dLockGuard&) = delete;
    D2dLockGuard& operator=(const D2dLockGuard&) = delete;

  private:
    sync::AdaptiveMutex& m_mutex;
};

#endif

constexpr u64 EncodeStatus(i64 status) noexcept
{
    return static_cast<u64>(status);
}

void ByteCopy(void* dst, const void* src, usize len) noexcept
{
    u8* d = static_cast<u8*>(dst);
    const u8* s = static_cast<const u8*>(src);
    for (usize i = 0u; i < len; ++i)
    {
        d[i] = s[i];
    }
}

void ByteZero(void* dst, usize len) noexcept
{
    u8* d = static_cast<u8*>(dst);
    for (usize i = 0u; i < len; ++i)
    {
        d[i] = 0u;
    }
}

bool CopyIn(void* kernel_dst, u64 src_addr, usize len, bool user_mode) noexcept
{
    if (len == 0u)
    {
        return true;
    }
    if (kernel_dst == nullptr || src_addr == 0ULL)
    {
        return false;
    }
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    if (user_mode && g_host_fail_copy_from_user)
    {
        return false;
    }
    ByteCopy(kernel_dst, reinterpret_cast<const void*>(static_cast<usize>(src_addr)), len);
    return true;
#else
    if (!user_mode)
    {
        ByteCopy(kernel_dst, reinterpret_cast<const void*>(static_cast<usize>(src_addr)), len);
        return true;
    }
    return mm::CopyFromUser(kernel_dst, reinterpret_cast<const void*>(static_cast<usize>(src_addr)),
                            static_cast<u64>(len));
#endif
}

bool CopyOut(u64 dst_addr, const void* kernel_src, usize len, bool user_mode) noexcept
{
    if (len == 0u)
    {
        return true;
    }
    if (kernel_src == nullptr || dst_addr == 0ULL)
    {
        return false;
    }
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    if (user_mode && g_host_fail_copy_to_user)
    {
        return false;
    }
    ByteCopy(reinterpret_cast<void*>(static_cast<usize>(dst_addr)), kernel_src, len);
    return true;
#else
    if (!user_mode)
    {
        ByteCopy(reinterpret_cast<void*>(static_cast<usize>(dst_addr)), kernel_src, len);
        return true;
    }
    return mm::CopyToUser(reinterpret_cast<void*>(static_cast<usize>(dst_addr)), kernel_src, static_cast<u64>(len));
#endif
}

u64 CurrentOwnerPid() noexcept
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    return g_host_current_pid;
#else
    core::Process* proc = core::CurrentProcess();
    return (proc != nullptr) ? proc->pid : 0ULL;
#endif
}

u32 NextGeneration(u32 current) noexcept
{
    const u32 next = (current + 1u) & kD2dHandleGenMask;
    return (next == 0u) ? 1u : next;
}

u64 EncodeHandle(u32 slot_idx, u32 generation) noexcept
{
    return (kD2dHandleMagic << kD2dHandleMagicShift) |
           (static_cast<u64>(generation & kD2dHandleGenMask) << kD2dHandleGenShift) |
           static_cast<u64>(slot_idx & kD2dHandleSlotMask);
}

bool DecodeHandle(u64 handle, u32* out_slot_idx, u32* out_generation) noexcept
{
    if (handle == 0ULL || (handle >> kD2dHandleMagicShift) != kD2dHandleMagic)
    {
        return false;
    }
    const u32 slot_idx = static_cast<u32>(handle & kD2dHandleSlotMask);
    const u32 gen = static_cast<u32>((handle >> kD2dHandleGenShift) & kD2dHandleGenMask);
    if (slot_idx >= kMaxD2dSyscallTargets || gen == 0u)
    {
        return false;
    }
    *out_slot_idx = slot_idx;
    *out_generation = gen;
    return true;
}

D2dTargetSlot* LookupOwnedSlotLocked(u64 handle, u64 owner_pid) noexcept
{
    u32 slot_idx = 0u;
    u32 gen = 0u;
    if (!DecodeHandle(handle, &slot_idx, &gen))
    {
        return nullptr;
    }
    D2dTargetSlot& slot = g_target_slots[slot_idx];
    if (!slot.active || slot.generation != gen || slot.owner_pid != owner_pid)
    {
        return nullptr;
    }
    return &slot;
}

// User-mode targets live strictly inside [0, kD2dUserSlabLimitPixels) so the
// tail [kD2dUserSlabLimitPixels, kD2dSyscallPixelSlabPixels) — one full
// 256x256 contiguous reserve — can never be fragmented by user allocations,
// even while another kernel target is live.
constexpr u32 kD2dUserSlabLimitPixels = kD2dSyscallPixelSlabPixels - kD2dSystemReservePixels;

// Would one more target of `pixel_count` pixels keep `owner_pid` within its
// share of the pool (kMaxD2dTargetsPerOwner slots, kMaxD2dPixelsPerOwner
// pixels)? Caller holds g_d2d_target_mutex; O(kMaxD2dSyscallTargets) scan.
// User-mode callers are also held to the pool minus the system reserve
// (kD2dSystemReserveTargets / kD2dSystemReservePixels), counted over every
// user-mode owner, so cooperating PIDs cannot fill the whole pool, and user
// placement is bounded to [0, kD2dUserSlabLimitPixels) in FindSlabOffsetLocked
// so slab fragmentation never touches the reserve tail. Kernel-mode callers
// (`user_mode == false`) may use the full slab (preferring the reserve tail).
// GAP: the 14-slot user share is still global: cooperating PIDs can fill all
// of it.
bool OwnerQuotaFitsLocked(u64 owner_pid, u32 pixel_count, bool user_mode) noexcept
{
    u32 owner_targets = 0u;
    u32 owner_pixels = 0u;
    u32 all_targets = 0u;
    u32 all_pixels = 0u;
    for (u32 i = 0u; i < kMaxD2dSyscallTargets; ++i)
    {
        if (g_target_slots[i].active && !g_target_slots[i].kernel_owned)
        {
            ++all_targets;
            all_pixels += g_target_slots[i].slab_count;
        }
        if (g_target_slots[i].active && g_target_slots[i].owner_pid == owner_pid)
        {
            ++owner_targets;
            owner_pixels += g_target_slots[i].slab_count;
        }
    }
    if (user_mode)
    {
        // Pool totals never exceed their constants, so these cannot wrap.
        if (all_targets + kD2dSystemReserveTargets >= kMaxD2dSyscallTargets)
        {
            return false;
        }
        if (pixel_count > kD2dUserSlabLimitPixels || all_pixels > kD2dUserSlabLimitPixels - pixel_count)
        {
            return false;
        }
    }
    // The `pixel_count <= kMaxD2dPixelsPerOwner` term short-circuits first,
    // so the subtraction cannot wrap.
    return owner_targets < kMaxD2dTargetsPerOwner && pixel_count <= kMaxD2dPixelsPerOwner &&
           owner_pixels <= kMaxD2dPixelsPerOwner - pixel_count;
}

// Insertion-sort slab ranges by offset (at most kMaxD2dSyscallTargets + 1).
void SortRanges(SlabRange* ranges, u32 count) noexcept
{
    for (u32 i = 1u; i < count; ++i)
    {
        const SlabRange key = ranges[i];
        u32 j = i;
        while (j > 0u && ranges[j - 1u].offset > key.offset)
        {
            ranges[j] = ranges[j - 1u];
            --j;
        }
        ranges[j] = key;
    }
}

// Collect the active slab ranges (all of them, or only user-owned ones).
u32 CollectRangesLocked(SlabRange* out, bool user_only) noexcept
{
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxD2dSyscallTargets; ++i)
    {
        const D2dTargetSlot& s = g_target_slots[i];
        if (s.active && s.slab_count > 0u && !(user_only && s.kernel_owned))
        {
            out[count++] = SlabRange{s.slab_offset, s.slab_count};
        }
    }
    SortRanges(out, count);
    return count;
}

// First-fit within [range_begin, range_end) over offset-sorted active ranges.
bool FirstFitInRange(const SlabRange* used, u32 used_count, u32 pixel_count, u32 range_begin, u32 range_end,
                     u32* out_offset) noexcept
{
    if (range_begin > range_end || pixel_count > (range_end - range_begin))
    {
        return false;
    }
    u32 cursor = range_begin;
    for (u32 i = 0u; i < used_count; ++i)
    {
        const u32 seg_start = used[i].offset;
        const u32 seg_end = used[i].offset + used[i].count;
        if (seg_end <= range_begin)
        {
            continue;
        }
        if (seg_start >= range_end)
        {
            break;
        }
        if (seg_start > cursor && (seg_start - cursor) >= pixel_count)
        {
            *out_offset = cursor;
            return true;
        }
        if (seg_end > cursor)
        {
            cursor = seg_end;
            if (cursor >= range_end)
            {
                return false;
            }
        }
    }

    if (cursor <= range_end && (range_end - cursor) >= pixel_count)
    {
        *out_offset = cursor;
        return true;
    }
    return false;
}

bool FindSlabOffsetLocked(u32 pixel_count, bool user_mode, u32* out_offset) noexcept
{
    if (pixel_count == 0u || pixel_count > kD2dSyscallPixelSlabPixels || out_offset == nullptr)
    {
        return false;
    }
    SlabRange used[kMaxD2dSyscallTargets];
    const u32 used_count = CollectRangesLocked(used, false);
    if (user_mode)
    {
        // User targets stay strictly inside [0, kD2dUserSlabLimitPixels) so the
        // contiguous system-reserve tail can never be touched or fragmented.
        return FirstFitInRange(used, used_count, pixel_count, 0u, kD2dUserSlabLimitPixels, out_offset);
    }
    // Kernel targets prefer the dedicated reserve tail first so they avoid
    // eating user-region space unnecessarily, then fall back to the full slab.
    if (FirstFitInRange(used, used_count, pixel_count, kD2dUserSlabLimitPixels, kD2dSyscallPixelSlabPixels, out_offset))
    {
        return true;
    }
    return FirstFitInRange(used, used_count, pixel_count, 0u, kD2dSyscallPixelSlabPixels, out_offset);
}

void ReleaseSlotLocked(D2dTargetSlot& slot) noexcept
{
    if (slot.active && slot.slab_count > 0u && slot.slab_offset <= kD2dSyscallPixelSlabPixels &&
        slot.slab_count <= (kD2dSyscallPixelSlabPixels - slot.slab_offset))
    {
        u32* base = g_pixel_slab + slot.slab_offset;
        for (u32 i = 0u; i < slot.slab_count; ++i)
        {
            base[i] = 0u;
        }
    }
    slot.active = false;
    slot.generation = NextGeneration(slot.generation);
    slot.owner_pid = 0ULL;
    slot.width = 0u;
    slot.height = 0u;
    slot.slab_offset = 0u;
    slot.slab_count = 0u;
    slot.kernel_owned = false;
    slot.total_pixels_blended = 0ULL;
}

bool DecodeAlignment(u32 raw, DWriteTextAlignment* out_align) noexcept
{
    if (out_align == nullptr)
    {
        return false;
    }
    switch (raw)
    {
    case 0u:
        *out_align = DWriteTextAlignment::Leading;
        return true;
    case 1u:
        *out_align = DWriteTextAlignment::Center;
        return true;
    case 2u:
        *out_align = DWriteTextAlignment::Trailing;
        return true;
    default:
        return false;
    }
}

D2dBrush DecodeWireBrush(const D2dWireCmd& wire) noexcept
{
    if ((wire.flags & kD2dWireFlagLinearGradient) != 0u)
    {
        return D2dBrush::MakeLinearGradient(D2dPoint{wire.grad_x0, wire.grad_y0}, D2dPoint{wire.grad_x1, wire.grad_y1},
                                            wire.color0, wire.color1);
    }
    return D2dBrush::MakeSolid(wire.color0);
}

Fx16_16 ComputeMinWordWidth(const char* text, u32 text_len, const DWriteFontMetrics& fm) noexcept
{
    Fx16_16 max_word = kFxZero;
    Fx16_16 cur_word = kFxZero;
    bool in_word = false;
    u8 prev_ch = 0u;

    for (u32 i = 0u; i < text_len; ++i)
    {
        const u8 ch = static_cast<u8>(text[i]);
        if (ch == static_cast<u8>(' ') || ch == static_cast<u8>('\t') || ch == static_cast<u8>('\n') ||
            ch == static_cast<u8>('\r'))
        {
            if (cur_word > max_word)
            {
                max_word = cur_word;
            }
            cur_word = kFxZero;
            in_word = false;
            continue;
        }

        Fx16_16 step = fm.GlyphAdvance(ch);
        if (in_word)
        {
            const Fx16_16 kern = fm.KerningAdjust(prev_ch, ch);
            step = FxAdd(step, kern);
            if (step < kFxZero)
            {
                step = kFxZero;
            }
        }
        cur_word = FxAdd(cur_word, step);
        prev_ch = ch;
        in_word = true;
    }
    if (cur_word > max_word)
    {
        max_word = cur_word;
    }
    return max_word;
}

// ---------------------------------------------------------------------------
// Per-Opcode Handlers (unlocked request CopyIn/CopyOut; fine-grained locking)
// ---------------------------------------------------------------------------

D2D_SYSCALL_NOINLINE i64 HandleCreateTarget(u64 owner_pid, u64 req_ptr, u64 req_bytes, bool user_mode) noexcept
{
    if (req_bytes != sizeof(D2dCreateTargetReq))
    {
        return kD2dSyscallErrInvalidArg;
    }

    D2dCreateTargetReq req{};
    if (!CopyIn(&req, req_ptr, sizeof(req), user_mode))
    {
        return kD2dSyscallErrFault;
    }

    if (req.flags != 0u || req.width == 0u || req.height == 0u || req.width > kMaxD2dSyscallWidth ||
        req.height > kMaxD2dSyscallHeight)
    {
        return kD2dSyscallErrInvalidArg;
    }

    u64 allocated_handle = 0ULL;
    {
        D2dLockGuard target_guard(g_d2d_target_mutex);

        const u32 pixel_count = req.width * req.height;
        if (!OwnerQuotaFitsLocked(owner_pid, pixel_count, user_mode))
        {
            return kD2dSyscallErrNoSpace;
        }

        u32 free_idx = kMaxD2dSyscallTargets;
        for (u32 i = 0u; i < kMaxD2dSyscallTargets; ++i)
        {
            if (!g_target_slots[i].active)
            {
                free_idx = i;
                break;
            }
        }
        if (free_idx >= kMaxD2dSyscallTargets)
        {
            return kD2dSyscallErrNoSpace;
        }

        u32 slab_offset = 0u;
        if (!FindSlabOffsetLocked(pixel_count, user_mode, &slab_offset))
        {
            return kD2dSyscallErrNoSpace;
        }

        D2dTargetSlot& slot = g_target_slots[free_idx];
        const u32 gen = NextGeneration(slot.generation);
        allocated_handle = EncodeHandle(free_idx, gen);

        u32* pixels = g_pixel_slab + slab_offset;
        for (u32 i = 0u; i < pixel_count; ++i)
        {
            pixels[i] = req.clear_argb;
        }

        slot.active = true;
        slot.generation = gen;
        slot.owner_pid = owner_pid;
        slot.width = req.width;
        slot.height = req.height;
        slot.slab_offset = slab_offset;
        slot.slab_count = pixel_count;
        slot.kernel_owned = !user_mode;
        slot.total_pixels_blended = 0ULL;
    }

    req.out_handle = allocated_handle;
    req.out_stride = req.width;
    req.reserved = 0u;

    if (!CopyOut(req_ptr, &req, sizeof(req), user_mode))
    {
        // Roll back the exact generation-tagged slot on user-copy fault.
        D2dLockGuard target_guard(g_d2d_target_mutex);
        D2dTargetSlot* slot = LookupOwnedSlotLocked(allocated_handle, owner_pid);
        if (slot != nullptr)
        {
            ReleaseSlotLocked(*slot);
        }
        return kD2dSyscallErrFault;
    }
    return kD2dSyscallOk;
}

D2D_SYSCALL_NOINLINE i64 HandleDestroyTarget(u64 owner_pid, u64 req_ptr, u64 req_bytes, bool user_mode) noexcept
{
    if (req_bytes != sizeof(D2dDestroyTargetReq))
    {
        return kD2dSyscallErrInvalidArg;
    }

    D2dDestroyTargetReq req{};
    if (!CopyIn(&req, req_ptr, sizeof(req), user_mode))
    {
        return kD2dSyscallErrFault;
    }
    if (req.reserved != 0ULL)
    {
        return kD2dSyscallErrInvalidArg;
    }

    D2dLockGuard target_guard(g_d2d_target_mutex);
    D2dTargetSlot* slot = LookupOwnedSlotLocked(req.handle, owner_pid);
    if (slot == nullptr)
    {
        return kD2dSyscallErrNotFound;
    }

    ReleaseSlotLocked(*slot);
    return kD2dSyscallOk;
}

D2D_SYSCALL_NOINLINE i64 HandleExecuteBatch(u64 owner_pid, u64 req_ptr, u64 req_bytes, bool user_mode) noexcept
{
    if (req_bytes != sizeof(D2dExecuteBatchReq))
    {
        return kD2dSyscallErrInvalidArg;
    }

    D2dExecuteBatchReq req{};
    if (!CopyIn(&req, req_ptr, sizeof(req), user_mode))
    {
        return kD2dSyscallErrFault;
    }

    req.out_commands_executed = 0u;
    req.out_glyphs_rendered = 0u;
    req.out_validation_error = static_cast<u32>(D2dValidationError::Ok);
    req.out_pixels_blended = 0ULL;
    req.reserved = 0ULL;

    if (req.flags != 0u || req.cmd_count > kD2dMaxBatchCmds || req.text_bytes > kD2dMaxTextPool)
    {
        return kD2dSyscallErrInvalidArg;
    }
    if (req.cmd_count > 0u && req.cmds_user_ptr == 0ULL)
    {
        return kD2dSyscallErrInvalidArg;
    }
    if (req.text_bytes > 0u && req.text_user_ptr == 0ULL)
    {
        return kD2dSyscallErrInvalidArg;
    }

    // Fail-fast ownership probe before staging user commands (target lock released immediately).
    {
        D2dLockGuard target_guard(g_d2d_target_mutex);
        if (LookupOwnedSlotLocked(req.target_handle, owner_pid) == nullptr)
        {
            return kD2dSyscallErrNotFound;
        }
    }

    i64 status = kD2dSyscallOk;
    bool write_back_req = false;

    {
        // Level 1 staging mutex guards static BSS command-list & text buffers.
        // Level 2 g_d2d_target_mutex is NOT held during user CopyIn or validation.
        D2dLockGuard batch_guard(g_d2d_batch_mutex);

        if (req.text_bytes > 0u)
        {
            if (!CopyIn(g_wire_text_buf, req.text_user_ptr, static_cast<usize>(req.text_bytes), user_mode))
            {
                return kD2dSyscallErrFault;
            }
        }

        g_cmd_list.Reset();
        if (!g_cmd_list.BeginDraw())
        {
            req.out_validation_error = static_cast<u32>(g_cmd_list.last_error);
            status = kD2dSyscallErrValidation;
            write_back_req = true;
        }

        bool record_ok = (status == kD2dSyscallOk);
        D2dValidationError record_err = D2dValidationError::Ok;

        for (u32 i = 0u; record_ok && i < req.cmd_count; ++i)
        {
            u64 cmd_off = 0ULL;
            u64 cmd_addr = 0ULL;
            if (!vk_depth::CheckedMulU64(static_cast<u64>(i), static_cast<u64>(sizeof(D2dWireCmd)), &cmd_off) ||
                !vk_depth::CheckedAddU64(req.cmds_user_ptr, cmd_off, &cmd_addr))
            {
                return kD2dSyscallErrInvalidArg;
            }

            D2dWireCmd wire{};
            if (!CopyIn(&wire, cmd_addr, sizeof(wire), user_mode))
            {
                return kD2dSyscallErrFault;
            }

            if ((wire.flags & ~kD2dWireValidFlags) != 0u)
            {
                record_ok = false;
                record_err = D2dValidationError::CorruptCommandStream;
                break;
            }

            const D2dBrush brush = DecodeWireBrush(wire);
            switch (static_cast<D2dWireCmdKind>(wire.kind))
            {
            case D2dWireCmdKind::Clear:
                record_ok = g_cmd_list.Clear(wire.color0);
                break;
            case D2dWireCmdKind::PushClip:
                record_ok = g_cmd_list.PushClip(D2dRect{wire.p0, wire.p1, wire.p2, wire.p3});
                break;
            case D2dWireCmdKind::PopClip:
                record_ok = g_cmd_list.PopClip();
                break;
            case D2dWireCmdKind::FillRect:
                record_ok = g_cmd_list.FillRect(wire.p0, wire.p1, wire.p2, wire.p3, brush);
                break;
            case D2dWireCmdKind::FillRoundedRect:
                record_ok = g_cmd_list.FillRoundedRect(wire.p0, wire.p1, wire.p2, wire.p3, wire.p4, wire.p5, brush);
                break;
            case D2dWireCmdKind::DrawLine:
                record_ok = g_cmd_list.DrawLine(wire.p0, wire.p1, wire.p2, wire.p3, brush, wire.p4);
                break;
            case D2dWireCmdKind::DrawText:
            {
                DWriteTextAlignment align = DWriteTextAlignment::Leading;
                const u32 raw_align = (wire.flags & kD2dWireFlagAlignMask) >> kD2dWireFlagAlignShift;
                if (!DecodeAlignment(raw_align, &align))
                {
                    record_ok = false;
                    record_err = D2dValidationError::InvalidText;
                    break;
                }
                if (wire.text_length == 0u || wire.text_length > kMaxTextChars || wire.text_offset > req.text_bytes ||
                    wire.text_length > (req.text_bytes - wire.text_offset))
                {
                    record_ok = false;
                    record_err = D2dValidationError::InvalidText;
                    break;
                }
                const bool use_mono = (wire.flags & kD2dWireFlagMonospace) != 0u;
                record_ok = g_cmd_list.DrawText(g_wire_text_buf + wire.text_offset, wire.text_length, wire.p0, wire.p1,
                                                wire.p2, wire.p3, brush, wire.p4, use_mono, align);
                break;
            }
            default:
                record_ok = false;
                record_err = D2dValidationError::CorruptCommandStream;
                break;
            }

            if (!record_ok)
            {
                if (record_err == D2dValidationError::Ok)
                {
                    record_err = g_cmd_list.last_error;
                }
                break;
            }
        }

        if (status == kD2dSyscallOk && record_ok && !g_cmd_list.EndDraw())
        {
            record_ok = false;
            record_err = g_cmd_list.last_error;
        }

        if (status == kD2dSyscallOk && !record_ok)
        {
            req.out_validation_error = static_cast<u32>(record_err);
            status = kD2dSyscallErrValidation;
            write_back_req = true;
        }

        if (status == kD2dSyscallOk)
        {
            const D2dValidationError val_err = D2dValidateCommandList(g_cmd_list);
            if (val_err != D2dValidationError::Ok)
            {
                req.out_validation_error = static_cast<u32>(val_err);
                status = kD2dSyscallErrValidation;
                write_back_req = true;
            }
        }

        if (status == kD2dSyscallOk)
        {
            // Level 1 -> Level 2: re-validate generation + PID atomically and execute against target slab.
            D2dLockGuard target_guard(g_d2d_target_mutex);
            D2dTargetSlot* slot = LookupOwnedSlotLocked(req.target_handle, owner_pid);
            if (slot == nullptr)
            {
                return kD2dSyscallErrNotFound;
            }

            D2dSurfaceView view{g_pixel_slab + slot->slab_offset, slot->width, slot->height, slot->width};
            D2dRenderTarget rt{};
            if (!rt.Init(view))
            {
                req.out_validation_error = static_cast<u32>(D2dValidationError::InvalidRenderTarget);
                status = kD2dSyscallErrExecFailed;
                write_back_req = true;
            }
            else
            {
                g_bridge_scratch.Reset();
                if (!D2dExecuteCommandList(g_cmd_list, rt, g_bridge_scratch))
                {
                    req.out_validation_error = static_cast<u32>(g_bridge_scratch.last_error);
                    status = kD2dSyscallErrExecFailed;
                    write_back_req = true;
                }
                else
                {
                    slot->total_pixels_blended += rt.pixels_blended;
                    req.out_commands_executed = g_bridge_scratch.commands_executed;
                    req.out_glyphs_rendered = g_bridge_scratch.glyphs_rendered;
                    req.out_validation_error = static_cast<u32>(D2dValidationError::Ok);
                    req.out_pixels_blended = rt.pixels_blended;
                    write_back_req = true;
                }
            }
        }
    }

    if (write_back_req)
    {
        if (!CopyOut(req_ptr, &req, sizeof(req), user_mode) && status == kD2dSyscallOk)
        {
            return kD2dSyscallErrFault;
        }
    }
    return status;
}

D2D_SYSCALL_NOINLINE i64 HandleReadPixels(u64 owner_pid, u64 req_ptr, u64 req_bytes, bool user_mode) noexcept
{
    if (req_bytes != sizeof(D2dReadPixelsReq))
    {
        return kD2dSyscallErrInvalidArg;
    }

    D2dReadPixelsReq req{};
    if (!CopyIn(&req, req_ptr, sizeof(req), user_mode))
    {
        return kD2dSyscallErrFault;
    }

    if (req.flags != 0u || req.dst_user_ptr == 0ULL || req.dst_format > 7u)
    {
        return kD2dSyscallErrInvalidArg;
    }

    const vk_depth::PixelFormat dst_fmt = static_cast<vk_depth::PixelFormat>(req.dst_format);
    if (!vk_depth::IsValidPixelFormat(dst_fmt))
    {
        return kD2dSyscallErrInvalidArg;
    }

    const u32 bpp = vk_depth::BytesPerPixel(dst_fmt);

    {
        // Level 1 readback staging mutex protects g_readback_staging;
        // Level 2 target mutex is released immediately after blitting into BSS staging,
        // before any CopyOut pixel transfer to user memory.
        D2dLockGuard readback_guard(g_d2d_readback_mutex);

        u32 width = 0u;
        u32 height = 0u;
        u32 tight_stride = 0u;
        u32 eff_stride = 0u;
        u64 required_bytes = 0ULL;

        {
            D2dLockGuard target_guard(g_d2d_target_mutex);
            D2dTargetSlot* slot = LookupOwnedSlotLocked(req.target_handle, owner_pid);
            if (slot == nullptr)
            {
                return kD2dSyscallErrNotFound;
            }

            width = slot->width;
            height = slot->height;
            tight_stride = width * bpp;
            eff_stride = (req.dst_stride_bytes == 0u) ? tight_stride : req.dst_stride_bytes;
            if (eff_stride < tight_stride)
            {
                return kD2dSyscallErrInvalidArg;
            }

            u64 prior_rows_bytes = 0ULL;
            if (!vk_depth::CheckedMulU64(static_cast<u64>(height - 1u), static_cast<u64>(eff_stride),
                                         &prior_rows_bytes) ||
                !vk_depth::CheckedAddU64(prior_rows_bytes, static_cast<u64>(tight_stride), &required_bytes))
            {
                return kD2dSyscallErrInvalidArg;
            }
            if (required_bytes > static_cast<u64>(req.dst_size_bytes))
            {
                return kD2dSyscallErrInvalidArg;
            }

            u64 dst_end = 0ULL;
            if (!vk_depth::CheckedAddU64(req.dst_user_ptr, required_bytes, &dst_end))
            {
                return kD2dSyscallErrInvalidArg;
            }

            D2dSurfaceView view{g_pixel_slab + slot->slab_offset, width, height, width};
            D2dRenderTarget rt{};
            if (!rt.Init(view))
            {
                return kD2dSyscallErrExecFailed;
            }

            if (!D2dBlitRenderTargetToFormatChecked(rt, dst_fmt, g_readback_staging, static_cast<usize>(tight_stride),
                                                    sizeof(g_readback_staging)))
            {
                return kD2dSyscallErrExecFailed;
            }
        }

        // Target lock is released; copy staged pixels out under readback staging mutex only.
        if (eff_stride == tight_stride)
        {
            const usize total_tight = static_cast<usize>(height) * static_cast<usize>(tight_stride);
            if (!CopyOut(req.dst_user_ptr, g_readback_staging, total_tight, user_mode))
            {
                return kD2dSyscallErrFault;
            }
        }
        else
        {
            for (u32 y = 0u; y < height; ++y)
            {
                const u64 dst_row = req.dst_user_ptr + static_cast<u64>(y) * static_cast<u64>(eff_stride);
                const u8* src_row = g_readback_staging + static_cast<usize>(y) * static_cast<usize>(tight_stride);
                if (!CopyOut(dst_row, src_row, static_cast<usize>(tight_stride), user_mode))
                {
                    return kD2dSyscallErrFault;
                }
            }
        }

        req.out_width = width;
        req.out_height = height;
        req.out_bytes_written = static_cast<u32>(required_bytes);
        req.reserved = 0u;
    }

    if (!CopyOut(req_ptr, &req, sizeof(req), user_mode))
    {
        return kD2dSyscallErrFault;
    }
    return kD2dSyscallOk;
}

D2D_SYSCALL_NOINLINE i64 HandleMeasureText(u64 req_ptr, u64 req_bytes, bool user_mode) noexcept
{
    if (req_bytes != sizeof(D2dMeasureTextReq))
    {
        return kD2dSyscallErrInvalidArg;
    }

    D2dMeasureTextReq req{};
    if (!CopyIn(&req, req_ptr, sizeof(req), user_mode))
    {
        return kD2dSyscallErrFault;
    }

    if (req.reserved_in != 0u || (req.flags & ~kD2dTextFlagMonospace) != 0u || req.text_length > kMaxTextChars ||
        req.em_size <= kFxZero)
    {
        return kD2dSyscallErrInvalidArg;
    }

    DWriteTextAlignment align = DWriteTextAlignment::Leading;
    if (!DecodeAlignment(req.alignment, &align))
    {
        return kD2dSyscallErrInvalidArg;
    }

    // Small local snapshot buffer (16 * 32 B = 512 B) lets <= 16-line layouts
    // copy out completely unlocked while keeping total stack frame < 1 KiB.
    constexpr u32 kLocalLineSnapCap = 16u;
    D2dSyscallLineMetrics local_lines[kLocalLineSnapCap];
    u32 unlocked_lines_to_copy = 0u;
    u64 unlocked_lines_bytes = 0ULL;

    {
        D2dLockGuard text_guard(g_d2d_text_mutex);

        const bool monospace = (req.flags & kD2dTextFlagMonospace) != 0u;
        if (monospace)
        {
            DWriteInitMonospaceMetrics(g_measure_metrics, req.em_size);
        }
        else
        {
            DWriteInitProportionalMetrics(g_measure_metrics, req.em_size);
        }

        if (!g_measure_layout.Layout(req.text, req.text_length, g_measure_metrics, req.max_width, req.max_height,
                                     align))
        {
            return kD2dSyscallErrExecFailed;
        }

        Fx16_16 min_left = kFxZero;
        Fx16_16 max_width_ws = kFxZero;
        for (u32 i = 0u; i < g_measure_layout.line_count; ++i)
        {
            const DWriteLineMetrics& lm = g_measure_layout.lines[i];
            if (i == 0u || lm.x_origin < min_left)
            {
                min_left = lm.x_origin;
            }
            if (lm.width_with_ws > max_width_ws)
            {
                max_width_ws = lm.width_with_ws;
            }
        }

        u32 lines_to_copy = 0u;
        if (req.lines_user_ptr != 0ULL && req.max_lines > 0u)
        {
            lines_to_copy = g_measure_layout.line_count;
            if (lines_to_copy > req.max_lines)
            {
                lines_to_copy = req.max_lines;
            }
            if (lines_to_copy > kMaxLines)
            {
                lines_to_copy = kMaxLines;
            }

            u64 lines_bytes = 0ULL;
            u64 lines_end = 0ULL;
            if (!vk_depth::CheckedMulU64(static_cast<u64>(lines_to_copy),
                                         static_cast<u64>(sizeof(D2dSyscallLineMetrics)), &lines_bytes) ||
                !vk_depth::CheckedAddU64(req.lines_user_ptr, lines_bytes, &lines_end))
            {
                return kD2dSyscallErrInvalidArg;
            }

            if (lines_to_copy <= kLocalLineSnapCap)
            {
                for (u32 i = 0u; i < lines_to_copy; ++i)
                {
                    const DWriteLineMetrics& lm = g_measure_layout.lines[i];
                    local_lines[i] = D2dSyscallLineMetrics{
                        lm.start_index,   lm.length, lm.trailing_ws_length,        lm.has_newline ? 1u : 0u, lm.width,
                        lm.width_with_ws, lm.height, FxSub(lm.baseline, lm.y_top),
                    };
                }
                unlocked_lines_to_copy = lines_to_copy;
                unlocked_lines_bytes = lines_bytes;
            }
            else
            {
                for (u32 i = 0u; i < lines_to_copy; ++i)
                {
                    const DWriteLineMetrics& lm = g_measure_layout.lines[i];
                    g_measure_lines[i] = D2dSyscallLineMetrics{
                        lm.start_index,   lm.length, lm.trailing_ws_length,        lm.has_newline ? 1u : 0u, lm.width,
                        lm.width_with_ws, lm.height, FxSub(lm.baseline, lm.y_top),
                    };
                }
                if (!CopyOut(req.lines_user_ptr, g_measure_lines, static_cast<usize>(lines_bytes), user_mode))
                {
                    return kD2dSyscallErrFault;
                }
            }
        }

        req.out_left = min_left;
        req.out_top = kFxZero;
        req.out_width = g_measure_layout.total_width;
        req.out_width_with_ws = max_width_ws;
        req.out_height = g_measure_layout.total_height;
        req.out_line_count = g_measure_layout.line_count;
        req.out_lines_written = lines_to_copy;
        req.out_ascent = g_measure_metrics.ascent;
        req.out_descent = g_measure_metrics.descent;
        req.out_line_gap = g_measure_metrics.line_gap;
        req.out_min_width = ComputeMinWordWidth(req.text, req.text_length, g_measure_metrics);
        req.reserved_out = 0u;
    }

    if (unlocked_lines_to_copy > 0u)
    {
        if (!CopyOut(req.lines_user_ptr, local_lines, static_cast<usize>(unlocked_lines_bytes), user_mode))
        {
            return kD2dSyscallErrFault;
        }
    }

    if (!CopyOut(req_ptr, &req, sizeof(req), user_mode))
    {
        return kD2dSyscallErrFault;
    }
    return kD2dSyscallOk;
}

D2D_SYSCALL_NOINLINE i64 HandleHitTestText(u64 req_ptr, u64 req_bytes, bool user_mode) noexcept
{
    if (req_bytes != sizeof(D2dHitTestTextReq))
    {
        return kD2dSyscallErrInvalidArg;
    }

    D2dHitTestTextReq req{};
    if (!CopyIn(&req, req_ptr, sizeof(req), user_mode))
    {
        return kD2dSyscallErrFault;
    }

    if (req.reserved_in != 0u || (req.flags & ~kD2dTextFlagMonospace) != 0u || req.text_length > kMaxTextChars ||
        req.em_size <= kFxZero || req.mode > static_cast<u32>(D2dHitTestMode::TextPosition))
    {
        return kD2dSyscallErrInvalidArg;
    }

    DWriteTextAlignment align = DWriteTextAlignment::Leading;
    if (!DecodeAlignment(req.alignment, &align))
    {
        return kD2dSyscallErrInvalidArg;
    }

    {
        D2dLockGuard text_guard(g_d2d_text_mutex);

        const bool monospace = (req.flags & kD2dTextFlagMonospace) != 0u;
        if (monospace)
        {
            DWriteInitMonospaceMetrics(g_measure_metrics, req.em_size);
        }
        else
        {
            DWriteInitProportionalMetrics(g_measure_metrics, req.em_size);
        }

        if (!g_measure_layout.Layout(req.text, req.text_length, g_measure_metrics, req.max_width, req.max_height,
                                     align))
        {
            return kD2dSyscallErrExecFailed;
        }

        if (static_cast<D2dHitTestMode>(req.mode) == D2dHitTestMode::Point)
        {
            const DWriteHitTestMetrics hm = g_measure_layout.HitTestPoint(req.point_x, req.point_y);
            const DWriteCaretMetrics cm = g_measure_layout.HitTestTextPosition(hm.text_position, hm.is_trailing_hit);
            req.out_text_position = hm.text_position;
            req.out_length = hm.length;
            req.out_left = hm.left;
            req.out_top = hm.top;
            req.out_width = hm.width;
            req.out_height = hm.height;
            req.out_caret_x = cm.x;
            req.out_caret_y = cm.y;
            req.out_line_index = cm.line_index;
            req.out_is_trailing = hm.is_trailing_hit ? 1u : 0u;
            req.out_is_inside = hm.is_inside ? 1u : 0u;
            req.out_valid = 1u;
        }
        else
        {
            const bool trailing = (req.query_trailing != 0u);
            const DWriteCaretMetrics cm = g_measure_layout.HitTestTextPosition(req.query_position, trailing);
            const u32 clamped_pos =
                (req.query_position > g_measure_layout.text_length) ? g_measure_layout.text_length : req.query_position;
            const bool has_char = (clamped_pos < g_measure_layout.text_length);

            req.out_text_position = clamped_pos;
            req.out_length = has_char ? 1u : 0u;
            req.out_left = has_char ? g_measure_layout.glyph_x[clamped_pos] : cm.x;
            req.out_top = cm.y;
            req.out_width = has_char ? g_measure_layout.glyph_advance[clamped_pos] : kFxZero;
            req.out_height = cm.height;
            req.out_caret_x = cm.x;
            req.out_caret_y = cm.y;
            req.out_line_index = cm.line_index;
            req.out_is_trailing = trailing ? 1u : 0u;
            req.out_is_inside = has_char ? 1u : 0u;
            req.out_valid = cm.valid ? 1u : 0u;
        }
    }

    if (!CopyOut(req_ptr, &req, sizeof(req), user_mode))
    {
        return kD2dSyscallErrFault;
    }
    return kD2dSyscallOk;
}

u64 DispatchInternal(u64 owner_pid, u64 op, u64 req_ptr, u64 req_bytes, bool user_mode) noexcept
{
    if (req_ptr == 0ULL || req_bytes == 0ULL)
    {
        return EncodeStatus(kD2dSyscallErrInvalidArg);
    }

    switch (static_cast<D2dSyscallOp>(op))
    {
    case D2dSyscallOp::CreateTarget:
        return EncodeStatus(HandleCreateTarget(owner_pid, req_ptr, req_bytes, user_mode));
    case D2dSyscallOp::DestroyTarget:
        return EncodeStatus(HandleDestroyTarget(owner_pid, req_ptr, req_bytes, user_mode));
    case D2dSyscallOp::ExecuteBatch:
        return EncodeStatus(HandleExecuteBatch(owner_pid, req_ptr, req_bytes, user_mode));
    case D2dSyscallOp::ReadPixels:
        return EncodeStatus(HandleReadPixels(owner_pid, req_ptr, req_bytes, user_mode));
    case D2dSyscallOp::MeasureText:
        return EncodeStatus(HandleMeasureText(req_ptr, req_bytes, user_mode));
    case D2dSyscallOp::HitTestText:
        return EncodeStatus(HandleHitTestText(req_ptr, req_bytes, user_mode));
    default:
        return EncodeStatus(kD2dSyscallErrInvalidArg);
    }
}

// ---------------------------------------------------------------------------
// Boot-Time Kernel Self-Test Helpers (< 2 KiB stack per function)
// ---------------------------------------------------------------------------

void EmitSelfTestFail(const char* tag)
{
    arch::SerialWrite("[d2d-syscall-selftest] FAIL (");
    arch::SerialWrite(tag);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2205u);
}

D2D_SYSCALL_NOINLINE bool SelfTestTargetBatchAndReadback() noexcept
{
    constexpr u64 kPidA = 0x5A2201ULL;
    constexpr u64 kPidB = 0x5A2202ULL;
    constexpr u32 kBg = MakeArgb(255u, 12u, 24u, 36u);
    constexpr u32 kRed = MakeArgb(255u, 255u, 0u, 0u);
    constexpr u32 kGreen = MakeArgb(255u, 0u, 255u, 0u);
    constexpr u32 kWhite = MakeArgb(255u, 255u, 255u, 255u);

    D2dCreateTargetReq create_req{};
    create_req.width = kStW;
    create_req.height = kStH;
    create_req.clear_argb = kBg;
    if (DispatchInternal(kPidA, static_cast<u64>(D2dSyscallOp::CreateTarget),
                         static_cast<u64>(reinterpret_cast<usize>(&create_req)), sizeof(create_req), false) != 0ULL ||
        create_req.out_handle == 0ULL || create_req.out_stride != kStW)
    {
        return false;
    }

    const u64 handle = create_req.out_handle;

    // Cross-PID isolation: PID B must not destroy, execute, or read PID A's target.
    D2dDestroyTargetReq bad_destroy{handle, 0ULL};
    if (DispatchInternal(kPidB, static_cast<u64>(D2dSyscallOp::DestroyTarget),
                         static_cast<u64>(reinterpret_cast<usize>(&bad_destroy)), sizeof(bad_destroy),
                         false) != EncodeStatus(kD2dSyscallErrNotFound))
    {
        D2dReapByOwner(kPidA);
        return false;
    }

    // Build a valid command batch: Clear, PushClip, FillRect, FillRoundedRect, DrawLine, DrawText, PopClip.
    static constexpr char kText[] = "OK";
    ByteZero(g_st_cmds, sizeof(g_st_cmds));
    g_st_cmds[0].kind = static_cast<u32>(D2dWireCmdKind::Clear);
    g_st_cmds[0].color0 = kBg;

    g_st_cmds[1].kind = static_cast<u32>(D2dWireCmdKind::PushClip);
    g_st_cmds[1].p0 = 2;
    g_st_cmds[1].p1 = 2;
    g_st_cmds[1].p2 = 30;
    g_st_cmds[1].p3 = 22;

    g_st_cmds[2].kind = static_cast<u32>(D2dWireCmdKind::FillRect);
    g_st_cmds[2].color0 = kRed;
    g_st_cmds[2].p0 = FxFromInt(4);
    g_st_cmds[2].p1 = FxFromInt(4);
    g_st_cmds[2].p2 = FxFromInt(8);
    g_st_cmds[2].p3 = FxFromInt(8);

    g_st_cmds[3].kind = static_cast<u32>(D2dWireCmdKind::FillRoundedRect);
    g_st_cmds[3].color0 = kGreen;
    g_st_cmds[3].p0 = FxFromInt(14);
    g_st_cmds[3].p1 = FxFromInt(4);
    g_st_cmds[3].p2 = FxFromInt(8);
    g_st_cmds[3].p3 = FxFromInt(8);
    g_st_cmds[3].p4 = FxFromInt(2);
    g_st_cmds[3].p5 = FxFromInt(2);

    g_st_cmds[4].kind = static_cast<u32>(D2dWireCmdKind::DrawLine);
    g_st_cmds[4].color0 = kWhite;
    g_st_cmds[4].p0 = FxFromInt(3);
    g_st_cmds[4].p1 = FxFromInt(20);
    g_st_cmds[4].p2 = FxFromInt(28);
    g_st_cmds[4].p3 = FxFromInt(20);
    g_st_cmds[4].p4 = kFxOne;

    g_st_cmds[5].kind = static_cast<u32>(D2dWireCmdKind::DrawText);
    g_st_cmds[5].color0 = kWhite;
    g_st_cmds[5].flags = kD2dWireFlagMonospace;
    g_st_cmds[5].p0 = FxFromInt(4);
    g_st_cmds[5].p1 = FxFromInt(12);
    g_st_cmds[5].p2 = FxFromInt(24);
    g_st_cmds[5].p3 = FxFromInt(10);
    g_st_cmds[5].p4 = FxFromInt(8);
    g_st_cmds[5].text_offset = 0u;
    g_st_cmds[5].text_length = 2u;

    g_st_cmds[6].kind = static_cast<u32>(D2dWireCmdKind::PopClip);

    D2dExecuteBatchReq batch{};
    batch.target_handle = handle;
    batch.cmds_user_ptr = static_cast<u64>(reinterpret_cast<usize>(g_st_cmds));
    batch.text_user_ptr = static_cast<u64>(reinterpret_cast<usize>(kText));
    batch.cmd_count = 7u;
    batch.text_bytes = 2u;

    if (DispatchInternal(kPidA, static_cast<u64>(D2dSyscallOp::ExecuteBatch),
                         static_cast<u64>(reinterpret_cast<usize>(&batch)), sizeof(batch), false) != 0ULL ||
        batch.out_commands_executed != 9u || batch.out_glyphs_rendered != 2u ||
        batch.out_validation_error != static_cast<u32>(D2dValidationError::Ok))
    {
        D2dReapByOwner(kPidA);
        return false;
    }

    // Unbalanced clip batch must fail validation without mutating the target.
    D2dExecuteBatchReq bad_batch{};
    bad_batch.target_handle = handle;
    bad_batch.cmds_user_ptr = static_cast<u64>(reinterpret_cast<usize>(g_st_cmds));
    bad_batch.cmd_count = 2u; // Clear + PushClip (missing PopClip)
    if (DispatchInternal(kPidA, static_cast<u64>(D2dSyscallOp::ExecuteBatch),
                         static_cast<u64>(reinterpret_cast<usize>(&bad_batch)), sizeof(bad_batch),
                         false) != EncodeStatus(kD2dSyscallErrValidation) ||
        bad_batch.out_validation_error != static_cast<u32>(D2dValidationError::UnbalancedClipStack))
    {
        D2dReapByOwner(kPidA);
        return false;
    }

    // Read back BGRA8 and RGBA8 and verify red pixel at (6, 6) and background at (0, 0).
    D2dReadPixelsReq read_bgra{};
    read_bgra.target_handle = handle;
    read_bgra.dst_user_ptr = static_cast<u64>(reinterpret_cast<usize>(g_st_bgra_out));
    read_bgra.dst_format = static_cast<u32>(vk_depth::PixelFormat::BGRA8);
    read_bgra.dst_size_bytes = static_cast<u32>(sizeof(g_st_bgra_out));
    if (DispatchInternal(kPidA, static_cast<u64>(D2dSyscallOp::ReadPixels),
                         static_cast<u64>(reinterpret_cast<usize>(&read_bgra)), sizeof(read_bgra), false) != 0ULL ||
        read_bgra.out_width != kStW || read_bgra.out_height != kStH)
    {
        D2dReapByOwner(kPidA);
        return false;
    }

    const usize px_off = (static_cast<usize>(6u) * kStW + 6u) * 4u;
    if (vk_depth::UnpackPixelToArgb(vk_depth::PixelFormat::BGRA8, g_st_bgra_out + px_off) != kRed ||
        vk_depth::UnpackPixelToArgb(vk_depth::PixelFormat::BGRA8, g_st_bgra_out) != kBg)
    {
        D2dReapByOwner(kPidA);
        return false;
    }

    D2dReadPixelsReq read_rgba{};
    read_rgba.target_handle = handle;
    read_rgba.dst_user_ptr = static_cast<u64>(reinterpret_cast<usize>(g_st_rgba_out));
    read_rgba.dst_format = static_cast<u32>(vk_depth::PixelFormat::RGBA8);
    read_rgba.dst_size_bytes = static_cast<u32>(sizeof(g_st_rgba_out));
    if (DispatchInternal(kPidA, static_cast<u64>(D2dSyscallOp::ReadPixels),
                         static_cast<u64>(reinterpret_cast<usize>(&read_rgba)), sizeof(read_rgba), false) != 0ULL)
    {
        D2dReapByOwner(kPidA);
        return false;
    }
    if (g_st_rgba_out[px_off + 0u] != 255u || g_st_rgba_out[px_off + 1u] != 0u || g_st_rgba_out[px_off + 2u] != 0u ||
        g_st_rgba_out[px_off + 3u] != 255u)
    {
        D2dReapByOwner(kPidA);
        return false;
    }

    // Reap PID A and verify stale handle is rejected.
    D2dReapByOwner(kPidA);
    if (DispatchInternal(kPidA, static_cast<u64>(D2dSyscallOp::ReadPixels),
                         static_cast<u64>(reinterpret_cast<usize>(&read_bgra)), sizeof(read_bgra),
                         false) != EncodeStatus(kD2dSyscallErrNotFound))
    {
        return false;
    }
    return true;
}

D2D_SYSCALL_NOINLINE bool SelfTestDWriteMeasureAndHitTest() noexcept
{
    static constexpr char kSample[] = "Hello DuetOS\nLine2";
    constexpr u32 kSampleLen = 18u;

    D2dMeasureTextReq mreq{};
    mreq.lines_user_ptr = static_cast<u64>(reinterpret_cast<usize>(g_st_line_out));
    mreq.max_lines = kMaxLines;
    mreq.text_length = kSampleLen;
    mreq.em_size = FxFromInt(14);
    mreq.max_width = FxFromInt(200);
    mreq.max_height = FxFromInt(80);
    mreq.alignment = 0u;
    mreq.flags = 0u;
    ByteCopy(mreq.text, kSample, kSampleLen);

    if (DispatchInternal(0ULL, static_cast<u64>(D2dSyscallOp::MeasureText),
                         static_cast<u64>(reinterpret_cast<usize>(&mreq)), sizeof(mreq), false) != 0ULL)
    {
        return false;
    }
    if (mreq.out_line_count != 2u || mreq.out_lines_written != 2u || mreq.out_width <= kFxZero ||
        mreq.out_height <= kFxZero || g_st_line_out[0].newline_length != 1u || g_st_line_out[1].start_index != 13u)
    {
        return false;
    }

    D2dHitTestTextReq hreq{};
    hreq.mode = static_cast<u32>(D2dHitTestMode::Point);
    hreq.text_length = kSampleLen;
    hreq.em_size = FxFromInt(14);
    hreq.max_width = FxFromInt(200);
    hreq.max_height = FxFromInt(80);
    hreq.point_x = kFxZero;
    hreq.point_y = kFxZero;
    ByteCopy(hreq.text, kSample, kSampleLen);

    if (DispatchInternal(0ULL, static_cast<u64>(D2dSyscallOp::HitTestText),
                         static_cast<u64>(reinterpret_cast<usize>(&hreq)), sizeof(hreq), false) != 0ULL)
    {
        return false;
    }
    if (hreq.out_valid != 1u || hreq.out_text_position != 0u || hreq.out_is_inside != 1u || hreq.out_is_trailing != 0u)
    {
        return false;
    }

    hreq.mode = static_cast<u32>(D2dHitTestMode::TextPosition);
    hreq.query_position = 13u; // start of "Line2"
    hreq.query_trailing = 0u;
    if (DispatchInternal(0ULL, static_cast<u64>(D2dSyscallOp::HitTestText),
                         static_cast<u64>(reinterpret_cast<usize>(&hreq)), sizeof(hreq), false) != 0ULL)
    {
        return false;
    }
    if (hreq.out_valid != 1u || hreq.out_line_index != 1u || hreq.out_caret_y <= kFxZero)
    {
        return false;
    }
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// Public Kernel API
// ---------------------------------------------------------------------------

u64 D2dSyscallDispatch(u64 op, u64 user_req_ptr, u64 req_bytes) noexcept
{
    const u64 owner_pid = CurrentOwnerPid();
    if (owner_pid == 0ULL)
    {
        return EncodeStatus(kD2dSyscallErrInvalidArg);
    }
    return DispatchInternal(owner_pid, op, user_req_ptr, req_bytes, true);
}

void D2dReapByOwner(u64 pid) noexcept
{
    if (pid == 0ULL)
    {
        return;
    }
    D2dLockGuard target_guard(g_d2d_target_mutex);
    for (u32 i = 0u; i < kMaxD2dSyscallTargets; ++i)
    {
        if (g_target_slots[i].active && g_target_slots[i].owner_pid == pid)
        {
            ReleaseSlotLocked(g_target_slots[i]);
        }
    }
}

u32 D2dSyscallActiveTargetCount() noexcept
{
    D2dLockGuard target_guard(g_d2d_target_mutex);
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxD2dSyscallTargets; ++i)
    {
        if (g_target_slots[i].active)
        {
            ++count;
        }
    }
    return count;
}

void D2dSyscallSelfTest()
{
    if (!SelfTestTargetBatchAndReadback())
    {
        EmitSelfTestFail("target-batch-readback-isolation");
        return;
    }
    if (!SelfTestDWriteMeasureAndHitTest())
    {
        EmitSelfTestFail("dwrite-measure-hittest");
        return;
    }
    arch::SerialWrite("[d2d-syscall-selftest] PASS (target-pool, batch-exec, readback-blit, pid-reap, dwrite)\n");
}

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)

void D2dHostResetAll() noexcept
{
    D2dLockGuard target_guard(g_d2d_target_mutex);
    for (u32 i = 0u; i < kMaxD2dSyscallTargets; ++i)
    {
        g_target_slots[i] = D2dTargetSlot{};
    }
    ByteZero(g_pixel_slab, sizeof(g_pixel_slab));
    g_host_current_pid = 1ULL;
    g_host_fail_copy_from_user = false;
    g_host_fail_copy_to_user = false;
}

void D2dHostSetCurrentPid(u64 pid) noexcept
{
    g_host_current_pid = pid;
}

void D2dHostSetFaultInject(bool fail_copy_from_user, bool fail_copy_to_user) noexcept
{
    g_host_fail_copy_from_user = fail_copy_from_user;
    g_host_fail_copy_to_user = fail_copy_to_user;
}

u64 D2dHostDispatchKernelMode(u64 pid, u64 op, u64 req_ptr, u64 req_bytes) noexcept
{
    return DispatchInternal(pid, op, req_ptr, req_bytes, false);
}

#endif

} // namespace duetos::subsystems::graphics::d2d
