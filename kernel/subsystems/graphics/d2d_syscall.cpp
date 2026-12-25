#include "subsystems/graphics/d2d_syscall.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#include <atomic>
#include <cstdlib>
#else
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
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

inline constexpr u64 kD2dPageBytes = 4096u;

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
using D2dPayer = D2dHostMemory;
#else
using D2dPayer = mm::AddressSpace;
#endif

// What one batch is recorded and drawn with. Too large for a kernel stack, so
// every target has its own.
struct D2dDrawState
{
    char wire_text[kD2dMaxTextPool];
    D2dCommandList list;
    D2dBridgeScratch scratch;
};

inline constexpr u64 kD2dDrawStatePages = (sizeof(D2dDrawState) + kD2dPageBytes - 1u) / kD2dPageBytes;

// The pages of one target: its D2dDrawState, then its pixels.
struct D2dTargetMemory
{
    void* block;     // owned; null = none
    u64 pages;       // of `block`
    D2dPayer* payer; // process the pages are charged to; null for a kernel-mode target. Not a
                     // reference: D2dReapByOwner runs before the process lets go of its address space.
};

struct D2dTargetSlot
{
    bool active;  // taken and counted, whether or not the handle still works
    bool closing; // the handle is dead; the last user gives the slot back
    u32 users;    // calls working on the target outside g_d2d_target_mutex
    u32 generation;
    u64 owner_pid;
    u32 width;
    u32 height;
    D2dTargetMemory memory;
    D2dDrawState* state; // in `memory`
    u32* pixels;         // in `memory`; null while CreateTarget still fills it, and then no other call may use the slot
    u32 pixel_count;     // counted against owner_pid from the moment the slot is taken
    bool kernel_owned;   // created by a kernel-mode caller; not charged against the user cap
    D2dRect changed;     // written since the last kD2dReadFlagChangedOnly read
    u64 total_pixels_blended;
};

constinit D2dTargetSlot g_target_slots[kMaxD2dSyscallTargets] = {};
// ReadPixels converts and copies out this much at a time. One row of the
// largest target in the widest format fits.
u8 g_readback_staging[128u * 1024u];
static_assert(sizeof(g_readback_staging) >= static_cast<usize>(kMaxD2dSyscallWidth) * 16u);
DWriteFontMetrics g_measure_metrics;
D2dFontTable g_measure_font;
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

// See the kernel definitions below for what each lock guards.
constinit D2dMutex g_d2d_target_mutex = {};
constinit D2dMutex g_d2d_pixel_mutexes[kMaxD2dSyscallTargets] = {};
constinit D2dMutex g_d2d_readback_mutex = {};
constinit D2dMutex g_d2d_text_mutex = {};
constinit u64 g_host_current_pid = 1ULL;
constinit bool g_host_fail_copy_from_user = false;
constinit bool g_host_fail_copy_to_user = false;
constinit bool g_host_fail_pixel_alloc = false;
constinit std::atomic<u32> g_host_live_pixel_blocks{0u};
constinit D2dHostMemory g_host_memory = {};
constinit bool (*g_host_stop_hook)() = nullptr;
// How long the locks that every program shares are held, in pixels.
constinit std::atomic<u64> g_host_pixels_worked{0ULL};
constinit std::atomic<u64> g_host_max_pixels_per_hold{0ULL};
constinit std::atomic<u32> g_host_shared_locks_held{0u};
constinit std::atomic<u32> g_host_frees_under_lock{0u};

class D2dLockGuard
{
  public:
    explicit D2dLockGuard(D2dMutex& mutex) noexcept
        : m_mutex(mutex),
          m_shared(&mutex == &g_d2d_target_mutex || &mutex == &g_d2d_readback_mutex || &mutex == &g_d2d_text_mutex)
    {
        Acquire();
        if (m_shared)
        {
            ++g_host_shared_locks_held;
            m_pixels_before = g_host_pixels_worked;
        }
    }

    ~D2dLockGuard() noexcept
    {
        if (m_shared)
        {
            const u64 pixels = g_host_pixels_worked - m_pixels_before;
            if (pixels > g_host_max_pixels_per_hold)
            {
                g_host_max_pixels_per_hold = pixels;
            }
            --g_host_shared_locks_held;
        }
        Release();
    }

    D2dLockGuard(const D2dLockGuard&) = delete;
    D2dLockGuard& operator=(const D2dLockGuard&) = delete;

  private:
    void Acquire() noexcept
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

    void Release() noexcept
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_mutex.state, 0L);
#else
        __atomic_store_n(&m_mutex.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    D2dMutex& m_mutex;
    bool m_shared; // every program may wait for it
    u64 m_pixels_before = 0ULL;
};

#else

// Sleeping locks, taken in this order:
//   1. g_d2d_pixel_mutexes[slot]: the pixels and D2dDrawState of one target.
//      Held while a batch is drawn or the target is read, which takes seconds
//      at worst; only calls for the same target wait for it, and only after
//      they pinned the slot (D2dPinnedTarget).
//   2. g_d2d_readback_mutex: g_readback_staging, for one band of rows.
//      g_d2d_text_mutex: g_measure_metrics, g_measure_layout, g_measure_lines.
//   3. g_d2d_target_mutex: g_target_slots, but not the pixels. Never held
//      across drawing, user copies, allocation or free, so CreateTarget,
//      DestroyTarget and D2dReapByOwner never wait for another program's work.
constinit sync::AdaptiveMutex g_d2d_target_mutex{};
constinit sync::AdaptiveMutex g_d2d_pixel_mutexes[kMaxD2dSyscallTargets]{};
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

// The process that pays for a target; null for a kernel-mode caller.
D2dPayer* CurrentPayer(bool user_mode) noexcept
{
    if (!user_mode)
    {
        return nullptr;
    }
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    return &g_host_memory;
#else
    core::Process* proc = core::CurrentProcess();
    return (proc != nullptr) ? proc->as : nullptr;
#endif
}

bool ChargePages(D2dPayer* payer, u64 pages) noexcept
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    if (payer->charged_pages + pages > payer->budget_pages)
    {
        return false;
    }
    payer->charged_pages += pages;
    return true;
#else
    return mm::AddressSpaceChargeKernelPages(payer, pages);
#endif
}

void UnchargePages(D2dPayer* payer, u64 pages) noexcept
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    payer->charged_pages -= pages;
#else
    mm::AddressSpaceUnchargeKernelPages(payer, pages);
#endif
}

// An eighth of the memory stays free for everything else. The pages are
// contiguous and mapped by the kernel, so only memory below 1 GiB counts.
bool MachineHasRoom(u64 pages) noexcept
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    const u64 total = g_host_memory.total_pages;
    const u64 free = g_host_memory.free_pages;
#else
    const u64 total = mm::LowTotalFrames();
    const u64 free = mm::LowFreeFramesCount();
#endif
    return free >= pages + total / 8u;
}

void* AllocPages(u64 pages) noexcept
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    void* p = g_host_fail_pixel_alloc ? nullptr : std::malloc(static_cast<usize>(pages * kD2dPageBytes));
    g_host_live_pixel_blocks += (p != nullptr) ? 1u : 0u;
    return p;
#else
    static_assert(kD2dPageBytes == mm::kPageSize);
    const auto run = mm::TryAllocateContiguousFrames(pages);
    return run ? mm::PhysToVirt(run.value()) : nullptr;
#endif
}

void FreePages(void* block, u64 pages) noexcept
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    (void)pages;
    --g_host_live_pixel_blocks;
    g_host_frees_under_lock += (g_host_shared_locks_held != 0u) ? 1u : 0u;
    std::free(block);
#else
    mm::FreeContiguousFrames(mm::VirtToPhys(block), pages);
#endif
}

// Charged before it is allocated. `block` is null if the process or the
// machine cannot afford it.
D2dTargetMemory AllocTargetMemory(u32 pixel_count, D2dPayer* payer) noexcept
{
    const u64 pixel_bytes = static_cast<u64>(pixel_count) * sizeof(u32);
    const u64 pages = kD2dDrawStatePages + (pixel_bytes + kD2dPageBytes - 1u) / kD2dPageBytes;
    if (!MachineHasRoom(pages) || (payer != nullptr && !ChargePages(payer, pages)))
    {
        return D2dTargetMemory{};
    }
    void* block = AllocPages(pages);
    if (block == nullptr)
    {
        if (payer != nullptr)
        {
            UnchargePages(payer, pages);
        }
        return D2dTargetMemory{};
    }
    return D2dTargetMemory{block, pages, payer};
}

// Never under g_d2d_target_mutex: 32 MiB are overwritten when they are freed.
void FreeTargetMemory(const D2dTargetMemory& memory) noexcept
{
    if (memory.block == nullptr)
    {
        return;
    }
    FreePages(memory.block, memory.pages);
    if (memory.payer != nullptr)
    {
        UnchargePages(memory.payer, memory.pages);
    }
}

// Asked between two drawing steps: is the thread being killed?
bool DrawingShouldStop() noexcept
{
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
    return g_host_stop_hook != nullptr && g_host_stop_hook();
#else
    return sched::SchedCurrentTaskKillPending();
#endif
}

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
    if (!slot.active || slot.closing || slot.pixels == nullptr || slot.generation != gen || slot.owner_pid != owner_pid)
    {
        return nullptr;
    }
    return &slot;
}

// What user-mode callers may hold together.
constexpr u32 kD2dUserPoolPixels = kD2dSyscallPoolPixels - kD2dSystemReservePixels;

// Would one more target of `pixel_count` pixels keep `owner_pid` within its
// share of the pool (kMaxD2dTargetsPerOwner slots, kMaxD2dPixelsPerOwner
// pixels)? Caller holds g_d2d_target_mutex; O(kMaxD2dSyscallTargets) scan.
// User-mode callers are also held to the pool minus the system reserve
// (kD2dSystemReserveTargets / kD2dSystemReservePixels), counted over every
// user-mode owner, so cooperating PIDs cannot fill the whole pool. Every
// caller is held to the pool itself.
// GAP: the 14-slot user share is still global: cooperating PIDs can fill all
// of it.
bool OwnerQuotaFitsLocked(u64 owner_pid, u32 pixel_count, bool user_mode) noexcept
{
    u32 owner_targets = 0u;
    u32 owner_pixels = 0u;
    u32 all_targets = 0u;
    u32 all_pixels = 0u;
    u32 pool_pixels = 0u;
    for (u32 i = 0u; i < kMaxD2dSyscallTargets; ++i)
    {
        if (g_target_slots[i].active)
        {
            pool_pixels += g_target_slots[i].pixel_count;
        }
        if (g_target_slots[i].active && !g_target_slots[i].kernel_owned)
        {
            ++all_targets;
            all_pixels += g_target_slots[i].pixel_count;
        }
        if (g_target_slots[i].active && g_target_slots[i].owner_pid == owner_pid)
        {
            ++owner_targets;
            owner_pixels += g_target_slots[i].pixel_count;
        }
    }
    if (user_mode)
    {
        // Pool totals never exceed their constants, so these cannot wrap.
        if (all_targets + kD2dSystemReserveTargets >= kMaxD2dSyscallTargets)
        {
            return false;
        }
        if (pixel_count > kD2dUserPoolPixels || all_pixels > kD2dUserPoolPixels - pixel_count)
        {
            return false;
        }
    }
    // The `pixel_count <= kMaxD2dPixelsPerOwner` term short-circuits first,
    // so the subtractions cannot wrap.
    return pixel_count <= kMaxD2dPixelsPerOwner && pool_pixels <= kD2dSyscallPoolPixels - pixel_count &&
           owner_targets < kMaxD2dTargetsPerOwner && owner_pixels <= kMaxD2dPixelsPerOwner - pixel_count;
}

// Give the slot back. The caller frees the returned memory after it dropped
// g_d2d_target_mutex.
[[nodiscard]] D2dTargetMemory ReleaseSlotLocked(D2dTargetSlot& slot) noexcept
{
    const D2dTargetMemory memory = slot.memory;
    const u32 next_generation = NextGeneration(slot.generation);
    slot = D2dTargetSlot{};
    slot.generation = next_generation;
    return memory;
}

// The handle stops working now. The slot goes back at once if no call works on
// the target, or else when the last one is done (UnpinSlot).
[[nodiscard]] D2dTargetMemory CloseSlotLocked(D2dTargetSlot& slot) noexcept
{
    slot.closing = true;
    return (slot.users == 0u) ? ReleaseSlotLocked(slot) : D2dTargetMemory{};
}

void UnpinSlot(D2dTargetSlot& slot) noexcept
{
    D2dTargetMemory memory{};
    {
        D2dLockGuard target_guard(g_d2d_target_mutex);
        --slot.users;
        if (slot.closing && slot.users == 0u)
        {
            memory = ReleaseSlotLocked(slot);
        }
    }
    FreeTargetMemory(memory);
}

// Keeps a target's slot and memory in place without holding g_d2d_target_mutex.
// Size, pixels and draw state of a pinned slot do not change; its other fields
// still need the lock.
class D2dPinnedTarget
{
  public:
    D2dPinnedTarget(u64 handle, u64 owner_pid) noexcept
    {
        D2dLockGuard target_guard(g_d2d_target_mutex);
        m_slot = LookupOwnedSlotLocked(handle, owner_pid);
        if (m_slot != nullptr)
        {
            ++m_slot->users;
        }
    }

    ~D2dPinnedTarget() noexcept
    {
        if (m_slot != nullptr)
        {
            UnpinSlot(*m_slot);
        }
    }

    D2dPinnedTarget(const D2dPinnedTarget&) = delete;
    D2dPinnedTarget& operator=(const D2dPinnedTarget&) = delete;

    D2dTargetSlot* Slot() const noexcept { return m_slot; }

  private:
    D2dTargetSlot* m_slot = nullptr;
};

auto& PixelMutexOf(const D2dTargetSlot& slot) noexcept
{
    return g_d2d_pixel_mutexes[&slot - g_target_slots];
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

    const u32 pixel_count = req.width * req.height; // both are bounded, so no overflow
    u32 free_idx = kMaxD2dSyscallTargets;
    u32 gen = 0u;
    {
        // Take the slot, and with it the quota, before the memory: threads
        // that create targets at the same time cannot allocate past the limit.
        D2dLockGuard target_guard(g_d2d_target_mutex);
        if (!OwnerQuotaFitsLocked(owner_pid, pixel_count, user_mode))
        {
            return kD2dSyscallErrNoSpace;
        }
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
        D2dTargetSlot& slot = g_target_slots[free_idx];
        gen = NextGeneration(slot.generation);
        slot = D2dTargetSlot{};
        slot.active = true;
        slot.users = 1u; // this call, until it has delivered the handle
        slot.generation = gen;
        slot.owner_pid = owner_pid;
        slot.width = req.width;
        slot.height = req.height;
        slot.pixel_count = pixel_count;
        slot.kernel_owned = !user_mode;
        slot.changed = D2dRect{0, 0, static_cast<i32>(req.width), static_cast<i32>(req.height)};
    }
    D2dTargetSlot& slot = g_target_slots[free_idx];

    // Filled without the lock: the largest target takes milliseconds. Every
    // byte the program can read is written, so no old content reaches it.
    D2dPayer* const payer = CurrentPayer(user_mode);
    const D2dTargetMemory memory =
        (user_mode && payer == nullptr) ? D2dTargetMemory{} : AllocTargetMemory(pixel_count, payer);
    if (memory.block == nullptr)
    {
        {
            D2dLockGuard target_guard(g_d2d_target_mutex);
            slot.closing = true;
        }
        UnpinSlot(slot);
        return kD2dSyscallErrNoSpace;
    }
    ByteZero(memory.block, sizeof(D2dDrawState));
    u32* pixels = reinterpret_cast<u32*>(static_cast<u8*>(memory.block) + kD2dDrawStatePages * kD2dPageBytes);
    for (u32 i = 0u; i < pixel_count; ++i)
    {
        pixels[i] = req.clear_argb;
    }
    {
        D2dLockGuard target_guard(g_d2d_target_mutex);
        slot.memory = memory;
        slot.state = static_cast<D2dDrawState*>(memory.block);
        slot.pixels = pixels;
    }

    req.out_handle = EncodeHandle(free_idx, gen);
    req.out_stride = req.width;
    req.reserved = 0u;

    const bool delivered = CopyOut(req_ptr, &req, sizeof(req), user_mode);
    if (!delivered)
    {
        D2dLockGuard target_guard(g_d2d_target_mutex);
        slot.closing = true;
    }
    UnpinSlot(slot);
    if (!delivered)
    {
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

    D2dTargetMemory memory{};
    {
        D2dLockGuard target_guard(g_d2d_target_mutex);
        D2dTargetSlot* slot = LookupOwnedSlotLocked(req.handle, owner_pid);
        if (slot == nullptr)
        {
            return kD2dSyscallErrNotFound;
        }
        memory = CloseSlotLocked(*slot);
    }
    FreeTargetMemory(memory);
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

    const D2dPinnedTarget target(req.target_handle, owner_pid);
    D2dTargetSlot* const slot = target.Slot();
    if (slot == nullptr)
    {
        return kD2dSyscallErrNotFound;
    }

    i64 status = kD2dSyscallOk;
    bool write_back_req = false;

    {
        // Threads that draw on the same target take turns; nobody else waits.
        D2dLockGuard pixel_guard(PixelMutexOf(*slot));
        D2dDrawState& state = *slot->state;

        if (req.text_bytes > 0u)
        {
            if (!CopyIn(state.wire_text, req.text_user_ptr, static_cast<usize>(req.text_bytes), user_mode))
            {
                return kD2dSyscallErrFault;
            }
        }

        state.list.Reset();
        if (!state.list.BeginDraw())
        {
            req.out_validation_error = static_cast<u32>(state.list.last_error);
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
                record_ok = state.list.Clear(wire.color0);
                break;
            case D2dWireCmdKind::PushClip:
                record_ok = state.list.PushClip(D2dRect{wire.p0, wire.p1, wire.p2, wire.p3});
                break;
            case D2dWireCmdKind::PopClip:
                record_ok = state.list.PopClip();
                break;
            case D2dWireCmdKind::FillRect:
                record_ok = state.list.FillRect(wire.p0, wire.p1, wire.p2, wire.p3, brush);
                break;
            case D2dWireCmdKind::FillRoundedRect:
                record_ok = state.list.FillRoundedRect(wire.p0, wire.p1, wire.p2, wire.p3, wire.p4, wire.p5, brush);
                break;
            case D2dWireCmdKind::DrawRoundedRect:
                if ((wire.flags & kD2dWireFlagLinearGradient) != 0u)
                {
                    record_ok = false;
                    record_err = D2dValidationError::CorruptCommandStream;
                    break;
                }
                record_ok = state.list.DrawRoundedRect(wire.p0, wire.p1, wire.p2, wire.p3, wire.p4, wire.p5, brush,
                                                       wire.grad_x0);
                break;
            case D2dWireCmdKind::DrawLine:
                record_ok = state.list.DrawLine(wire.p0, wire.p1, wire.p2, wire.p3, brush, wire.p4);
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
                record_ok = state.list.DrawText(state.wire_text + wire.text_offset, wire.text_length, wire.p0, wire.p1,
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
                    record_err = state.list.last_error;
                }
                break;
            }
        }

        if (status == kD2dSyscallOk && record_ok && !state.list.EndDraw())
        {
            record_ok = false;
            record_err = state.list.last_error;
        }

        if (status == kD2dSyscallOk && !record_ok)
        {
            req.out_validation_error = static_cast<u32>(record_err);
            status = kD2dSyscallErrValidation;
            write_back_req = true;
        }

        if (status == kD2dSyscallOk)
        {
            const D2dValidationError val_err = D2dValidateCommandList(state.list);
            if (val_err != D2dValidationError::Ok)
            {
                req.out_validation_error = static_cast<u32>(val_err);
                status = kD2dSyscallErrValidation;
                write_back_req = true;
            }
        }

        if (status == kD2dSyscallOk)
        {
            D2dSurfaceView view{slot->pixels, slot->width, slot->height, slot->width};
            D2dRenderTarget rt{};
            if (!rt.Init(view))
            {
                req.out_validation_error = static_cast<u32>(D2dValidationError::InvalidRenderTarget);
                status = kD2dSyscallErrExecFailed;
                write_back_req = true;
            }
            else
            {
                rt.should_stop = user_mode ? DrawingShouldStop : nullptr;
                state.scratch.Reset();
                const bool executed = D2dExecuteCommandList(state.list, rt, state.scratch);
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
                g_host_pixels_worked += rt.pixels_blended;
#endif
                {
                    // A batch that fails half way has drawn its first half.
                    D2dLockGuard target_guard(g_d2d_target_mutex);
                    if (!rt.touched.IsEmpty())
                    {
                        rt.Touch(slot->changed.IsEmpty() ? rt.touched : slot->changed);
                        slot->changed = rt.touched;
                    }
                    slot->total_pixels_blended += rt.pixels_blended;
                }
                if (!executed)
                {
                    req.out_validation_error = static_cast<u32>(state.scratch.last_error);
                    status = kD2dSyscallErrExecFailed;
                    write_back_req = true;
                }
                else
                {
                    req.out_commands_executed = state.scratch.commands_executed;
                    req.out_glyphs_rendered = state.scratch.glyphs_rendered;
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

    if ((req.flags & ~kD2dReadFlagChangedOnly) != 0u || req.dst_user_ptr == 0ULL || req.dst_format > 7u)
    {
        return kD2dSyscallErrInvalidArg;
    }

    const vk_depth::PixelFormat dst_fmt = static_cast<vk_depth::PixelFormat>(req.dst_format);
    if (!vk_depth::IsValidPixelFormat(dst_fmt))
    {
        return kD2dSyscallErrInvalidArg;
    }

    const u32 bpp = vk_depth::BytesPerPixel(dst_fmt);

    const bool changed_only = (req.flags & kD2dReadFlagChangedOnly) != 0u;

    const D2dPinnedTarget target(req.target_handle, owner_pid);
    D2dTargetSlot* const slot = target.Slot();
    if (slot == nullptr)
    {
        return kD2dSyscallErrNotFound;
    }

    // Bounded by kMaxD2dSyscallWidth, so this fits.
    const u32 tight_stride = slot->width * bpp;
    const u32 dst_stride = (req.dst_stride_bytes == 0u) ? tight_stride : req.dst_stride_bytes;
    u64 required_bytes = 0ULL;
    u64 dst_end = 0ULL;
    if (dst_stride < tight_stride ||
        !vk_depth::CheckedMulU64(static_cast<u64>(slot->height - 1u), static_cast<u64>(dst_stride), &required_bytes) ||
        !vk_depth::CheckedAddU64(required_bytes, static_cast<u64>(tight_stride), &required_bytes) ||
        required_bytes > static_cast<u64>(req.dst_size_bytes) ||
        !vk_depth::CheckedAddU64(req.dst_user_ptr, required_bytes, &dst_end))
    {
        return kD2dSyscallErrInvalidArg;
    }
    req.out_width = slot->width;
    req.out_height = slot->height;

    // No drawing in between: the caller gets one state of the picture.
    D2dLockGuard pixel_guard(PixelMutexOf(*slot));

    D2dRect area{0, 0, static_cast<i32>(slot->width), static_cast<i32>(slot->height)};
    if (changed_only)
    {
        D2dLockGuard target_guard(g_d2d_target_mutex);
        area = slot->changed;
        slot->changed = D2dRect{0, 0, 0, 0};
    }

    i64 status = kD2dSyscallOk;
    u64 written = 0ULL;
    for (i32 y = area.top; !area.IsEmpty() && y < area.bottom && status == kD2dSyscallOk;)
    {
        const u32 area_width = static_cast<u32>(area.right - area.left);
        const u32 rows_left = static_cast<u32>(area.bottom - y);
        const u32 row_bytes = area_width * bpp;
        const u32 rows_fit = static_cast<u32>(sizeof(g_readback_staging)) / row_bytes;
        const u32 band_rows = (rows_left < rows_fit) ? rows_left : rows_fit;
        const usize first_px = static_cast<usize>(static_cast<u32>(y)) * slot->width + static_cast<u32>(area.left);

        // Every program shares the staging buffer: give it up after each band.
        D2dLockGuard readback_guard(g_d2d_readback_mutex);
        const D2dSurfaceView view{slot->pixels + first_px, area_width, band_rows, slot->width};
        D2dRenderTarget rt{};
        if (!rt.Init(view) ||
            !D2dBlitRenderTargetToFormatChecked(rt, dst_fmt, g_readback_staging, row_bytes, sizeof(g_readback_staging)))
        {
            status = kD2dSyscallErrExecFailed;
        }
#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
        g_host_pixels_worked += static_cast<u64>(area_width) * band_rows;
#endif
        for (u32 row = 0u; row < band_rows && status == kD2dSyscallOk; ++row)
        {
            const u64 dst = req.dst_user_ptr + static_cast<u64>(static_cast<u32>(y) + row) * dst_stride +
                            static_cast<u64>(static_cast<u32>(area.left)) * bpp;
            if (!CopyOut(dst, g_readback_staging + static_cast<usize>(row) * row_bytes, row_bytes, user_mode))
            {
                status = kD2dSyscallErrFault;
            }
        }
        written += static_cast<u64>(band_rows) * row_bytes;
        y += static_cast<i32>(band_rows);
    }
    if (status != kD2dSyscallOk)
    {
        // Part of the change is lost to the caller: the next read brings everything.
        D2dLockGuard target_guard(g_d2d_target_mutex);
        slot->changed = D2dRect{0, 0, static_cast<i32>(slot->width), static_cast<i32>(slot->height)};
        return status;
    }
    req.out_bytes_written = static_cast<u32>(written);
    req.reserved = 0u;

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
        D2dInitTextMetrics(g_measure_metrics, g_measure_font, req.em_size, monospace);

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
        D2dInitTextMetrics(g_measure_metrics, g_measure_font, req.em_size, monospace);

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
    D2dTargetMemory memory[kMaxD2dSyscallTargets] = {};
    {
        D2dLockGuard target_guard(g_d2d_target_mutex);
        for (u32 i = 0u; i < kMaxD2dSyscallTargets; ++i)
        {
            if (g_target_slots[i].active && g_target_slots[i].owner_pid == pid)
            {
                memory[i] = CloseSlotLocked(g_target_slots[i]);
            }
        }
    }
    for (const D2dTargetMemory& m : memory)
    {
        FreeTargetMemory(m);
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
    for (D2dTargetSlot& slot : g_target_slots)
    {
        FreeTargetMemory(slot.memory);
        slot = D2dTargetSlot{};
    }
    g_host_frees_under_lock = 0u;
    g_host_fail_pixel_alloc = false;
    g_host_memory = D2dHostMemory{};
    g_host_stop_hook = nullptr;
    g_host_pixels_worked = 0ULL;
    g_host_max_pixels_per_hold = 0ULL;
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

u32 D2dHostLivePixelBlocks() noexcept
{
    return g_host_live_pixel_blocks;
}

void D2dHostFailPixelAlloc(bool fail) noexcept
{
    g_host_fail_pixel_alloc = fail;
}

D2dHostMemory& D2dHostMachineMemory() noexcept
{
    return g_host_memory;
}

D2dHostWork D2dHostWorkDone() noexcept
{
    return D2dHostWork{g_host_pixels_worked, g_host_max_pixels_per_hold, g_host_frees_under_lock};
}

void D2dHostSetStopHook(bool (*hook)()) noexcept
{
    g_host_stop_hook = hook;
}

u64 D2dHostDispatchKernelMode(u64 pid, u64 op, u64 req_ptr, u64 req_bytes) noexcept
{
    return DispatchInternal(pid, op, req_ptr, req_bytes, false);
}

#endif

} // namespace duetos::subsystems::graphics::d2d
