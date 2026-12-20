#include "arch/aarch64/hw/kheap.h"

#include "arch/aarch64/hw/console.h"
#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/kstack.h"
#include "arch/aarch64/hw/percpu.h"
#include "arch/aarch64/hw/sched.h"
#include "arch/aarch64/hw/spinlock.h"
#include "arch/aarch64/hw/timer.h"
#include "arch/arch_serial.h"
#include "core/panic.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"

/*
 * DuetOS - AArch64 kernel heap (see kheap.h).
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u32 kSlabMagic = 0x534C4142u;  // "SLAB"
constexpr u32 kLargeMagic = 0x4C524745u; // "LRGE"
constexpr u64 kHeaderBytes = 128;
constexpr u32 kBitmapWords = 4;
constexpr u64 kMinClassBytes = 16;

struct PageHeader
{
    u32 magic;
    u16 cls;
    u16 in_use;
    u16 capacity;
    u16 pad0;
    u32 pad1;
    u64 frames; // large blocks only
    PageHeader* prev;
    PageHeader* next;
    u64 bitmap[kBitmapWords]; // bit set = object allocated (or past capacity)
    u8 reserved[kHeaderBytes - 72];
};
static_assert(sizeof(PageHeader) == kHeaderBytes, "heap page header must be 128 bytes");
static_assert((kPageSize - kHeaderBytes) / kMinClassBytes <= kBitmapWords * 64, "bitmap too small");

IrqSpinLock g_class_lock[kHeapClassCount];
PageHeader* g_partial[kHeapClassCount] = {}; // guarded by g_class_lock[cls]
HeapStats g_stats{};                         // relaxed atomics

void StatAdd(u64* f, u64 n = 1)
{
    __atomic_fetch_add(f, n, __ATOMIC_RELAXED);
}

void StatSub(u64* f, u64 n = 1)
{
    __atomic_fetch_sub(f, n, __ATOMIC_RELAXED);
}

u64 ClassBytes(u32 cls)
{
    return kMinClassBytes << cls;
}

u32 ClassFor(u64 bytes)
{
    u32 cls = 0;
    while (ClassBytes(cls) < bytes)
    {
        ++cls;
    }
    return cls;
}

PageHeader* HeaderOf(const void* ptr)
{
    return reinterpret_cast<PageHeader*>(reinterpret_cast<u64>(ptr) & ~(kPageSize - 1));
}

void Unlink(PageHeader* h)
{
    if (h->prev != nullptr)
    {
        h->prev->next = h->next;
    }
    else
    {
        g_partial[h->cls] = h->next;
    }
    if (h->next != nullptr)
    {
        h->next->prev = h->prev;
    }
    h->prev = nullptr;
    h->next = nullptr;
}

void PushPartial(PageHeader* h)
{
    h->prev = nullptr;
    h->next = g_partial[h->cls];
    if (h->next != nullptr)
    {
        h->next->prev = h;
    }
    g_partial[h->cls] = h;
}

PageHeader* NewSlab(u32 cls)
{
    auto frame = mm::AllocateFrame();
    if (!frame.has_value())
    {
        return nullptr;
    }
    auto* h = static_cast<PageHeader*>(PhysToVirt(frame.value()));
    *h = PageHeader{};
    h->magic = kSlabMagic;
    h->cls = static_cast<u16>(cls);
    h->capacity = static_cast<u16>((kPageSize - kHeaderBytes) / ClassBytes(cls));
    for (u32 i = h->capacity; i < kBitmapWords * 64; ++i)
    {
        h->bitmap[i / 64] |= 1ULL << (i % 64);
    }
    const u64 now = __atomic_add_fetch(&g_stats.slab_pages, 1u, __ATOMIC_RELAXED);
    u64 peak = __atomic_load_n(&g_stats.peak_slab_pages, __ATOMIC_RELAXED);
    while (now > peak && !__atomic_compare_exchange_n(&g_stats.peak_slab_pages, &peak, now, false, __ATOMIC_RELAXED,
                                                      __ATOMIC_RELAXED))
    {
    }
    return h;
}

void* AllocSlabLocked(u32 cls)
{
    PageHeader* h = g_partial[cls];
    if (h == nullptr)
    {
        h = NewSlab(cls);
        if (h == nullptr)
        {
            return nullptr;
        }
        PushPartial(h);
    }
    for (u32 w = 0; w < kBitmapWords; ++w)
    {
        const u64 avail = ~h->bitmap[w];
        if (avail == 0)
        {
            continue;
        }
        const u32 idx = w * 64 + static_cast<u32>(__builtin_ctzll(avail));
        h->bitmap[w] |= 1ULL << (idx % 64);
        if (++h->in_use == h->capacity)
        {
            Unlink(h);
        }
        StatAdd(&g_stats.live_objects);
        return reinterpret_cast<u8*>(h) + kHeaderBytes + static_cast<u64>(idx) * ClassBytes(cls);
    }
    core::PanicWithValue("mm/kheap-a64", "partial slab has no free object", reinterpret_cast<u64>(h));
}

bool InDirectMap(u64 p)
{
    // The direct map ends well below the kernel-stack window.
    return p >= kPhysMapBase && p < kKstackVBase;
}

// Classify without side effects. `*out_idx` is the slab object index.
// For a slab pointer the caller holds g_class_lock[(*out_h)->cls].
HeapPtrCheck CheckLocked(const void* ptr, PageHeader** out_h, u32* out_idx)
{
    const u64 p = reinterpret_cast<u64>(ptr);
    if (!InDirectMap(p))
    {
        return HeapPtrCheck::kNotHeap;
    }
    PageHeader* h = HeaderOf(ptr);
    *out_h = h;
    if (h->magic == kLargeMagic)
    {
        return (p == reinterpret_cast<u64>(h) + kHeaderBytes) ? HeapPtrCheck::kLiveLarge : HeapPtrCheck::kNotHeap;
    }
    if (h->magic != kSlabMagic || h->cls >= kHeapClassCount)
    {
        return HeapPtrCheck::kNotHeap;
    }
    const u64 off = p - reinterpret_cast<u64>(h);
    const u64 size = ClassBytes(h->cls);
    if (off < kHeaderBytes || ((off - kHeaderBytes) % size) != 0)
    {
        return HeapPtrCheck::kNotHeap;
    }
    const u64 idx = (off - kHeaderBytes) / size;
    if (idx >= h->capacity)
    {
        return HeapPtrCheck::kNotHeap;
    }
    *out_idx = static_cast<u32>(idx);
    return ((h->bitmap[idx / 64] >> (idx % 64)) & 1ULL) != 0 ? HeapPtrCheck::kLiveSlab : HeapPtrCheck::kFree;
}

u64 g_lcg = 0x2545F4914F6CDD1DULL;

u64 NextRand()
{
    g_lcg = g_lcg * 6364136223846793005ULL + 1442695040888963407ULL;
    return g_lcg >> 33;
}

// Unlocked peek at the slab class of `ptr` (which class lock to take);
// kHeapClassCount if it does not look like a slab object.
u32 PeekClass(const void* ptr)
{
    const u64 p = reinterpret_cast<u64>(ptr);
    if (!InDirectMap(p))
    {
        return kHeapClassCount;
    }
    const PageHeader* h = HeaderOf(ptr);
    if (__atomic_load_n(&h->magic, __ATOMIC_ACQUIRE) != kSlabMagic)
    {
        return kHeapClassCount;
    }
    const u16 cls = __atomic_load_n(&h->cls, __ATOMIC_RELAXED);
    return (cls < kHeapClassCount) ? cls : kHeapClassCount;
}

IrqSpinLock g_test_lock;
SpinLock g_test_raw;

bool IrqsMasked()
{
    return IrqsMaskedNow(); // PSTATE.I or, in pseudo-NMI mode, the PMR
}

void SpinFor(u64 counter_ticks)
{
    const u64 end = DUETOS_A64_READ_SYSREG(cntvct_el0) + counter_ticks;
    while (DUETOS_A64_READ_SYSREG(cntvct_el0) < end)
    {
        asm volatile("yield" ::: "memory");
    }
}

} // namespace

void* HeapAlloc(u64 bytes)
{
    if (bytes == 0)
    {
        return nullptr;
    }
    if (bytes <= kHeapMaxSlabObject)
    {
        const u32 cls = ClassFor(bytes);
        void* p = nullptr;
        {
            IrqSpinGuard guard(g_class_lock[cls]);
            p = AllocSlabLocked(cls);
        }
        if (p != nullptr)
        {
            StatAdd(&g_stats.total_allocs);
        }
        return p;
    }
    if (bytes > (~0ULL - kHeaderBytes - kPageSize))
    {
        return nullptr;
    }
    const u64 frames = (bytes + kHeaderBytes + kPageSize - 1) / kPageSize;
    auto run = mm::AllocateContiguousFrames(frames);
    if (!run.has_value())
    {
        return nullptr;
    }
    auto* h = static_cast<PageHeader*>(PhysToVirt(run.value()));
    *h = PageHeader{};
    h->frames = frames;
    __atomic_store_n(&h->magic, kLargeMagic, __ATOMIC_RELEASE);
    StatAdd(&g_stats.large_blocks);
    StatAdd(&g_stats.large_frames, frames);
    StatAdd(&g_stats.total_allocs);
    return reinterpret_cast<u8*>(h) + kHeaderBytes;
}

void HeapFree(void* ptr)
{
    if (ptr == nullptr)
    {
        return;
    }
    const u64 p = reinterpret_cast<u64>(ptr);
    PageHeader* lh = HeaderOf(ptr);
    if (InDirectMap(p) && p == reinterpret_cast<u64>(lh) + kHeaderBytes &&
        __atomic_load_n(&lh->magic, __ATOMIC_ACQUIRE) == kLargeMagic)
    {
        // Large block: the caller owns it; retiring the magic atomically
        // turns a racing double free into a clean panic.
        u32 expected = kLargeMagic;
        if (!__atomic_compare_exchange_n(&lh->magic, &expected, 0u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        {
            core::PanicWithValue("mm/kheap-a64", "KFree: double free", p);
        }
        const u64 frames = lh->frames;
        StatSub(&g_stats.large_blocks);
        StatSub(&g_stats.large_frames, frames);
        StatAdd(&g_stats.total_frees);
        mm::FreeContiguousFrames(reinterpret_cast<u64>(lh) - kPhysMapBase, frames);
        return;
    }
    const u32 cls = PeekClass(ptr);
    if (cls >= kHeapClassCount)
    {
        core::PanicWithValue("mm/kheap-a64", "KFree: pointer not from the heap", p);
    }
    const u64 daif = g_class_lock[cls].LockIrqSave();
    PageHeader* h = nullptr;
    u32 idx = 0;
    const HeapPtrCheck c = CheckLocked(ptr, &h, &idx);
    if (c != HeapPtrCheck::kLiveSlab || h->cls != cls)
    {
        g_class_lock[cls].UnlockIrqRestore(daif);
        core::PanicWithValue("mm/kheap-a64",
                             c == HeapPtrCheck::kFree ? "KFree: double free" : "KFree: pointer not from the heap", p);
    }
    const bool was_full = h->in_use == h->capacity;
    h->bitmap[idx / 64] &= ~(1ULL << (idx % 64));
    --h->in_use;
    StatSub(&g_stats.live_objects);
    StatAdd(&g_stats.total_frees);
    if (h->in_use == 0)
    {
        if (!was_full)
        {
            Unlink(h);
        }
        __atomic_store_n(&h->magic, 0u, __ATOMIC_RELEASE);
        StatSub(&g_stats.slab_pages);
        g_class_lock[cls].UnlockIrqRestore(daif);
        mm::FreeFrame(reinterpret_cast<u64>(h) - kPhysMapBase);
        return;
    }
    if (was_full)
    {
        PushPartial(h);
    }
    g_class_lock[cls].UnlockIrqRestore(daif);
}

HeapPtrCheck HeapCheck(const void* ptr)
{
    PageHeader* h = nullptr;
    u32 idx = 0;
    const u32 cls = PeekClass(ptr);
    if (cls >= kHeapClassCount)
    {
        return CheckLocked(ptr, &h, &idx); // large block or not heap: no slab state to lock
    }
    IrqSpinGuard guard(g_class_lock[cls]);
    const HeapPtrCheck c = CheckLocked(ptr, &h, &idx);
    return (c == HeapPtrCheck::kLiveSlab || c == HeapPtrCheck::kFree) && h->cls != cls ? HeapPtrCheck::kNotHeap : c;
}

HeapStats HeapGetStats()
{
    HeapStats s{};
    s.slab_pages = __atomic_load_n(&g_stats.slab_pages, __ATOMIC_RELAXED);
    s.large_blocks = __atomic_load_n(&g_stats.large_blocks, __ATOMIC_RELAXED);
    s.large_frames = __atomic_load_n(&g_stats.large_frames, __ATOMIC_RELAXED);
    s.live_objects = __atomic_load_n(&g_stats.live_objects, __ATOMIC_RELAXED);
    s.total_allocs = __atomic_load_n(&g_stats.total_allocs, __ATOMIC_RELAXED);
    s.total_frees = __atomic_load_n(&g_stats.total_frees, __ATOMIC_RELAXED);
    s.peak_slab_pages = __atomic_load_n(&g_stats.peak_slab_pages, __ATOMIC_RELAXED);
    return s;
}

namespace
{

constexpr u32 kSmpRounds = 400;
constexpr u32 kSmpBatch = 16;

struct SmpHeapShared
{
    u32 corruptions;
    u32 alloc_failures;
    u64 ops;
};

SmpHeapShared g_smp_heap{};

void HeapHammerMain(void* arg)
{
    const u64 tag = reinterpret_cast<u64>(arg);
    u64 rng = 0x9E3779B97F4A7C15ULL * (tag + 1);
    void* ptrs[kSmpBatch] = {};
    u64 sizes[kSmpBatch] = {};
    u64 ops = 0;
    for (u32 r = 0; r < kSmpRounds; ++r)
    {
        for (u32 i = 0; i < kSmpBatch; ++i)
        {
            rng = rng * 6364136223846793005ULL + 1442695040888963407ULL;
            sizes[i] = 1 + (rng >> 33) % kHeapMaxSlabObject;
            ptrs[i] = HeapAlloc(sizes[i]);
            if (ptrs[i] == nullptr)
            {
                __atomic_fetch_add(&g_smp_heap.alloc_failures, 1u, __ATOMIC_RELAXED);
                continue;
            }
            auto* b = static_cast<u8*>(ptrs[i]);
            for (u64 j = 0; j < sizes[i]; j += 7)
            {
                b[j] = static_cast<u8>(tag * 37u + i + j);
            }
        }
        for (u32 i = 0; i < kSmpBatch; ++i)
        {
            if (ptrs[i] == nullptr)
            {
                continue;
            }
            const auto* b = static_cast<const u8*>(ptrs[i]);
            for (u64 j = 0; j < sizes[i]; j += 7)
            {
                if (b[j] != static_cast<u8>(tag * 37u + i + j))
                {
                    __atomic_fetch_add(&g_smp_heap.corruptions, 1u, __ATOMIC_RELAXED);
                    break;
                }
            }
            HeapFree(ptrs[i]);
            ops += 2;
        }
    }
    __atomic_fetch_add(&g_smp_heap.ops, ops, __ATOMIC_RELAXED);
}

} // namespace

bool HeapSmpSelfTest()
{
    const u32 ncpu = CpuCountOnline();
    const u64 frames0 = mm::FreeFramesCount();
    const HeapStats s0 = HeapGetStats();
    g_smp_heap = SmpHeapShared{};
    Thread* threads[kMaxCpus] = {};
    for (u32 i = 0; i < ncpu; ++i)
    {
        threads[i] = ThreadCreate("heap-smp", &HeapHammerMain, reinterpret_cast<void*>(static_cast<u64>(i)), i);
        if (threads[i] == nullptr)
        {
            ConsoleWrite("[heap] per-class locks FAIL: thread creation\n");
            return false;
        }
    }
    const u64 frames_with_threads = mm::FreeFramesCount();
    for (u32 i = 0; i < ncpu; ++i)
    {
        ThreadStart(threads[i]);
    }
    for (u32 i = 0; i < ncpu; ++i)
    {
        (void)Join(threads[i]);
    }
    const HeapStats s1 = HeapGetStats();
    const bool ok = g_smp_heap.corruptions == 0 && g_smp_heap.alloc_failures == 0 &&
                    g_smp_heap.ops == static_cast<u64>(ncpu) * kSmpRounds * kSmpBatch * 2 &&
                    s1.live_objects == s0.live_objects && s1.slab_pages == s0.slab_pages &&
                    mm::FreeFramesCount() == frames0 && frames_with_threads <= frames0;
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[heap] per-class locks PASS: " : "[heap] per-class locks FAIL: ");
        ConsoleWriteDec(ncpu);
        ConsoleWrite(" CPUs x ");
        ConsoleWriteDec(kSmpRounds);
        ConsoleWrite(" rounds x ");
        ConsoleWriteDec(kSmpBatch);
        ConsoleWrite(" objects (1..2048 B, all 8 classes) alloc/fill/verify/free concurrently: ");
        ConsoleWriteDec(g_smp_heap.ops);
        ConsoleWrite(" ops, ");
        ConsoleWriteDec(g_smp_heap.corruptions);
        ConsoleWrite(" corruptions; slabs and frames back to baseline\n");
    }
    return ok;
}

bool HeapSelfTest()
{
    constexpr u32 kPerClass = 64;
    constexpr u32 kTotal = kHeapClassCount * kPerClass;
    static void* ptrs[kTotal];
    static u64 sizes[kTotal];
    const u64 base_frames = mm::FreeFramesCount();
    const HeapStats s0 = HeapGetStats();
    bool ok = HeapAlloc(0) == nullptr;

    for (u32 c = 0; ok && c < kHeapClassCount; ++c)
    {
        const u64 lo = (c == 0) ? 1 : ClassBytes(c - 1) + 1;
        const u64 hi = ClassBytes(c);
        for (u32 k = 0; ok && k < kPerClass; ++k)
        {
            const u32 i = c * kPerClass + k;
            sizes[i] = lo + NextRand() % (hi - lo + 1);
            ptrs[i] = HeapAlloc(sizes[i]);
            const u64 p = reinterpret_cast<u64>(ptrs[i]);
            ok = p != 0 && (p % 16) == 0 && (c < 2 || (p % 64) == 0);
            for (u64 j = 0; ok && j < sizes[i]; ++j)
            {
                static_cast<u8*>(ptrs[i])[j] = static_cast<u8>(i * 31u + j);
            }
        }
    }
    const u64 peak_pages = HeapGetStats().slab_pages - s0.slab_pages;
    for (u32 i = 0; ok && i < kTotal; ++i)
    {
        for (u64 j = 0; ok && j < sizes[i]; ++j)
        {
            ok = static_cast<const u8*>(ptrs[i])[j] == static_cast<u8>(i * 31u + j);
        }
        ok = ok && HeapCheck(ptrs[i]) == HeapPtrCheck::kLiveSlab;
    }
    // Interleaved frees: odd first (slabs go partial), verify the even
    // survivors, then even (slabs empty and return to the PMM).
    for (u32 i = 1; ok && i < kTotal; i += 2)
    {
        HeapFree(ptrs[i]);
    }
    // Class 0: one slab holds all 64, still alive with the evens.
    ok = ok && HeapCheck(ptrs[1]) == HeapPtrCheck::kFree && HeapCheck(ptrs[0]) == HeapPtrCheck::kLiveSlab;
    for (u32 i = 0; ok && i < kTotal; i += 2)
    {
        for (u64 j = 0; ok && j < sizes[i]; ++j)
        {
            ok = static_cast<const u8*>(ptrs[i])[j] == static_cast<u8>(i * 31u + j);
        }
    }
    for (u32 i = 0; ok && i < kTotal; i += 2)
    {
        HeapFree(ptrs[i]);
    }
    // Large block: 12 KiB + 5 needs 4 frames with the header.
    const u64 before_large = mm::FreeFramesCount();
    void* big = ok ? HeapAlloc(3 * kPageSize + 5) : nullptr;
    ok = ok && big != nullptr && (reinterpret_cast<u64>(big) % 64) == 0 && before_large - mm::FreeFramesCount() == 4 &&
         HeapCheck(big) == HeapPtrCheck::kLiveLarge;
    for (u64 j = 0; ok && j < 3 * kPageSize + 5; ++j)
    {
        static_cast<u8*>(big)[j] = static_cast<u8>(j * 13u);
    }
    for (u64 j = 0; ok && j < 3 * kPageSize + 5; ++j)
    {
        ok = static_cast<const u8*>(big)[j] == static_cast<u8>(j * 13u);
    }
    if (big != nullptr)
    {
        HeapFree(big);
    }
    u64 stack_word = 0;
    ok = ok && HeapCheck(&stack_word) == HeapPtrCheck::kNotHeap;
    const HeapStats s1 = HeapGetStats();
    ok = ok && s1.slab_pages == s0.slab_pages && s1.live_objects == s0.live_objects &&
         s1.large_blocks == s0.large_blocks && mm::FreeFramesCount() == base_frames;
    if (!ok)
    {
        ConsoleWrite("[heap] selftest FAIL (slab pages ");
        ConsoleWriteDec(s1.slab_pages);
        ConsoleWrite(", live objects ");
        ConsoleWriteDec(s1.live_objects);
        ConsoleWrite(")\n");
        return false;
    }
    {
        arch::SerialLineGuard line;
        ConsoleWrite("[heap] selftest PASS: ");
        ConsoleWriteDec(kTotal);
        ConsoleWrite(" allocs over ");
        ConsoleWriteDec(kHeapClassCount);
        ConsoleWrite(" size classes (16..2048 B, ");
        ConsoleWriteDec(peak_pages);
        ConsoleWrite(" slab pages) + 12 KiB large block, interleaved frees, data intact; frames back to baseline ");
        ConsoleWriteDec(base_frames);
        ConsoleWrite("\n");
    }
    return true;
}

bool SpinLockSelfTest()
{
    if (IrqsMasked())
    {
        ConsoleWrite("[spinlock] selftest FAIL: needs IRQs enabled on entry\n");
        return false;
    }
    const u64 freq = TimerFrequencyHz();
    // Hold for ~3 tick periods with IRQs masked: no tick may land.
    const u64 daif = g_test_lock.LockIrqSave();
    const bool masked_inside = IrqsMasked() && g_test_lock.IsLocked();
    const u64 t0 = TimerTicks();
    SpinFor(freq / 33);
    const u64 t1 = TimerTicks();
    const bool try_free_lock = g_test_raw.TryLock();
    const bool try_held_lock = g_test_raw.TryLock();
    g_test_raw.Unlock();
    g_test_lock.UnlockIrqRestore(daif);
    const bool enabled_after = !IrqsMasked() && !g_test_lock.IsLocked();
    // The pending tick fires right after the restore.
    const u64 deadline = DUETOS_A64_READ_SYSREG(cntvct_el0) + freq / 2;
    while (TimerTicks() == t1 && DUETOS_A64_READ_SYSREG(cntvct_el0) < deadline)
    {
        asm volatile("yield" ::: "memory");
    }
    const u64 t2 = TimerTicks();
    // Entered masked: must leave masked.
    const u64 outer = IrqSaveDisable();
    const u64 inner = g_test_lock.LockIrqSave();
    g_test_lock.UnlockIrqRestore(inner);
    const bool still_masked = IrqsMasked();
    IrqRestore(outer);

    const bool ok = masked_inside && t1 == t0 && try_free_lock && !try_held_lock && enabled_after && t2 > t1 &&
                    still_masked && !IrqsMasked();
    {
        arch::SerialLineGuard line;
        ConsoleWrite(ok ? "[spinlock] selftest PASS: " : "[spinlock] selftest FAIL: ");
        ConsoleWriteDec(t1 - t0);
        ConsoleWrite(" ticks during a 30 ms IRQ-masked hold, ");
        ConsoleWriteDec(t2 - t1);
        ConsoleWrite(" pending tick(s) delivered on restore; masked-on-entry stays masked; TryLock exclusive\n");
    }
    return ok;
}

} // namespace duetos::arch::aarch64::hw

// ---------------------------------------------------------------------------
// Arch-neutral heap API (mm/kheap.h) on aarch64.
// ---------------------------------------------------------------------------
namespace duetos::mm
{

void* KMalloc(u64 bytes)
{
    return ::duetos::arch::aarch64::hw::HeapAlloc(bytes);
}

void KFree(void* ptr)
{
    ::duetos::arch::aarch64::hw::HeapFree(ptr);
}

} // namespace duetos::mm
