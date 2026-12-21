/*
 * DuetOS — slab allocator: implementation.
 *
 * See `slab.h` for the public contract. This TU owns:
 *   - kheap-backed allocation of cache structs + per-slab blocks,
 *   - the per-cache global freelist (intrusive singly-linked
 *     through the first sizeof(void*) bytes of each free object),
 *   - the slab chain (head pointer per cache),
 *   - the boot self-test.
 *
 * State invariants (checked by SlabCheckInvariants at quiescent
 * points — self-test and post-magazine-drain in Destroy):
 *   - obj_in_use + obj_free == slabs * objects_per_slab
 *   - alloc_count >= free_count (lifetime monotonic)
 *   - (global freelist hops) + (sum of per-CPU magazine counts)
 *     == obj_free. NOTE: obj_free spans BOTH the global freelist
 *     and the magazines — the pre-magazine "free_head reachable
 *     in obj_free hops" form was stale and is not the invariant.
 *
 * The freelist is intrusive: a free object's first 8 bytes hold
 * the `next` pointer (cast through SlabFreeNode). This is safe
 * because the caller has already returned the object — the bytes
 * are owned by the cache between SlabFree and the next SlabAlloc
 * that hands them back.
 */

#include "mm/slab.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/poison.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/debug_assert.h"
#include "util/saturating.h"
#include "util/string.h"
#include "util/types.h"
#include "util/compiler.h"

namespace duetos::mm
{

namespace
{

struct SlabFreeNode
{
    SlabFreeNode* next;
};

struct Slab
{
    Slab* next;    ///< Next slab in cache->slab_head chain.
    void* base;    ///< Pointer to the kheap-backed block (== Slab struct itself,
                   ///< since the bookkeeping struct lives at the start of the
                   ///< block — saves a separate allocation).
    u32 obj_count; ///< Number of objects carved from this slab.
    u32 _pad;
};

// Per-CPU magazine size. A small power-of-two so the magazine
// itself fits in a few cache lines and the alloc/free fast path
// is a bounded handful of instructions. Bulk refill / drain on a
// magazine miss takes kMagazineSize / 2 objects so the next ~half
// magazine of operations on this CPU can stay on the fast path.
inline constexpr u32 kMagazineSize = 16;

struct MagazineFields
{
    sync::SpinLock lock; ///< Irqsave spinlock guarding this CPU's magazine against cross-CPU drain.
    u32 count;           ///< 0..kMagazineSize objects currently cached.
    u32 _pad;
    void* objs[kMagazineSize]; ///< LIFO; pop from objs[--count], push at objs[count++].
};

constexpr u64 kMagazineCacheLinePadBytes = (64 - (sizeof(MagazineFields) % 64)) % 64;

// Explicitly pad sizeof(Magazine) to a 64-byte cache-line multiple WITHOUT
// raising alignof(Magazine) / alignof(SlabCache) above KMalloc's 16-byte
// kHeapAlignment guarantee (avoiding over-aligned UB under UBSan).
struct Magazine
{
    sync::SpinLock lock; ///< Irqsave spinlock guarding this CPU's magazine against cross-CPU drain.
    u32 count;           ///< 0..kMagazineSize objects currently cached.
    u32 _pad;
    void* objs[kMagazineSize]; ///< LIFO; pop from objs[--count], push at objs[count++].
    u8 _cacheline_pad[kMagazineCacheLinePadBytes > 0 ? kMagazineCacheLinePadBytes : 1];
};

static_assert(alignof(Magazine) <= kHeapAlignment, "Magazine alignment must not exceed kHeapAlignment");
static_assert((sizeof(Magazine) % 64) == 0, "Magazine size must be a 64-byte cache-line multiple");

bool IsPowerOfTwo(u32 x)
{
    return x != 0 && (x & (x - 1)) == 0;
}

u64 RoundUp(u64 v, u64 align)
{
    return (v + align - 1) & ~(align - 1);
}

// Offset of the first object in a slab: after the Slab struct, rounded up to a
// multiple of the object size.
u64 FirstObjectOffset(u64 obj_size)
{
    return RoundUp(sizeof(Slab), obj_size);
}

constexpr u64 kRflagsIfBit = 1ULL << 9;

inline u64 ReadRflagsLocal()
{
    u64 f;
    asm volatile("pushfq; pop %0" : "=r"(f)::"memory");
    return f;
}

// IRQ-off scope guard for the magazine fast path. Disabling
// interrupts on the running CPU pins us there for the duration —
// no preemption to a different CPU mid-magazine, no IRQ handler
// stomping the magazine while we hold a half-updated count.
struct IrqOff
{
    u64 saved_rflags;
    IrqOff() : saved_rflags(ReadRflagsLocal()) { arch::Cli(); }
    ~IrqOff()
    {
        if ((saved_rflags & kRflagsIfBit) != 0)
        {
            arch::Sti();
        }
    }
    IrqOff(const IrqOff&) = delete;
    IrqOff& operator=(const IrqOff&) = delete;
};

} // namespace

struct SlabCache
{
    sched::Mutex lock;        ///< Slow-path lock for default-mode caches (sleeping).
    sync::SpinLock slow_lock; ///< Slow-path lock for irq-safe caches (irqsave spin).
    bool irq_safe;            ///< Picks which slow-path lock SlowLockGuard takes.
    const char* name;         ///< Borrowed; outlives the cache.
    u32 obj_size;             ///< Padded to `alignment`.
    u32 objects_per_slab;     ///< Computed at Create.

    Slab* slab_head;         ///< Chain of every slab owned by this cache.
    SlabFreeNode* free_head; ///< Cache-wide freelist of unused objects (mutex-protected).

    // Counters touched on both the magazine fast path (lock-free) and
    // the global slow path (under c->lock). All access goes through
    // __atomic_* with relaxed ordering — these are bookkeeping, not
    // synchronization, and a torn read of one counter can't break
    // any caller's allocation.
    u64 slabs;
    u64 obj_in_use;
    u64 obj_free;
    u64 alloc_count;
    u64 free_count;
    u64 magazine_alloc; ///< Allocs satisfied from a per-CPU magazine.
    u64 magazine_free;  ///< Frees absorbed by a per-CPU magazine.

    Magazine magazines[acpi::kMaxCpus];
};

static_assert(alignof(SlabCache) <= kHeapAlignment, "SlabCache alignment must not exceed KMalloc kHeapAlignment");

namespace
{

// Mode-dispatched slow-path lock guard. Default caches sleep on the
// per-cache mutex (unchanged v0 behaviour); irq-safe caches take the
// per-cache irqsave spinlock so the slow path is legal from IRQ
// context. One guard type instead of two code paths keeps every
// slow-path site (Alloc refill, Free drain, Destroy, invariants,
// magazine drain) mode-agnostic.
class SlowLockGuard
{
  public:
    explicit SlowLockGuard(SlabCache* c) : m_cache(c)
    {
        if (m_cache->irq_safe)
        {
            m_flags = sync::SpinLockAcquire(m_cache->slow_lock);
        }
        else
        {
            sched::MutexLock(&m_cache->lock);
        }
    }
    ~SlowLockGuard()
    {
        if (m_cache->irq_safe)
        {
            sync::SpinLockRelease(m_cache->slow_lock, m_flags);
        }
        else
        {
            sched::MutexUnlock(&m_cache->lock);
        }
    }
    SlowLockGuard(const SlowLockGuard&) = delete;
    SlowLockGuard& operator=(const SlowLockGuard&) = delete;

  private:
    SlabCache* m_cache;
    sync::IrqFlags m_flags{};
};

// Carve one fresh slab. Allocates a kSlabBytes block, places the
// Slab struct at offset 0, then slices the remainder into
// `objects_per_slab` objects threaded onto a brand-new freelist.
// Returns the head of that freelist (caller-of-this-helper splices
// it onto `c->free_head` under the cache lock).
DUETOS_NO_SANITIZE_WRAP SlabFreeNode* GrowOneSlab(SlabCache* c)
{
    void* block = KMalloc(kSlabBytes);
    if (block == nullptr)
    {
        // KMalloc OOM during slab growth — the calling cache can't
        // service its next Alloc() and the caller upstack receives
        // nullptr without any signal of why. Pin the cache name in
        // the log so a regression points at the responsible cache.
        KLOG_ONCE_WARN_V("mm/slab", "GrowOneSlab: KMalloc failed — cache cannot grow (slab bytes)", kSlabBytes);
        return nullptr;
    }

    auto* slab = static_cast<Slab*>(block);
    slab->base = block;
    slab->obj_count = c->objects_per_slab;

    const u64 first_obj = FirstObjectOffset(c->obj_size);

    // Re-derive how many objects actually fit after the slab
    // header. Build the freelist top-down so the FIRST object in
    // the slab ends up at the HEAD of the per-slab freelist;
    // alloc-then-free of N consecutive objects produces
    // sequential addresses, which is friendlier to the
    // hardware prefetcher than randomised addresses. The slab
    // freelist is then spliced onto the cache's global freelist.
    auto* base_u8 = static_cast<u8*>(block);
    SlabFreeNode* head = nullptr;
    for (u64 i = c->objects_per_slab; i-- > 0;)
    {
        auto* obj_u8 = base_u8 + first_obj + i * c->obj_size;
        // Stamp the trailing payload with the slab poison BEFORE the
        // freelist link is written, so freshly-carved objects look
        // identical to SlabFree-returned ones to the alloc-side
        // verifier. The first sizeof(SlabFreeNode) bytes are about
        // to be overwritten by the link, so don't bother poisoning
        // them.
        PoisonSlabFreedObject(obj_u8, c->obj_size, sizeof(SlabFreeNode));
        auto* node = reinterpret_cast<SlabFreeNode*>(obj_u8);
        node->next = head;
        head = node;
    }

    // Link the slab into the cache.
    slab->next = c->slab_head;
    c->slab_head = slab;
    __atomic_add_fetch(&c->slabs, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&c->obj_free, c->objects_per_slab, __ATOMIC_RELAXED);
    return head;
}

// Pop one object off the global freelist. Caller holds c->lock.
// Returns nullptr iff the freelist is empty AND a fresh slab grow
// would be required (callers that want to grow do so explicitly).
SlabFreeNode* PopGlobalFreelist(SlabCache* c)
{
    SlabFreeNode* node = c->free_head;
    if (node == nullptr)
    {
        return nullptr;
    }
    c->free_head = node->next;
    return node;
}

// Verify the three documented state invariants. Debug-only:
// compiled out in release (DEBUG_ASSERT). MUST be called with
// c->lock held AND at a quiescent point — no concurrent
// fast-path magazine activity — because the fast path mutates
// the counters and magazines outside c->lock. The self-test and
// the post-drain leg of SlabCacheDestroy satisfy both.
void SlabCheckInvariants(SlabCache* c)
{
    // [[maybe_unused]]: in release builds DEBUG_ASSERT compiles
    // out, leaving these loads (and the freelist walk below)
    // unused — the optimizer then DCEs the whole body, but the
    // attribute keeps -Werror=unused quiet in the meantime.
    [[maybe_unused]] const u64 in_use = __atomic_load_n(&c->obj_in_use, __ATOMIC_RELAXED);
    [[maybe_unused]] const u64 free = __atomic_load_n(&c->obj_free, __ATOMIC_RELAXED);
    [[maybe_unused]] const u64 slabs = __atomic_load_n(&c->slabs, __ATOMIC_RELAXED);
    [[maybe_unused]] const u64 allocs = __atomic_load_n(&c->alloc_count, __ATOMIC_RELAXED);
    [[maybe_unused]] const u64 frees = __atomic_load_n(&c->free_count, __ATOMIC_RELAXED);

    // (1) Conservation: every object carved into a slab is either
    // in use or free; none vanish, none are double-counted.
    DEBUG_ASSERT_VAL(in_use + free == slabs * c->objects_per_slab, "mm/slab",
                     "conservation: in_use + free != slabs * per_slab", in_use + free);

    // (2) Lifetime monotonicity: you cannot have freed more than
    // you ever allocated.
    DEBUG_ASSERT_VAL(allocs >= frees, "mm/slab", "lifetime: free_count > alloc_count", frees);

    // (3) Free-object accounting: the global freelist plus every
    // per-CPU magazine must hold exactly obj_free objects. Walk
    // both. A short/long walk means a lost or duplicated slot —
    // the lost-slot-collision class.
    [[maybe_unused]] u64 reachable = 0;
    for (SlabFreeNode* n = c->free_head; n != nullptr; n = n->next)
    {
        ++reachable;
        DEBUG_ASSERT_VAL(reachable <= free, "mm/slab", "freelist longer than obj_free (cycle or leak)", reachable);
    }
    for (u32 cpu = 0; cpu < acpi::kMaxCpus; ++cpu)
    {
        reachable += c->magazines[cpu].count;
    }
    DEBUG_ASSERT_VAL(reachable == free, "mm/slab", "freelist+magazines != obj_free (lost slot)", reachable);
}

// Shared Create worker. `irq_safe` selects the slow-path lock mode;
// everything else (validation, sizing, bookkeeping) is identical.
SlabCache* SlabCacheCreateCommon(const char* name, u32 obj_size, u32 alignment, bool irq_safe)
{
    if (name == nullptr || obj_size == 0)
    {
        return nullptr;
    }
    if (!IsPowerOfTwo(alignment) || alignment < 8 || alignment > 256)
    {
        return nullptr;
    }
    const u32 padded = static_cast<u32>(RoundUp(obj_size, alignment));
    if (padded > kSlabBytes / 2)
    {
        return nullptr;
    }

    auto* c = static_cast<SlabCache*>(KMalloc(sizeof(SlabCache)));
    if (c == nullptr)
    {
        return nullptr;
    }
    *c = SlabCache{};
    c->irq_safe = irq_safe;
    c->name = name;
    c->obj_size = padded;

    // Compute objects_per_slab. Each slab spends `sizeof(Slab)`
    // bytes on bookkeeping; the rest, after rounding the object
    // start up to obj_size, is the usable object area.
    const u64 first_obj_offset = FirstObjectOffset(padded);
    c->objects_per_slab = static_cast<u32>((kSlabBytes - first_obj_offset) / padded);
    if (c->objects_per_slab < 2)
    {
        // Degenerate — caller chose too-large an obj_size for
        // kSlabBytes. The Create-side guard above is meant to
        // catch this; defensive double-check.
        KFree(c);
        return nullptr;
    }

    KLOG_INFO_S("slab", "cache created", "name", name);
    return c;
}

// Drain every object from a single per-CPU magazine into `out_head` under
// that magazine's own irqsave spinlock. Never holds `SlowLockGuard` or any
// other magazine lock at the same time (acyclic, zero nesting).
u64 DrainOneMagazine(Magazine& m, SlabFreeNode*& out_head)
{
    u64 drained = 0;
    sync::SpinLockGuard mag_guard(m.lock);
    while (m.count > 0)
    {
        auto* node = static_cast<SlabFreeNode*>(m.objs[--m.count]);
        node->next = out_head;
        out_head = node;
        ++drained;
    }
    return drained;
}

} // namespace

SlabCache* SlabCacheCreate(const char* name, u32 obj_size, u32 alignment)
{
    return SlabCacheCreateCommon(name, obj_size, alignment, /*irq_safe=*/false);
}

SlabCache* SlabCacheCreateIrqSafe(const char* name, u32 obj_size, u32 alignment)
{
    return SlabCacheCreateCommon(name, obj_size, alignment, /*irq_safe=*/true);
}

void SlabCacheDestroy(SlabCache* c)
{
    if (c == nullptr)
    {
        return;
    }
    // Drain every CPU's magazine back onto the global freelist BEFORE taking
    // the slow-path lock for destruction (maintains strict zero-nesting order
    // between per-CPU magazine locks and SlowLockGuard).
    (void)SlabCacheDrainAllMagazines(c);

    {
        SlowLockGuard guard(c);

        // Magazines are now empty and the lock is held — a quiescent
        // point where the full invariant set must hold.
        SlabCheckInvariants(c);

        const u64 in_use = __atomic_load_n(&c->obj_in_use, __ATOMIC_RELAXED);
        KASSERT(in_use == 0, "slab", "Destroy with live allocations");
        Slab* s = c->slab_head;
        while (s != nullptr)
        {
            Slab* next = s->next;
            KFree(s->base);
            s = next;
        }
    }
    KFree(c);
}

void* SlabAlloc(SlabCache* c)
{
    KASSERT(c != nullptr, "slab", "SlabAlloc null cache");

    void* obj = nullptr;

    // ---- Fast path: pop from this CPU's magazine. -----------------
    // IrqOff pins us to this CPU's cache line; m.lock serialises against
    // concurrent cross-CPU SlabCacheDrainAllMagazines.
    {
        IrqOff guard;
        const u32 cpu = cpu::CurrentCpuIdOrBsp();
        if (cpu < acpi::kMaxCpus)
        {
            Magazine& m = c->magazines[cpu];
            sync::SpinLockGuard mag_guard(m.lock);
            if (m.count > 0)
            {
                obj = m.objs[--m.count];
                __atomic_sub_fetch(&c->obj_free, 1, __ATOMIC_RELAXED);
                __atomic_add_fetch(&c->obj_in_use, 1, __ATOMIC_RELAXED);
                util::SatAtomicAdd<u64>(&c->alloc_count, 1);
                util::SatAtomicAdd<u64>(&c->magazine_alloc, 1);
            }
        }
    }

    if (obj == nullptr)
    {
        // ---- Slow path: take the cache's slow-path lock (mutex or
        // irqsave spinlock by cache mode), pull a batch from the
        // global freelist into the magazine, and return the head to
        // the caller. Bulk refill (kMagazineSize / 2 objects) so the
        // next ~half-magazine of allocs on this CPU stay fast-path.
        SlabFreeNode* head = nullptr;
        SlabFreeNode* refill = nullptr;
        {
            SlowLockGuard guard(c);
            if (c->free_head == nullptr)
            {
                SlabFreeNode* fresh = GrowOneSlab(c);
                if (fresh == nullptr)
                {
                    return nullptr;
                }
                c->free_head = fresh;
            }

            head = PopGlobalFreelist(c);
            // Pull up to kMagazineSize / 2 ADDITIONAL objects into a
            // refill list. May come up short if the freelist drains; the
            // splice below copes with any count, including zero.
            u32 refill_count = 0;
            while (refill_count < kMagazineSize / 2)
            {
                SlabFreeNode* n = PopGlobalFreelist(c);
                if (n == nullptr)
                {
                    break;
                }
                n->next = refill;
                refill = n;
                ++refill_count;
            }
        }

        // Counter updates: caller's object becomes in-use (alloc),
        // refill objects stay free (their location changed, not
        // their state). Single batched atomic per counter.
        __atomic_sub_fetch(&c->obj_free, 1, __ATOMIC_RELAXED);
        __atomic_add_fetch(&c->obj_in_use, 1, __ATOMIC_RELAXED);
        util::SatAtomicAdd<u64>(&c->alloc_count, 1);

        obj = head;

        // Splice the refill list into THIS CPU's magazine. Must be
        // done with IRQs disabled so a preemption mid-splice can't
        // migrate us and corrupt the wrong magazine.
        if (refill != nullptr)
        {
            IrqOff guard;
            const u32 cpu = cpu::CurrentCpuIdOrBsp();
            if (cpu < acpi::kMaxCpus)
            {
                Magazine& m = c->magazines[cpu];
                sync::SpinLockGuard mag_guard(m.lock);
                while (refill != nullptr && m.count < kMagazineSize)
                {
                    SlabFreeNode* next = refill->next;
                    m.objs[m.count++] = refill;
                    refill = next;
                }
            }
        }

        // Magazine couldn't take everything (only happens if it was
        // already partially full from a parallel free path) — return
        // the leftovers to the global freelist. Cold path within a
        // cold path; clarity over micro-optimisation.
        if (refill != nullptr)
        {
            SlowLockGuard guard(c);
            while (refill != nullptr)
            {
                SlabFreeNode* next = refill->next;
                refill->next = c->free_head;
                c->free_head = refill;
                refill = next;
            }
        }
    }

    // Verify the trailing-payload poison before handing the object
    // out. A mismatch means something wrote into the object between
    // its last SlabFree and this SlabAlloc — i.e. a use-after-free
    // on the slab side.
    const u64 mismatch = CheckSlabFreedObjectPoison(obj, c->obj_size, sizeof(SlabFreeNode));
    if (mismatch != c->obj_size)
    {
        KLOG_WARN_S("slab", "freed-object poison mismatch", "cache", c->name);
        KASSERT(false, "slab", "use-after-free in slab object");
    }
    return obj;
}

void* SlabAllocZeroed(SlabCache* c)
{
    void* obj = SlabAlloc(c);
    if (obj == nullptr)
        return nullptr;
    // Wipe the freed-object poison pattern. SlabAlloc has already
    // verified it, so callers can trust that what gets memset to 0
    // here was unambiguously a freed (or fresh-carved) slot — no
    // live-object data leaks through.
    memset(obj, 0, c->obj_size);
    return obj;
}

void SlabFree(SlabCache* c, void* obj)
{
    if (obj == nullptr)
    {
        return;
    }
    KASSERT(c != nullptr, "slab", "SlabFree null cache");

    // Stamp the trailing payload with the slab poison BEFORE the
    // freelist link gets written into the first sizeof(SlabFreeNode)
    // bytes. Done outside any lock — the caller has already returned
    // the object to us, so the bytes are ours to scribble on.
    PoisonSlabFreedObject(obj, c->obj_size, sizeof(SlabFreeNode));

    // ---- Fast path: push into this CPU's magazine. ---------------
    {
        IrqOff guard;
        const u32 cpu = cpu::CurrentCpuIdOrBsp();
        if (cpu < acpi::kMaxCpus)
        {
            Magazine& m = c->magazines[cpu];
            sync::SpinLockGuard mag_guard(m.lock);
            if (m.count < kMagazineSize)
            {
                m.objs[m.count++] = obj;
                __atomic_sub_fetch(&c->obj_in_use, 1, __ATOMIC_RELAXED);
                __atomic_add_fetch(&c->obj_free, 1, __ATOMIC_RELAXED);
                util::SatAtomicAdd<u64>(&c->free_count, 1);
                util::SatAtomicAdd<u64>(&c->magazine_free, 1);
                return;
            }
        }
    }

    // ---- Slow path: magazine full (or no per-CPU slot). Drop into
    // the global freelist. While we hold the lock, opportunistically
    // bulk-drain half this CPU's magazine back to global so the next
    // ~half-magazine of frees on this CPU stay fast-path.
    SlabFreeNode* drain_head = nullptr;
    u32 drain_count = 0;
    {
        IrqOff guard;
        const u32 cpu = cpu::CurrentCpuIdOrBsp();
        if (cpu < acpi::kMaxCpus)
        {
            Magazine& m = c->magazines[cpu];
            sync::SpinLockGuard mag_guard(m.lock);
            while (drain_count < kMagazineSize / 2 && m.count > 0)
            {
                auto* node = static_cast<SlabFreeNode*>(m.objs[--m.count]);
                node->next = drain_head;
                drain_head = node;
                ++drain_count;
            }
        }
    }

    {
        SlowLockGuard guard(c);
        auto* node = static_cast<SlabFreeNode*>(obj);
        node->next = c->free_head;
        c->free_head = node;
        while (drain_head != nullptr)
        {
            SlabFreeNode* next = drain_head->next;
            drain_head->next = c->free_head;
            c->free_head = drain_head;
            drain_head = next;
        }
    }

    __atomic_sub_fetch(&c->obj_in_use, 1, __ATOMIC_RELAXED);
    __atomic_add_fetch(&c->obj_free, 1, __ATOMIC_RELAXED);
    util::SatAtomicAdd<u64>(&c->free_count, 1);
}

void SlabCacheDrainLocalMagazine(SlabCache* c)
{
    if (c == nullptr)
    {
        return;
    }

    SlabFreeNode* head = nullptr;
    {
        IrqOff guard;
        const u32 cpu = cpu::CurrentCpuIdOrBsp();
        if (cpu < acpi::kMaxCpus)
        {
            (void)DrainOneMagazine(c->magazines[cpu], head);
        }
    }
    if (head == nullptr)
    {
        return;
    }

    SlowLockGuard guard(c);
    while (head != nullptr)
    {
        SlabFreeNode* next = head->next;
        head->next = c->free_head;
        c->free_head = head;
        head = next;
    }
}

u64 SlabCacheDrainAllMagazines(SlabCache* c)
{
    if (c == nullptr)
    {
        return 0;
    }

    // Drain every CPU's magazine into a single private batch, acquiring and
    // releasing each magazine's own irqsave spinlock in ascending CPU order.
    // SlowLockGuard is never held across a magazine lock, preventing any
    // AB-BA inversion with fast-path alloc/free on peer CPUs.
    SlabFreeNode* head = nullptr;
    u64 total_drained = 0;
    for (u32 cpu = 0; cpu < acpi::kMaxCpus; ++cpu)
    {
        total_drained += DrainOneMagazine(c->magazines[cpu], head);
    }
    if (head == nullptr)
    {
        return 0;
    }

    SlowLockGuard guard(c);
    while (head != nullptr)
    {
        SlabFreeNode* next = head->next;
        head->next = c->free_head;
        c->free_head = head;
        head = next;
    }
    return total_drained;
}

namespace
{

// Slabs examined per lock hold while trimming. Bounds the on-stack table to
// 1 KiB and splits the work on a very large cache into several lock holds.
constexpr u32 kTrimWindow = 64;

struct TrimEntry
{
    Slab* slab;
    u32 free_objects;
    bool release;
};

// Entry whose block contains `addr`, or nullptr. `window` is sorted by slab
// address.
TrimEntry* FindTrimEntry(TrimEntry* window, u32 count, const void* addr)
{
    const u64 a = reinterpret_cast<u64>(addr);
    u32 lo = 0;
    u32 hi = count;
    while (lo < hi) // find the last slab that starts at or below `a`
    {
        const u32 mid = lo + (hi - lo) / 2;
        if (reinterpret_cast<u64>(window[mid].slab) <= a)
        {
            lo = mid + 1;
        }
        else
        {
            hi = mid;
        }
    }
    if (lo == 0 || a - reinterpret_cast<u64>(window[lo - 1].slab) >= kSlabBytes)
    {
        return nullptr;
    }
    return &window[lo - 1];
}

// Examine up to kTrimWindow slabs, starting `*skip` slabs into the chain, and
// unlink the wholly free ones together with their objects. Returns them as a
// chain through Slab::next; advances `*skip` past the slabs that stay, and
// sets `*more` if the chain goes on. `*spare_kept` records that one free slab
// has been left in place for the next burst.
//
// The whole freelist is walked under the slow-path lock. An object that is not
// on it is live or in a magazine, so a slab whose every object was seen there
// has no other user, and none can appear before the slab is unlinked.
Slab* UnlinkFreeSlabs(SlabCache* c, u64* skip, bool* spare_kept, bool* more)
{
    TrimEntry window[kTrimWindow];
    u32 count = 0;
    Slab* released = nullptr;

    SlowLockGuard guard(c);
    Slab* s = c->slab_head;
    for (u64 i = 0; i < *skip && s != nullptr; ++i)
    {
        s = s->next;
    }
    for (; s != nullptr && count < kTrimWindow; s = s->next)
    {
        u32 at = count++; // insertion sort by address
        for (; at > 0 && window[at - 1].slab > s; --at)
        {
            window[at] = window[at - 1];
        }
        window[at] = TrimEntry{s, 0, false};
    }
    *more = s != nullptr;

    for (const SlabFreeNode* n = c->free_head; n != nullptr; n = n->next)
    {
        if (TrimEntry* e = FindTrimEntry(window, count, n); e != nullptr)
        {
            ++e->free_objects;
        }
    }

    u32 release_count = 0;
    for (u32 i = 0; i < count; ++i)
    {
        TrimEntry& e = window[i];
        KASSERT(e.free_objects <= e.slab->obj_count, "slab", "trim: object on the freelist twice (double free?)");
        if (e.free_objects != e.slab->obj_count)
        {
            continue;
        }
        if (!*spare_kept)
        {
            *spare_kept = true;
            continue;
        }
        e.release = true;
        ++release_count;
    }
    *skip += count - release_count;
    if (release_count == 0)
    {
        return nullptr;
    }

    for (SlabFreeNode** link = &c->free_head; *link != nullptr;)
    {
        const TrimEntry* e = FindTrimEntry(window, count, *link);
        if (e != nullptr && e->release)
        {
            *link = (*link)->next;
        }
        else
        {
            link = &(*link)->next;
        }
    }
    for (Slab** link = &c->slab_head; *link != nullptr;)
    {
        Slab* slab = *link;
        const TrimEntry* e = FindTrimEntry(window, count, slab);
        if (e != nullptr && e->release)
        {
            *link = slab->next;
            slab->next = released;
            released = slab;
        }
        else
        {
            link = &slab->next;
        }
    }
    __atomic_sub_fetch(&c->slabs, release_count, __ATOMIC_RELAXED);
    __atomic_sub_fetch(&c->obj_free, static_cast<u64>(release_count) * c->objects_per_slab, __ATOMIC_RELAXED);
    return released;
}

// Stop if anything wrote to a freed object: the same check SlabAlloc makes,
// which would otherwise be lost with the slab.
void VerifySlabPoison(const SlabCache* c, const Slab* slab)
{
    const u8* first = static_cast<const u8*>(slab->base) + FirstObjectOffset(c->obj_size);
    for (u64 i = 0; i < slab->obj_count; ++i)
    {
        if (CheckSlabFreedObjectPoison(first + i * c->obj_size, c->obj_size, sizeof(SlabFreeNode)) != c->obj_size)
        {
            KLOG_WARN_S("slab", "freed-object poison mismatch", "cache", c->name);
            KASSERT(false, "slab", "use-after-free in slab object");
        }
    }
}

} // namespace

u64 SlabCacheTrim(SlabCache* c)
{
    if (c == nullptr)
    {
        return 0;
    }
    (void)SlabCacheDrainAllMagazines(c);

    u64 released = 0;
    u64 skip = 0;
    bool spare_kept = false;
    for (bool more = true; more;)
    {
        // Nobody else can reach these slabs any more, so checking them and
        // the KFree (which takes the heap lock) need no cache lock.
        Slab* slab = UnlinkFreeSlabs(c, &skip, &spare_kept, &more);
        while (slab != nullptr)
        {
            Slab* next = slab->next;
            VerifySlabPoison(c, slab);
            KFree(slab->base);
            ++released;
            slab = next;
        }
    }
    return released;
}

SlabStats SlabCacheStatsRead(const SlabCache* c)
{
    SlabStats s{};
    if (c == nullptr)
    {
        return s;
    }
    s.obj_size = c->obj_size;
    s.objects_per_slab = c->objects_per_slab;
    s.slabs = __atomic_load_n(&c->slabs, __ATOMIC_RELAXED);
    s.obj_in_use = __atomic_load_n(&c->obj_in_use, __ATOMIC_RELAXED);
    s.obj_free = __atomic_load_n(&c->obj_free, __ATOMIC_RELAXED);
    s.alloc_count = __atomic_load_n(&c->alloc_count, __ATOMIC_RELAXED);
    s.free_count = __atomic_load_n(&c->free_count, __ATOMIC_RELAXED);
    s.magazine_alloc = __atomic_load_n(&c->magazine_alloc, __ATOMIC_RELAXED);
    s.magazine_free = __atomic_load_n(&c->magazine_free, __ATOMIC_RELAXED);
    return s;
}

// ---------------------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------------------

void SlabSelfTest()
{
    constexpr u32 kObjSize = 64;
    constexpr u32 kAlign = 16;
    // For obj_size = 64 padded to align 16, kSlabBytes / 64 ≈ 256
    // objects per slab. Cap the test at a fixed count + a few
    // overflow slots so we span exactly two slabs without using a
    // VLA. The +4 produces one slab grow (per_slab+1) and three
    // more allocations on the second slab.
    constexpr u32 kAllocCount = (kSlabBytes / kObjSize) + 4;
    constexpr u32 kPtrsCap = kAllocCount; // compile-time bound

    SlabCache* c = SlabCacheCreate("slab-st", kObjSize, kAlign);
    KASSERT(c != nullptr, "slab", "self-test: Create failed");

    const u32 per_slab = static_cast<u32>(SlabCacheStatsRead(c).objects_per_slab);
    KASSERT(per_slab >= 2, "slab", "self-test: per_slab < 2");
    KASSERT(kAllocCount > per_slab, "slab", "self-test: alloc count must exceed per_slab to grow");

    void* ptrs[kPtrsCap];
    for (u32 i = 0; i < kAllocCount; ++i)
    {
        ptrs[i] = SlabAlloc(c);
        KASSERT(ptrs[i] != nullptr, "slab", "self-test: alloc returned null");
    }
    {
        const auto s = SlabCacheStatsRead(c);
        KASSERT(s.obj_in_use == kAllocCount, "slab", "self-test: in_use mismatch");
        KASSERT(s.slabs >= 2, "slab", "self-test: slab grow did not happen");
        KASSERT(s.alloc_count == kAllocCount, "slab", "self-test: alloc_count mismatch");
    }

    // LIFO ordering: free one, the next allocation should be the
    // exact pointer just freed.
    SlabFree(c, ptrs[kAllocCount - 1]);
    void* reuse = SlabAlloc(c);
    KASSERT(reuse == ptrs[kAllocCount - 1], "slab", "self-test: LIFO ordering broken");
    ptrs[kAllocCount - 1] = reuse;

    // Poison verification: the trailing payload of a re-allocated
    // object must come back stamped with kSlabFreedObjectPoison
    // (the freelist link occupies the first sizeof(SlabFreeNode)
    // bytes; the rest is the poison band).
    {
        const auto* probe = static_cast<const u8*>(reuse) + sizeof(void*);
        for (u32 i = 0; i < kObjSize - sizeof(void*); ++i)
        {
            KASSERT(probe[i] == kSlabFreedObjectPoison, "slab", "self-test: poison missing on reuse");
        }
    }

    // Drain everything.
    for (u32 i = 0; i < kAllocCount; ++i)
    {
        SlabFree(c, ptrs[i]);
    }
    {
        const auto s = SlabCacheStatsRead(c);
        KASSERT(s.obj_in_use == 0, "slab", "self-test: in_use != 0 after drain");
        KASSERT(s.free_count == kAllocCount + 1, "slab", "self-test: free_count mismatch");
    }

    // Cross-CPU magazine drain check: move one freed object into a remote CPU's
    // magazine slot (quiescent boot self-test) and verify SlabCacheDrainAllMagazines
    // reclaims BOTH local and remote magazines back to the global freelist.
    {
        const u32 local_cpu = cpu::CurrentCpuIdOrBsp();
        const u32 remote_cpu = (local_cpu + 1u) % static_cast<u32>(acpi::kMaxCpus);
        void* remote_obj = nullptr;
        {
            sync::SpinLockGuard local_guard(c->magazines[local_cpu].lock);
            if (c->magazines[local_cpu].count > 0)
            {
                remote_obj = c->magazines[local_cpu].objs[--c->magazines[local_cpu].count];
            }
        }
        if (remote_obj != nullptr)
        {
            sync::SpinLockGuard remote_guard(c->magazines[remote_cpu].lock);
            c->magazines[remote_cpu].objs[c->magazines[remote_cpu].count++] = remote_obj;
        }
        const u64 drained = SlabCacheDrainAllMagazines(c);
        KASSERT(drained > 0, "slab", "self-test: SlabCacheDrainAllMagazines drained 0 objects");
        for (u32 cpu = 0; cpu < acpi::kMaxCpus; ++cpu)
        {
            KASSERT(c->magazines[cpu].count == 0, "slab",
                    "self-test: magazine still non-empty after SlabCacheDrainAllMagazines");
        }
    }

    // Single-threaded here: take the lock to satisfy the
    // SlabCheckInvariants contract, then verify all three
    // documented invariants hold after a full alloc/free cycle.
    {
        SlowLockGuard guard(c);
        SlabCheckInvariants(c);
    }

    // Everything is free again: a trim keeps one slab and releases the rest,
    // and the cache still works from the one it kept.
    {
        const u64 before = SlabCacheStatsRead(c).slabs;
        const u64 released = SlabCacheTrim(c);
        const auto s = SlabCacheStatsRead(c);
        KASSERT(released == before - 1 && s.slabs == 1, "slab", "self-test: trim did not release the empty slabs");
        KASSERT(s.obj_free == per_slab, "slab", "self-test: trim left a wrong free count");
        void* again = SlabAlloc(c);
        KASSERT(again != nullptr && SlabCacheStatsRead(c).slabs == 1, "slab", "self-test: spare slab not reused");
        SlabFree(c, again);
    }

    SlabCacheDestroy(c);

    // IRQ-safe cache mode: same alloc / free / LIFO / destroy
    // contract, but the slow path serialises on the irqsave spinlock
    // instead of the sleeping mutex. The battery above already
    // exercises the shared magazine machinery; this leg pins the
    // SlowLockGuard mode dispatch (grow under the spinlock, LIFO
    // reuse via the magazine, drain + invariants + destroy).
    SlabCache* ic = SlabCacheCreateIrqSafe("slab-st-irq", kObjSize, kAlign);
    KASSERT(ic != nullptr, "slab", "self-test: CreateIrqSafe failed");
    void* irq_a = SlabAlloc(ic); // first alloc forces GrowOneSlab under the spinlock
    void* irq_b = SlabAlloc(ic);
    KASSERT(irq_a != nullptr && irq_b != nullptr, "slab", "self-test: irq-safe alloc returned null");
    SlabFree(ic, irq_b);
    void* irq_b2 = SlabAlloc(ic);
    KASSERT(irq_b2 == irq_b, "slab", "self-test: irq-safe LIFO ordering broken");
    SlabFree(ic, irq_b2);
    SlabFree(ic, irq_a);
    {
        const auto s = SlabCacheStatsRead(ic);
        KASSERT(s.obj_in_use == 0, "slab", "self-test: irq-safe in_use != 0 after drain");
    }
    {
        SlowLockGuard guard(ic);
        SlabCheckInvariants(ic);
    }
    SlabCacheDestroy(ic);

    KLOG_INFO("slab", "self-test: passed");
}

} // namespace duetos::mm
