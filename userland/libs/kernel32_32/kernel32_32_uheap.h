/*
 * userland/libs/kernel32_32/kernel32_32_uheap.h
 *
 * Growable private heaps for the i386 kernel32 (HeapCreate with
 * dwMaximumSize == 0). Pure and freestanding: every OS service comes in
 * through K32HeapOps, so tests/host/test_kernel32_32_uheap.cpp drives the
 * same code on the host.
 *
 * WHY
 * ---
 * The kernel's SYS_HEAPEX_CREATE arenas are fixed size (one 1 MiB slot),
 * so a growable HeapCreate used to alias the process heap: the static
 * CRT's "private" main heap was the process heap, HeapDestroy reclaimed
 * nothing and two growable heaps were not isolated. This allocator gives
 * each growable heap its own memory.
 *
 * LAYOUT
 * ------
 * A heap is a list of segments, each one VirtualAlloc reservation
 * (reserve + commit). The first segment starts with the K32Heap header;
 * its address is the HEAP handle. Every segment then has a K32HSeg header
 * followed by a contiguous run of blocks:
 *
 *   [K32Heap (first segment only)][K32HSeg][block][block]...[block LAST]
 *
 * Block = 16-byte header + payload, 16-byte granularity, so payloads are
 * 16-byte aligned (Windows x86 guarantees 8). Header: prev_size (physical
 * predecessor, 0 for the first block of a segment), size|flags (BUSY,
 * LAST), requested bytes (what HeapSize reports) and an address-keyed tag
 * that HeapFree / HeapSize / HeapReAlloc / HeapValidate check before
 * trusting anything. Free blocks keep doubly linked bin links in their
 * payload.
 *
 * Bins: 32 power-of-two classes (bin i holds sizes in [2^i, 2^(i+1))),
 * plus a non-empty bitmap. Allocation is first-fit inside the request's
 * own class (bounded scan), else the head of the next non-empty larger
 * class, else a new segment. Frees coalesce with both physical
 * neighbours; a non-first segment that becomes entirely free is released.
 *
 * REGION BUDGET
 * -------------
 * The kernel tracks at most 256 VirtualAlloc regions per process
 * (Process::kWin32VmapRegionCap) and commits at most 64 MiB per call.
 * Segments therefore start at max(dwInitialSize, 1 MiB) and double up to
 * 64 MiB, so a heap reaches the whole 256 MiB PE32 VirtualAlloc window in
 * about a dozen regions; a request larger than the next segment gets a
 * segment of its own size (the "large block" case, released on free).
 *
 * CONCURRENCY
 * -----------
 * Each heap has a recursive spin lock (owner TID + depth) so HeapLock /
 * HeapWalk / HeapUnlock compose with the allocation calls on the same
 * thread. HEAP_NO_SERIALIZE (heap or per call) skips it, as on Windows.
 * HeapLock always takes it.
 *
 * Ownership: the heap owns its segments; HeapDestroy releases them all.
 * Nothing here allocates outside the heap's own segments.
 */

#ifndef DUETOS_KERNEL32_32_UHEAP_H
#define DUETOS_KERNEL32_32_UHEAP_H

#ifdef __cplusplus
extern "C"
{
#endif

    typedef unsigned int k32h_u32;

/* Pointer-sized integer, atomics and bit scan: GNU builtins for clang /
 * GCC (the freestanding DLL and the Linux host tests); Interlocked /
 * _BitScanForward intrinsics for an MSVC host-test build. */
#if defined(_MSC_VER) && !defined(__clang__)
#ifdef _WIN64
    typedef unsigned __int64 k32h_uptr;
#else
    typedef unsigned int k32h_uptr;
#endif
    long _InterlockedCompareExchange(long volatile* dst, long xchg, long cmp);
    long _InterlockedExchange(long volatile* dst, long value);
    unsigned char _BitScanForward(unsigned long* index, unsigned long mask);
#pragma intrinsic(_InterlockedCompareExchange, _InterlockedExchange, _BitScanForward)
#define K32H_LOAD_U32(p) ((k32h_u32)_InterlockedCompareExchange((long volatile*)(p), 0, 0))
#define K32H_STORE_U32(p, v) ((void)_InterlockedExchange((long volatile*)(p), (long)(v)))
#define K32H_CAS_U32(p, cmp, xchg)                                                                                     \
    ((k32h_u32)_InterlockedCompareExchange((long volatile*)(p), (long)(xchg), (long)(cmp)) == (k32h_u32)(cmp))
    static inline k32h_u32 k32h_ctz(k32h_u32 v)
    {
        unsigned long i = 0;
        (void)_BitScanForward(&i, v);
        return (k32h_u32)i;
    }
#else
typedef __UINTPTR_TYPE__ k32h_uptr;
#define K32H_LOAD_U32(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define K32H_STORE_U32(p, v) __atomic_store_n((p), (k32h_u32)(v), __ATOMIC_RELEASE)
#define K32H_CAS_U32(p, cmp, xchg) k32h_cas_u32_gnu((p), (cmp), (xchg))
static inline int k32h_cas_u32_gnu(k32h_u32* p, k32h_u32 cmp, k32h_u32 xchg)
{
    return __atomic_compare_exchange_n(p, &cmp, xchg, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED) ? 1 : 0;
}
static inline k32h_u32 k32h_ctz(k32h_u32 v)
{
    return (k32h_u32)__builtin_ctz(v);
}
#endif

/* Win32 values (winnt.h / minwinbase.h). */
#define K32H_HEAP_NO_SERIALIZE 0x00000001u
#define K32H_HEAP_GENERATE_EXCEPTIONS 0x00000004u
#define K32H_HEAP_ZERO_MEMORY 0x00000008u
#define K32H_HEAP_REALLOC_IN_PLACE_ONLY 0x00000010u
#define K32H_HEAP_CREATE_ENABLE_EXECUTE 0x00040000u
#define K32H_PROCESS_HEAP_REGION 0x0001u
#define K32H_PROCESS_HEAP_ENTRY_BUSY 0x0004u

#define K32H_GRAN 16u
#define K32H_HDR 16u
#define K32H_MIN_BLOCK 32u
#define K32H_BINS 32u
#define K32H_FLAG_BUSY 0x1u
#define K32H_FLAG_LAST 0x2u
#define K32H_FLAG_MASK 0xFu
#define K32H_HEAP_MAGIC 0x50414548u /* 'HEAP' */
#define K32H_SEG_MAGIC 0x47455348u  /* 'HSEG' */
#define K32H_TAG_BUSY 0xB5A1C0DEu
#define K32H_TAG_FREE 0xF4EEB10Cu
#define K32H_MIN_SEGMENT (1u << 20)  /* 1 MiB */
#define K32H_MAX_GROWTH (64u << 20)  /* 64 MiB: the kernel's per-call commit cap */
#define K32H_SEG_ROUND (64u << 10)   /* 64 KiB allocation granularity */
#define K32H_MAX_REQUEST 0x7FFE0000u /* larger requests fail outright */
#define K32H_BIN_SCAN 64u            /* first-fit scan bound inside one bin */

    /* OS services. `reserve` returns `bytes` of zeroed, committed,
     * read-write (or RWX when exec) memory or 0; `release` frees a whole
     * reservation; `tid` names the calling thread (never 0); `yield`
     * gives up the CPU while a lock is contended. */
    typedef struct K32HeapOps
    {
        void* (*reserve)(k32h_u32 bytes, int exec);
        void (*release)(void* base, k32h_u32 bytes);
        k32h_u32 (*tid)(void);
        void (*yield)(void);
    } K32HeapOps;

    typedef struct K32HBlock
    {
        k32h_u32 prev_size;
        k32h_u32 size_flags;
        k32h_u32 req;
        k32h_u32 tag;
    } K32HBlock;

    /* Free-block links live in the payload. */
    typedef struct K32HFreeLinks
    {
        K32HBlock* next;
        K32HBlock* prev;
    } K32HFreeLinks;

    typedef struct K32HSeg
    {
        k32h_u32 magic;
        k32h_u32 size; /* bytes of the reservation */
        void* base;    /* reservation base (== the heap for the first segment) */
        struct K32HSeg* next;
        struct K32HSeg* prev;
        k32h_u32 index;
    } K32HSeg;

    typedef struct K32Heap
    {
        k32h_u32 magic;
        k32h_u32 options; /* HeapCreate flOptions */
        k32h_u32 lock_owner;
        k32h_u32 lock_depth;
        K32HSeg* segs; /* first segment (the one holding this header) */
        k32h_u32 seg_count;
        k32h_u32 next_seg_bytes;
        k32h_u32 bin_map;
        k32h_u32 next_index;
        K32HBlock* bins[K32H_BINS];
    } K32Heap;

    /* PROCESS_HEAP_ENTRY (minwinbase.h); 28 bytes on i386. */
    typedef struct K32HeapEntry
    {
        void* lpData;
        k32h_u32 cbData;
        unsigned char cbOverhead;
        unsigned char iRegionIndex;
        unsigned short wFlags;
        union
        {
            struct
            {
                void* hMem;
                k32h_u32 dwReserved[3];
            } Block;
            struct
            {
                k32h_u32 dwCommittedSize;
                k32h_u32 dwUnCommittedSize;
                void* lpFirstBlock;
                void* lpLastBlock;
            } Region;
        } u;
    } K32HeapEntry;

#define K32H_ROUND(x, a) (((x) + ((a) - 1u)) & ~((a) - 1u))
#define K32H_HEAP_HDR K32H_ROUND((k32h_u32)sizeof(K32Heap), K32H_GRAN)
#define K32H_SEG_HDR K32H_ROUND((k32h_u32)sizeof(K32HSeg), K32H_GRAN)

    /* ---------------- small helpers ---------------- */

    static inline k32h_u32 k32h_bsize(const K32HBlock* b)
    {
        return b->size_flags & ~K32H_FLAG_MASK;
    }

    static inline int k32h_busy(const K32HBlock* b)
    {
        return (b->size_flags & K32H_FLAG_BUSY) != 0u;
    }

    static inline int k32h_last(const K32HBlock* b)
    {
        return (b->size_flags & K32H_FLAG_LAST) != 0u;
    }

    static inline k32h_u32 k32h_tag(const K32HBlock* b, k32h_u32 kind)
    {
        return kind ^ (k32h_u32)(k32h_uptr)b;
    }

    static inline K32HBlock* k32h_next(K32HBlock* b)
    {
        return (K32HBlock*)((unsigned char*)b + k32h_bsize(b));
    }

    static inline K32HBlock* k32h_prev(K32HBlock* b)
    {
        return (K32HBlock*)((unsigned char*)b - b->prev_size);
    }

    static inline K32HFreeLinks* k32h_links(K32HBlock* b)
    {
        return (K32HFreeLinks*)((unsigned char*)b + K32H_HDR);
    }

    static inline K32HBlock* k32h_seg_first(K32HSeg* s)
    {
        return (K32HBlock*)((unsigned char*)s + K32H_SEG_HDR);
    }

    static inline unsigned char* k32h_seg_end(const K32HSeg* s)
    {
        return (unsigned char*)s->base + s->size;
    }

    static inline k32h_u32 k32h_bin_of(k32h_u32 size)
    {
        k32h_u32 i = 31u;
        while (i > 0u && (size >> i) == 0u)
            --i;
        return i;
    }

    static inline void k32h_zero(void* p, k32h_u32 n)
    {
        volatile unsigned char* d = (volatile unsigned char*)p;
        for (k32h_u32 i = 0u; i < n; ++i)
            d[i] = 0u;
    }

    static inline void k32h_copy(void* dst, const void* src, k32h_u32 n)
    {
        volatile unsigned char* d = (volatile unsigned char*)dst;
        const unsigned char* s = (const unsigned char*)src;
        for (k32h_u32 i = 0u; i < n; ++i)
            d[i] = s[i];
    }

    /* ---------------- lock ---------------- */

    static inline int k32h_serialized(const K32Heap* h, k32h_u32 flags)
    {
        return ((h->options | flags) & K32H_HEAP_NO_SERIALIZE) == 0u;
    }

    static inline void k32h_lock(K32Heap* h, const K32HeapOps* ops)
    {
        const k32h_u32 me = ops->tid();
        if (K32H_LOAD_U32(&h->lock_owner) == me)
        {
            ++h->lock_depth;
            return;
        }
        for (;;)
        {
            if (K32H_CAS_U32(&h->lock_owner, 0u, me))
                break;
            if (ops->yield != 0)
                ops->yield();
        }
        h->lock_depth = 1u;
    }

    /* Returns 0 when the caller does not own the lock. */
    static inline int k32h_unlock(K32Heap* h, const K32HeapOps* ops)
    {
        if (K32H_LOAD_U32(&h->lock_owner) != ops->tid() || h->lock_depth == 0u)
            return 0;
        if (--h->lock_depth == 0u)
            K32H_STORE_U32(&h->lock_owner, 0u);
        return 1;
    }

    /* ---------------- bins ---------------- */

    static inline void k32h_bin_insert(K32Heap* h, K32HBlock* b)
    {
        const k32h_u32 i = k32h_bin_of(k32h_bsize(b));
        K32HFreeLinks* l = k32h_links(b);
        l->prev = (K32HBlock*)0;
        l->next = h->bins[i];
        if (h->bins[i] != (K32HBlock*)0)
            k32h_links(h->bins[i])->prev = b;
        h->bins[i] = b;
        h->bin_map |= 1u << i;
        b->tag = k32h_tag(b, K32H_TAG_FREE);
    }

    static inline void k32h_bin_remove(K32Heap* h, K32HBlock* b)
    {
        const k32h_u32 i = k32h_bin_of(k32h_bsize(b));
        K32HFreeLinks* l = k32h_links(b);
        if (l->prev != (K32HBlock*)0)
            k32h_links(l->prev)->next = l->next;
        else
            h->bins[i] = l->next;
        if (l->next != (K32HBlock*)0)
            k32h_links(l->next)->prev = l->prev;
        if (h->bins[i] == (K32HBlock*)0)
            h->bin_map &= ~(1u << i);
    }

    static inline K32HBlock* k32h_bin_take(K32Heap* h, k32h_u32 need)
    {
        const k32h_u32 first = k32h_bin_of(need);
        K32HBlock* b = h->bins[first];
        for (k32h_u32 n = 0u; b != (K32HBlock*)0 && n < K32H_BIN_SCAN; ++n)
        {
            if (k32h_bsize(b) >= need)
            {
                k32h_bin_remove(h, b);
                return b;
            }
            b = k32h_links(b)->next;
        }
        const k32h_u32 above = (first >= 31u) ? 0u : (h->bin_map & ~((2u << first) - 1u));
        if (above == 0u)
            return (K32HBlock*)0;
        const k32h_u32 i = k32h_ctz(above);
        b = h->bins[i];
        k32h_bin_remove(h, b);
        return b;
    }

    /* Physical successor's prev_size after `b` changed size. */
    static inline void k32h_fix_next(K32HBlock* b)
    {
        if (!k32h_last(b))
            k32h_next(b)->prev_size = k32h_bsize(b);
    }

    /* Mark `b` (already out of any bin) busy at `need` bytes, splitting
     * a free tail of at least K32H_MIN_BLOCK back into the bins. */
    static inline void k32h_carve(K32Heap* h, K32HBlock* b, k32h_u32 need, k32h_u32 req)
    {
        const k32h_u32 size = k32h_bsize(b);
        const k32h_u32 last = b->size_flags & K32H_FLAG_LAST;
        if (size - need >= K32H_MIN_BLOCK)
        {
            b->size_flags = need | K32H_FLAG_BUSY;
            K32HBlock* rest = k32h_next(b);
            rest->prev_size = need;
            rest->size_flags = (size - need) | last;
            rest->req = 0u;
            k32h_fix_next(rest);
            k32h_bin_insert(h, rest);
        }
        else
        {
            b->size_flags = size | K32H_FLAG_BUSY | last;
        }
        b->req = req;
        b->tag = k32h_tag(b, K32H_TAG_BUSY);
    }

    /* Request bytes -> block bytes; 0 when the request is too large. */
    static inline k32h_u32 k32h_need(k32h_u32 req)
    {
        if (req > K32H_MAX_REQUEST)
            return 0u;
        k32h_u32 need = K32H_ROUND(req + K32H_HDR, K32H_GRAN);
        return need < K32H_MIN_BLOCK ? K32H_MIN_BLOCK : need;
    }

    /* ---------------- segments ---------------- */

    static inline void k32h_seg_init(K32Heap* h, K32HSeg* s, void* base, k32h_u32 bytes)
    {
        s->magic = K32H_SEG_MAGIC;
        s->size = bytes;
        s->base = base;
        s->index = h->next_index++;
        K32HBlock* b = k32h_seg_first(s);
        b->prev_size = 0u;
        b->size_flags = (k32h_u32)(k32h_seg_end(s) - (unsigned char*)b) | K32H_FLAG_LAST;
        b->req = 0u;
        /* Link after the first segment (order is the walk order). */
        s->prev = (K32HSeg*)0;
        s->next = (K32HSeg*)0;
        if (h->segs != (K32HSeg*)0)
        {
            K32HSeg* t = h->segs;
            while (t->next != (K32HSeg*)0)
                t = t->next;
            t->next = s;
            s->prev = t;
        }
        else
        {
            h->segs = s;
        }
        ++h->seg_count;
        k32h_bin_insert(h, b);
    }

    static inline int k32h_grow(K32Heap* h, const K32HeapOps* ops, k32h_u32 need)
    {
        const k32h_u32 min_bytes = K32H_ROUND(need + K32H_SEG_HDR, K32H_SEG_ROUND);
        if (min_bytes < need)
            return 0;
        k32h_u32 bytes = h->next_seg_bytes > min_bytes ? h->next_seg_bytes : min_bytes;
        void* base = ops->reserve(bytes, (h->options & K32H_HEAP_CREATE_ENABLE_EXECUTE) != 0u);
        if (base == (void*)0 && bytes > min_bytes)
        {
            bytes = min_bytes;
            base = ops->reserve(bytes, (h->options & K32H_HEAP_CREATE_ENABLE_EXECUTE) != 0u);
        }
        if (base == (void*)0)
            return 0;
        k32h_seg_init(h, (K32HSeg*)base, base, bytes);
        if (h->next_seg_bytes < K32H_MAX_GROWTH)
            h->next_seg_bytes = (h->next_seg_bytes > K32H_MAX_GROWTH / 2u) ? K32H_MAX_GROWTH : h->next_seg_bytes * 2u;
        return 1;
    }

    /* The segment that contains user pointer `p` as a block payload, or 0. */
    static inline K32HSeg* k32h_seg_of(K32Heap* h, const void* p)
    {
        const unsigned char* q = (const unsigned char*)p;
        for (K32HSeg* s = h->segs; s != (K32HSeg*)0; s = s->next)
        {
            const unsigned char* lo = (const unsigned char*)k32h_seg_first(s) + K32H_HDR;
            if (q >= lo && q < k32h_seg_end(s))
                return s;
        }
        return (K32HSeg*)0;
    }

    /* Busy block behind user pointer `p` after full checks, or 0. */
    static inline K32HBlock* k32h_block_of(K32Heap* h, const void* p)
    {
        if (p == (const void*)0 || ((k32h_uptr)p & (K32H_GRAN - 1u)) != 0u)
            return (K32HBlock*)0;
        K32HSeg* s = k32h_seg_of(h, p);
        if (s == (K32HSeg*)0)
            return (K32HBlock*)0;
        K32HBlock* b = (K32HBlock*)((unsigned char*)p - K32H_HDR);
        const k32h_u32 size = k32h_bsize(b);
        if (b->tag != k32h_tag(b, K32H_TAG_BUSY) || !k32h_busy(b) || size < K32H_MIN_BLOCK ||
            (size & (K32H_GRAN - 1u)) != 0u || (k32h_uptr)(k32h_seg_end(s) - (unsigned char*)b) < size ||
            b->req > size - K32H_HDR)
            return (K32HBlock*)0;
        return b;
    }

    /* ---------------- public operations (caller holds the lock) ---------------- */

    /* Create a growable heap. Returns the handle (== first segment) or 0. */
    static inline K32Heap* k32h_create(const K32HeapOps* ops, k32h_u32 options, k32h_u32 initial)
    {
        k32h_u32 bytes = initial < K32H_MIN_SEGMENT ? K32H_MIN_SEGMENT : initial;
        if (bytes > K32H_MAX_GROWTH)
            bytes = K32H_MAX_GROWTH;
        bytes = K32H_ROUND(bytes, K32H_SEG_ROUND);
        void* base = ops->reserve(bytes, (options & K32H_HEAP_CREATE_ENABLE_EXECUTE) != 0u);
        if (base == (void*)0)
            return (K32Heap*)0;
        K32Heap* h = (K32Heap*)base;
        k32h_zero(h, K32H_HEAP_HDR);
        h->magic = K32H_HEAP_MAGIC;
        h->options = options;
        h->next_seg_bytes = bytes * 2u > K32H_MAX_GROWTH ? K32H_MAX_GROWTH : bytes * 2u;
        K32HSeg* s = (K32HSeg*)((unsigned char*)base + K32H_HEAP_HDR);
        k32h_seg_init(h, s, base, bytes);
        return h;
    }

    static inline int k32h_is_heap(const K32Heap* h)
    {
        return h != (const K32Heap*)0 && h->magic == K32H_HEAP_MAGIC;
    }

    static inline void* k32h_alloc(K32Heap* h, const K32HeapOps* ops, k32h_u32 req, k32h_u32 flags)
    {
        const k32h_u32 need = k32h_need(req);
        if (need == 0u)
            return (void*)0;
        K32HBlock* b = k32h_bin_take(h, need);
        if (b == (K32HBlock*)0)
        {
            if (!k32h_grow(h, ops, need))
                return (void*)0;
            b = k32h_bin_take(h, need);
            if (b == (K32HBlock*)0)
                return (void*)0;
        }
        k32h_carve(h, b, need, req);
        void* p = (unsigned char*)b + K32H_HDR;
        if ((flags & K32H_HEAP_ZERO_MEMORY) != 0u)
            k32h_zero(p, req);
        return p;
    }

    /* Merge free block `b` (not in a bin) with free physical neighbours;
     * returns the merged block. */
    static inline K32HBlock* k32h_coalesce(K32Heap* h, K32HBlock* b)
    {
        if (!k32h_last(b))
        {
            K32HBlock* n = k32h_next(b);
            if (!k32h_busy(n))
            {
                k32h_bin_remove(h, n);
                b->size_flags = (k32h_bsize(b) + k32h_bsize(n)) | (n->size_flags & K32H_FLAG_LAST);
                n->tag = 0u;
            }
        }
        if (b->prev_size != 0u)
        {
            K32HBlock* p = k32h_prev(b);
            if (!k32h_busy(p))
            {
                k32h_bin_remove(h, p);
                p->size_flags = (k32h_bsize(p) + k32h_bsize(b)) | (b->size_flags & K32H_FLAG_LAST);
                b->tag = 0u;
                b = p;
            }
        }
        k32h_fix_next(b);
        return b;
    }

    /* Return free block `b` to the heap: release its segment when it now
     * spans a whole non-first segment, else bin it. */
    static inline void k32h_release_block(K32Heap* h, const K32HeapOps* ops, K32HBlock* b)
    {
        b = k32h_coalesce(h, b);
        b->req = 0u;
        if (b->prev_size == 0u && k32h_last(b))
        {
            K32HSeg* s = (K32HSeg*)((unsigned char*)b - K32H_SEG_HDR);
            if (s != h->segs && s->magic == K32H_SEG_MAGIC)
            {
                if (s->prev != (K32HSeg*)0)
                    s->prev->next = s->next;
                if (s->next != (K32HSeg*)0)
                    s->next->prev = s->prev;
                --h->seg_count;
                s->magic = 0u;
                ops->release(s->base, s->size);
                return;
            }
        }
        k32h_bin_insert(h, b);
    }

    /* Returns 1 on success, 0 for a pointer this heap does not own. */
    static inline int k32h_free(K32Heap* h, const K32HeapOps* ops, void* p)
    {
        K32HBlock* b = k32h_block_of(h, p);
        if (b == (K32HBlock*)0)
            return 0;
        b->size_flags &= ~K32H_FLAG_BUSY;
        k32h_release_block(h, ops, b);
        return 1;
    }

    /* Requested size of `p`, or (k32h_u32)-1 for a foreign/invalid pointer. */
    static inline k32h_u32 k32h_size(K32Heap* h, const void* p)
    {
        const K32HBlock* b = k32h_block_of(h, p);
        return b == (const K32HBlock*)0 ? 0xFFFFFFFFu : b->req;
    }

    /* Shrink busy block `b` to `need` bytes in place, freeing the tail. */
    static inline void k32h_shrink(K32Heap* h, const K32HeapOps* ops, K32HBlock* b, k32h_u32 need)
    {
        const k32h_u32 size = k32h_bsize(b);
        if (size - need < K32H_MIN_BLOCK)
            return;
        const k32h_u32 last = b->size_flags & K32H_FLAG_LAST;
        b->size_flags = need | K32H_FLAG_BUSY;
        K32HBlock* rest = k32h_next(b);
        rest->prev_size = need;
        rest->size_flags = (size - need) | last;
        rest->req = 0u;
        k32h_fix_next(rest);
        k32h_release_block(h, ops, rest);
    }

    /* HeapReAlloc. `p` must be non-null. Returns the (possibly moved)
     * block or 0, leaving the original intact on failure. `*bad` is set
     * when `p` is not a block of this heap. */
    static inline void* k32h_realloc(K32Heap* h, const K32HeapOps* ops, void* p, k32h_u32 req, k32h_u32 flags, int* bad)
    {
        *bad = 0;
        K32HBlock* b = k32h_block_of(h, p);
        if (b == (K32HBlock*)0)
        {
            *bad = 1;
            return (void*)0;
        }
        const k32h_u32 need = k32h_need(req);
        if (need == 0u)
            return (void*)0;
        const k32h_u32 old_req = b->req;
        if (need <= k32h_bsize(b))
        {
            k32h_shrink(h, ops, b, need);
            b->req = req;
            if ((flags & K32H_HEAP_ZERO_MEMORY) != 0u && req > old_req)
                k32h_zero((unsigned char*)p + old_req, req - old_req);
            return p;
        }
        /* Grow in place into a free successor. */
        if (!k32h_last(b))
        {
            K32HBlock* n = k32h_next(b);
            if (!k32h_busy(n) && k32h_bsize(b) + k32h_bsize(n) >= need)
            {
                k32h_bin_remove(h, n);
                b->size_flags = (k32h_bsize(b) + k32h_bsize(n)) | K32H_FLAG_BUSY | (n->size_flags & K32H_FLAG_LAST);
                n->tag = 0u;
                k32h_fix_next(b);
                k32h_shrink(h, ops, b, need);
                b->req = req;
                if ((flags & K32H_HEAP_ZERO_MEMORY) != 0u)
                    k32h_zero((unsigned char*)p + old_req, req - old_req);
                return p;
            }
        }
        if ((flags & K32H_HEAP_REALLOC_IN_PLACE_ONLY) != 0u)
            return (void*)0;
        void* q = k32h_alloc(h, ops, req, 0u);
        if (q == (void*)0)
            return (void*)0;
        /* `b` may not move: k32h_alloc only splits free blocks / adds segments. */
        k32h_copy(q, p, old_req);
        if ((flags & K32H_HEAP_ZERO_MEMORY) != 0u)
            k32h_zero((unsigned char*)q + old_req, req - old_req);
        (void)k32h_free(h, ops, p);
        return q;
    }

    /* Full consistency check (HeapValidate with lpMem == NULL): segment
     * headers, block chain (sizes, prev_size links, tags, LAST exactly at
     * the segment end, no two adjacent free blocks) and every bin entry
     * being a free block of the right class. Returns 1 when sound. */
    static inline int k32h_validate(K32Heap* h)
    {
        if (!k32h_is_heap(h))
            return 0;
        k32h_u32 free_blocks = 0u;
        k32h_u32 segs = 0u;
        for (K32HSeg* s = h->segs; s != (K32HSeg*)0; s = s->next)
        {
            if (s->magic != K32H_SEG_MAGIC || ++segs > h->seg_count)
                return 0;
            K32HBlock* b = k32h_seg_first(s);
            k32h_u32 prev = 0u;
            int prev_free = 0;
            for (;;)
            {
                const k32h_u32 size = k32h_bsize(b);
                if (size < K32H_MIN_BLOCK || (size & (K32H_GRAN - 1u)) != 0u || b->prev_size != prev ||
                    (k32h_uptr)(k32h_seg_end(s) - (unsigned char*)b) < size)
                    return 0;
                const int busy = k32h_busy(b);
                if (b->tag != k32h_tag(b, busy ? K32H_TAG_BUSY : K32H_TAG_FREE))
                    return 0;
                if (busy && b->req > size - K32H_HDR)
                    return 0;
                if (!busy)
                {
                    if (prev_free)
                        return 0;
                    ++free_blocks;
                }
                prev_free = !busy;
                prev = size;
                if (k32h_last(b))
                {
                    if ((unsigned char*)b + size != k32h_seg_end(s))
                        return 0;
                    break;
                }
                b = k32h_next(b);
            }
        }
        if (segs != h->seg_count)
            return 0;
        k32h_u32 binned = 0u;
        for (k32h_u32 i = 0u; i < K32H_BINS; ++i)
        {
            if (((h->bin_map >> i) & 1u) != (h->bins[i] != (K32HBlock*)0 ? 1u : 0u))
                return 0;
            K32HBlock* prevb = (K32HBlock*)0;
            for (K32HBlock* b = h->bins[i]; b != (K32HBlock*)0; b = k32h_links(b)->next)
            {
                if (k32h_busy(b) || k32h_bin_of(k32h_bsize(b)) != i || k32h_links(b)->prev != prevb ||
                    ++binned > free_blocks)
                    return 0;
                prevb = b;
            }
        }
        return binned == free_blocks;
    }

    /* Single-block check (HeapValidate with lpMem). */
    static inline int k32h_validate_block(K32Heap* h, const void* p)
    {
        return k32h_block_of(h, p) != (K32HBlock*)0;
    }

    /* HeapWalk step. Order per segment: one REGION entry, then every
     * block. Returns 1 with `e` filled, 0 at the end (or on a corrupt /
     * foreign cursor, with *bad set). */
    static inline int k32h_walk(K32Heap* h, K32HeapEntry* e, int* bad)
    {
        *bad = 0;
        K32HSeg* s;
        K32HBlock* b;
        if (e->lpData == (void*)0)
        {
            s = h->segs;
            goto emit_region;
        }
        s = k32h_seg_of(h, e->lpData);
        if ((e->wFlags & K32H_PROCESS_HEAP_REGION) != 0u)
        {
            /* Cursor is a region entry: lpData == its first block's payload. */
            for (s = h->segs; s != (K32HSeg*)0; s = s->next)
            {
                if (e->lpData == (void*)s->base)
                    break;
            }
            if (s == (K32HSeg*)0)
            {
                *bad = 1;
                return 0;
            }
            b = k32h_seg_first(s);
            goto emit_block;
        }
        if (s == (K32HSeg*)0)
        {
            *bad = 1;
            return 0;
        }
        b = (K32HBlock*)((unsigned char*)e->lpData - K32H_HDR);
        if (b->tag != k32h_tag(b, k32h_busy(b) ? K32H_TAG_BUSY : K32H_TAG_FREE))
        {
            *bad = 1;
            return 0;
        }
        if (!k32h_last(b))
        {
            b = k32h_next(b);
            goto emit_block;
        }
        s = s->next;
    emit_region:
        if (s == (K32HSeg*)0)
            return 0;
        {
            e->lpData = s->base;
            e->cbData = s->size;
            e->cbOverhead = (unsigned char)(((unsigned char*)k32h_seg_first(s) - (unsigned char*)s->base) & 0xFFu);
            e->iRegionIndex = (unsigned char)(s->index & 0xFFu);
            e->wFlags = K32H_PROCESS_HEAP_REGION;
            e->u.Region.dwCommittedSize = s->size;
            e->u.Region.dwUnCommittedSize = 0u;
            e->u.Region.lpFirstBlock = (unsigned char*)k32h_seg_first(s) + K32H_HDR;
            e->u.Region.lpLastBlock = k32h_seg_end(s);
            return 1;
        }
    emit_block:
    {
        const int busy = k32h_busy(b);
        e->lpData = (unsigned char*)b + K32H_HDR;
        e->cbData = busy ? b->req : k32h_bsize(b) - K32H_HDR;
        e->cbOverhead = (unsigned char)(busy ? (k32h_bsize(b) - b->req) & 0xFFu : K32H_HDR);
        e->iRegionIndex = (unsigned char)(s->index & 0xFFu);
        e->wFlags = busy ? K32H_PROCESS_HEAP_ENTRY_BUSY : 0u;
        e->u.Block.hMem = (void*)0;
        e->u.Block.dwReserved[0] = 0u;
        e->u.Block.dwReserved[1] = 0u;
        e->u.Block.dwReserved[2] = 0u;
        return 1;
    }
    }

    /* Release every segment (HeapDestroy). `h` is dead afterwards. */
    static inline void k32h_destroy(K32Heap* h, const K32HeapOps* ops)
    {
        K32HSeg* s = h->segs;
        /* Release non-first segments first; the first one holds `h`. */
        K32HSeg* first = s;
        s = (first != (K32HSeg*)0) ? first->next : (K32HSeg*)0;
        while (s != (K32HSeg*)0)
        {
            K32HSeg* n = s->next;
            s->magic = 0u;
            ops->release(s->base, s->size);
            s = n;
        }
        h->magic = 0u;
        if (first != (K32HSeg*)0)
        {
            void* base = first->base;
            const k32h_u32 size = first->size;
            first->magic = 0u;
            ops->release(base, size);
        }
    }

    /* Heap-wide accounting for tests and HeapSummary-style queries. */
    static inline void k32h_stats(K32Heap* h, k32h_u32* busy_bytes, k32h_u32* free_bytes, k32h_u32* busy_blocks)
    {
        k32h_u32 bb = 0u;
        k32h_u32 fb = 0u;
        k32h_u32 nb = 0u;
        for (K32HSeg* s = h->segs; s != (K32HSeg*)0; s = s->next)
        {
            K32HBlock* b = k32h_seg_first(s);
            for (;;)
            {
                if (k32h_busy(b))
                {
                    bb += b->req;
                    ++nb;
                }
                else
                {
                    fb += k32h_bsize(b);
                }
                if (k32h_last(b))
                    break;
                b = k32h_next(b);
            }
        }
        *busy_bytes = bb;
        *free_bytes = fb;
        *busy_blocks = nb;
    }

#ifdef __cplusplus
}
#endif

#endif /* DUETOS_KERNEL32_32_UHEAP_H */
