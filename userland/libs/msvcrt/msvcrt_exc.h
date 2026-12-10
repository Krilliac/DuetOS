/*
 * userland/libs/msvcrt/msvcrt_exc.h
 *
 * Freestanding pure-logic primitives for msvcrt.dll:
 *   1. Recursive CRT lock table (`MsvcrtLockTable`, 64 slots) backing
 *      `_lock(int)` / `_unlock(int)`.
 *   2. Real MSVC x64 `std::exception` (`MsvcrtException`, 24-byte layout
 *      with 2-slot vtable `[0] = scalar deleting dtor`, `[1] = what()`).
 *
 * Zero syscalls and zero libc dependencies so this header can be
 * included directly by both freestanding `msvcrt.c` and hosted C++23
 * unit tests (`tests/host/test_crt_cursor.cpp`).
 */

#ifndef DUETOS_MSVCRT_EXC_H
#define DUETOS_MSVCRT_EXC_H

#ifdef __cplusplus
extern "C"
{
#endif

/* Atomics: GNU builtins for clang/GCC (the freestanding DLL and Linux host
 * tests); Interlocked intrinsics for native MSVC host-test builds. */
#if defined(_MSC_VER) && !defined(__clang__)
    long long _InterlockedCompareExchange64(long long volatile* dst, long long xchg, long long cmp);
    long long _InterlockedExchange64(long long volatile* dst, long long value);
    void _mm_pause(void);
#pragma intrinsic(_InterlockedCompareExchange64, _InterlockedExchange64, _mm_pause)
#define MSVCRT_LOAD_U64(p) ((unsigned long long)_InterlockedCompareExchange64((long long volatile*)(p), 0, 0))
#define MSVCRT_STORE_U64(p, v) ((void)_InterlockedExchange64((long long volatile*)(p), (long long)(v)))
#define MSVCRT_CAS_U64(p, cmp, xchg)                                                                                   \
    ((unsigned long long)_InterlockedCompareExchange64((long long volatile*)(p), (long long)(xchg),                    \
                                                       (long long)(cmp)) == (cmp))
#define MSVCRT_CPU_PAUSE() _mm_pause()
#else
#define MSVCRT_LOAD_U64(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define MSVCRT_STORE_U64(p, v) __atomic_store_n((p), (unsigned long long)(v), __ATOMIC_RELEASE)
#define MSVCRT_CAS_U64(p, cmp, xchg) msvcrt_cas_u64_gnu((p), (cmp), (xchg))
#define MSVCRT_CPU_PAUSE() __asm__ volatile("pause" ::: "memory")
static inline int msvcrt_cas_u64_gnu(unsigned long long* p, unsigned long long cmp, unsigned long long xchg)
{
    return __atomic_compare_exchange_n(p, &cmp, xchg, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED) ? 1 : 0;
}
#endif

    /* ------------------------------------------------------------------
 * Recursive CRT lock table (`_lock` / `_unlock`)
 * ------------------------------------------------------------------ */

#define MSVCRT_LOCK_MAX 64

    typedef struct MsvcrtLockSlot
    {
        unsigned long long owner_tid;
        unsigned int depth;
        unsigned int _pad;
    } MsvcrtLockSlot;

    typedef struct MsvcrtLockTable
    {
        MsvcrtLockSlot slots[MSVCRT_LOCK_MAX];
    } MsvcrtLockTable;

    typedef void (*MsvcrtYieldFn)(void);

    static inline void msvcrt_lock_acquire(MsvcrtLockTable* table, int locknum, unsigned long long tid,
                                           MsvcrtYieldFn yield_fn)
    {
        if (!table || locknum < 0 || locknum >= MSVCRT_LOCK_MAX)
            return;
        const unsigned long long eff_tid = (tid != 0ULL) ? tid : 1ULL;
        MsvcrtLockSlot* slot = &table->slots[locknum];

        /* Fast path: recursive re-entry by the current owning thread. */
        if (MSVCRT_LOAD_U64(&slot->owner_tid) == eff_tid)
        {
            ++slot->depth;
            return;
        }

        for (;;)
        {
            if (MSVCRT_CAS_U64(&slot->owner_tid, 0ULL, eff_tid))
            {
                slot->depth = 1u;
                return;
            }
            if (yield_fn)
            {
                yield_fn();
            }
            else
            {
                MSVCRT_CPU_PAUSE();
            }
        }
    }

    static inline void msvcrt_lock_release(MsvcrtLockTable* table, int locknum, unsigned long long tid)
    {
        if (!table || locknum < 0 || locknum >= MSVCRT_LOCK_MAX)
            return;
        const unsigned long long eff_tid = (tid != 0ULL) ? tid : 1ULL;
        MsvcrtLockSlot* slot = &table->slots[locknum];

        if (MSVCRT_LOAD_U64(&slot->owner_tid) != eff_tid)
            return;

        if (slot->depth > 1u)
        {
            --slot->depth;
            return;
        }
        slot->depth = 0u;
        MSVCRT_STORE_U64(&slot->owner_tid, 0ULL);
    }

    /* ------------------------------------------------------------------
 * Canonical MSVC x64 `std::exception` (24 bytes)
 *
 * Layout verified against `clang++ --target=x86_64-pc-windows-msvc`:
 *   +0x00  const void* const* vptr    -> [0] scalar deleting dtor, [1] what()
 *   +0x08  const char*        what    -> message pointer (or NULL)
 *   +0x10  int                do_free -> non-zero iff `what` was heap-copied
 *   +0x14  int                _pad    -> zero padding to 24 bytes
 * ------------------------------------------------------------------ */

    typedef struct MsvcrtException
    {
        const void* const* vptr;
        const char* what;
        int do_free;
        int _pad;
    } MsvcrtException;

#ifdef __cplusplus
    static_assert(sizeof(MsvcrtException) == 24, "MSVC x64 std::exception must be 24 bytes");
#else
_Static_assert(sizeof(MsvcrtException) == 24, "MSVC x64 std::exception must be 24 bytes");
#endif

    typedef void* (*MsvcrtExcAllocFn)(unsigned long long bytes);
    typedef void (*MsvcrtExcFreeFn)(void* ptr);

    /* MSVC x64 vtable slot signatures:
 *   slot 0: void* scalar_deleting_dtor(MsvcrtException* self, unsigned int flags)
 *   slot 1: const char* what(const MsvcrtException* self) */
    typedef void* (*MsvcrtExcScalarDtorSlotFn)(MsvcrtException* self, unsigned int flags);
    typedef const char* (*MsvcrtExcWhatSlotFn)(const MsvcrtException* self);

    static inline unsigned long long msvcrt_exc_strlen(const char* s)
    {
        unsigned long long n = 0ULL;
        while (s[n] != '\0')
            ++n;
        return n;
    }

    static inline char* msvcrt_exc_strdup(const char* s, MsvcrtExcAllocFn alloc_fn)
    {
        if (!s || !alloc_fn)
            return (char*)0;
        const unsigned long long len = msvcrt_exc_strlen(s);
        char* copy = (char*)alloc_fn(len + 1ULL);
        if (!copy)
            return (char*)0;
        for (unsigned long long i = 0ULL; i <= len; ++i)
            copy[i] = s[i];
        return copy;
    }

    static inline const char* msvcrt_exc_unknown_msg(void)
    {
        return "Unknown exception";
    }

    /* ??0exception@@QEAA@XZ */
    static inline MsvcrtException* msvcrt_exc_ctor_default(MsvcrtException* self, const void* const* vtbl)
    {
        if (!self)
            return (MsvcrtException*)0;
        self->vptr = vtbl;
        self->what = (const char*)0;
        self->do_free = 0;
        self->_pad = 0;
        return self;
    }

    /* ??0exception@@QEAA@AEBQEBD@Z */
    static inline MsvcrtException* msvcrt_exc_ctor_cstr(MsvcrtException* self, const void* const* vtbl,
                                                        const char* const* msg, MsvcrtExcAllocFn alloc_fn)
    {
        if (!self)
            return (MsvcrtException*)0;
        self->vptr = vtbl;
        self->what = (const char*)0;
        self->do_free = 0;
        self->_pad = 0;
        if (msg && *msg)
        {
            char* dup = msvcrt_exc_strdup(*msg, alloc_fn);
            if (dup)
            {
                self->what = dup;
                self->do_free = 1;
            }
        }
        return self;
    }

    /* ??0exception@@QEAA@AEBQEBDH@Z */
    static inline MsvcrtException* msvcrt_exc_ctor_cstr_nocopy(MsvcrtException* self, const void* const* vtbl,
                                                               const char* const* msg, int nocopy_tag)
    {
        (void)nocopy_tag;
        if (!self)
            return (MsvcrtException*)0;
        self->vptr = vtbl;
        self->what = (msg && *msg) ? *msg : (const char*)0;
        self->do_free = 0;
        self->_pad = 0;
        return self;
    }

    /* ??0exception@@QEAA@AEBV0@@Z */
    static inline MsvcrtException* msvcrt_exc_ctor_copy(MsvcrtException* self, const void* const* vtbl,
                                                        const MsvcrtException* other, MsvcrtExcAllocFn alloc_fn)
    {
        if (!self)
            return (MsvcrtException*)0;
        self->vptr = vtbl;
        self->what = (const char*)0;
        self->do_free = 0;
        self->_pad = 0;
        if (!other || !other->what)
            return self;
        if (other->do_free != 0)
        {
            char* dup = msvcrt_exc_strdup(other->what, alloc_fn);
            if (dup)
            {
                self->what = dup;
                self->do_free = 1;
            }
        }
        else
        {
            self->what = other->what;
            self->do_free = 0;
        }
        return self;
    }

    /* ??1exception@@UEAA@XZ */
    static inline void msvcrt_exc_dtor(MsvcrtException* self, MsvcrtExcFreeFn free_fn)
    {
        if (!self)
            return;
        if (self->do_free != 0 && self->what && free_fn)
            free_fn((void*)self->what);
        self->what = (const char*)0;
        self->do_free = 0;
        self->_pad = 0;
    }

    /* ??4exception@@QEAAAEAV0@AEBV0@@Z */
    static inline MsvcrtException* msvcrt_exc_copy_assign(MsvcrtException* self, const MsvcrtException* other,
                                                          MsvcrtExcAllocFn alloc_fn, MsvcrtExcFreeFn free_fn)
    {
        if (!self || !other || self == other)
            return self;
        const char* new_what = (const char*)0;
        int new_do_free = 0;
        if (other->what)
        {
            if (other->do_free != 0)
            {
                char* dup = msvcrt_exc_strdup(other->what, alloc_fn);
                if (dup)
                {
                    new_what = dup;
                    new_do_free = 1;
                }
            }
            else
            {
                new_what = other->what;
                new_do_free = 0;
            }
        }
        if (self->do_free != 0 && self->what && free_fn)
            free_fn((void*)self->what);
        self->what = new_what;
        self->do_free = new_do_free;
        self->_pad = 0;
        return self;
    }

    /* ?what@exception@@UEBAPEBDXZ */
    static inline const char* msvcrt_exc_what(const MsvcrtException* self)
    {
        if (self && self->what)
            return self->what;
        return msvcrt_exc_unknown_msg();
    }

    /* vtable slot 0: scalar deleting destructor (frees `self` iff flags & 1). */
    static inline void* msvcrt_exc_scalar_dtor(MsvcrtException* self, unsigned int flags, MsvcrtExcFreeFn free_fn)
    {
        if (!self)
            return (void*)0;
        msvcrt_exc_dtor(self, free_fn);
        if ((flags & 1u) != 0u && free_fn)
            free_fn((void*)self);
        return (void*)self;
    }

#ifdef __cplusplus
}
#endif

#endif /* DUETOS_MSVCRT_EXC_H */
