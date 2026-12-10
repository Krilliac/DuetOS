#ifndef DUETOS_USERLAND_VCRUNTIME140_CXX_RETHROW_H
#define DUETOS_USERLAND_VCRUNTIME140_CXX_RETHROW_H

/*
 * userland/libs/vcruntime140/cxx_rethrow.h
 *
 * Freestanding per-thread ACTIVE-CATCH tracking for the MSVC x64 C++
 * personalities (__CxxFrameHandler3 / __CxxFrameHandler4) in
 * vcruntime140.c. Shared verbatim with tests/host/test_cxxeh_rethrow.cpp,
 * so everything here is pure: no syscalls, no globals, no libc.
 *
 * WHY THIS EXISTS
 * ---------------
 * DuetOS runs a catch funclet NESTED inside the personality's
 * TARGET_UNWIND call (RtlUnwindEx works on a CONTEXT copy and never
 * consolidates frames). While the catch body runs, the physical stack
 * therefore still holds every frame of the ORIGINAL throw:
 *
 *     catch funclet                <- E_fun (funclet's own establisher)
 *     cxx_call_funclet / cxx_invoke_catch   <- invoke_sp recorded here
 *     personality / RtlUnwindEx / dispatcher / _CxxThrowException
 *     crossed C++ frames of the original throw (dtors ALREADY run)
 *     target frame                 <- target_frame (catch continuation)
 *
 * An exception raised inside the catch body - `throw;` or a new throw -
 * walks that whole stack again. Unaided, the walk (a) re-runs the
 * destructors of the already-unwound crossed frames, and (b) reaches
 * the target frame with ControlPc still inside the inner try, so the
 * search re-selects the very catch it is leaving (the 2026-07-28
 * failure). A `throw;` additionally has no object to re-raise.
 *
 * THE MODEL (one record per running catch funclet, newest on top)
 * ----------------------------------------------------------------
 * For every frame a C++ personality is asked about (establisher E):
 *
 *  1. DEAD    invoke_sp < E < target_frame for some record: the frame
 *             was unwound logically by the dispatch that entered that
 *             catch. Skip it entirely in BOTH passes (no search, no
 *             destructors).
 *  2. TARGET  E == target_frame of a record: the frame where that catch
 *             will continue. Its ip-state still points into the inner
 *             try, so the personality uses the catch's base state
 *             (tryHigh + 1, the funclet's ParentState in clang/MSVC
 *             numbering) instead. Only try blocks that ENCLOSE the
 *             catch contain that state, so the catch being left is never
 *             re-selected, and the TARGET-pass unwind starts from the
 *             catch base (the funclet frame already ran everything above).
 *  3. FUNCLET the frame IS the innermost running catch funclet (its
 *             RUNTIME_FUNCTION.BeginAddress == the record's handler RVA).
 *             Data lives in the parent frame (`parent_frame`); only try
 *             blocks nested INSIDE that catch body are eligible (MSVC's
 *             _GetRangeOfTrysToCheck rule), so a handler found here
 *             continues inside the funclet with the funclet's context,
 *             and a crossed unwind stops at the catch base (the TARGET
 *             frame owns the states below it).
 *
 * The frame that finally matches becomes the RtlUnwindEx target in the
 * natural way, so the continuation always restores the right register
 * context (funclet context for a try nested in the catch body, parent
 * function context for an enclosing try / an outer function).
 *
 * Record lifetime: pushed right before the funclet call, popped when it
 * returns normally; on an exceptional exit every record whose funclet
 * invocation lies below a frame the pass-2 unwind leaves or targets is
 * popped (cxr_pop_below) - those catches are over once that unwind
 * completes. A push also prunes records at or below its own invocation
 * point (they cannot still be running: e.g. a catch left by longjmp).
 *
 * Concurrency: one slot per thread, claimed by CAS on the TID and only
 * ever touched by its owning thread afterwards; released (TID -> 0)
 * when its last record pops.
 *
 * Dead-thread reclamation: a thread that dies inside a catch body
 * (ExitThread / TerminateThread) leaves its slot claimed, and the
 * kernel's MintTaskId is a non-wrapping 64-bit counter, so its TID is
 * never reused and the slot would never come back on its own. When a
 * claim finds the table full, cxr_slot_find_reclaiming asks the
 * caller-supplied liveness probe about every other claimed TID and
 * frees the slots of threads that are gone, then retries. The probe in
 * the DLL is SYS_WIN32_EXT_OP op 9 (ThreadAlive): ungated, scoped to
 * the caller's own process, and it answers "dead" only for a TID that
 * no live task of this process carries -- so it can never free a live
 * thread's slot. 64 slots bound the live set; a table full of live
 * catches still makes cxr_push fail closed.
 *
 * Not modelled: a fiber switch out of a running catch body
 * (records are keyed by thread, not by stack); an
 * SEH __except in a DEAD frame can still accept the nested exception
 * (ntdll's __C_specific_handler does not consult this table).
 */

#ifdef __cplusplus
extern "C"
{
#endif

    typedef unsigned long long cxr_u64;
    typedef unsigned int cxr_u32;
    typedef int cxr_i32;

/* Atomics: GNU builtins for clang/GCC (the DLL and the Linux host
 * tests); Interlocked intrinsics for an MSVC host-test build. */
#if defined(_MSC_VER) && !defined(__clang__)
    long long _InterlockedCompareExchange64(long long volatile* dst, long long xchg, long long cmp);
    long _InterlockedExchangeAdd(long volatile* dst, long value);
    long long _InterlockedExchange64(long long volatile* dst, long long value);
#pragma intrinsic(_InterlockedCompareExchange64, _InterlockedExchangeAdd, _InterlockedExchange64)
#define CXR_LOAD_U64(p) ((cxr_u64)_InterlockedCompareExchange64((long long volatile*)(p), 0, 0))
#define CXR_STORE_U64(p, v) ((void)_InterlockedExchange64((long long volatile*)(p), (long long)(v)))
#define CXR_CAS_U64(p, cmp, xchg)                                                                                      \
    ((cxr_u64)_InterlockedCompareExchange64((long long volatile*)(p), (long long)(xchg), (long long)(cmp)) == (cmp))
#define CXR_ADD_U32(p, n) ((void)_InterlockedExchangeAdd((long volatile*)(p), (long)(n)))
#define CXR_LOAD_U32(p) ((cxr_u32)_InterlockedExchangeAdd((long volatile*)(p), 0))
#else
#define CXR_LOAD_U64(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define CXR_STORE_U64(p, v) __atomic_store_n((p), (cxr_u64)(v), __ATOMIC_RELEASE)
#define CXR_CAS_U64(p, cmp, xchg) cxr_cas_u64_gnu((p), (cmp), (xchg))
#define CXR_ADD_U32(p, n) ((void)__atomic_fetch_add((p), (cxr_u32)(n), __ATOMIC_ACQ_REL))
#define CXR_LOAD_U32(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
static inline int cxr_cas_u64_gnu(cxr_u64* p, cxr_u64 cmp, cxr_u64 xchg)
{
    return __atomic_compare_exchange_n(p, &cmp, xchg, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ? 1 : 0;
}
#endif

/* Nesting bound per thread (catch bodies that throw into catch bodies). */
#define CXR_MAX_DEPTH 16u
/* Threads that may be inside a catch body at the same time. */
#define CXR_MAX_THREADS 64u

    typedef struct CxrActiveCatch
    {
        cxr_u64 object;       /* thrown object (EXCEPTION_RECORD.ExceptionInformation[1]) */
        cxr_u64 throw_info;   /* ThrowInfo        ([2]) */
        cxr_u64 throw_base;   /* ThrowInfo module ([3]) */
        cxr_u64 target_frame; /* establisher RtlUnwindEx targeted: where the catch continues */
        cxr_u64 parent_frame; /* establisher handed to the catch funclet (its locals' frame) */
        cxr_u64 invoke_sp;    /* stack address of the invoking frame: dead span = (invoke_sp, target_frame) */
        cxr_u64 image_base;   /* module owning the catch funclet */
        cxr_u32 handler_rva;  /* catch funclet RVA == its RUNTIME_FUNCTION.BeginAddress */
        cxr_i32 try_low;      /* owning try block: [try_low, try_high], catches (try_high, catch_high] */
        cxr_i32 try_high;
        cxr_i32 catch_high;
        cxr_u32 is_fh4;
        cxr_u64 exc_record;  /* EXCEPTION_RECORD being handled (__current_exception, foreign `throw;`) */
        cxr_u64 exc_context; /* CONTEXT the personality saw (__current_exception_context) */
    } CxrActiveCatch;

    /* A popped record whose thrown object nobody else on the thread still
     * owns: the caller runs ThrowInfo.pmfnUnwind on `object`. */
    typedef struct CxrDestroy
    {
        cxr_u64 object;
        cxr_u64 throw_info;
        cxr_u64 throw_base;
    } CxrDestroy;

    typedef struct CxrThreadSlot
    {
        cxr_u64 tid; /* 0 = free; claimed by CAS */
        cxr_u32 depth;
        cxr_u32 reserved;
        CxrActiveCatch recs[CXR_MAX_DEPTH];
    } CxrThreadSlot;

    typedef struct CxrTable
    {
        cxr_u32 live; /* claimed slots - lets the hot path skip the TID lookup */
        cxr_u32 reserved;
        CxrThreadSlot slots[CXR_MAX_THREADS];
    } CxrTable;

    /* What the personality should do at one frame. All-zero == ordinary frame. */
    typedef struct CxrFrameView
    {
        int dead;               /* model rule 1: skip the frame in both passes */
        int has_override;       /* model rule 2: E is a running catch's continuation frame */
        cxr_i32 override_state; /*   ... and this replaces the ip-derived state */
        int is_funclet;         /* model rule 3: E is the innermost running catch funclet */
        cxr_u64 parent_frame;   /*   ... whose locals live in this establisher */
        cxr_i32 owner_try_low;  /*   ... and which belongs to this try block */
        cxr_i32 owner_try_high;
        cxr_i32 owner_catch_high;
    } CxrFrameView;

    static inline void cxr_copy_record(CxrActiveCatch* dst, const CxrActiveCatch* src)
    {
        /* Field-wise: a struct assignment may lower to a memcpy call in
         * a freestanding build. */
        dst->object = src->object;
        dst->throw_info = src->throw_info;
        dst->throw_base = src->throw_base;
        dst->target_frame = src->target_frame;
        dst->parent_frame = src->parent_frame;
        dst->invoke_sp = src->invoke_sp;
        dst->image_base = src->image_base;
        dst->handler_rva = src->handler_rva;
        dst->try_low = src->try_low;
        dst->try_high = src->try_high;
        dst->catch_high = src->catch_high;
        dst->is_fh4 = src->is_fh4;
        dst->exc_record = src->exc_record;
        dst->exc_context = src->exc_context;
    }

    /* Slots currently claimed - 0 means no thread is inside a catch body,
     * so a personality can skip the per-thread lookup entirely. */
    static inline cxr_u32 cxr_table_live(CxrTable* t)
    {
        return (t == (CxrTable*)0) ? 0u : CXR_LOAD_U32(&t->live);
    }

    /* Find the calling thread's slot; with `create`, claim a free one.
     * Returns 0 for tid 0, when absent (no create) or when every slot
     * is taken. */
    static inline CxrThreadSlot* cxr_slot_find(CxrTable* t, cxr_u64 tid, int create)
    {
        if (t == (CxrTable*)0 || tid == 0u)
            return (CxrThreadSlot*)0;
        for (cxr_u32 i = 0u; i < CXR_MAX_THREADS; ++i)
        {
            if (CXR_LOAD_U64(&t->slots[i].tid) == tid)
                return &t->slots[i];
        }
        if (!create)
            return (CxrThreadSlot*)0;
        for (cxr_u32 i = 0u; i < CXR_MAX_THREADS; ++i)
        {
            if (CXR_CAS_U64(&t->slots[i].tid, 0ull, tid))
            {
                t->slots[i].depth = 0u;
                CXR_ADD_U32(&t->live, 1u);
                return &t->slots[i];
            }
        }
        return (CxrThreadSlot*)0;
    }

    /* Liveness probe for cxr_slot_find_reclaiming: returns non-zero
     * while `tid` is a live thread of this process. */
    typedef int (*CxrTidAliveFn)(cxr_u64 tid);

    /* Free every claimed slot whose owner the probe reports dead.
     * `self` (the caller's own TID) is never probed. A dead owner can no
     * longer touch its slot, so the CAS from its TID to 0 races only
     * with another reclaimer, and exactly one of them wins the slot.
     * Returns the number of slots freed. */
    static inline cxr_u32 cxr_reclaim_dead(CxrTable* t, cxr_u64 self, CxrTidAliveFn is_alive)
    {
        cxr_u32 freed = 0u;
        if (t == (CxrTable*)0 || is_alive == (CxrTidAliveFn)0)
            return 0u;
        for (cxr_u32 i = 0u; i < CXR_MAX_THREADS; ++i)
        {
            const cxr_u64 owner = CXR_LOAD_U64(&t->slots[i].tid);
            if (owner == 0u || owner == self || is_alive(owner))
                continue;
            if (CXR_CAS_U64(&t->slots[i].tid, owner, 0ull))
            {
                CXR_ADD_U32(&t->live, 0xFFFFFFFFu); /* -1 */
                ++freed;
            }
        }
        return freed;
    }

    /* cxr_slot_find(create = 1), plus one dead-owner reclamation pass
     * when every slot is taken. */
    static inline CxrThreadSlot* cxr_slot_find_reclaiming(CxrTable* t, cxr_u64 tid, CxrTidAliveFn is_alive)
    {
        CxrThreadSlot* s = cxr_slot_find(t, tid, 1);
        if (s != (CxrThreadSlot*)0 || t == (CxrTable*)0 || tid == 0u)
            return s;
        if (cxr_reclaim_dead(t, tid, is_alive) == 0u)
            return (CxrThreadSlot*)0;
        return cxr_slot_find(t, tid, 1);
    }

    /* Give the slot back once its last record is gone. */
    static inline void cxr_slot_release_if_empty(CxrTable* t, CxrThreadSlot* s)
    {
        if (t == (CxrTable*)0 || s == (CxrThreadSlot*)0 || s->depth != 0u)
            return;
        if (CXR_LOAD_U64(&s->tid) == 0u)
            return;
        CXR_STORE_U64(&s->tid, 0ull);
        CXR_ADD_U32(&t->live, 0xFFFFFFFFu); /* -1 */
    }

    /* The catch the thread is handling right now (what `throw;` re-raises). */
    static inline const CxrActiveCatch* cxr_top(const CxrThreadSlot* s)
    {
        if (s == (const CxrThreadSlot*)0 || s->depth == 0u || s->depth > CXR_MAX_DEPTH)
            return (const CxrActiveCatch*)0;
        return &s->recs[s->depth - 1u];
    }

    /* Drop any record whose funclet invocation lies at or below `sp`
     * (e.g. a catch body escaped via longjmp before a later throw or
     * catch entry). A still-running catch always has invoke_sp > sp. */
    static inline void cxr_prune_stale(CxrThreadSlot* s, cxr_u64 sp)
    {
        if (s == (CxrThreadSlot*)0)
            return;
        if (s->depth > CXR_MAX_DEPTH)
            s->depth = CXR_MAX_DEPTH;
        while (s->depth > 0u && s->recs[s->depth - 1u].invoke_sp <= sp)
            --s->depth;
    }

    /* Push a record for a catch funclet about to be invoked. First drops
     * records whose invocation lies at or below this one (a running
     * catch is always ABOVE a newer invocation, so those are stale).
     * Returns the record index (pass it to cxr_pop_to) or -1 on
     * overflow / bad input - the caller must fail closed. */
    static inline int cxr_push(CxrThreadSlot* s, const CxrActiveCatch* r)
    {
        if (s == (CxrThreadSlot*)0 || r == (const CxrActiveCatch*)0 || r->invoke_sp == 0u)
            return -1;
        if (r->try_low > r->try_high || r->try_high >= r->catch_high || r->invoke_sp >= r->target_frame)
            return -1;
        cxr_prune_stale(s, r->invoke_sp);
        if (s->depth >= CXR_MAX_DEPTH)
            return -1;
        cxr_copy_record(&s->recs[s->depth], r);
        s->depth += 1u;
        return (int)(s->depth - 1u);
    }

    /* The funclet of record `index` returned normally: drop it and
     * anything newer. */
    static inline void cxr_pop_to(CxrThreadSlot* s, int index)
    {
        if (s == (CxrThreadSlot*)0 || index < 0)
            return;
        if ((cxr_u32)index < s->depth)
            s->depth = (cxr_u32)index;
    }

    /* Pass-2 unwind is leaving (crossed) or entering (target) the
     * non-dead frame `frame`: every catch whose funclet invocation lies
     * below it is over once this unwind completes. No frame above
     * `frame` can be classified by those records (their target_frame
     * is <= `frame`, else `frame` would be dead), so popping is safe as
     * soon as this frame's own work is done. */
    static inline void cxr_pop_below(CxrThreadSlot* s, cxr_u64 frame)
    {
        if (s == (CxrThreadSlot*)0)
            return;
        if (s->depth > CXR_MAX_DEPTH)
            s->depth = CXR_MAX_DEPTH;
        while (s->depth > 0u && s->recs[s->depth - 1u].invoke_sp < frame)
            --s->depth;
    }

    /* Thrown-object ownership (MSVC's _IsExceptionObjectToBeDestroyed rule).
     * The runtime owns the object a catch is handling and destroys it
     * (ThrowInfo.pmfnUnwind) when that catch ends, unless the object is
     * still referenced: by an OLDER running catch (`throw;` caught inside
     * a catch body of the same exception), or by the exception the
     * current dispatch is carrying (`throw;` leaving the catch - the next
     * catch takes ownership). Each distinct object is reported once: a
     * popped record defers to any older record with the same object. */

    /* Is `object` referenced by a record strictly below `index`? */
    static inline int cxr_object_held_below(const CxrThreadSlot* s, cxr_u32 index, cxr_u64 object)
    {
        if (s == (const CxrThreadSlot*)0 || object == 0u)
            return 0;
        const cxr_u32 lim = (index > CXR_MAX_DEPTH) ? CXR_MAX_DEPTH : index;
        for (cxr_u32 j = 0u; j < lim; ++j)
        {
            if (s->recs[j].object == object)
                return 1;
        }
        return 0;
    }

    /* Pop records down to `new_depth`, newest first, writing to `out`
     * (capacity `cap`, CXR_MAX_DEPTH always suffices) every object that
     * becomes ownerless. `inflight` is the object of the exception being
     * dispatched (0 on a normal catch exit). Returns the count written. */
    static inline cxr_u32 cxr_pop_to_depth_collect(CxrThreadSlot* s, cxr_u32 new_depth, cxr_u64 inflight,
                                                   CxrDestroy* out, cxr_u32 cap)
    {
        cxr_u32 n = 0u;
        if (s == (CxrThreadSlot*)0)
            return 0u;
        if (s->depth > CXR_MAX_DEPTH)
            s->depth = CXR_MAX_DEPTH;
        while (s->depth > new_depth)
        {
            const cxr_u32 top = s->depth - 1u;
            const CxrActiveCatch* r = &s->recs[top];
            if (r->object != 0u && r->throw_info != 0u && r->object != inflight &&
                !cxr_object_held_below(s, top, r->object) && out != (CxrDestroy*)0 && n < cap)
            {
                out[n].object = r->object;
                out[n].throw_info = r->throw_info;
                out[n].throw_base = r->throw_base;
                ++n;
            }
            s->depth = top;
        }
        return n;
    }

    /* cxr_pop_below plus ownership collection. */
    static inline cxr_u32 cxr_pop_below_collect(CxrThreadSlot* s, cxr_u64 frame, cxr_u64 inflight, CxrDestroy* out,
                                                cxr_u32 cap)
    {
        if (s == (CxrThreadSlot*)0)
            return 0u;
        cxr_u32 d = (s->depth > CXR_MAX_DEPTH) ? CXR_MAX_DEPTH : s->depth;
        while (d > 0u && s->recs[d - 1u].invoke_sp < frame)
            --d;
        return cxr_pop_to_depth_collect(s, d, inflight, out, cap);
    }

    /* cxr_pop_to (the funclet of record `index` returned normally) plus
     * ownership collection; nothing is in flight. */
    static inline cxr_u32 cxr_pop_to_collect(CxrThreadSlot* s, int index, CxrDestroy* out, cxr_u32 cap)
    {
        if (s == (CxrThreadSlot*)0 || index < 0)
            return 0u;
        return cxr_pop_to_depth_collect(s, (cxr_u32)index, 0u, out, cap);
    }

    /* Is `object` still handled by any running catch on this thread? */
    static inline int cxr_object_active(const CxrThreadSlot* s, cxr_u64 object)
    {
        if (s == (const CxrThreadSlot*)0)
            return 0;
        return cxr_object_held_below(s, s->depth, object);
    }

    /* Classify one frame (establisher `frame`, function containing the
     * ControlPc begins at `func_begin_rva` inside `image_base`). */
    static inline void cxr_classify(const CxrThreadSlot* s, cxr_u64 frame, cxr_u64 image_base, cxr_u32 func_begin_rva,
                                    CxrFrameView* v)
    {
        if (v == (CxrFrameView*)0)
            return;
        v->dead = 0;
        v->has_override = 0;
        v->override_state = -1;
        v->is_funclet = 0;
        v->parent_frame = 0u;
        v->owner_try_low = -1;
        v->owner_try_high = -1;
        v->owner_catch_high = -1;
        if (s == (const CxrThreadSlot*)0 || frame == 0u)
            return;
        const cxr_u32 depth = (s->depth > CXR_MAX_DEPTH) ? CXR_MAX_DEPTH : s->depth;

        for (cxr_u32 i = 0u; i < depth; ++i)
        {
            const CxrActiveCatch* r = &s->recs[i];
            if (r->invoke_sp < frame && frame < r->target_frame)
            {
                v->dead = 1;
                return;
            }
        }

        for (cxr_u32 i = depth; i-- > 0u;)
        {
            const CxrActiveCatch* r = &s->recs[i];
            if (r->target_frame == frame)
            {
                v->has_override = 1;
                v->override_state = (r->try_high < 0x7FFFFFFF) ? r->try_high + 1 : r->try_high;
                break;
            }
        }

        /* Innermost invocation that encloses this frame: walk from the
         * newest (deepest) record toward older ones and stop at the
         * first whose invocation point is above the frame. */
        for (cxr_u32 i = depth; i-- > 0u;)
        {
            const CxrActiveCatch* r = &s->recs[i];
            if (r->invoke_sp > frame)
            {
                if (r->image_base == image_base && r->handler_rva == func_begin_rva && func_begin_rva != 0u)
                {
                    v->is_funclet = 1;
                    v->parent_frame = r->parent_frame;
                    v->owner_try_low = r->try_low;
                    v->owner_try_high = r->try_high;
                    v->owner_catch_high = r->catch_high;
                }
                break;
            }
        }
    }

    /* EH state the personality must use at this frame. */
    static inline cxr_i32 cxr_effective_state(const CxrFrameView* v, cxr_i32 ip_state)
    {
        return (v != (const CxrFrameView*)0 && v->has_override) ? v->override_state : ip_state;
    }

    /* Frame that owns the locals (catch objects, unwind actions, funclet arg). */
    static inline cxr_u64 cxr_data_frame(const CxrFrameView* v, cxr_u64 frame)
    {
        return (v != (const CxrFrameView*)0 && v->is_funclet && v->parent_frame != 0u) ? v->parent_frame : frame;
    }

    /* May try block [low, high] (catches up to catch_high) handle an
     * exception at `state` in this frame? */
    static inline int cxr_try_covers(const CxrFrameView* v, cxr_i32 state, cxr_i32 low, cxr_i32 high,
                                     cxr_i32 catch_high)
    {
        if (state < low || state > high)
            return 0;
        if (v != (const CxrFrameView*)0 && v->is_funclet)
        {
            /* Only tries nested inside the running catch body. An
             * enclosing try is the continuation frame's business. */
            if (low <= v->owner_try_high || high > v->owner_catch_high || catch_high > v->owner_catch_high)
                return 0;
        }
        return 1;
    }

    /* Target state for a CROSSED (pass-2, non-target) local unwind: run
     * the actions of every state strictly above it. A funclet frame owns
     * only the states inside its catch body; the continuation frame runs
     * the catch base and below. */
    static inline cxr_i32 cxr_unwind_floor(const CxrFrameView* v)
    {
        if (v != (const CxrFrameView*)0 && v->is_funclet)
            return (v->owner_try_high < 0x7FFFFFFF) ? v->owner_try_high + 1 : v->owner_try_high;
        return -1;
    }

#ifdef __cplusplus
}
#endif

#endif /* DUETOS_USERLAND_VCRUNTIME140_CXX_RETHROW_H */
