/*
 * userland/libs/common/duet_cxx_frame32.h
 *
 * PE32 (i386) MSVC C++ exception personality: `catch` matching, catch-object
 * construction, destructor unwinding, catch-body invocation, `throw;`.
 * Shared by vcruntime140_32 and tests/host/test_pe32_cxx_frame.cpp.
 *
 * How an x86 C++ function looks to the runtime
 * --------------------------------------------
 *   [ebp - 0x10]  saved esp      where the function continues after a catch
 *   [ebp - 0x0C]  Next           \
 *   [ebp - 0x08]  Handler         > registration node on the fs:[0] chain
 *   [ebp - 0x04]  State          /
 * The per-function handler thunk loads FuncInfo* into EAX and jumps to
 * __CxxFrameHandler3. All table pointers are absolute addresses (x64 uses
 * image-relative ones). Catch bodies and cleanup actions are funclets that
 * run on the current stack with EBP = node + 12; a catch body returns the
 * address the function continues at.
 *
 * How a running catch is tracked
 * ------------------------------
 * A catch body runs as a call from the handler, on top of the stack of the
 * throw it handles. For as long as it runs, a DUET32_CXX_CATCH_GUARD node
 * sits on the fs:[0] chain in front of the function's own node. That node is
 * the only record of the running catch, so there is no per-thread table: it
 * belongs to the right thread and fiber by construction, and a longjmp out
 * of the catch body removes it together with every other node it skips.
 * An exception raised in the body meets the guard first (try blocks nested
 * in that body), then the function's own node (try blocks around the catch).
 *
 * Reference for the table layouts and the order of operations: the public
 * CRT sources in MSVC 14.44.35207, crt/src/vcruntime/{ehdata,frame,ehstate}
 * and crt/src/i386/trnsctrl.cpp.
 *
 * Thread affinity: every function works on the calling thread's own fs:[0]
 * chain and stack; no globals, no allocation.
 */

#ifndef DUETOS_COMMON_DUET_CXX_FRAME32_H
#define DUETOS_COMMON_DUET_CXX_FRAME32_H

#include "duet_cxx_throw32.h"

/* FuncInfo.Magic (low 29 bits). */
#define DUET32_CXX_MAGIC_MASK 0x1FFFFFFFu
#define DUET32_CXX_MAGIC_VC6 0x19930520u
#define DUET32_CXX_MAGIC_VC8 0x19930522u /* first one with EHFlags */

/* FuncInfo.EHFlags */
#define DUET32_CXX_FI_EHS 0x1u        /* /EHs: catch(...) takes C++ exceptions only */
#define DUET32_CXX_FI_EHNOEXCEPT 0x4u /* the function is noexcept */

/* HandlerType.Adjectives and ThrowInfo.Attributes (low three bits shared). */
#define DUET32_CXX_CONST 0x1u
#define DUET32_CXX_VOLATILE 0x2u
#define DUET32_CXX_UNALIGNED 0x4u
#define DUET32_CXX_HT_REFERENCE 0x8u
#define DUET32_CXX_HT_STD_DOTDOT 0x40u /* catch(...) that never takes a foreign exception */

/* CatchableType.Properties */
#define DUET32_CXX_CT_SIMPLE 0x1u
#define DUET32_CXX_CT_BY_REF_ONLY 0x2u
#define DUET32_CXX_CT_VIRTUAL_BASE 0x4u

#define DUET32_CXX_STATE_EMPTY (-1)
#define DUET32_CXX_STATUS_BREAKPOINT 0x80000003u
#define DUET32_CXX_TERMINATE_CODE 3u /* what abort() reports */

/* ------------------------------------------------------------------
 * Compiler-emitted tables. Pointer-sized fields: the exact x86 layout in the
 * DLL (asserted below), host pointers in the unit test.
 * ------------------------------------------------------------------ */

typedef struct _DUET32_CXX_TYPE_DESCRIPTOR
{
    const void* VfTable;
    void* Spare;
    char Name[1]; /* decorated name, NUL-terminated; empty for catch(...) */
} DUET32_CXX_TYPE_DESCRIPTOR;

typedef struct _DUET32_CXX_CATCHABLE_TYPE
{
    duet32_u32 Properties;
    const DUET32_CXX_TYPE_DESCRIPTOR* Type;
    duet32_i32 MDisp; /* PMD of the sub-object of this type */
    duet32_i32 PDisp;
    duet32_i32 VDisp;
    duet32_i32 Size;
    duet32_uintptr CopyFunction;
} DUET32_CXX_CATCHABLE_TYPE;

typedef struct _DUET32_CXX_CATCHABLE_TYPE_ARRAY
{
    duet32_i32 Count;
    const DUET32_CXX_CATCHABLE_TYPE* Types[1];
} DUET32_CXX_CATCHABLE_TYPE_ARRAY;

typedef struct _DUET32_CXX_THROW_INFO
{
    duet32_u32 Attributes;
    duet32_uintptr Destructor; /* destroys the exception object */
    duet32_uintptr ForwardCompat;
    const DUET32_CXX_CATCHABLE_TYPE_ARRAY* CatchableTypes;
} DUET32_CXX_THROW_INFO;

typedef struct _DUET32_CXX_UNWIND_ENTRY
{
    duet32_i32 ToState;
    duet32_uintptr Action;
} DUET32_CXX_UNWIND_ENTRY;

typedef struct _DUET32_CXX_HANDLER_TYPE
{
    duet32_u32 Adjectives;
    const DUET32_CXX_TYPE_DESCRIPTOR* Type;
    duet32_i32 DispCatchObj; /* catch variable, relative to the funclet's EBP; 0 = unnamed */
    duet32_uintptr Handler;
} DUET32_CXX_HANDLER_TYPE;

typedef struct _DUET32_CXX_TRY_BLOCK
{
    duet32_i32 TryLow;
    duet32_i32 TryHigh;
    duet32_i32 CatchHigh;
    duet32_i32 CatchCount;
    const DUET32_CXX_HANDLER_TYPE* Catches;
} DUET32_CXX_TRY_BLOCK;

typedef struct _DUET32_CXX_FUNC_INFO
{
    duet32_u32 Magic;
    duet32_i32 MaxState;
    const DUET32_CXX_UNWIND_ENTRY* UnwindMap;
    duet32_u32 TryBlockCount;
    const DUET32_CXX_TRY_BLOCK* TryBlocks;
    duet32_u32 IpMapCount; /* unused on x86 */
    const void* IpMap;
    const void* EsTypeList;
    duet32_i32 EhFlags; /* only when Magic >= DUET32_CXX_MAGIC_VC8 */
} DUET32_CXX_FUNC_INFO;

/* The registration node a C++ function links in its prologue. */
typedef struct _DUET32_CXX_REGISTRATION
{
    DUET32_SEH_REGISTRATION Reg;
    duet32_i32 State;
} DUET32_CXX_REGISTRATION;

/* A catch body that is running on this thread (see the file header). */
typedef struct _DUET32_CXX_CATCH_GUARD
{
    DUET32_SEH_REGISTRATION Reg;
    const DUET32_CXX_FUNC_INFO* FuncInfo;
    DUET32_CXX_REGISTRATION* Frame;
    duet32_i32 Depth;                   /* 1 = catch body, 2 = catch inside that body, ... */
    duet32_uintptr SavedEsp;            /* the function's saved esp when the body was entered */
    void* Object;                       /* exception object, 0 for a foreign exception */
    const DUET32_CXX_THROW_INFO* Throw; /* 0 for a foreign exception */
    void* Record;                       /* DUET32_EXCEPTION_RECORD*: __current_exception() */
    void* Context;                      /* DUET32_CONTEXT*: __current_exception_context() */
} DUET32_CXX_CATCH_GUARD;

#if DUET32_TARGET_I386
DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CXX_TYPE_DESCRIPTOR, Name) == 8u, "x86 TypeDescriptor.name@8");
DUET32_STATIC_ASSERT(sizeof(DUET32_CXX_CATCHABLE_TYPE) == 28u, "x86 CatchableType size");
DUET32_STATIC_ASSERT(sizeof(DUET32_CXX_THROW_INFO) == 16u, "x86 ThrowInfo size");
DUET32_STATIC_ASSERT(sizeof(DUET32_CXX_UNWIND_ENTRY) == 8u, "x86 UnwindMapEntry size");
DUET32_STATIC_ASSERT(sizeof(DUET32_CXX_HANDLER_TYPE) == 16u, "x86 HandlerType size");
DUET32_STATIC_ASSERT(sizeof(DUET32_CXX_TRY_BLOCK) == 20u, "x86 TryBlockMapEntry size");
DUET32_STATIC_ASSERT(sizeof(DUET32_CXX_FUNC_INFO) == 36u, "x86 FuncInfo size");
DUET32_STATIC_ASSERT(DUET32_OFFSETOF(DUET32_CXX_FUNC_INFO, EhFlags) == 32u, "x86 FuncInfo.EHFlags@32");
DUET32_STATIC_ASSERT(sizeof(DUET32_CXX_REGISTRATION) == 12u, "x86 EHRegistrationNode size");
#endif

/* ------------------------------------------------------------------
 * Calls into program code
 * ------------------------------------------------------------------ */

#if DUET32_TARGET_I386

#define DUET32_CXX_THISCALL __attribute__((thiscall))

/* A pointer carried in EXCEPTION_RECORD32.ExceptionInformation. */
static inline void* duet_cxx32_pointer(duet32_u32 value)
{
    return (void*)value;
}

/* Run a catch or cleanup funclet with EBP = the function's frame pointer.
 * A real call to a naked function, not inline asm in the caller: the funclet
 * may use every register, the callee-saved and SSE ones included. */
static __attribute__((naked, noinline)) duet32_uintptr duet_cxx32_call_funclet(duet32_uintptr fn, duet32_uintptr ebp)
{
    __asm__("pushl %ebp\n\t"
            "pushl %ebx\n\t"
            "pushl %esi\n\t"
            "pushl %edi\n\t"
            "movl 20(%esp), %eax\n\t"
            "movl 24(%esp), %ebp\n\t"
            "call *%eax\n\t"
            "popl %edi\n\t"
            "popl %esi\n\t"
            "popl %ebx\n\t"
            "popl %ebp\n\t"
            "ret");
}

/* Leave the catch: drop the whole throw/dispatch stack and continue in the
 * function that caught. The caller has already put fs:[0] in order. */
static inline __attribute__((noreturn)) void duet_cxx32_continue_at(duet32_uintptr target,
                                                                    DUET32_CXX_REGISTRATION* frame)
{
    __asm__ volatile("movl -4(%%ecx), %%esp\n\t"
                     "leal 12(%%ecx), %%ebp\n\t"
                     "jmp *%%eax"
                     :
                     : "a"(target), "c"(frame)
                     : "memory");
    __builtin_unreachable();
}

#else /* host tests */

#define DUET32_CXX_THISCALL

/* The test decides what "continue in the function" means (usually longjmp),
 * and turns the 32-bit pointers of an exception record into host pointers. */
typedef struct _DUET32_CXX_HOST_ENV
{
    int continue_calls;
    duet32_uintptr continue_target;
    DUET32_CXX_REGISTRATION* continue_frame;
    void (*on_continue)(duet32_uintptr target, DUET32_CXX_REGISTRATION* frame);
    void* (*widen)(duet32_u32 value);
} DUET32_CXX_HOST_ENV;

static inline DUET32_CXX_HOST_ENV* duet_cxx32_host_env(void)
{
    static DUET32_CXX_HOST_ENV env;
    return &env;
}

static inline void* duet_cxx32_pointer(duet32_u32 value)
{
    DUET32_CXX_HOST_ENV* env = duet_cxx32_host_env();
    return env->widen ? env->widen(value) : (void*)(duet32_uintptr)value;
}

static inline duet32_uintptr duet_cxx32_call_funclet(duet32_uintptr fn, duet32_uintptr ebp)
{
    typedef duet32_uintptr (*funclet_t)(duet32_uintptr);
    return ((funclet_t)fn)(ebp);
}

static inline void duet_cxx32_continue_at(duet32_uintptr target, DUET32_CXX_REGISTRATION* frame)
{
    DUET32_CXX_HOST_ENV* env = duet_cxx32_host_env();
    env->continue_calls += 1;
    env->continue_target = target;
    env->continue_frame = frame;
    if (env->on_continue)
        env->on_continue(target, frame);
}

#endif /* DUET32_TARGET_I386 */

typedef void(DUET32_CXX_THISCALL* DUET32_CXX_DTOR_FN)(void* self);
typedef void(DUET32_CXX_THISCALL* DUET32_CXX_COPY_FN)(void* self, void* from);
typedef void(DUET32_CXX_THISCALL* DUET32_CXX_COPY_VB_FN)(void* self, void* from, int most_derived);

/* ------------------------------------------------------------------
 * fs:[0] nodes of our own
 * ------------------------------------------------------------------ */

static inline void duet_cxx32_link(DUET32_SEH_REGISTRATION* node, DUET32_SEH_HANDLER handler)
{
    node->Next = duet_seh32_get_chain_head();
    node->Handler = handler;
    duet_seh32_set_chain_head(node);
}

/* The next node from `node` on (inclusive) whose handler is `handler`. */
static inline DUET32_SEH_REGISTRATION* duet_cxx32_find_node(DUET32_SEH_REGISTRATION* node, DUET32_SEH_HANDLER handler)
{
    for (duet32_u32 steps = 0u; steps < DUET32_SEH_MAX_FRAMES && !duet_seh32_is_end_frame(node); ++steps)
    {
        if (node->Handler == handler)
            return node;
        node = node->Next;
    }
    return (DUET32_SEH_REGISTRATION*)0;
}

/* A destructor or copy constructor the runtime calls must not let a C++
 * exception out ([except.terminate]). One it handles itself never gets here. */
static inline int duet_cxx32_refuse_escape(const DUET32_EXCEPTION_RECORD* rec)
{
    if ((rec->ExceptionFlags & DUET32_EXCEPTION_UNWIND_MASK) == 0u && rec->ExceptionCode == DUET32_CXX_EXCEPTION_CODE)
        duet_seh32_terminate(DUET32_CXX_TERMINATE_CODE);
    return DUET32_DISPOSITION_CONTINUE_SEARCH;
}

/* Linked while a cleanup action of an unwind in progress runs; how many are
 * linked is std::uncaught_exceptions(). */
static inline int duet_cxx32_unwind_guard(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx, void* disp)
{
    (void)frame;
    (void)ctx;
    (void)disp;
    return duet_cxx32_refuse_escape(rec);
}

/* Linked while the runtime copies or destroys an exception object. */
static inline int duet_cxx32_object_guard(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx, void* disp)
{
    (void)frame;
    (void)ctx;
    (void)disp;
    return duet_cxx32_refuse_escape(rec);
}

static inline int duet_cxx32_catch_guard(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx, void* disp);

/* The innermost catch running on this thread, or 0. */
static inline DUET32_CXX_CATCH_GUARD* duet_cxx32_current_catch(void)
{
    return (DUET32_CXX_CATCH_GUARD*)duet_cxx32_find_node(duet_seh32_get_chain_head(), &duet_cxx32_catch_guard);
}

/* std::uncaught_exceptions(): unwinds in progress on this thread. */
static inline int duet_cxx32_uncaught_exceptions(void)
{
    int count = 0;
    DUET32_SEH_REGISTRATION* node = duet_cxx32_find_node(duet_seh32_get_chain_head(), &duet_cxx32_unwind_guard);
    while (node)
    {
        ++count;
        node = duet_cxx32_find_node(node->Next, &duet_cxx32_unwind_guard);
    }
    return count;
}

/* ------------------------------------------------------------------
 * Type matching and the catch object
 * ------------------------------------------------------------------ */

static inline int duet_cxx32_is_cxx(const DUET32_EXCEPTION_RECORD* rec)
{
    return rec->ExceptionCode == DUET32_CXX_EXCEPTION_CODE && rec->NumberParameters >= 3u &&
           rec->ExceptionInformation[0] >= DUET32_CXX_MAGIC_VC6 && rec->ExceptionInformation[0] <= DUET32_CXX_MAGIC_VC8;
}

static inline int duet_cxx32_is_catch_all(const DUET32_CXX_HANDLER_TYPE* handler)
{
    return handler->Type == (const DUET32_CXX_TYPE_DESCRIPTOR*)0 || handler->Type->Name[0] == '\0';
}

/* May `handler` take an exception thrown with `ti` as `type`? The catchable
 * types of a throw already list its public bases and pointer conversions. */
static inline int duet_cxx32_type_matches(const DUET32_CXX_HANDLER_TYPE* handler, const DUET32_CXX_CATCHABLE_TYPE* type,
                                          const DUET32_CXX_THROW_INFO* ti)
{
    if (handler->Type != type->Type)
    {
        const char* a = handler->Type->Name;
        const char* b = type->Type->Name;
        while (*a != '\0' && *a == *b)
        {
            ++a;
            ++b;
        }
        if (*a != *b)
            return 0;
    }
    if ((type->Properties & DUET32_CXX_CT_BY_REF_ONLY) != 0u && (handler->Adjectives & DUET32_CXX_HT_REFERENCE) == 0u)
        return 0;
    /* A thrown pointer to const/volatile/unaligned needs a handler that keeps
     * the qualifier. */
    const duet32_u32 qualifiers = DUET32_CXX_CONST | DUET32_CXX_VOLATILE | DUET32_CXX_UNALIGNED;
    return (ti->Attributes & qualifiers & ~handler->Adjectives) == 0u;
}

/* The catchable type `handler` accepts, or 0. */
static inline const DUET32_CXX_CATCHABLE_TYPE* duet_cxx32_match(const DUET32_CXX_HANDLER_TYPE* handler,
                                                                const DUET32_CXX_THROW_INFO* ti)
{
    const DUET32_CXX_CATCHABLE_TYPE_ARRAY* types = ti->CatchableTypes;
    if (!types)
        return (const DUET32_CXX_CATCHABLE_TYPE*)0;
    for (duet32_i32 i = 0; i < types->Count; ++i)
    {
        if (duet_cxx32_type_matches(handler, types->Types[i], ti))
            return types->Types[i];
    }
    return (const DUET32_CXX_CATCHABLE_TYPE*)0;
}

/* The sub-object `type` names inside the object at `object`: a base at a
 * fixed offset, or a virtual base found through the vbtable. */
static inline void* duet_cxx32_adjust_pointer(void* object, const DUET32_CXX_CATCHABLE_TYPE* type)
{
    duet32_u8* base = (duet32_u8*)object;
    duet32_u8* result = base + type->MDisp;
    if (type->PDisp >= 0)
    {
        const duet32_u8* vbtable = *(const duet32_u8* const*)(const void*)(base + type->PDisp);
        result += type->PDisp + *(const duet32_i32*)(const void*)(vbtable + type->VDisp);
    }
    return result;
}

/* Initialise the catch variable in the function's frame. */
static inline void duet_cxx32_build_catch_object(duet32_uintptr ebp, const DUET32_CXX_HANDLER_TYPE* handler,
                                                 const DUET32_CXX_CATCHABLE_TYPE* type, void* object)
{
    if (!type || !object || handler->DispCatchObj == 0)
        return; /* catch(...), a foreign exception, or an unnamed parameter */

    void* slot = (void*)(ebp + (duet32_uintptr)(duet32_intptr)handler->DispCatchObj);
    if ((handler->Adjectives & DUET32_CXX_HT_REFERENCE) != 0u)
    {
        *(void**)slot = duet_cxx32_adjust_pointer(object, type);
        return;
    }
    if ((type->Properties & DUET32_CXX_CT_SIMPLE) != 0u)
    {
        duet_seh32_copy(slot, object, (duet32_uintptr)type->Size);
        /* A thrown Derived* caught as Base* points at the Base sub-object. */
        if (type->Size == (duet32_i32)sizeof(void*) && *(void**)slot != (void*)0)
            *(void**)slot = duet_cxx32_adjust_pointer(*(void**)slot, type);
        return;
    }
    void* from = duet_cxx32_adjust_pointer(object, type);
    if (type->CopyFunction == 0u)
    {
        duet_seh32_copy(slot, from, (duet32_uintptr)type->Size);
        return;
    }

    DUET32_SEH_REGISTRATION guard;
    duet_cxx32_link(&guard, &duet_cxx32_object_guard);
    if ((type->Properties & DUET32_CXX_CT_VIRTUAL_BASE) != 0u)
        ((DUET32_CXX_COPY_VB_FN)type->CopyFunction)(slot, from, 1);
    else
        ((DUET32_CXX_COPY_FN)type->CopyFunction)(slot, from);
    duet_seh32_set_chain_head(guard.Next);
}

/* The catch behind `ended` (already off the chain) is over. The runtime owns
 * the exception object and destroys it here, unless the exception in flight
 * still carries it (`throw;`) or an enclosing catch is handling it too. */
static inline void duet_cxx32_release_object(const DUET32_CXX_CATCH_GUARD* ended,
                                             const DUET32_EXCEPTION_RECORD* in_flight)
{
    if (!ended->Object || !ended->Throw || ended->Throw->Destructor == 0u)
        return;
    if (in_flight && duet_cxx32_is_cxx(in_flight))
    {
        const duet32_u32 carried = in_flight->ExceptionInformation[1];
        /* A module with its own C++ runtime raises `throw;` with no object;
         * which one it means is unknown here, so keep ours alive. */
        if (carried == 0u || carried == (duet32_u32)(duet32_uintptr)ended->Object)
            return;
    }
    DUET32_SEH_REGISTRATION* node = duet_cxx32_find_node(duet_seh32_get_chain_head(), &duet_cxx32_catch_guard);
    while (node)
    {
        if (((DUET32_CXX_CATCH_GUARD*)node)->Object == ended->Object)
            return;
        node = duet_cxx32_find_node(node->Next, &duet_cxx32_catch_guard);
    }

    DUET32_SEH_REGISTRATION guard;
    duet_cxx32_link(&guard, &duet_cxx32_object_guard);
    ((DUET32_CXX_DTOR_FN)ended->Throw->Destructor)(ended->Object);
    duet_seh32_set_chain_head(guard.Next);
}

/* ------------------------------------------------------------------
 * Frame state
 * ------------------------------------------------------------------ */

/* The compiler's funclet / function EBP. */
static inline duet32_uintptr duet_cxx32_frame_ebp(const DUET32_CXX_REGISTRATION* frame)
{
    return (duet32_uintptr)frame + sizeof(DUET32_CXX_REGISTRATION);
}

/* The word below the node: esp the function continues with after a catch. */
static inline duet32_uintptr* duet_cxx32_saved_esp(DUET32_CXX_REGISTRATION* frame)
{
    return (duet32_uintptr*)(void*)frame - 1;
}

/* Functions with at most 128 states store only the low byte of the state. */
static inline duet32_i32 duet_cxx32_state(const DUET32_CXX_REGISTRATION* frame, const DUET32_CXX_FUNC_INFO* fi)
{
    return fi->MaxState <= 128 ? (duet32_i32)(signed char)(frame->State & 0xFF) : frame->State;
}

/* Run the cleanup actions from the current state down to `target`. */
static inline void duet_cxx32_unwind_to_state(DUET32_CXX_REGISTRATION* frame, const DUET32_CXX_FUNC_INFO* fi,
                                              duet32_i32 target)
{
    duet32_i32 state = duet_cxx32_state(frame, fi);
    /* A well-formed map reaches each state at most once; the bound keeps a
     * looping one from running the same destructor forever. */
    for (duet32_i32 steps = 0; steps < fi->MaxState && state > target; ++steps)
    {
        if (state >= fi->MaxState)
        {
            duet_seh32_terminate(DUET32_CXX_TERMINATE_CODE);
            return;
        }
        const DUET32_CXX_UNWIND_ENTRY* entry = &fi->UnwindMap[state];
        state = entry->ToState;
        frame->State = state; /* first: an action never runs twice */
        if (entry->Action != 0u)
        {
            DUET32_SEH_REGISTRATION guard;
            duet_cxx32_link(&guard, &duet_cxx32_unwind_guard);
            (void)duet_cxx32_call_funclet(entry->Action, duet_cxx32_frame_ebp(frame));
            duet_seh32_set_chain_head(guard.Next);
        }
    }
}

/* The try blocks an exception at nesting `depth` may use, as [start, end).
 * Depth 0 is the function itself: only tries around the outermost catch that
 * is running (all of them when none is). Depth n is the n-th running catch
 * body: only tries inside it, outside the next one. Without this a throw
 * from a catch body could select the catch it is leaving. */
static inline void duet_cxx32_try_range(const DUET32_CXX_FUNC_INFO* fi, duet32_i32 state, duet32_i32 depth,
                                        duet32_u32* start, duet32_u32* end)
{
    duet32_u32 i = fi->TryBlockCount;
    duet32_u32 next_end = fi->TryBlockCount;
    *start = 0u;
    *end = 0u;
    for (;;)
    {
        /* Inner try blocks come first in the map, so walk it backwards. */
        while (i > 0u && !(fi->TryBlocks[i - 1u].TryHigh < state && state <= fi->TryBlocks[i - 1u].CatchHigh))
            --i;
        if (depth == 0)
        {
            *start = i;
            *end = next_end;
            return;
        }
        if (i == 0u)
            return; /* fewer catches in progress than nodes say: match nothing */
        --i;
        next_end = i;
        --depth;
    }
}

/* ------------------------------------------------------------------
 * Entering and leaving a catch
 * ------------------------------------------------------------------ */

/* Transfer control to `handler`. Does not return on i386. `marker` is the
 * guard of the catch body the try block is nested in, 0 for the function's
 * own frame: the stack above it stays. */
static inline void duet_cxx32_enter_catch(DUET32_EXCEPTION_RECORD* rec, DUET32_CXX_REGISTRATION* frame,
                                          DUET32_CONTEXT* ctx, const DUET32_CXX_FUNC_INFO* fi,
                                          const DUET32_CXX_TRY_BLOCK* try_block, const DUET32_CXX_HANDLER_TYPE* handler,
                                          const DUET32_CXX_CATCHABLE_TYPE* type, duet32_i32 depth,
                                          DUET32_CXX_CATCH_GUARD* marker)
{
    const int is_cxx = duet_cxx32_is_cxx(rec);
    void* object = is_cxx ? duet_cxx32_pointer(rec->ExceptionInformation[1]) : (void*)0;
    const duet32_uintptr ebp = duet_cxx32_frame_ebp(frame);
    DUET32_SEH_REGISTRATION* target = marker ? &marker->Reg : &frame->Reg;

    duet_cxx32_build_catch_object(ebp, handler, type, object);

    /* Destructors of every function between the throw and here. */
    duet_seh32_unwind(target, (void*)0, rec, ctx->Eax, ctx);
    rec->ExceptionFlags &= ~DUET32_EXCEPTION_UNWIND_MASK; /* `throw;` may raise it again */
    if (duet_seh32_get_chain_head() != target)
    {
        duet_seh32_terminate(DUET32_CXX_TERMINATE_CODE); /* damaged chain: nowhere safe to go */
        return;
    }

    /* Destructors of this function's try block. */
    duet_cxx32_unwind_to_state(frame, fi, try_block->TryLow);
    frame->State = try_block->TryHigh + 1;

    DUET32_CXX_CATCH_GUARD guard;
    guard.FuncInfo = fi;
    guard.Frame = frame;
    guard.Depth = depth + 1;
    /* A try block inside the catch body overwrites the saved esp. */
    guard.SavedEsp = *duet_cxx32_saved_esp(frame);
    guard.Object = object;
    guard.Throw = is_cxx ? (const DUET32_CXX_THROW_INFO*)duet_cxx32_pointer(rec->ExceptionInformation[2])
                         : (const DUET32_CXX_THROW_INFO*)0;
    guard.Record = rec;
    guard.Context = ctx;
    duet_cxx32_link(&guard.Reg, &duet_cxx32_catch_guard);

    const duet32_uintptr resume = duet_cxx32_call_funclet(handler->Handler, ebp);

    duet_seh32_set_chain_head(guard.Reg.Next);
    *duet_cxx32_saved_esp(frame) = guard.SavedEsp;
    duet_cxx32_release_object(&guard, (const DUET32_EXCEPTION_RECORD*)0);
    duet_cxx32_continue_at(resume, frame);
}

/* The personality proper. `depth`/`marker` say on whose behalf it is asked:
 * 0/0 for the function's own node, otherwise a running catch body. */
static inline int duet_cxx32_handle(DUET32_EXCEPTION_RECORD* rec, DUET32_CXX_REGISTRATION* frame, DUET32_CONTEXT* ctx,
                                    const DUET32_CXX_FUNC_INFO* fi, duet32_i32 depth, DUET32_CXX_CATCH_GUARD* marker)
{
    if (!rec || !frame || !ctx || !fi)
        return DUET32_DISPOSITION_CONTINUE_SEARCH;
    const duet32_u32 magic = fi->Magic & DUET32_CXX_MAGIC_MASK;
    if (magic < DUET32_CXX_MAGIC_VC6 || magic > DUET32_CXX_MAGIC_VC8)
        return DUET32_DISPOSITION_CONTINUE_SEARCH;
    const duet32_u32 eh_flags = magic >= DUET32_CXX_MAGIC_VC8 ? (duet32_u32)fi->EhFlags : 0u;

    /* /EHs code neither catches a foreign exception nor unwinds for one. */
    if (rec->ExceptionCode != DUET32_CXX_EXCEPTION_CODE && (eh_flags & DUET32_CXX_FI_EHS) != 0u)
        return DUET32_DISPOSITION_CONTINUE_SEARCH;

    if ((rec->ExceptionFlags & DUET32_EXCEPTION_UNWIND_MASK) != 0u)
    {
        /* The state lives in the function's node, so a catch body's own
         * locals are cleaned up when that node is reached. */
        if (depth == 0 && fi->MaxState > 0)
            duet_cxx32_unwind_to_state(frame, fi, DUET32_CXX_STATE_EMPTY);
        return DUET32_DISPOSITION_CONTINUE_SEARCH;
    }

    int is_cxx = duet_cxx32_is_cxx(rec);
    if (is_cxx && rec->ExceptionInformation[2] == 0u)
    {
        /* `throw;` raised by another C++ runtime (ours sends the original
         * parameters): it means the exception being handled right now. */
        const DUET32_CXX_CATCH_GUARD* current = duet_cxx32_current_catch();
        if (!current || !current->Record)
            return DUET32_DISPOSITION_CONTINUE_SEARCH;
        rec = (DUET32_EXCEPTION_RECORD*)current->Record;
        ctx = (DUET32_CONTEXT*)current->Context;
        is_cxx = duet_cxx32_is_cxx(rec);
        if (!is_cxx && (eh_flags & DUET32_CXX_FI_EHS) != 0u)
            return DUET32_DISPOSITION_CONTINUE_SEARCH;
    }
    const DUET32_CXX_THROW_INFO* ti =
        is_cxx ? (const DUET32_CXX_THROW_INFO*)duet_cxx32_pointer(rec->ExceptionInformation[2])
               : (const DUET32_CXX_THROW_INFO*)0;

    const duet32_i32 state = duet_cxx32_state(frame, fi);
    duet32_u32 first = 0u;
    duet32_u32 last = 0u;
    duet_cxx32_try_range(fi, state, depth, &first, &last);
    for (duet32_u32 t = first; t < last; ++t)
    {
        const DUET32_CXX_TRY_BLOCK* try_block = &fi->TryBlocks[t];
        if (state < try_block->TryLow || state > try_block->TryHigh)
            continue;
        for (duet32_i32 c = 0; c < try_block->CatchCount; ++c)
        {
            const DUET32_CXX_HANDLER_TYPE* handler = &try_block->Catches[c];
            const DUET32_CXX_CATCHABLE_TYPE* type = (const DUET32_CXX_CATCHABLE_TYPE*)0;
            if (!duet_cxx32_is_catch_all(handler))
            {
                type = ti ? duet_cxx32_match(handler, ti) : (const DUET32_CXX_CATCHABLE_TYPE*)0;
                if (!type)
                    continue;
            }
            else if (!is_cxx && ((handler->Adjectives & DUET32_CXX_HT_STD_DOTDOT) != 0u ||
                                 rec->ExceptionCode == DUET32_CXX_STATUS_BREAKPOINT))
                continue;
            duet_cxx32_enter_catch(rec, frame, ctx, fi, try_block, handler, type, depth, marker);
            return DUET32_DISPOSITION_CONTINUE_EXECUTION; /* host tests only */
        }
    }

    if (depth == 0 && is_cxx && (eh_flags & DUET32_CXX_FI_EHNOEXCEPT) != 0u)
        duet_seh32_terminate(DUET32_CXX_TERMINATE_CODE);
    return DUET32_DISPOSITION_CONTINUE_SEARCH;
}

/* Handler of the node in front of a running catch body. */
static inline int duet_cxx32_catch_guard(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx, void* disp)
{
    (void)disp;
    DUET32_CXX_CATCH_GUARD* guard = (DUET32_CXX_CATCH_GUARD*)frame;
    if ((rec->ExceptionFlags & DUET32_EXCEPTION_UNWIND_MASK) == 0u)
        return duet_cxx32_handle(rec, guard->Frame, ctx, guard->FuncInfo, guard->Depth, guard);

    /* The exception leaves the catch body, which ends the catch. */
    *duet_cxx32_saved_esp(guard->Frame) = guard->SavedEsp;
    duet_cxx32_release_object(guard, rec);
    return DUET32_DISPOSITION_CONTINUE_SEARCH;
}

/* __CxxFrameHandler3 with FuncInfo* as an ordinary argument. */
static inline int duet_cxx32_frame_handler(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx,
                                           const DUET32_CXX_FUNC_INFO* fi)
{
    return duet_cxx32_handle(rec, (DUET32_CXX_REGISTRATION*)frame, ctx, fi, 0, (DUET32_CXX_CATCH_GUARD*)0);
}

/* `throw;`: raise the exception the innermost running catch is handling. */
static inline void duet_cxx32_rethrow(void)
{
    const DUET32_CXX_CATCH_GUARD* current = duet_cxx32_current_catch();
    if (!current || !current->Record)
    {
        duet_seh32_terminate(DUET32_CXX_TERMINATE_CODE); /* [except.throw]: nothing to rethrow */
        return;
    }
    if (current->Throw)
    {
        duet_cxx_throw32(current->Object, current->Throw);
        return;
    }
    /* catch(...) in /EHa code is handling a foreign exception. */
    DUET32_EXCEPTION_RECORD rec;
    DUET32_CONTEXT ctx;
    duet_seh32_copy(&rec, current->Record, sizeof(rec));
    duet_seh32_copy(&ctx, current->Context, sizeof(ctx));
    rec.ExceptionFlags = (rec.ExceptionFlags & ~DUET32_EXCEPTION_UNWIND_MASK) | DUET32_EXCEPTION_NONCONTINUABLE;
    (void)duet_seh32_dispatch(&rec, &ctx);
    duet_seh32_terminate(rec.ExceptionCode);
}

#endif /* DUETOS_COMMON_DUET_CXX_FRAME32_H */
