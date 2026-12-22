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

/* Not implemented yet: these give the answers vcruntime140_32 has always
 * given. No frame has a handler, no catch is ever running. */
static inline int duet_cxx32_frame_handler(DUET32_EXCEPTION_RECORD* rec, void* frame, DUET32_CONTEXT* ctx,
                                           const DUET32_CXX_FUNC_INFO* fi)
{
    (void)rec;
    (void)frame;
    (void)ctx;
    (void)fi;
    return DUET32_DISPOSITION_CONTINUE_SEARCH;
}

static inline void duet_cxx32_rethrow(void)
{
    duet_cxx_throw32((const void*)0, (const void*)0);
}

static inline DUET32_CXX_CATCH_GUARD* duet_cxx32_current_catch(void)
{
    return (DUET32_CXX_CATCH_GUARD*)0;
}

static inline int duet_cxx32_uncaught_exceptions(void)
{
    return 0;
}

#endif /* DUETOS_COMMON_DUET_CXX_FRAME32_H */
