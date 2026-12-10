/*
 * userland/libs/vcruntime140/vcruntime140.c
 *
 * Freestanding DuetOS vcruntime140.dll - memory intrinsics
 * (memset / memcpy / memmove). Retires the corresponding flat stubs
 * in kernel/subsystems/win32/thunks.cpp.
 *
 * These three functions are the workhorse of any MSVC-built
 * PE: the CRT uses them for virtually every non-trivial data
 * movement, and clang itself generates direct calls to them
 * for large aggregate copies and zero-inits (`struct s = {0};`,
 * `*p = other_struct;`, etc.).
 *
 * All three implementations are byte-at-a-time loops so the
 * compiler can't "optimise" them into... calls to themselves.
 * `__attribute__((no_builtin("memset", "memcpy", "memmove")))`
 * and `-fno-builtin` on the command line cooperate to keep
 * the bodies loop-shaped.
 *
 * Build: tools/build/build-vcruntime140-dll.sh
 *   clang --target=x86_64-pc-windows-msvc + lld-link /dll
 *   /noentry /nodefaultlib /base:0x10030000.
 */

typedef unsigned long long size_t;

/* Every MSVC C++ object that uses floating point references
 * `_fltused`; every C++ EH TypeDescriptor embeds a pointer to
 * `type_info`'s vftable (`??_7type_info@@6B@`). The vtable is never
 * dereferenced by our personality (we only read TypeDescriptor.name
 * - see __CxxFrameHandler3), so a single null slot is sufficient
 * for linking + type matching. Both are exported so MSVC C++ PEs
 * resolve them against vcruntime140. */
__declspec(dllexport) int _fltused = 0x9875;
__asm__(".section .rdata,\"dr\"\n\t"
        ".globl \"??_7type_info@@6B@\"\n\t"
        "\"??_7type_info@@6B@\":\n\t"
        ".quad 0\n\t");

/* `(a)buf_*` annotations keep clang from "helpfully" recognising
 * the loops as memset/memcpy and turning them into tail calls
 * to themselves. -fno-builtin in the build script does the same
 * at a coarser granularity; the attributes are belt + braces. */
#define NO_BUILTIN_MEMOPS                                                                                              \
    __attribute__((no_builtin("memset", "memcpy", "memmove", "memcmp", "memchr", "strchr", "strrchr")))

__declspec(dllexport) NO_BUILTIN_MEMOPS void* memset(void* dst, int c, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char v = (unsigned char)c;
    for (size_t i = 0; i < n; ++i)
        d[i] = v;
    return dst;
}

__declspec(dllexport) NO_BUILTIN_MEMOPS void* memcpy(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    for (size_t i = 0; i < n; ++i)
        d[i] = s[i];
    return dst;
}

/* memmove has to handle overlap: if dst > src but dst < src+n,
 * a forward copy clobbers the source before it's read. Detect
 * the overlap-going-forward case and copy backward. */
__declspec(dllexport) NO_BUILTIN_MEMOPS void* memmove(void* dst, const void* src, size_t n)
{
    unsigned char* d = (unsigned char*)dst;
    const unsigned char* s = (const unsigned char*)src;
    if (d == s || n == 0)
        return dst;
    if (d < s)
    {
        for (size_t i = 0; i < n; ++i)
            d[i] = s[i];
    }
    else
    {
        for (size_t i = n; i > 0; --i)
            d[i - 1] = s[i - 1];
    }
    return dst;
}

__declspec(dllexport) NO_BUILTIN_MEMOPS int memcmp(const void* a, const void* b, size_t n)
{
    const unsigned char* x = (const unsigned char*)a;
    const unsigned char* y = (const unsigned char*)b;
    for (size_t i = 0; i < n; ++i)
        if (x[i] != y[i])
            return (int)x[i] - (int)y[i];
    return 0;
}

__declspec(dllexport) NO_BUILTIN_MEMOPS void* memchr(const void* ptr, int c, size_t n)
{
    const unsigned char* p = (const unsigned char*)ptr;
    unsigned char ch = (unsigned char)c;
    for (size_t i = 0; i < n; ++i)
        if (p[i] == ch)
            return (void*)(p + i);
    return (void*)0;
}

__declspec(dllexport) NO_BUILTIN_MEMOPS char* strchr(const char* s, int c)
{
    if (!s)
        return (char*)0;
    const char target = (char)c;
    for (;;)
    {
        if (*s == target)
            return (char*)s;
        if (*s == '\0')
            return (char*)0;
        ++s;
    }
}

__declspec(dllexport) NO_BUILTIN_MEMOPS char* strrchr(const char* s, int c)
{
    if (!s)
        return (char*)0;
    const char target = (char)c;
    const char* last = (const char*)0;
    for (;;)
    {
        if (*s == target)
            last = s;
        if (*s == '\0')
            return (char*)last;
        ++s;
    }
}

__declspec(dllexport) NO_BUILTIN_MEMOPS unsigned short* wcschr(const unsigned short* s, unsigned short c)
{
    if (!s)
        return (unsigned short*)0;
    for (;;)
    {
        if (*s == c)
            return (unsigned short*)s;
        if (*s == 0u)
            return (unsigned short*)0;
        ++s;
    }
}

__declspec(dllexport) NO_BUILTIN_MEMOPS unsigned short* wcsrchr(const unsigned short* s, unsigned short c)
{
    if (!s)
        return (unsigned short*)0;
    const unsigned short* last = (const unsigned short*)0;
    for (;;)
    {
        if (*s == c)
            last = s;
        if (*s == 0u)
            return (unsigned short*)last;
        ++s;
    }
}

/* __current_exception / __current_exception_context are defined after
 * the active-catch table below: they answer from the calling thread's
 * innermost running catch. */

__declspec(dllexport) void __std_type_info_destroy_list(void* root)
{
    if (root)
        *(void**)root = (void*)0;
}

/* ------------------------------------------------------------------
 * SEH / C++ exception support
 *
 * The two-pass dispatch + unwind engine lives in ntdll. This file
 * supplies the MSVC C++ personality + throw entry on top of it:
 *
 * - __CxxFrameHandler3 - REAL FH3 personality
 *   (FuncInfo/ip2state/try/catch decode, type match, destructor
 *   unwind, catch funclet).
 * - __CxxFrameHandler4 - REAL FH4 personality using
 *   `fh4_decode.h` (compressed FuncInfo4/UWMap4/TryBlockMap4/
 *   HandlerMap4/IPtoStateMap4/SepIPtoStateMap4 varints, DtorWithObj/
 *   DtorWithPtrToObj/RVA unwinds, continuation-index resolution, and
 *   PE span/executable bounds via `pe_unwind_bounds.h`).
 *
 * - _CxxThrowException - builds the C++ EXCEPTION_RECORD
 *   (0xE06D7363) and enters ntdll's NtRaiseException dispatcher.
 *
 * - __C_specific_handler - PE forwarder to ntdll's real
 *   scope-table walker (link line, not a body here).
 *
 * - _purecall / __std_terminate - terminate.
 * - __std_exception_copy / _destroy - no-op.
 * - __vcrt_InitializeCriticalSectionEx - forward to Init CS.
 * ------------------------------------------------------------------ */

#define SEH_NORETURN __attribute__((noreturn))
#define DUET_USER_TRAP_UNREACHABLE()                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        __asm__ volatile("ud2" ::: "memory");                                                                          \
        __builtin_unreachable();                                                                                       \
    } while (0)

/* __C_specific_handler is NOT defined here. It is a PE forwarder to
 * ntdll's real scope-table walker, declared on the link line - see
 * build-vcruntime140-dll.sh. The local body used to be a constant
 * ExceptionContinueSearch, so a PE that resolved the SEH personality
 * against vcruntime140 rather than ntdll silently lost every
 * __except filter while the working engine sat one DLL away. */

/* ------------------------------------------------------------------
 * MSVC x64 C++ exception handling (FH3).
 *
 * The two-pass dispatch + unwind engine already lives in ntdll
 * (KiUserExceptionDispatcher / RtlUnwindEx / RtlLookupFunctionEntry
 * / RtlVirtualUnwind, entered by the kernel fault path OR by
 * NtRaiseException for software throws). This file only supplies
 * the MSVC C++ *personality* (`__CxxFrameHandler3/4`) and the
 * throw entry (`_CxxThrowException`). ntdll symbols are imported
 * (vcruntime140 links ntdll.lib).
 *
 * Implemented (FH3): FuncInfo / ip2state / try / catch decode,
 * type matching (exact mangled name across the CatchableTypeArray
 * - which already enumerates base classes - plus catch(...)),
 * in-frame destructor unwind, catch-object placement, catch
 * funclet invocation + continuation.
 *
 * Catch objects (cxx_catch_object.h, after MSVC's
 * __BuildCatchObjectHelper): by-reference binds the (base-adjusted,
 * including virtual-base) sub-object address, simple types are copied
 * and a pointer-sized one is base-adjusted (Derived* caught as Base2*),
 * trivially copyable classes are copied from the adjusted sub-object,
 * and a class with a copy constructor is copy-constructed in place
 * through the ThrowInfo's copy function.
 *
 * Ordering (matches MSVC's __CxxCallCatchBlock / FrameUnwindToState):
 * pass 2 runs every crossed frame's destructors innermost-first, then
 * the target frame's states above the try, then the catch body; the
 * THROWN OBJECT is destroyed (ThrowInfo.pmfnUnwind) when its catch
 * ends - after a normal return, or while a later unwind leaves the
 * catch - unless `throw;` handed it on or an older running catch
 * still holds it (cxx_rethrow.h ownership rule). An exception leaving
 * a catch body therefore destroys the old object before the new
 * catch body runs.
 *
 * Exception specifications: a noexcept function (FH3 EHFlags
 * FI_EHNOEXCEPT_FLAG, FH4 header NoExcept) that a C++ exception would
 * leave calls terminate; an FH3 ESTypeList that does not admit the
 * thrown type calls unexpected() (default: terminate). The stack is
 * not unwound first (implementation-defined per [except.terminate]).
 *
 * Foreign (SEH) exceptions: a function compiled /EHa (FH3 magic below
 * VC8 or EHFlags without FI_EHS_FLAG; FH4 without the EHs bit) lets a
 * catch(...) take a non-C++ exception (never a breakpoint, never an
 * HT_IsStdDotDot catch), and `throw;` inside it re-raises the original
 * record. /EHs code (clang-cl always emits EHFlags = 1) keeps SEH out.
 *
 * Not modelled: _set_se_translator (translators are never called),
 * the WinRT ThrowInfo variants, __uncaught_exceptions.
 *
 * Rethrow + throw-from-catch: a bare `throw;` compiles to
 * _CxxThrowException(NULL, NULL). Every catch funclet runs with a
 * per-thread ACTIVE-CATCH record pushed (cxx_invoke_catch), so the
 * rethrow re-raises the record's in-flight object/ThrowInfo, and both
 * personalities consult the records (cxx_rethrow.h) to (1) skip the
 * frames the entering dispatch already unwound, (2) evaluate the
 * catch's continuation frame at the catch's base state so only try
 * blocks ENCLOSING the catch are eligible - the funclet-to-tryblock
 * link the 2026-07-28 attempt lacked - and (3) treat the running
 * funclet frame as its parent frame restricted to try blocks nested
 * in the catch body. That covers same-function nested rethrow,
 * cross-function rethrow (with the inner frame's destructors), and a
 * NEW exception thrown from inside a catch body.
 * ------------------------------------------------------------------ */

#include "../common/pe_unwind_bounds.h"
#include "cxx_catch_object.h"
#include "cxx_rethrow.h"
#include "fh4_decode.h"

#define CXX_EXCEPTION 0xE06D7363u
#define CXX_FRAME_MAGIC_VC7 0x19930521u /* adds FuncInfo.pESTypeList */
#define CXX_FRAME_MAGIC_VC8 0x19930522u /* adds FuncInfo.EHFlags */
#define FI_EHS_FLAG 0x00000001u         /* /EHs: synchronous, C++ exceptions only */
#define FI_EHNOEXCEPT_FLAG 0x00000004u  /* function is noexcept */
#define HT_IS_STD_DOTDOT 0x00000040u    /* catch(...) that only takes C++ exceptions */
#define STATUS_BREAKPOINT_CODE 0x80000003u
#define EH_NONCONTINUABLE 0x01u
#define EH_UNWINDING 0x02u
#define EH_EXIT_UNWIND 0x04u
#define EH_TARGET_UNWIND 0x20u
#define HT_IS_REFERENCE 0x08u
#define ExceptionContinueSearch 1L

typedef unsigned int u32_;
typedef int i32_;
typedef unsigned long long u64_;

/* All "pointers" below are 32-bit image-relative (add image base). */
typedef struct
{
    i32_ prev_state; /* toState */
    i32_ action;     /* RVA of the destructor funclet, 0 = none */
} unwind_map_entry;

typedef struct
{
    u32_ adjectives;
    i32_ type_info;      /* RVA of TypeDescriptor, 0 = catch(...) */
    i32_ disp_catch_obj; /* frame disp of the catch variable */
    i32_ handler;        /* RVA of the catch funclet */
    i32_ disp_frame;     /* x64: frame disp passed to the funclet */
} catchblock_info;

typedef struct
{
    i32_ start_level;
    i32_ end_level;
    i32_ catch_level;
    i32_ catchblock_count;
    i32_ catchblock; /* RVA catchblock_info[] */
} tryblock_info;

typedef struct
{
    i32_ ip; /* RVA */
    i32_ state;
} ip2state_entry;

/* MSVC x64 FH3 FuncInfo. Total size = 0x28 (40 bytes). Order MUST
 * match `ehdata.h::_s_FuncInfo` - the compiler emits this layout
 * verbatim into `.xdata`. Missing the `unwind_help` field between
 * `ipmap` and `expect_list` would silently shift `expect_list` and
 * `flags` by 4 bytes; today neither is consumed, but a future read
 * would land on the wrong source bytes. */
typedef struct
{
    u32_ magic;          /* 0x00 - CXX_FRAME_MAGIC_VC{6,7,8} */
    i32_ unwind_count;   /* 0x04 - maxState */
    i32_ unwind_map;     /* 0x08 - RVA unwind_map_entry[] */
    i32_ tryblock_count; /* 0x0C - nTryBlocks */
    i32_ tryblock;       /* 0x10 - RVA tryblock_info[] */
    i32_ ipmap_count;    /* 0x14 - nIPMapEntries */
    i32_ ipmap;          /* 0x18 - RVA ip2state_entry[] */
    i32_ unwind_help;    /* 0x1C - FP offset of unwind helper (x64) */
    i32_ expect_list;    /* 0x20 - RVA ESTypeList (exception spec) */
    i32_ flags;          /* 0x24 - EHFlags */
} cxx_function_descr;

/* catchable_type (MSVC CatchableType): cxx_catch_object.h. */

typedef struct
{
    i32_ count;
    i32_ types[1]; /* RVA catchable_type[] */
} catchable_type_array;

typedef struct
{
    u32_ attributes;
    i32_ unwind; /* RVA destructor for the thrown object */
    i32_ forward_compat;
    i32_ catchable_types; /* RVA catchable_type_array */
} throw_info;

typedef struct
{
    void* vtable;
    void* spare;
    char name[1];
} type_descriptor;

/* x64 ESTypeList (FuncInfo.pESTypeList, magic >= VC7): nCount HandlerTypes
 * (same 20-byte layout as catchblock_info) at RVA dispTypeArray. */
typedef struct
{
    i32_ count;
    i32_ type_array; /* RVA catchblock_info[] */
} es_type_list;

/* DISPATCHER_CONTEXT - canonical Windows x64 order; we read the
 * ImageBase + HandlerData (RVA of our FuncInfo). */
typedef struct
{
    u64_ ControlPc;
    u64_ ImageBase;
    void* FunctionEntry;
    u64_ EstablisherFrame;
    u64_ TargetIp;
    void* ContextRecord;
    void* LanguageHandler;
    void* HandlerData;
    void* HistoryTable;
    u32_ ScopeIndex;
    u32_ Fill0;
} CXX_DISPATCHER_CONTEXT;

/* Minimal EXCEPTION_RECORD accessors (layout asserted kernel-side,
 * sizeof == 0x98). */
typedef struct
{
    u32_ ExceptionCode;
    u32_ ExceptionFlags;
    u64_ ExceptionRecordPtr;
    u64_ ExceptionAddress;
    u32_ NumberParameters;
    u32_ _align;
    u64_ ExceptionInformation[15];
} CXX_EXCEPTION_RECORD;

/* ntdll engine (imported - vcruntime140 links ntdll.lib). */
extern void __attribute__((ms_abi)) RtlUnwindEx(void* TargetFrame, void* TargetIp, void* Rec, void* RetVal, void* Ctx,
                                                void* Hist);
extern long __attribute__((ms_abi)) NtRaiseException(void* Rec, void* Ctx, int FirstChance);
extern void* __attribute__((ms_abi)) RtlLookupFunctionEntry(u64_ Pc, u64_* ImageBase, void* Hist);

/* Canonical Windows x64 CONTEXT offsets, shared with cxx_throw.S,
 * ntdll/seh_trampolines.S, and kernel seh_dispatch.cpp. */
#define CXX_CONTEXT_RSP_OFF 0x98u
#define CXX_CONTEXT_RIP_OFF 0xF8u

static int cxx_streq(const char* a, const char* b)
{
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == 0 && *b == 0;
}

/* Diagnostic - direct SYS_DEBUG_PRINT (46) so vcruntime140 can dump
 * state without depending on kernel32!OutputDebugString. The first
 * throw fires four lines tagged `[cxxeh-dbg]` so a future runtime
 * diagnosis of T6-05 fault #2 (image_base wrong/0, funclet a bare
 * RVA) can grep one boot transcript instead of rebuilding +
 * re-instrumenting. The fault would surface as `funclet=0x000023d8`
 * (or similar low value) with `image_base=...` and the funclet RVA
 * separately printable from `cb->handler`. Gated on a static "first
 * throw" guard so a steady-state PE that throws repeatedly doesn't
 * flood the log. */
/* Gated on DUETOS_CXXEH_DBG so steady-state boots never emit
 * `[cxxeh-dbg]` serial/debug-print noise on normal exceptions. */
#ifdef DUETOS_CXXEH_DBG
static int s_cxxeh_dbg_armed = 1;
#else
static int s_cxxeh_dbg_armed = 0;
#endif

static void cxxeh_dbg_emit(const char* s)
{
    long long discard;
    __asm__ volatile("int $0x80" : "=a"(discard) : "a"((long long)46), "D"((long long)s) : "memory");
}

static void cxxeh_dbg_hex64(char* out, unsigned long long v)
{
    /* 16 hex digits + NUL. Caller's buffer must be >= 17 bytes. */
    static const char hex[] = "0123456789abcdef";
    for (int i = 15; i >= 0; --i)
    {
        out[i] = hex[v & 0xFu];
        v >>= 4;
    }
    out[16] = '\0';
}

/* Invoke a catch / destructor funclet. The body lives in
 * cxx_funclet.S: it has to honour the MSVC funclet ABI's
 * establisher-frame spill AND carry real unwind data so a `throw;`
 * inside a catch body can be unwound back out through this frame.
 * See that file for both. */
extern void* __attribute__((ms_abi)) cxx_call_funclet(void* handler, u64_ frame);

static void cxx_local_unwind(u64_ image_base, const cxx_function_descr* d, u64_ frame, int cur, int target)
{
    if (d->unwind_map == 0)
        return;
    const unwind_map_entry* um = (const unwind_map_entry*)(image_base + (u32_)d->unwind_map);
    /* Bound the walk by unwind_count. `prev_state` comes straight out of
     * the image's .xdata, so the chain is attacker-controlled and is NOT
     * guaranteed to strictly decrease toward -1. A self-loop
     * (um[3].prev_state == 3) or a cycle would otherwise re-run the same
     * destructor funclet forever - a double-free / use-after-free of
     * whatever it releases, and an unwind that never returns to
     * RtlUnwindEx. A well-formed chain visits each state at most once, so
     * unwind_count iterations is a sufficient bound; matches the bounded
     * frame walks in ntdll_dispatch.c.
     *
     * Stop at OR BELOW `target`: a well-formed chain strictly decreases,
     * so `<=` equals `==` for it, and a catch-funclet frame unwinding to
     * its catch base (cxr_unwind_floor) can never run past that base
     * into states its continuation frame owns. */
    for (int steps = 0; steps < d->unwind_count; ++steps)
    {
        if (cur <= target || cur < 0 || cur >= d->unwind_count)
            break;
        const int next = um[cur].prev_state;
        if (um[cur].action != 0)
            (void)cxx_call_funclet((void*)(image_base + (u32_)um[cur].action), frame);
        cur = next;
    }
}

static int cxx_state_from_ip(u64_ image_base, const cxx_function_descr* d, u64_ control_pc)
{
    if (d->ipmap == 0 || d->ipmap_count == 0)
        return -1;
    const ip2state_entry* m = (const ip2state_entry*)(image_base + (u32_)d->ipmap);
    const u32_ rva = (u32_)(control_pc - image_base);
    int state = -1;
    for (int i = 0; i < d->ipmap_count; ++i)
    {
        if ((u32_)m[i].ip <= rva)
            state = m[i].state;
        else
            break;
    }
    return state;
}

/* Does the thrown object (throw_info, RVAs vs `throw_base`) satisfy
 * `type_info_rva` vs the handler module `image_base`?
 * catch(...) (type_info_rva == 0) always matches; otherwise exact
 * mangled name against any CatchableType (the array already enumerates
 * base classes, so derived->base catch works). */
static const catchable_type* cxx_match_type_rva(u64_ image_base, i32_ type_info_rva, u64_ throw_base,
                                                const throw_info* ti)
{
    if (type_info_rva == 0)
    {
        static catchable_type any = {0, 0, 0, 0, 0, 0, 0};
        return &any; /* catch(...) - no object typing */
    }
    if (ti == (const throw_info*)0 || ti->catchable_types == 0)
        return (const catchable_type*)0;
    const type_descriptor* want = (const type_descriptor*)(image_base + (u32_)type_info_rva);
    const catchable_type_array* cta = (const catchable_type_array*)(throw_base + (u32_)ti->catchable_types);
    for (int i = 0; i < cta->count; ++i)
    {
        const catchable_type* ct = (const catchable_type*)(throw_base + (u32_)cta->types[i]);
        const type_descriptor* have = (const type_descriptor*)(throw_base + (u32_)ct->type_info);
        if (cxx_streq(want->name, have->name))
            return ct;
    }
    return (const catchable_type*)0;
}

static const catchable_type* cxx_match_type(u64_ image_base, const catchblock_info* cb, u64_ throw_base,
                                            const throw_info* ti)
{
    return cxx_match_type_rva(image_base, cb->type_info, throw_base, ti);
}

/* CatchableType::properties bits: cxx_catch_object.h. */

/* Copy constructors of the throwing module: `void(this=dst, src)`, and
 * `void(dst, src, int is_most_derived)` when the class has virtual
 * bases. Both are plain Microsoft x64 calls. */
typedef void(__attribute__((ms_abi)) * cxx_copy_ctor2_fn)(void* dst, void* src);
typedef void(__attribute__((ms_abi)) * cxx_copy_ctor3_fn)(void* dst, void* src, int is_most_derived);

/* Bind the caught object into `frame + cb->disp_catch_obj`, as MSVC's
 * __BuildCatchObjectHelper does (cxx_catch_object.h: references and
 * pointer-sized simple types are base-adjusted through __AdjustPointer,
 * so a thrown Derived* caught as Base2* is the Base2 sub-object). Shared
 * by FH3 and FH4. `throw_base` is the image base the ThrowInfo RVAs
 * (including the copy constructor) are relative to. */
static void cxx_bind_catch_object(u64_ frame, const catchblock_info* cb, const catchable_type* ct, u64_ throw_base,
                                  void* thrown_obj)
{
    if (cb->disp_catch_obj == 0)
        return;
    void** slot = (void**)(frame + (u32_)cb->disp_catch_obj);
    void* src_obj = (void*)0;
    const int kind = cxx_build_catch_object(slot, (cb->adjectives & HT_IS_REFERENCE) != 0u ? 1 : 0,
                                            (cb->type_info != 0) ? ct : (const catchable_type*)0, thrown_obj, &src_obj);
    if (kind == CXX_CATCH_DONE)
        return;
    /* By value, class with a user / non-trivial copy constructor:
     * construct the catch object in place, as MSVC's catch prolog does. */
    void* copy_fn = (void*)(throw_base + (u32_)ct->copy_ctor);
    if (kind == CXX_CATCH_COPY_CTOR_VB)
        ((cxx_copy_ctor3_fn)copy_fn)((void*)slot, src_obj, 1);
    else
        ((cxx_copy_ctor2_fn)copy_fn)((void*)slot, src_obj);
}

static void* cxx_exec_catch_funclet(u64_ image_base, u64_ frame, i32_ handler_rva, CXX_DISPATCHER_CONTEXT* disp)
{
    void* funclet = (void*)(image_base + (u32_)handler_rva);

    /* Gated diagnostic - disabled unless DUETOS_CXXEH_DBG is compiled in. */
    const int dbg_this_dispatch = s_cxxeh_dbg_armed;
    if (dbg_this_dispatch)
    {
        s_cxxeh_dbg_armed = 0;
        char buf[80];
        cxxeh_dbg_emit("[cxxeh-dbg] catch dispatch (first throw)\n");
        buf[0] = 'i';
        buf[1] = 'b';
        buf[2] = '=';
        cxxeh_dbg_hex64(buf + 3, (unsigned long long)image_base);
        buf[19] = '\n';
        buf[20] = '\0';
        cxxeh_dbg_emit(buf);
        buf[0] = 'h';
        buf[1] = 'r';
        buf[2] = '=';
        cxxeh_dbg_hex64(buf + 3, (unsigned long long)(unsigned int)handler_rva);
        buf[19] = '\n';
        buf[20] = '\0';
        cxxeh_dbg_emit(buf);
        buf[0] = 'f';
        buf[1] = 'u';
        buf[2] = '=';
        cxxeh_dbg_hex64(buf + 3, (unsigned long long)funclet);
        buf[19] = '\n';
        buf[20] = '\0';
        cxxeh_dbg_emit(buf);
        buf[0] = 'd';
        buf[1] = 'i';
        buf[2] = '=';
        cxxeh_dbg_hex64(buf + 3, (unsigned long long)disp);
        buf[19] = '\n';
        buf[20] = '\0';
        cxxeh_dbg_emit(buf);
    }

    void* cont = cxx_call_funclet(funclet, frame);

    if (dbg_this_dispatch)
    {
        char buf[80];
        buf[0] = 'c';
        buf[1] = 'o';
        buf[2] = '=';
        cxxeh_dbg_hex64(buf + 3, (unsigned long long)cont);
        buf[19] = '\n';
        buf[20] = '\0';
        cxxeh_dbg_emit(buf);
    }

    return cont;
}

/* ------------------------------------------------------------------
 * Active-catch records (model + rules: cxx_rethrow.h).
 * ------------------------------------------------------------------ */

static CxrTable g_cxx_active_catches;

static u64_ cxx_current_tid(void)
{
    long long rv;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"((long long)1) /* SYS_GETPID = scheduler task id */ : "memory");
    return (rv > 0) ? (u64_)rv : 0u;
}

/* Fail closed: an active catch we cannot record would let a later
 * throw from its body re-select the same catch forever. */
static SEH_NORETURN void cxx_eh_fatal(void)
{
    __asm__ volatile("int $0x80" : : "a"((long long)0), "D"((long long)3) : "memory");
    DUET_USER_TRAP_UNREACHABLE();
}

/* SYS_WIN32_EXT_OP (240) op 9, ThreadAlive: 1 while `tid` is a live
 * thread of THIS process, else 0. Ungated and process-scoped, so it can
 * tell a dead catch-slot owner from a live one without kCapDebug. */
static int cxx_tid_alive(cxr_u64 tid)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)240), /* SYS_WIN32_EXT_OP */
                       "D"((long long)9), "S"((long long)tid)
                     : "memory");
    /* Only a definite "not alive" (0) frees the owner's slot; a failed
     * or unexpected answer keeps it (a live thread's catch records must
     * never be reclaimed). */
    return rv != 0;
}

/* The calling thread's slot. Without `create` the common no-catch-
 * running case costs one atomic load, not a syscall per frame. A
 * creating lookup that finds the table full reclaims slots whose
 * owners have exited (cxr_slot_find_reclaiming) before failing. */
static CxrThreadSlot* cxx_thread_slot(int create)
{
    if (!create && cxr_table_live(&g_cxx_active_catches) == 0u)
        return (CxrThreadSlot*)0;
    if (create)
        return cxr_slot_find_reclaiming(&g_cxx_active_catches, cxx_current_tid(), cxx_tid_alive);
    return cxr_slot_find(&g_cxx_active_catches, cxx_current_tid(), 0);
}

static void cxx_classify_frame(u64_ frame, const CXX_DISPATCHER_CONTEXT* disp, CxrFrameView* view)
{
    const u32_ begin_rva = (disp->FunctionEntry != (void*)0) ? *(const u32_*)disp->FunctionEntry : 0u;
    cxr_classify(cxx_thread_slot(0), frame, disp->ImageBase, begin_rva, view);
}

/* The thrown object an EXCEPTION_RECORD carries (0 for a foreign/SEH
 * exception or a malformed C++ record). */
static int cxx_is_cxx_exception(const CXX_EXCEPTION_RECORD* rec)
{
    return rec->ExceptionCode == CXX_EXCEPTION && rec->NumberParameters >= 3u;
}

static u64_ cxx_inflight_object(const CXX_EXCEPTION_RECORD* rec)
{
    return cxx_is_cxx_exception(rec) ? rec->ExceptionInformation[1] : 0u;
}

/* Run ThrowInfo.pmfnUnwind (the thrown object's destructor, an RVA in
 * the throwing module, `void(this)`) on every ownerless object. Called
 * only after the records are popped and the slot released, so a
 * destructor that itself throws sees a consistent table. */
typedef void(__attribute__((ms_abi)) * cxx_obj_dtor_fn)(void* obj);

static void cxx_destroy_objects(const CxrDestroy* list, cxr_u32 n)
{
    for (cxr_u32 i = 0u; i < n; ++i)
    {
        const throw_info* ti = (const throw_info*)list[i].throw_info;
        if (ti == (const throw_info*)0 || ti->unwind == 0 || list[i].object == 0u || list[i].throw_base == 0u)
            continue;
        ((cxx_obj_dtor_fn)(list[i].throw_base + (u32_)ti->unwind))((void*)list[i].object);
    }
}

/* Pass 2 has finished its work at the non-dead frame `frame` (crossed
 * or about to become the catch target): retire the catches it ends and
 * destroy the objects they leave ownerless (not the one in flight). */
static void cxx_retire_catches_below(u64_ frame, u64_ inflight)
{
    CxrThreadSlot* slot = cxx_thread_slot(0);
    if (slot == (CxrThreadSlot*)0)
        return;
    CxrDestroy dead[CXR_MAX_DEPTH];
    const cxr_u32 ndead = cxr_pop_below_collect(slot, frame, inflight, dead, CXR_MAX_DEPTH);
    cxr_slot_release_if_empty(&g_cxx_active_catches, slot);
    cxx_destroy_objects(dead, ndead);
}

/* __current_exception / __current_exception_context: the EXCEPTION_RECORD
 * and CONTEXT of the calling thread's innermost running catch (what
 * msvcp140's std::current_exception captures). Outside any catch both
 * read as NULL through a per-thread scratch cell, re-zeroed on every
 * call, so a caller that writes through the returned pointer (MSVC's
 * cell is per-thread data and writable) never affects another thread.
 * Cells are claimed by CAS on the owner tid and reclaimed from exited
 * threads (cxx_tid_alive). Only with CXR_MAX_THREADS live threads all
 * holding a cell does a caller fall back to a shared cell. */
typedef struct
{
    cxr_u64 tid; /* 0 = free */
    void* exc;
    void* ctx;
} CxxNoExcCell;

static CxxNoExcCell g_no_exc_cells[CXR_MAX_THREADS];
static CxxNoExcCell g_no_exc_shared;

static CxxNoExcCell* cxx_no_exc_cell(void)
{
    const cxr_u64 tid = cxx_current_tid();
    if (tid == 0u)
        return &g_no_exc_shared;
    for (cxr_u32 i = 0u; i < CXR_MAX_THREADS; ++i)
    {
        if (CXR_LOAD_U64(&g_no_exc_cells[i].tid) == tid)
            return &g_no_exc_cells[i];
    }
    for (int pass = 0; pass < 2; ++pass)
    {
        for (cxr_u32 i = 0u; i < CXR_MAX_THREADS; ++i)
        {
            const cxr_u64 cur = CXR_LOAD_U64(&g_no_exc_cells[i].tid);
            if (cur != 0u && (pass == 0 || cxx_tid_alive(cur)))
                continue;
            if (CXR_CAS_U64(&g_no_exc_cells[i].tid, cur, tid))
                return &g_no_exc_cells[i];
        }
    }
    return &g_no_exc_shared;
}

__declspec(dllexport) void** __current_exception(void)
{
    CxrThreadSlot* slot = cxx_thread_slot(0);
    if (slot != (CxrThreadSlot*)0 && slot->depth > 0u && slot->depth <= CXR_MAX_DEPTH)
        return (void**)&slot->recs[slot->depth - 1u].exc_record;
    CxxNoExcCell* cell = cxx_no_exc_cell();
    cell->exc = (void*)0;
    return &cell->exc;
}

__declspec(dllexport) void** __current_exception_context(void)
{
    CxrThreadSlot* slot = cxx_thread_slot(0);
    if (slot != (CxrThreadSlot*)0 && slot->depth > 0u && slot->depth <= CXR_MAX_DEPTH)
        return (void**)&slot->recs[slot->depth - 1u].exc_context;
    CxxNoExcCell* cell = cxx_no_exc_cell();
    cell->ctx = (void*)0;
    return &cell->ctx;
}

/* __DestructExceptionObject(EHExceptionRecord*): destroy the C++ object a
 * record carries (no-op for foreign records or trivially destructible
 * types). */
__declspec(dllexport) void __DestructExceptionObject(void* exception_record)
{
    const CXX_EXCEPTION_RECORD* rec = (const CXX_EXCEPTION_RECORD*)exception_record;
    if (rec == (const CXX_EXCEPTION_RECORD*)0 || !cxx_is_cxx_exception(rec) || rec->NumberParameters < 4u)
        return;
    CxrDestroy one;
    one.object = rec->ExceptionInformation[1];
    one.throw_info = rec->ExceptionInformation[2];
    one.throw_base = rec->ExceptionInformation[3];
    cxx_destroy_objects(&one, 1u);
}

/* _IsExceptionObjectToBeDestroyed: TRUE unless a running catch on this
 * thread still handles `object`. */
__declspec(dllexport) int _IsExceptionObjectToBeDestroyed(void* object)
{
    return cxr_object_active(cxx_thread_slot(0), (cxr_u64)object) ? 0 : 1;
}

/* std::unexpected handler (set_unexpected / _get_unexpected / unexpected).
 * Process-wide; the default (NULL) terminates. */
typedef void (*vcrt_unexpected_fn)(void);
static vcrt_unexpected_fn g_unexpected_handler = (vcrt_unexpected_fn)0;

__declspec(dllexport) SEH_NORETURN void __std_terminate(void);

__declspec(dllexport) vcrt_unexpected_fn set_unexpected(vcrt_unexpected_fn fn)
{
    return __atomic_exchange_n(&g_unexpected_handler, fn, __ATOMIC_ACQ_REL);
}

__declspec(dllexport) vcrt_unexpected_fn _get_unexpected(void)
{
    return __atomic_load_n(&g_unexpected_handler, __ATOMIC_ACQUIRE);
}

__declspec(dllexport) SEH_NORETURN void unexpected(void)
{
    const vcrt_unexpected_fn fn = __atomic_load_n(&g_unexpected_handler, __ATOMIC_ACQUIRE);
    if (fn != (vcrt_unexpected_fn)0)
        fn();
    /* A handler must not return ([unexpected.handler]); one that does
     * (or none at all) ends in terminate. */
    __std_terminate();
}

/* Search pass found no handler for a C++ exception in a non-funclet
 * frame: enforce the function's exception specification.
 *   noexcept              -> terminate
 *   ESTypeList (dynamic)  -> unexpected() unless a listed type matches */
static void cxx_enforce_spec_fh3(u64_ image_base, const cxx_function_descr* d, u64_ throw_base, const throw_info* ti)
{
    if (d->magic >= CXX_FRAME_MAGIC_VC8 && ((u32_)d->flags & FI_EHNOEXCEPT_FLAG) != 0u)
        __std_terminate();
    if (d->magic < CXX_FRAME_MAGIC_VC7 || d->expect_list == 0)
        return;
    const es_type_list* es = (const es_type_list*)(image_base + (u32_)d->expect_list);
    if (es->count > 0 && es->type_array != 0)
    {
        const catchblock_info* types = (const catchblock_info*)(image_base + (u32_)es->type_array);
        for (i32_ i = 0; i < es->count; ++i)
        {
            if (cxx_match_type_rva(image_base, types[i].type_info, throw_base, ti) != (const catchable_type*)0)
                return;
        }
    }
    unexpected();
}

/* May this handler take a foreign (non-C++) exception? Only an untyped
 * catch(...) that is not HT_IsStdDotDot, and never for a breakpoint. */
static int cxx_foreign_catchable(const CXX_EXCEPTION_RECORD* rec, i32_ type_rva, u32_ adjectives)
{
    return type_rva == 0 && (adjectives & HT_IS_STD_DOTDOT) == 0u && rec->ExceptionCode != STATUS_BREAKPOINT_CODE;
}

/* Enter a selected catch at its TARGET_UNWIND: retire the catches this
 * transfer ends, record the new one for the funclet's lifetime, run it,
 * drop the record when it returns normally. noinline: invoke_sp is
 * THIS frame, which sits between every frame the entering dispatch
 * unwound (above) and the funclet + whatever its body raises (below). */
static __attribute__((noinline)) void* cxx_invoke_catch(u64_ image_base, u64_ target_frame, u64_ data_frame,
                                                        i32_ handler_rva, i32_ try_low, i32_ try_high, i32_ catch_high,
                                                        u32_ is_fh4, const CXX_EXCEPTION_RECORD* rec, void* ctx,
                                                        CXX_DISPATCHER_CONTEXT* disp)
{
    CxrThreadSlot* slot = cxx_thread_slot(1);
    if (slot == (CxrThreadSlot*)0)
        cxx_eh_fatal();
    /* Catches this transfer ends are over: their objects (other than the
     * one in flight) die before the new catch body runs. */
    CxrDestroy dead[CXR_MAX_DEPTH];
    cxr_u32 ndead = cxr_pop_below_collect(slot, target_frame, cxx_inflight_object(rec), dead, CXR_MAX_DEPTH);
    cxx_destroy_objects(dead, ndead);

    const int is_cxx = cxx_is_cxx_exception(rec);
    CxrActiveCatch r;
    r.object = is_cxx ? rec->ExceptionInformation[1] : 0u;
    r.throw_info = is_cxx ? rec->ExceptionInformation[2] : 0u;
    r.throw_base = (is_cxx && rec->NumberParameters >= 4u) ? rec->ExceptionInformation[3] : 0u;
    r.exc_record = (u64_)rec;
    r.exc_context = (u64_)ctx;
    r.target_frame = target_frame;
    r.parent_frame = data_frame;
    r.invoke_sp = (u64_)__builtin_frame_address(0);
    r.image_base = image_base;
    r.handler_rva = (u32_)handler_rva;
    r.try_low = try_low;
    r.try_high = try_high;
    r.catch_high = catch_high;
    r.is_fh4 = is_fh4;
    const int idx = cxr_push(slot, &r);
    if (idx < 0)
        cxx_eh_fatal();

    void* cont = cxx_exec_catch_funclet(image_base, data_frame, handler_rva, disp);

    /* Normal catch exit: the object dies here unless an older running
     * catch still handles it (MSVC __CxxCallCatchBlock epilogue). */
    ndead = cxr_pop_to_collect(slot, idx, dead, CXR_MAX_DEPTH);
    cxr_slot_release_if_empty(&g_cxx_active_catches, slot);
    cxx_destroy_objects(dead, ndead);
    return cont;
}

static long __attribute__((ms_abi)) cxx_frame_handler(CXX_EXCEPTION_RECORD* rec, u64_ frame, void* ctx,
                                                      CXX_DISPATCHER_CONTEXT* disp)
{
    const u64_ image_base = disp->ImageBase;
    const cxx_function_descr* d = (const cxx_function_descr*)(image_base + *(u32_*)disp->HandlerData);

    /* Active-catch view (cxx_rethrow.h): a frame the dispatch that
     * entered a running catch already unwound is skipped outright; a
     * running catch's continuation frame is evaluated at that catch's
     * base state; the running funclet itself acts for its parent frame
     * restricted to try blocks nested in the catch body. */
    CxrFrameView view;
    cxx_classify_frame(frame, disp, &view);
    if (view.dead)
        return ExceptionContinueSearch;
    const int cur_state = cxr_effective_state(&view, cxx_state_from_ip(image_base, d, disp->ControlPc));
    const u64_ data_frame = cxr_data_frame(&view, frame);

    const int is_unwinding = (rec->ExceptionFlags & (EH_UNWINDING | EH_EXIT_UNWIND)) != 0;
    const int is_target_unwind = (rec->ExceptionFlags & EH_TARGET_UNWIND) != 0;
    if (is_unwinding && !is_target_unwind)
    {
        /* Pass 2, crossed frame: run every cleanup before the
         * selected catch body is entered at the target frame. */
        if (d->unwind_count != 0)
            cxx_local_unwind(image_base, d, data_frame, cur_state, cxr_unwind_floor(&view));
        cxx_retire_catches_below(frame, cxx_inflight_object(rec));
        return ExceptionContinueSearch;
    }

    const int is_cxx = cxx_is_cxx_exception(rec);
    if (!is_cxx)
    {
        /* Foreign exception: only /EHa code may catch it, and only with
         * catch(...) (filtered per handler below). Pre-VC8 FuncInfo has
         * no EHFlags and is treated as asynchronous, like MSVC. */
        if (d->magic >= CXX_FRAME_MAGIC_VC8 && ((u32_)d->flags & FI_EHS_FLAG) != 0u)
            return ExceptionContinueSearch;
    }

    const u64_ throw_base = (is_cxx && rec->NumberParameters >= 4u) ? rec->ExceptionInformation[3] : 0u;
    const throw_info* ti = is_cxx ? (const throw_info*)rec->ExceptionInformation[2] : (const throw_info*)0;
    void* thrown_obj = is_cxx ? (void*)rec->ExceptionInformation[1] : (void*)0;
    const tryblock_info* tb = (const tryblock_info*)(image_base + (u32_)d->tryblock);
    const int tb_count = (d->tryblock != 0) ? d->tryblock_count : 0;

    for (int t = 0; t < tb_count; ++t)
    {
        if (!cxr_try_covers(&view, cur_state, tb[t].start_level, tb[t].end_level, tb[t].catch_level))
            continue;
        const catchblock_info* cbs = (const catchblock_info*)(image_base + (u32_)tb[t].catchblock);
        for (int c = 0; c < tb[t].catchblock_count; ++c)
        {
            const catchblock_info* cb = &cbs[c];
            if (!is_cxx && !cxx_foreign_catchable(rec, cb->type_info, cb->adjectives))
                continue;
            const catchable_type* ct = cxx_match_type(image_base, cb, throw_base, ti);
            if (ct == (const catchable_type*)0)
                continue;

            if (!is_target_unwind)
            {
                /* Search pass only selects the target. RtlUnwindEx
                 * revisits this personality with TARGET_UNWIND after
                 * every crossed frame has run its cleanup funclets. */
                RtlUnwindEx((void*)frame, (void*)0, (void*)rec, thrown_obj, ctx, disp->HistoryTable);
                return ExceptionContinueSearch;
            }

            /* Found the handler. Binding kind comes from HandlerType
             * adjectives, not CatchableType properties. */
            cxx_bind_catch_object(data_frame, cb, ct, throw_base, thrown_obj);

            /* Crossed frames are already unwound. Unwind the target
             * frame down to the selected try, then enter the catch. */
            cxx_local_unwind(image_base, d, data_frame, cur_state, tb[t].start_level - 1);

            void* cont = cxx_invoke_catch(image_base, frame, data_frame, cb->handler, tb[t].start_level,
                                          tb[t].end_level, tb[t].catch_level, 0u, rec, ctx, disp);

            /* Hand the catch continuation back to RtlUnwindEx. It
             * owns the final restore from the now-fully-unwound
             * CONTEXT and will not return to this personality. */
            disp->TargetIp = (u64_)cont;
            return ExceptionContinueSearch;
        }
    }

    /* No handler here. A C++ exception about to leave the function
     * (search pass, not the running-catch funclet view: its enclosing
     * tries belong to the continuation frame) meets its spec. */
    if (is_cxx && !is_target_unwind && !view.is_funclet)
        cxx_enforce_spec_fh3(image_base, d, throw_base, ti);
    return ExceptionContinueSearch;
}

static void cxx_local_unwind4(const DUET_PE_VIEW* pe, u64_ image_base, fh4_i32 unwind_map_rva, u64_ frame,
                              fh4_i32 cur_state, fh4_i32 target_state)
{
    if (pe == (const DUET_PE_VIEW*)0 || unwind_map_rva <= 0)
        return;
    const fh4_u32 uw_avail = duet_pe_mapped_span_from(pe, (fh4_u32)unwind_map_rva);
    if (uw_avail == 0u)
        return;
    const fh4_u8* uw_buf = (const fh4_u8*)(image_base + (fh4_u32)unwind_map_rva);

    Fh4Cursor entries = fh4_cursor_make((const fh4_u8*)0, 0u);
    fh4_u32 num_entries = 0u;
    fh4_i32 cur_off = -1;
    fh4_i32 target_off = -1;
    int found_cur = 0;
    if (!fh4_unwind_locate_bounds(uw_buf, uw_avail, cur_state, target_state, &entries, &num_entries, &cur_off,
                                  &target_off, &found_cur) ||
        !found_cur)
    {
        return;
    }

    typedef void(__attribute__((ms_abi)) * fh4_dtor_fn)(void*, u64_);

    for (fh4_u32 steps = 0u; steps < num_entries; ++steps)
    {
        if (cur_off < 0 || cur_off <= target_off || (fh4_u32)cur_off >= entries.size)
            break;

        Fh4Cursor pos = entries;
        pos.off = (fh4_u32)cur_off;
        Fh4UnwindEntry entry;
        if (!fh4_read_unwind_entry(&pos, &entry) || entry.next_offset == 0u)
            break;

        const fh4_i32 next_off =
            ((fh4_u32)cur_off < entry.next_offset) ? -1 : (fh4_i32)((fh4_u32)cur_off - entry.next_offset);

        if (entry.type != FH4_UW_NO_UW && entry.action > 0 && duet_pe_span_executable(pe, (fh4_u32)entry.action, 1u))
        {
            void* fn_addr = (void*)(image_base + (fh4_u32)entry.action);
            if (entry.type == FH4_UW_DTOR_WITH_OBJ)
            {
                void* obj = (void*)(frame + (u64_)entry.object);
                ((fh4_dtor_fn)fn_addr)(obj, frame);
            }
            else if (entry.type == FH4_UW_DTOR_WITH_PTR_TO_OBJ)
            {
                void* obj = *(void* const*)(frame + (u64_)entry.object);
                if (obj != (void*)0)
                    ((fh4_dtor_fn)fn_addr)(obj, frame);
            }
            else if (entry.type == FH4_UW_RVA)
            {
                (void)cxx_call_funclet(fn_addr, frame);
            }
        }
        cur_off = next_off;
    }
}

static long __attribute__((ms_abi)) cxx_frame_handler4(CXX_EXCEPTION_RECORD* rec, u64_ frame, void* ctx,
                                                       CXX_DISPATCHER_CONTEXT* disp)
{
    if (rec == (CXX_EXCEPTION_RECORD*)0 || disp == (CXX_DISPATCHER_CONTEXT*)0 || disp->HandlerData == (void*)0)
        return ExceptionContinueSearch;

    const u64_ image_base = disp->ImageBase;
    DUET_PE_VIEW pe;
    if (!duet_pe_parse((const void*)image_base, &pe))
        return ExceptionContinueSearch;

    const u32_ func_info_rva = *(const u32_*)disp->HandlerData;
    const fh4_u32 fi_avail = duet_pe_mapped_span_from(&pe, func_info_rva);
    if (fi_avail == 0u)
        return ExceptionContinueSearch;

    Fh4FuncInfo fi;
    if (!fh4_parse_func_info((const fh4_u8*)(image_base + func_info_rva), fi_avail, &fi, (fh4_u32*)0))
        return ExceptionContinueSearch;

    /* Active-catch view - same three rules as cxx_frame_handler. */
    CxrFrameView view;
    cxx_classify_frame(frame, disp, &view);
    if (view.dead)
        return ExceptionContinueSearch;

    u64_ effective_frame = frame;
    if (view.is_funclet)
    {
        effective_frame = cxr_data_frame(&view, frame);
    }
    else if ((fi.header & FH4_FUNC_IS_CATCH) != 0u)
    {
        if (frame == 0u)
            return ExceptionContinueSearch;
        effective_frame = *(const u64_*)(frame + (u64_)fi.disp_frame);
    }

    const u32_ func_start_rva = (disp->FunctionEntry != (void*)0) ? *(const u32_*)disp->FunctionEntry : 0u;
    fh4_i32 ip2state_rva = 0;
    if ((fi.header & FH4_FUNC_IS_SEPARATED) != 0u)
    {
        if (fi.disp_ip_to_state_map <= 0)
            return ExceptionContinueSearch;
        const fh4_u32 sep_avail = duet_pe_mapped_span_from(&pe, (fh4_u32)fi.disp_ip_to_state_map);
        if (!fh4_resolve_ip2state_rva(&fi, (const fh4_u8*)(image_base + (fh4_u32)fi.disp_ip_to_state_map), sep_avail,
                                      (fh4_i32)func_start_rva, &ip2state_rva))
            return ExceptionContinueSearch;
    }
    else
    {
        ip2state_rva = fi.disp_ip_to_state_map;
    }

    fh4_i32 cur_state = -1;
    if (ip2state_rva > 0 && disp->ControlPc >= image_base)
    {
        const fh4_u32 ip_avail = duet_pe_mapped_span_from(&pe, (fh4_u32)ip2state_rva);
        const fh4_u32 control_pc_rva = (fh4_u32)(disp->ControlPc - image_base);
        if (!fh4_state_from_ip((const fh4_u8*)(image_base + (fh4_u32)ip2state_rva), ip_avail, func_start_rva,
                               control_pc_rva, &cur_state))
            return ExceptionContinueSearch;
    }
    cur_state = cxr_effective_state(&view, cur_state);

    const int is_unwinding = (rec->ExceptionFlags & (EH_UNWINDING | EH_EXIT_UNWIND)) != 0;
    const int is_target_unwind = (rec->ExceptionFlags & EH_TARGET_UNWIND) != 0;
    if (is_unwinding && !is_target_unwind)
    {
        if ((fi.header & FH4_FUNC_UNWIND_MAP) != 0u)
            cxx_local_unwind4(&pe, image_base, fi.disp_unwind_map, effective_frame, cur_state, cxr_unwind_floor(&view));
        cxx_retire_catches_below(frame, cxx_inflight_object(rec));
        return ExceptionContinueSearch;
    }

    const int is_cxx = cxx_is_cxx_exception(rec);
    if (!is_cxx && (fi.header & FH4_FUNC_EHS) != 0u)
        return ExceptionContinueSearch; /* /EHs: foreign exceptions pass through */
    /* noexcept applies to the function proper, not to a separated catch
     * funclet or the running-catch funclet view (their enclosing tries
     * belong to the parent / continuation frame). */
    const int enforce_noexcept = is_cxx && !is_target_unwind && (fi.header & FH4_FUNC_NOEXCEPT) != 0u &&
                                 (fi.header & FH4_FUNC_IS_CATCH) == 0u && !view.is_funclet;

    fh4_u32 tb_count = 0u;
    Fh4TryBlockCursor tb_cur;
    if ((fi.header & FH4_FUNC_TRY_BLOCK_MAP) != 0u && fi.disp_try_block_map > 0)
    {
        const fh4_u32 tb_avail = duet_pe_mapped_span_from(&pe, (fh4_u32)fi.disp_try_block_map);
        if (!fh4_try_block_init(&tb_cur, (const fh4_u8*)(image_base + (fh4_u32)fi.disp_try_block_map), tb_avail,
                                &tb_count))
            return ExceptionContinueSearch;
    }

    const u64_ throw_base = (is_cxx && rec->NumberParameters >= 4u) ? rec->ExceptionInformation[3] : 0u;
    const throw_info* ti = is_cxx ? (const throw_info*)rec->ExceptionInformation[2] : (const throw_info*)0;
    void* thrown_obj = is_cxx ? (void*)rec->ExceptionInformation[1] : (void*)0;

    for (fh4_u32 t = 0u; t < tb_count; ++t)
    {
        Fh4TryBlockEntry tb;
        if (!fh4_try_block_next(&tb_cur, &tb))
            return ExceptionContinueSearch;
        if (!cxr_try_covers(&view, cur_state, (fh4_i32)tb.try_low, (fh4_i32)tb.try_high, (fh4_i32)tb.catch_high))
            continue;
        if (tb.disp_handler_array <= 0)
            continue;

        const fh4_u32 h_avail = duet_pe_mapped_span_from(&pe, (fh4_u32)tb.disp_handler_array);
        Fh4HandlerCursor h_cur;
        fh4_u32 h_count = 0u;
        if (!fh4_handler_init(&h_cur, (const fh4_u8*)(image_base + (fh4_u32)tb.disp_handler_array), h_avail,
                              func_start_rva, &h_count))
            return ExceptionContinueSearch;

        for (fh4_u32 c = 0u; c < h_count; ++c)
        {
            Fh4HandlerType h;
            if (!fh4_handler_next(&h_cur, &h))
                return ExceptionContinueSearch;

            const i32_ match_rva = ((h.header & FH4_HT_DISP_TYPE) != 0u) ? h.disp_type : 0;
            if (!is_cxx && !cxx_foreign_catchable(rec, match_rva, (u32_)h.adjectives))
                continue;
            const catchable_type* ct = cxx_match_type_rva(image_base, match_rva, throw_base, ti);
            if (ct == (const catchable_type*)0)
                continue;

            if (!is_target_unwind)
            {
                RtlUnwindEx((void*)frame, (void*)0, (void*)rec, thrown_obj, ctx, disp->HistoryTable);
                return ExceptionContinueSearch;
            }

            if (h.disp_of_handler <= 0 || !duet_pe_span_executable(&pe, (fh4_u32)h.disp_of_handler, 1u))
                return ExceptionContinueSearch;

            catchblock_info cb;
            cb.adjectives = h.adjectives;
            cb.type_info = match_rva;
            cb.disp_catch_obj = (i32_)h.disp_catch_obj;
            cb.handler = h.disp_of_handler;
            cb.disp_frame = 0;
            cxx_bind_catch_object(effective_frame, &cb, ct, throw_base, thrown_obj);

            if ((fi.header & FH4_FUNC_UNWIND_MAP) != 0u)
                cxx_local_unwind4(&pe, image_base, fi.disp_unwind_map, effective_frame, cur_state, (fh4_i32)tb.try_low);

            void* cont = cxx_invoke_catch(image_base, frame, effective_frame, h.disp_of_handler, (i32_)tb.try_low,
                                          (i32_)tb.try_high, (i32_)tb.catch_high, 1u, rec, ctx, disp);
            const u64_ cont_val = (u64_)cont;
            if (h.cont_count > 0u && cont_val < (u64_)h.cont_count)
            {
                const fh4_u32 target_rva = h.cont_rvas[cont_val];
                if (target_rva == 0u || !duet_pe_span_executable(&pe, target_rva, 1u))
                    return ExceptionContinueSearch;
                disp->TargetIp = image_base + (u64_)target_rva;
            }
            else
            {
                disp->TargetIp = cont_val;
            }
            return ExceptionContinueSearch;
        }
    }
    /* No handler here and the C++ exception would leave a noexcept
     * function: terminate (FH4 has no ESTypeList). */
    if (enforce_noexcept)
        __std_terminate();
    return ExceptionContinueSearch;
}

__declspec(dllexport) long __attribute__((ms_abi)) __CxxFrameHandler3(void* ExceptionRecord, void* EstablisherFrame,
                                                                      void* ContextRecord, void* DispatcherContext)
{
    return cxx_frame_handler((CXX_EXCEPTION_RECORD*)ExceptionRecord, (u64_)EstablisherFrame, ContextRecord,
                             (CXX_DISPATCHER_CONTEXT*)DispatcherContext);
}

/* Real FH4 personality decoding compressed FuncInfo4 / UWMap4 /
 * TryBlockMap4 / HandlerMap4 / IPtoStateMap4 / SepIPtoStateMap4. */
__declspec(dllexport) long __attribute__((ms_abi)) __CxxFrameHandler4(void* ExceptionRecord, void* EstablisherFrame,
                                                                      void* ContextRecord, void* DispatcherContext)
{
    return cxx_frame_handler4((CXX_EXCEPTION_RECORD*)ExceptionRecord, (u64_)EstablisherFrame, ContextRecord,
                              (CXX_DISPATCHER_CONTEXT*)DispatcherContext);
}

/* The exported assembly entry captures a complete, aligned caller
 * CONTEXT before any compiler prologue can perturb register state,
 * then calls this core.  The core remains externally visible only
 * for that assembly reference; _CxxThrowException is the DLL export. */
__declspec(dllexport) SEH_NORETURN void __std_terminate(void);

SEH_NORETURN void __attribute__((ms_abi)) _CxxThrowExceptionImpl(void* object, const void* throwInfo,
                                                                 unsigned char* caller_context)
{
    /* Prune any active-catch record whose funclet invocation lies at
     * or below the throwing frame's RSP (e.g. a catch body escaped via
     * longjmp). Otherwise a subsequent bare `throw;` would re-raise
     * the abandoned exception and Pass 1 could mark live frames dead. */
    const u64_ caller_rsp = *(const u64_*)(caller_context + CXX_CONTEXT_RSP_OFF);
    CxrThreadSlot* active_slot = cxx_thread_slot(0);
    if (active_slot != (CxrThreadSlot*)0)
    {
        cxr_prune_stale(active_slot, caller_rsp);
        cxr_slot_release_if_empty(&g_cxx_active_catches, active_slot);
    }

    /* Image base the throw_info RVAs are relative to = the module
     * that owns throwInfo. RtlLookupFunctionEntry sets ImageBase
     * from the containing image even when that address has no
     * individual runtime-function entry. */
    u64_ image_base = 0;
    if (object == (void*)0 && throwInfo == (const void*)0)
    {
        /* `throw;` - re-raise the exception the innermost running
         * catch on this thread is handling. The personalities route
         * the new walk past the frames that catch's dispatch already
         * unwound and never back into the catch itself (cxx_rethrow.h).
         * No running catch == C++ [except.throw]/9: std::terminate. */
        const CxrActiveCatch* active = cxr_top(cxx_thread_slot(0));
        if (active == (const CxrActiveCatch*)0)
            __std_terminate();
        if (active->throw_info == 0u)
        {
            /* catch(...) handling a foreign (SEH) exception under /EHa:
             * `throw;` re-raises the original record. It lives in the
             * dispatch frames above this catch's invocation, which stay
             * intact while the catch body runs. */
            if (active->exc_record == 0u)
                __std_terminate();
            CXX_EXCEPTION_RECORD frec;
            const unsigned char* src = (const unsigned char*)active->exc_record;
            for (unsigned i = 0; i < sizeof(frec); ++i)
                ((unsigned char*)&frec)[i] = src[i];
            frec.ExceptionFlags &= ~(EH_UNWINDING | EH_EXIT_UNWIND | 0x10u /* EH_NESTED_CALL */ | EH_TARGET_UNWIND);
            NtRaiseException(&frec, caller_context, 1);
            DUET_USER_TRAP_UNREACHABLE();
        }
        object = (void*)active->object;
        throwInfo = (const void*)active->throw_info;
        image_base = active->throw_base;
    }
    else
    {
        (void)RtlLookupFunctionEntry((u64_)throwInfo, &image_base, (void*)0);
    }
    const u64_ caller_rip = *(const u64_*)(caller_context + CXX_CONTEXT_RIP_OFF);

    CXX_EXCEPTION_RECORD rec;
    for (unsigned i = 0; i < sizeof(rec); ++i)
        ((unsigned char*)&rec)[i] = 0;
    rec.ExceptionCode = CXX_EXCEPTION;
    rec.ExceptionFlags = EH_NONCONTINUABLE;
    rec.ExceptionAddress = caller_rip;
    rec.NumberParameters = 4;
    rec.ExceptionInformation[0] = CXX_FRAME_MAGIC_VC8;
    rec.ExceptionInformation[1] = (u64_)object;
    rec.ExceptionInformation[2] = (u64_)throwInfo;
    rec.ExceptionInformation[3] = image_base;

    NtRaiseException(&rec, caller_context, 1 /* first chance - enter dispatcher */);
    /* A handler transferred control and we never get here; if no
     * handler matched, NtRaiseException terminated the process. */
    DUET_USER_TRAP_UNREACHABLE();
}

__declspec(dllexport) SEH_NORETURN void _purecall(void)
{
    __asm__ volatile("int $0x80" : : "a"((long long)0), "D"((long long)3));
    DUET_USER_TRAP_UNREACHABLE();
}

__declspec(dllexport) SEH_NORETURN void __std_terminate(void)
{
    __asm__ volatile("int $0x80" : : "a"((long long)0), "D"((long long)3));
    DUET_USER_TRAP_UNREACHABLE();
}

__declspec(dllexport) void __std_exception_copy(void* from, void* to)
{
    (void)from;
    (void)to;
}

__declspec(dllexport) void __std_exception_destroy(void* what)
{
    (void)what;
}

/* __vcrt_InitializeCriticalSectionEx - same contract as
 * kernel32.dll!InitializeCriticalSectionEx: zero the 40-byte
 * CRITICAL_SECTION, return BOOL TRUE. Inlined here so the
 * DLL doesn't depend on kernel32 being loaded first. */
__declspec(dllexport) int __vcrt_InitializeCriticalSectionEx(void* cs, unsigned int spin, unsigned int flags)
{
    (void)spin;
    (void)flags;
    if (cs != (void*)0)
    {
        unsigned char* b = (unsigned char*)cs;
        for (int i = 0; i < 40; ++i)
            b[i] = 0;
    }
    return 1;
}

/* RtlUnwind / RtlUnwindEx stubs - normally provided by
 * ntdll, but some PEs import them via vcruntime140 indirectly.
 * v0 can't unwind; noreturn fall-through to abort. */
__declspec(dllexport) SEH_NORETURN void __CxxUnwind(void* target_frame, void* target_ip, void* exc_record,
                                                    void* return_value)
{
    (void)target_frame;
    (void)target_ip;
    (void)exc_record;
    (void)return_value;
    __asm__ volatile("int $0x80" : : "a"((long long)0), "D"((long long)3));
    DUET_USER_TRAP_UNREACHABLE();
}

/* ------------------------------------------------------------------
 * /GS stack-cookie facade (T9-02 v0)
 *
 * MSVC /GS-protected functions emit a save / check pair around the
 * stack frame. The save reads `__security_cookie` and stores it
 * just below the saved frame pointer; the check reloads it and
 * calls `__security_check_cookie(saved)` on exit. The check function
 * compares against `__security_cookie` and, on mismatch, calls
 * `__report_gsfailure` (noreturn).
 *
 * v0 takes the lowest-effort posture: provide the variable +
 * the check + the failure path as exports. The compiler's
 * save/check pair is a self-consistent comparison of the same
 * value across one function call - no external mutator can flip
 * it - so the no-op check stays "consistent -> no false abort".
 * Real cookie randomisation requires the PE loader reading the
 * SecurityCookie field of IMAGE_LOAD_CONFIG_DIRECTORY and
 * stamping a per-image fresh value; that's the T9-02 follow-on.
 *
 * `__security_cookie` lives in vcruntime140's data section so
 * every PE that imports it sees the same backing storage. The
 * value below is the documented MSVC default cookie
 * (`0x00002B992DDFA232` on x64), which the per-image cookie
 * normally overrides at startup. Apps whose CRT calls
 * `__security_init_cookie` (no-op here) keep the default.
 * ------------------------------------------------------------------ */
__declspec(dllexport) unsigned long long __security_cookie = 0x00002B992DDFA232ULL;
__declspec(dllexport) unsigned long long __security_cookie_complement = ~0x00002B992DDFA232ULL;

__declspec(dllexport) void __security_init_cookie(void)
{
    /* No randomness source wired in - leave the default in place. */
}

__declspec(dllexport) void __security_check_cookie(unsigned long long cookie)
{
    /* Compiler's save/check pair compares the value to itself
     * across one function call; if they differ, real corruption
     * occurred. Trip the abort path (matches Windows' contract:
     * `__report_gsfailure` is noreturn). */
    if (cookie != __security_cookie)
    {
        __asm__ volatile("int $0x80" : : "a"((long long)0), "D"((long long)3));
        DUET_USER_TRAP_UNREACHABLE();
    }
}

__declspec(dllexport) SEH_NORETURN void __report_gsfailure(unsigned long long cookie)
{
    (void)cookie;
    __asm__ volatile("int $0x80" : : "a"((long long)0), "D"((long long)3));
    DUET_USER_TRAP_UNREACHABLE();
}

/* MSVC also emits __report_rangefailure for /GS-related range
 * checks (e.g. variable-length array bounds). Treat as fatal. */
__declspec(dllexport) SEH_NORETURN void __report_rangefailure(void)
{
    __asm__ volatile("int $0x80" : : "a"((long long)0), "D"((long long)3));
    DUET_USER_TRAP_UNREACHABLE();
}

/* ------------------------------------------------------------------
 * CFG (Control Flow Guard) facade (T9-03 v0)
 *
 * CFG-enabled binaries (compiled with /guard:cf) call
 * `_guard_check_icall(target)` before each indirect call to verify
 * the target is in the per-image CFG bitmap. The PE loader
 * normally patches the per-image function pointer slots
 * (`__guard_check_icall_fptr`, `__guard_dispatch_icall_fptr`)
 * to point at ntdll's enforcement helpers; absent that, the
 * pointers stay at their compile-time defaults which point at
 * exactly these no-op shims.
 *
 * v0 doesn't enforce CFG - the bitmap isn't materialised - so
 * both helpers reduce to "trust the call." `_guard_check_icall`
 * just returns; `_guard_dispatch_icall` is a naked tail call
 * to whatever target the compiler put in `rax`.
 *
 * Real enforcement waits for a PE loader that walks
 * IMAGE_LOAD_CONFIG_DIRECTORY's GuardCFCheckFunctionPointer
 * field and either patches per-image slots to enforcement
 * helpers or zeroes them so the compiler's default fallback
 * (these shims) runs.
 * ------------------------------------------------------------------ */
__declspec(dllexport) void _guard_check_icall(void* target)
{
    (void)target;
}

/* _guard_dispatch_icall / _guard_xfg_dispatch_icall live in
 * guard_icall.S - both are single-instruction tail-jumps through
 * rax. _guard_xfg_check_icall stays in C because it's a regular
 * (non-naked) function that takes the target pointer and would
 * eventually consult the per-image XFG bitmap (currently a no-op
 * v0 stance). */
__declspec(dllexport) void _guard_xfg_check_icall(void* target)
{
    (void)target;
}

/* ------------------------------------------------------------------
 * Wave 5 RTTI, type_info, strstr, and __vcrt_* helpers
 * (SparkGame.exe, Blank3D.dll, wforge-editor-app.exe)
 * ------------------------------------------------------------------ */

typedef struct
{
    const char* undecorated;
    char decorated[1];
} VcrtTypeInfoData;

static int vcrt_strcmp(const char* a, const char* b)
{
    if (a == b)
        return 0;
    if (!a)
        return -1;
    if (!b)
        return 1;
    while (*a && *a == *b)
    {
        ++a;
        ++b;
    }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}

__declspec(dllexport) int __std_type_info_compare(const VcrtTypeInfoData* lhs, const VcrtTypeInfoData* rhs)
{
    if (lhs == rhs)
        return 0;
    if (!lhs)
        return -1;
    if (!rhs)
        return 1;
    return vcrt_strcmp(lhs->decorated + 1, rhs->decorated + 1);
}

__declspec(dllexport) size_t __std_type_info_hash(const VcrtTypeInfoData* data)
{
    if (!data)
        return 0;
    size_t h = 14695981039346656037ULL;
    const unsigned char* p = (const unsigned char*)(data->decorated + 1);
    while (*p)
    {
        h ^= (size_t)(*p++);
        h *= 1099511628211ULL;
    }
    return h;
}

__declspec(dllexport) const char* __std_type_info_name(VcrtTypeInfoData* data, void* head)
{
    (void)head;
    if (!data)
        return "";
    return data->undecorated ? data->undecorated : (data->decorated + 1);
}

/* Real MSVC x64 RTTI dynamic_cast using CompleteObjectLocator ->
 * ClassHierarchyDescriptor -> BaseClassArray -> TypeDescriptor name match. */
typedef struct
{
    u32_ signature;
    u32_ offset;
    u32_ cd_offset;
    u32_ p_type_desc;
    u32_ p_class_desc;
    u32_ p_self;
} VcrtCompleteObjectLocator;

typedef struct
{
    u32_ signature;
    u32_ attributes;
    u32_ num_base_classes;
    u32_ p_base_class_array;
} VcrtClassHierarchyDesc;

typedef struct
{
    u32_ p_type_desc;
    u32_ num_contained_bases;
    i32_ mdisp;
    i32_ pdisp;
    i32_ vdisp;
    u32_ attributes;
} VcrtBaseClassDesc;

__declspec(dllexport) void* __RTDynamicCast(void* inptr, long vf_delta, void* src_type, void* target_type,
                                            int is_reference)
{
    (void)vf_delta;
    (void)is_reference;
    if (!inptr || !target_type)
        return (void*)0;
    if (src_type == target_type)
        return inptr;
    const char* want_name = ((const char*)target_type) + 16;
    void* const* vtbl = *(void* const* const*)inptr;
    if (!vtbl)
        return (void*)0;
    const VcrtCompleteObjectLocator* col = (const VcrtCompleteObjectLocator*)vtbl[-1];
    if (!col || col->signature != 1u || col->p_self == 0u)
        return (void*)0;
    u64_ base = (u64_)col - (u64_)col->p_self;
    char* complete_obj = (char*)inptr - (u64_)col->offset;
    if (col->p_type_desc != 0u)
    {
        const char* own_name = (const char*)(base + col->p_type_desc + 16u);
        if (vcrt_strcmp(own_name, want_name) == 0)
            return complete_obj;
    }
    if (col->p_class_desc != 0u)
    {
        const VcrtClassHierarchyDesc* chd = (const VcrtClassHierarchyDesc*)(base + col->p_class_desc);
        u32_ count = chd->num_base_classes;
        if (count > 256u)
            count = 256u;
        if (chd->p_base_class_array != 0u)
        {
            const u32_* bca = (const u32_*)(base + chd->p_base_class_array);
            for (u32_ i = 0; i < count; ++i)
            {
                if (bca[i] == 0u)
                    continue;
                const VcrtBaseClassDesc* bcd = (const VcrtBaseClassDesc*)(base + bca[i]);
                if (bcd->p_type_desc == 0u)
                    continue;
                const char* cand_name = (const char*)(base + bcd->p_type_desc + 16u);
                if (vcrt_strcmp(cand_name, want_name) == 0)
                {
                    if (bcd->pdisp < 0)
                        return complete_obj + bcd->mdisp;
                    return complete_obj;
                }
            }
        }
    }
    return (void*)0;
}

__declspec(dllexport) const char* strstr(const char* haystack, const char* needle)
{
    if (!haystack || !needle)
        return (const char*)0;
    if (*needle == '\0')
        return haystack;
    for (; *haystack; ++haystack)
    {
        const char* h = haystack;
        const char* n = needle;
        while (*h && *n && *h == *n)
        {
            ++h;
            ++n;
        }
        if (*n == '\0')
            return haystack;
    }
    return (const char*)0;
}

__declspec(dllexport) void* __vcrt_GetModuleHandleW(const unsigned short* name)
{
    char narrow[128];
    long long len = 0;
    if (name)
    {
        while (name[len] && len < 127)
        {
            narrow[len] = (char)(name[len] & 0xFFu);
            ++len;
        }
    }
    narrow[len] = '\0';
    long long rv = 0;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)172) /* SYS_DLL_BASE_BY_NAME */, "D"((long long)(u64_)narrow), "S"(len)
                     : "memory");
    return (void*)(u64_)rv;
}

__declspec(dllexport) unsigned int __vcrt_GetModuleFileNameW(void* mod, unsigned short* buf, unsigned int sz)
{
    (void)mod;
    static const char kMod[] = "C:\\app.exe";
    if (!buf || sz == 0u)
        return 0u;
    unsigned int i = 0;
    while (kMod[i] && i + 1u < sz)
    {
        buf[i] = (unsigned short)(unsigned char)kMod[i];
        ++i;
    }
    buf[i] = 0;
    return i;
}

__declspec(dllexport) void* __vcrt_LoadLibraryExW(const unsigned short* name, void* file, unsigned int flags)
{
    (void)file;
    (void)flags;
    return __vcrt_GetModuleHandleW(name);
}
