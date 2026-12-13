/*
 * userland/libs/msvcp140/msvcp140_throw.c
 *
 * msvcp140.dll C++ exception surface: the std::_X* throw helpers, the
 * __ExceptionPtr* family behind std::exception_ptr, and std::_Lockit.
 *
 * Freestanding like the rest of the DLL: no kernel headers. The only
 * things reached from here are
 *   - vcruntime140.dll!_CxxThrowException / __current_exception (the C++
 *     EH engine: it builds the 0xE06D7363 record and runs the two-pass
 *     dispatch over ntdll),
 *   - ntdll.dll!RtlLookupFunctionEntry (image base of a ThrowInfo),
 *   - msvcp140.c's own heap wrappers and _Mtx_* primitives.
 *
 * How a throw works without a C++ compiler
 * ----------------------------------------
 * The MSVC EH tables a `throw` needs (ThrowInfo -> CatchableTypeArray ->
 * CatchableType -> TypeDescriptor, plus the RTTI locator behind each
 * vftable) are built here, lazily and once, in writable .data. Every
 * cross-reference in them is a 32-bit image-relative offset from
 * __ImageBase, which a C initialiser cannot express, so the tables are
 * filled at first use instead of being static initialisers. The class
 * names are the MSVC decorated names (".?AVout_of_range@std@@"), which
 * is what a PE's `catch (const std::exception&)` matches on.
 *
 * Thrown object lifetime: the exception object is a stack temporary of
 * the throwing helper, exactly as MSVC lays it out. The catch funclet
 * runs on top of the stack, so the temporary outlives the catch body;
 * the EH engine destroys it through ThrowInfo.pmfnUnwind afterwards.
 *
 * Object layout (x64, matches vcruntime_exception.h):
 *     +0  vftable   [-1] = RTTICompleteObjectLocator, [0] = scalar
 *                   deleting dtor, [1] = what()
 *     +8  const char* _What
 *     +16 bool _DoFree          (message heap-owned, freed by the dtor)
 *     +24 error_type _Err       (std::regex_error only; size 32)
 */

typedef unsigned char u8;
typedef int i32;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

#define NORETURN __attribute__((noreturn))
#define DUET_USER_TRAP_UNREACHABLE()                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        __asm__ volatile("ud2" ::: "memory");                                                                          \
        __builtin_unreachable();                                                                                       \
    } while (0)

/* ------------------------------------------------------------------
 * Imports and DLL-internal helpers
 * ------------------------------------------------------------------ */

extern char __ImageBase;

__declspec(dllimport) NORETURN void _CxxThrowException(void* object, const void* throw_info);
__declspec(dllimport) void** __current_exception(void);
__declspec(dllimport) void* RtlLookupFunctionEntry(u64 pc, u64* image_base, void* history);

#include "msvcp140_internal.h"

static void mcopy(void* dst, const void* src, u64 n)
{
    u8* d = (u8*)dst;
    const u8* s = (const u8*)src;
    for (u64 i = 0; i < n; ++i)
    {
        d[i] = s[i];
    }
}

static u64 cstr_len(const char* s)
{
    u64 n = 0;
    while (s[n])
    {
        ++n;
    }
    return n;
}

static i32 rva_of(const void* p)
{
    return (i32)((const char*)p - &__ImageBase);
}

/* ------------------------------------------------------------------
 * MSVC EH metadata (x64 layouts, all links are image-relative i32)
 * ------------------------------------------------------------------ */

#define MAX_CHAIN 4 /* class + bases, deepest is regex_error -> runtime_error -> exception */

typedef struct
{
    const void* vftable; /* type_info vftable; the personality only reads .name */
    void* spare;
    char name[40];
} TypeDesc;

typedef struct
{
    u32 properties;
    i32 type_descriptor;
    i32 mdisp, pdisp, vdisp; /* PMD: {0, -1, 0} for non-virtual bases at offset 0 */
    i32 size_or_offset;
    i32 copy_function;
} CatchableType;

typedef struct
{
    i32 count;
    i32 types[MAX_CHAIN];
} CatchableArray;

typedef struct
{
    u32 attributes;
    i32 unwind; /* ~T() */
    i32 forward_compat;
    i32 catchable_array;
} ThrowInfo;

typedef struct
{
    u32 signature; /* 1 on x64 */
    u32 offset;
    u32 cd_offset;
    i32 type_descriptor;
    i32 hierarchy;
    i32 self;
} CompleteObjectLocator;

typedef struct
{
    u32 signature;
    u32 attributes;
    u32 base_count;
    i32 base_array;
} ClassHierarchy;

typedef struct
{
    i32 type_descriptor;
    u32 contained_bases;
    i32 mdisp, pdisp, vdisp;
    u32 attributes;
    i32 hierarchy;
} BaseClassDesc;

typedef struct
{
    i32 bases[MAX_CHAIN];
} BaseClassArray;

typedef struct
{
    const void* vptr;
    const char* what;
    i32 do_free; /* bool, padded */
    i32 pad;
    i32 err; /* regex_error only */
    i32 pad2;
} ExcObj;

enum ExcClass
{
    CLS_EXCEPTION,
    CLS_LOGIC_ERROR,
    CLS_OUT_OF_RANGE,
    CLS_LENGTH_ERROR,
    CLS_INVALID_ARGUMENT,
    CLS_RUNTIME_ERROR,
    CLS_OVERFLOW_ERROR,
    CLS_REGEX_ERROR,
    CLS_BAD_ALLOC,
    CLS_BAD_FUNCTION_CALL,
    CLS_COUNT
};

typedef struct
{
    const char* name;
    signed char parent;
    u32 size;
} ClassSpec;

static const ClassSpec k_class[CLS_COUNT] = {
    {".?AVexception@std@@", -1, 24},
    {".?AVlogic_error@std@@", CLS_EXCEPTION, 24},
    {".?AVout_of_range@std@@", CLS_LOGIC_ERROR, 24},
    {".?AVlength_error@std@@", CLS_LOGIC_ERROR, 24},
    {".?AVinvalid_argument@std@@", CLS_LOGIC_ERROR, 24},
    {".?AVruntime_error@std@@", CLS_EXCEPTION, 24},
    {".?AVoverflow_error@std@@", CLS_RUNTIME_ERROR, 24},
    {".?AVregex_error@std@@", CLS_RUNTIME_ERROR, 32},
    {".?AVbad_alloc@std@@", CLS_EXCEPTION, 24},
    {".?AVbad_function_call@std@@", CLS_EXCEPTION, 24},
};

static TypeDesc g_td[CLS_COUNT];
static CatchableType g_ct[CLS_COUNT][MAX_CHAIN];
static CatchableArray g_ca[CLS_COUNT];
static ThrowInfo g_ti[CLS_COUNT];
static void* g_vt[CLS_COUNT][3]; /* [0] COL, [1] dtor, [2] what */
static CompleteObjectLocator g_col[CLS_COUNT];
static ClassHierarchy g_chd[CLS_COUNT];
static BaseClassDesc g_bcd[CLS_COUNT][MAX_CHAIN];
static BaseClassArray g_bca[CLS_COUNT];

static volatile int g_eh_state; /* 0 = unbuilt, 1 = building, 2 = ready */

/* std::exception members, shared by every class here. */
static void exc_destroy_members(ExcObj* o)
{
    if (o->do_free && o->what)
    {
        msvcp_free((void*)o->what);
    }
    o->what = (const char*)0;
    o->do_free = 0;
}

/* ThrowInfo.pmfnUnwind: ~T(). */
static void exc_dtor(ExcObj* o)
{
    exc_destroy_members(o);
}

/* Slot 0: the scalar deleting destructor (flags & 1 = also free). */
static void* exc_scalar_deleting_dtor(ExcObj* o, u32 flags)
{
    exc_destroy_members(o);
    if (flags & 1u)
    {
        msvcp_free(o);
    }
    return o;
}

static const char* exc_what(const ExcObj* o)
{
    return o->what ? o->what : "Unknown exception";
}

/* Copy construction: a heap-owned message is duplicated, exactly what
 * __std_exception_copy does for std::exception(const exception&). */
static char* dup_cstr(const char* s)
{
    const u64 n = cstr_len(s);
    char* copy = (char*)msvcp_alloc(n + 1);
    if (!copy)
    {
        return (char*)0;
    }
    mcopy(copy, s, n + 1);
    return copy;
}

// GAP: a by-value catch gets a heap message copy (do_free=1) that vcruntime140's no-op __std_exception_destroy
// never frees, so it leaks per catch until vcruntime140 frees it with SYS_HEAP_FREE (see Win32-Surface-Status).
static void exc_copy_common(ExcObj* dst, const ExcObj* src)
{
    dst->vptr = src->vptr;
    dst->what = src->what;
    dst->do_free = 0;
    if (src->do_free && src->what)
    {
        char* copy = dup_cstr(src->what);
        if (copy)
        {
            dst->what = copy;
            dst->do_free = 1;
        }
    }
}

static ExcObj* exc_copy24(ExcObj* dst, const ExcObj* src)
{
    exc_copy_common(dst, src);
    return dst;
}

static ExcObj* exc_copy32(ExcObj* dst, const ExcObj* src)
{
    exc_copy_common(dst, src);
    dst->err = src->err;
    return dst;
}

static void eh_build(void)
{
    for (int c = 0; c < CLS_COUNT; ++c)
    {
        /* Chain: the class, then each ancestor up to std::exception. */
        int chain[MAX_CHAIN];
        int n = 0;
        for (int k = c; k >= 0 && n < MAX_CHAIN; k = k_class[k].parent)
        {
            chain[n++] = k;
        }

        const char* nm = k_class[c].name;
        u64 len = cstr_len(nm);
        mcopy(g_td[c].name, nm, len + 1);

        for (int j = 0; j < n; ++j)
        {
            const int cls = chain[j];
            if (g_td[cls].name[0] == 0)
            {
                mcopy(g_td[cls].name, k_class[cls].name, cstr_len(k_class[cls].name) + 1);
            }
            CatchableType* ct = &g_ct[c][j];
            ct->properties = 0;
            ct->type_descriptor = rva_of(&g_td[cls]);
            ct->mdisp = 0;
            ct->pdisp = -1;
            ct->vdisp = 0;
            ct->size_or_offset = (i32)k_class[cls].size;
            ct->copy_function = rva_of((k_class[cls].size == 32) ? (void*)exc_copy32 : (void*)exc_copy24);
            g_ca[c].types[j] = rva_of(ct);

            BaseClassDesc* bd = &g_bcd[c][j];
            bd->type_descriptor = rva_of(&g_td[cls]);
            bd->contained_bases = (u32)(n - j - 1);
            bd->mdisp = 0;
            bd->pdisp = -1;
            bd->vdisp = 0;
            bd->attributes = 0;
            bd->hierarchy = rva_of(&g_chd[c]);
            g_bca[c].bases[j] = rva_of(bd);
        }
        g_ca[c].count = n;

        g_chd[c].signature = 0;
        g_chd[c].attributes = 0;
        g_chd[c].base_count = (u32)n;
        g_chd[c].base_array = rva_of(&g_bca[c]);

        g_col[c].signature = 1;
        g_col[c].offset = 0;
        g_col[c].cd_offset = 0;
        g_col[c].type_descriptor = rva_of(&g_td[c]);
        g_col[c].hierarchy = rva_of(&g_chd[c]);
        g_col[c].self = rva_of(&g_col[c]);

        g_vt[c][0] = &g_col[c];
        g_vt[c][1] = (void*)exc_scalar_deleting_dtor;
        g_vt[c][2] = (void*)exc_what;

        g_ti[c].attributes = 0;
        g_ti[c].unwind = rva_of((void*)exc_dtor);
        g_ti[c].forward_compat = 0;
        g_ti[c].catchable_array = rva_of(&g_ca[c]);
    }
}

static void eh_ensure(void)
{
    if (__atomic_load_n(&g_eh_state, __ATOMIC_ACQUIRE) == 2)
    {
        return;
    }
    int expected = 0;
    if (__atomic_compare_exchange_n(&g_eh_state, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
        eh_build();
        __atomic_store_n(&g_eh_state, 2, __ATOMIC_RELEASE);
        return;
    }
    while (__atomic_load_n(&g_eh_state, __ATOMIC_ACQUIRE) != 2)
    {
        msvcp_yield();
    }
}

/* Build the exception object on this frame and throw it. `message` is
 * duplicated onto the heap when `own` (the caller's buffer may be a
 * temporary std::string); static messages are referenced as-is. */
static NORETURN void throw_class(int cls, const char* message, int own, int err)
{
    eh_ensure();
    ExcObj obj;
    obj.vptr = &g_vt[cls][1];
    obj.what = message;
    obj.do_free = 0;
    obj.pad = 0;
    obj.err = err;
    obj.pad2 = 0;
    if (own && message)
    {
        char* copy = dup_cstr(message);
        if (copy)
        {
            obj.what = copy;
            obj.do_free = 1;
        }
    }
    _CxxThrowException(&obj, &g_ti[cls]);
    DUET_USER_TRAP_UNREACHABLE();
}

/* ------------------------------------------------------------------
 * std::_X* throw helpers
 * ------------------------------------------------------------------ */

__declspec(dllexport) NORETURN void msvcp_xbad_alloc(void)
{
    throw_class(CLS_BAD_ALLOC, "bad allocation", 0, 0);
}

__declspec(dllexport) NORETURN void msvcp_xbad_function_call(void)
{
    throw_class(CLS_BAD_FUNCTION_CALL, "bad function call", 0, 0);
}

__declspec(dllexport) NORETURN void msvcp_xlength_error(const char* message)
{
    throw_class(CLS_LENGTH_ERROR, message, 1, 0);
}

__declspec(dllexport) NORETURN void msvcp_xout_of_range(const char* message)
{
    throw_class(CLS_OUT_OF_RANGE, message, 1, 0);
}

__declspec(dllexport) NORETURN void msvcp_xinvalid_argument(const char* message)
{
    throw_class(CLS_INVALID_ARGUMENT, message, 1, 0);
}

__declspec(dllexport) NORETURN void msvcp_xoverflow_error(const char* message)
{
    throw_class(CLS_OVERFLOW_ERROR, message, 1, 0);
}

__declspec(dllexport) NORETURN void msvcp_xruntime_error(const char* message)
{
    throw_class(CLS_RUNTIME_ERROR, message, 1, 0);
}

__declspec(dllexport) NORETURN void msvcp_xregex_error(int error_type)
{
    // GAP: what() is the bare class name "regex_error", not the per-error_type text - revisit with std::regex.
    throw_class(CLS_REGEX_ERROR, "regex_error", 0, error_type);
}

/* _Throw_Cpp_error(int) takes MSVC's own error codes (microsoft/STL xthreads.h) and
 * uses the message from thread0.cpp's msgs[] table. _Throw_C_error(int) takes a
 * _Thrd_* result and remaps it to those codes as thread0.cpp does; success or an
 * unknown result aborts. DIFFERENCE: the STL throws std::system_error; this DLL
 * throws std::runtime_error carrying the bare message, so a PE's
 * `catch (const std::system_error&)` does NOT match here while
 * `catch (std::runtime_error&)` and `catch (std::exception&)` do. */
static const char* const k_cpp_error_msgs[] = {
    "device or resource busy",        /* 0 _BUSY */
    "invalid argument",               /* 1 _INVALID_ARGUMENT */
    "no such process",                /* 2 _NO_SUCH_PROCESS */
    "not enough memory",              /* 3 _NOT_ENOUGH_MEMORY */
    "operation not permitted",        /* 4 _OPERATION_NOT_PERMITTED */
    "resource deadlock would occur",  /* 5 _RESOURCE_DEADLOCK_WOULD_OCCUR */
    "resource unavailable try again", /* 6 _RESOURCE_UNAVAILABLE_TRY_AGAIN */
};

enum
{
    CPP_ERR_BUSY = 0,
    CPP_ERR_INVALID_ARGUMENT = 1,
    CPP_ERR_TRY_AGAIN = 6
};

__declspec(dllexport) NORETURN void msvcp_throw_cpp_error(int code)
{
    if (code < 0 || code >= (int)(sizeof(k_cpp_error_msgs) / sizeof(k_cpp_error_msgs[0])))
    {
        msvcp_terminate();
    }
    // GAP: throws std::runtime_error where the STL throws std::system_error (a PE catching system_error will not
    // match); there are no error_category objects, and what() is the bare message where the STL's
    // _System_error::_Makestr appends ": " plus the category message - revisit with error_category support.
    throw_class(CLS_RUNTIME_ERROR, k_cpp_error_msgs[code], 0, 0);
}

__declspec(dllexport) NORETURN void msvcp_throw_c_error(int code)
{
    switch (code)
    {
    case 1: /* _Thrd_nomem */
    case 2: /* _Thrd_timedout */
        msvcp_throw_cpp_error(CPP_ERR_TRY_AGAIN);
    case 3: /* _Thrd_busy */
        msvcp_throw_cpp_error(CPP_ERR_BUSY);
    case 4: /* _Thrd_error */
        msvcp_throw_cpp_error(CPP_ERR_INVALID_ARGUMENT);
    default: /* _Thrd_success or unknown */
        msvcp_terminate();
    }
}

/* ------------------------------------------------------------------
 * std::exception_ptr runtime (__ExceptionPtr*)
 *
 * std::exception_ptr is 16 bytes {record*, control block*}. The control
 * block owns a private copy of the in-flight EXCEPTION_RECORD plus a
 * copy of the thrown object, reference counted. Rethrow copies the
 * object again onto the rethrowing frame (so the block's pristine copy
 * survives repeated rethrows) and re-enters _CxxThrowException.
 * ------------------------------------------------------------------ */

#define CXX_EXCEPTION_CODE 0xE06D7363u
#define EH_OBJECT_MAX_STACK 1024u

typedef struct
{
    u32 code;
    u32 flags;
    void* chained;
    void* address;
    u32 num_params;
    u32 pad;
    u64 info[15];
} ExRecord;

_Static_assert(sizeof(ExRecord) == 152, "EXCEPTION_RECORD x64 is 152 bytes");

typedef struct
{
    volatile i32 refs;
    u32 object_size;
    ExRecord rec;
    u64 pad;
    /* the object copy follows at a 16-byte aligned offset */
} EptrBlock;

#define EPTR_OBJECT_OFFSET 176u
_Static_assert(sizeof(EptrBlock) <= EPTR_OBJECT_OFFSET, "EptrBlock header must fit before the object copy");

static void* eptr_block_object(EptrBlock* b)
{
    return (u8*)b + EPTR_OBJECT_OFFSET;
}

static int rec_is_cxx(const ExRecord* r)
{
    return r->code == CXX_EXCEPTION_CODE && r->num_params >= 4 && r->info[2] != 0;
}

/* Copy-construct `src` (a thrown C++ object) into `dst` the way a
 * catch-by-value would: the first CatchableType is the thrown type
 * itself, and its copy function (or a plain byte copy for simple
 * types) is authoritative. Returns the object size. */
static u32 clone_thrown(void* dst, const void* src, const ThrowInfo* ti, u64 base)
{
    const i32* arr = (const i32*)(base + (u64)(u32)ti->catchable_array);
    if (arr[0] <= 0)
    {
        return 0;
    }
    const CatchableType* ct = (const CatchableType*)(base + (u64)(u32)arr[1]);
    const u32 size = (u32)ct->size_or_offset;
    if (ct->copy_function)
    {
        typedef void (*CopyFn)(void*, const void*, int);
        ((CopyFn)(base + (u64)(u32)ct->copy_function))(dst, src, 1);
    }
    else
    {
        mcopy(dst, src, size);
    }
    return size;
}

static u32 thrown_size(const ThrowInfo* ti, u64 base)
{
    const i32* arr = (const i32*)(base + (u64)(u32)ti->catchable_array);
    if (arr[0] <= 0)
    {
        return 0;
    }
    const CatchableType* ct = (const CatchableType*)(base + (u64)(u32)arr[1]);
    return (u32)ct->size_or_offset;
}

static void eptr_set(u64* dst, EptrBlock* b)
{
    dst[0] = b ? (u64)&b->rec : 0;
    dst[1] = (u64)b;
}

static void eptr_retain(EptrBlock* b)
{
    if (b)
    {
        __atomic_fetch_add(&b->refs, 1, __ATOMIC_RELAXED);
    }
}

static void eptr_release(EptrBlock* b)
{
    if (!b)
    {
        return;
    }
    if (__atomic_fetch_sub(&b->refs, 1, __ATOMIC_ACQ_REL) != 1)
    {
        return;
    }
    if (rec_is_cxx(&b->rec))
    {
        const ThrowInfo* ti = (const ThrowInfo*)b->rec.info[2];
        if (ti->unwind)
        {
            typedef void (*DtorFn)(void*);
            ((DtorFn)(b->rec.info[3] + (u64)(u32)ti->unwind))(eptr_block_object(b));
        }
    }
    msvcp_free(b);
}

/* Capture a record (and, for a C++ throw, a copy of its object) into a
 * fresh control block. Returns NULL when the heap is exhausted. */
// GAP: MSVC hands back a pre-built std::bad_alloc exception_ptr on heap exhaustion; here the caller gets a null one.
static EptrBlock* eptr_capture(const ExRecord* rec)
{
    u32 size = 0;
    if (rec_is_cxx(rec))
    {
        size = thrown_size((const ThrowInfo*)rec->info[2], rec->info[3]);
    }
    EptrBlock* b = (EptrBlock*)msvcp_alloc((u64)EPTR_OBJECT_OFFSET + size + 16u);
    if (!b)
    {
        return (EptrBlock*)0;
    }
    mcopy(&b->rec, rec, sizeof(ExRecord));
    b->refs = 1;
    b->object_size = size;
    if (rec_is_cxx(rec))
    {
        clone_thrown(eptr_block_object(b), (const void*)rec->info[1], (const ThrowInfo*)rec->info[2], rec->info[3]);
        b->rec.info[1] = (u64)eptr_block_object(b);
    }
    return b;
}

__declspec(dllexport) void msvcp_eptr_create(void* dst)
{
    if (dst)
    {
        eptr_set((u64*)dst, (EptrBlock*)0);
    }
}

__declspec(dllexport) void msvcp_eptr_destroy(void* ptr)
{
    if (!ptr)
    {
        return;
    }
    u64* p = (u64*)ptr;
    EptrBlock* b = (EptrBlock*)p[1];
    eptr_set(p, (EptrBlock*)0);
    eptr_release(b);
}

__declspec(dllexport) void msvcp_eptr_copy(void* dst, const void* src)
{
    if (!dst)
    {
        return;
    }
    EptrBlock* b = src ? (EptrBlock*)((const u64*)src)[1] : (EptrBlock*)0;
    eptr_retain(b);
    eptr_set((u64*)dst, b);
}

__declspec(dllexport) void msvcp_eptr_assign(void* dst, const void* src)
{
    if (!dst)
    {
        return;
    }
    u64* d = (u64*)dst;
    EptrBlock* old = (EptrBlock*)d[1];
    EptrBlock* b = src ? (EptrBlock*)((const u64*)src)[1] : (EptrBlock*)0;
    eptr_retain(b); /* before the release: self-assignment keeps the block alive */
    eptr_set(d, b);
    eptr_release(old);
}

__declspec(dllexport) unsigned char msvcp_eptr_to_bool(const void* ptr)
{
    return (ptr && ((const u64*)ptr)[0] != 0) ? 1 : 0;
}

__declspec(dllexport) unsigned char msvcp_eptr_compare(const void* a, const void* b)
{
    const u64 pa = a ? ((const u64*)a)[0] : 0;
    const u64 pb = b ? ((const u64*)b)[0] : 0;
    return pa == pb ? 1 : 0;
}

__declspec(dllexport) void msvcp_eptr_swap(void* a, void* b)
{
    if (!a || !b)
    {
        return;
    }
    u64* pa = (u64*)a;
    u64* pb = (u64*)b;
    const u64 t0 = pa[0];
    const u64 t1 = pa[1];
    pa[0] = pb[0];
    pa[1] = pb[1];
    pb[0] = t0;
    pb[1] = t1;
}

/* std::current_exception(): the record of the innermost running catch
 * on this thread, or a null exception_ptr outside any catch. */
__declspec(dllexport) void msvcp_eptr_current(void* dst)
{
    if (!dst)
    {
        return;
    }
    const ExRecord* rec = (const ExRecord*)*__current_exception();
    eptr_set((u64*)dst, rec ? eptr_capture(rec) : (EptrBlock*)0);
}

/* std::make_exception_ptr support: copy `object` (described by
 * `throw_info`) into a fresh exception_ptr without throwing. */
__declspec(dllexport) void msvcp_eptr_copy_exception(void* dst, const void* object, const void* throw_info)
{
    if (!dst)
    {
        return;
    }
    u64 base = 0;
    if (object && throw_info)
    {
        (void)RtlLookupFunctionEntry((u64)throw_info, &base, (void*)0);
    }
    if (!base)
    {
        eptr_set((u64*)dst, (EptrBlock*)0);
        return;
    }
    ExRecord rec;
    for (u32 i = 0; i < sizeof(rec); ++i)
    {
        ((u8*)&rec)[i] = 0;
    }
    rec.code = CXX_EXCEPTION_CODE;
    rec.flags = 1; /* EH_NONCONTINUABLE */
    rec.num_params = 4;
    rec.info[0] = 0x19930522u;
    rec.info[1] = (u64)object;
    rec.info[2] = (u64)throw_info;
    rec.info[3] = base;
    eptr_set((u64*)dst, eptr_capture(&rec));
}

/* std::rethrow_exception. Never returns. */
__declspec(dllexport) NORETURN void msvcp_eptr_rethrow(const void* ptr)
{
    EptrBlock* b = ptr ? (EptrBlock*)((const u64*)ptr)[1] : (EptrBlock*)0;
    if (!b)
    {
        msvcp_terminate(); /* rethrow_exception(null) is undefined; terminate is the safe reading */
    }
    if (!rec_is_cxx(&b->rec) || b->object_size > EH_OBJECT_MAX_STACK)
    {
        // GAP: a foreign (SEH) exception_ptr has no C++ object to re-raise and an object over 1 KiB
        // does not fit the rethrowing frame; both end the process - add RaiseException / heap staging.
        msvcp_terminate();
    }
    /* A fixed frame buffer, not alloca: __chkstk is not linked into this DLL and the
     * frame stays under a page. */
    _Alignas(16) u8 tmp[EH_OBJECT_MAX_STACK];
    clone_thrown(tmp, eptr_block_object(b), (const ThrowInfo*)b->rec.info[2], b->rec.info[3]);
    _CxxThrowException(tmp, (const void*)b->rec.info[2]);
    DUET_USER_TRAP_UNREACHABLE();
}

/* ------------------------------------------------------------------
 * std::_Lockit - the STL's internal recursive locks.
 *
 * One recursive mutex per lock kind (_LOCK_LOCALE .. _LOCK_AT_THREAD_EXIT
 * and a few spares). The object is the lock kind: `int _Locktype`.
 * The mutexes are laid out as _Mtx_internal_imp_t with the recursive
 * type word (0x100) pre-set, which _Mtx_lock treats as unlocked.
 * ------------------------------------------------------------------ */

#define LOCKIT_KINDS 8

static u64 g_lockit_mtx[LOCKIT_KINDS][10] = {
    {0x100}, {0x100}, {0x100}, {0x100}, {0x100}, {0x100}, {0x100}, {0x100},
};

static void* lockit_mutex(int kind)
{
    return g_lockit_mtx[(kind >= 0 && kind < LOCKIT_KINDS) ? kind : 0];
}

__declspec(dllexport) void* msvcp_lockit_ctor(int* self, int kind)
{
    if (self)
    {
        *self = kind;
    }
    (void)_Mtx_lock((struct DuetMtxImp*)lockit_mutex(kind));
    return self;
}

__declspec(dllexport) void* msvcp_lockit_ctor_default(int* self)
{
    return msvcp_lockit_ctor(self, 0);
}

__declspec(dllexport) void msvcp_lockit_dtor(int* self)
{
    if (self)
    {
        (void)_Mtx_unlock((struct DuetMtxImp*)lockit_mutex(*self));
    }
}

__declspec(dllexport) void msvcp_lockit_static_ctor(int kind)
{
    (void)_Mtx_lock((struct DuetMtxImp*)lockit_mutex(kind));
}

__declspec(dllexport) void msvcp_lockit_static_dtor(int kind)
{
    (void)_Mtx_unlock((struct DuetMtxImp*)lockit_mutex(kind));
}
