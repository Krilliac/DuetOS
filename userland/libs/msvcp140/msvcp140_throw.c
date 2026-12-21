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
 * Object layout (x64, matches vcruntime_exception.h / <system_error>):
 *     +0  vftable   [-1] = RTTICompleteObjectLocator, [0] = scalar
 *                   deleting dtor, [1] = what()
 *     +8  const char* _What
 *     +16 bool _DoFree          (message heap-owned, freed by the dtor)
 *     +24 error_type _Err       (std::regex_error, size 32) or
 *         int _Mycode._Myval    (std::_System_error / std::system_error)
 *     +32 const error_category* _Mycode._Mycat (std::system_error, size 40)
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

#ifdef DUETOS_MSVCP140_HOST_TEST
static char msvcp_host_image_base_anchor;
#define __ImageBase msvcp_host_image_base_anchor
static NORETURN void _CxxThrowException(void* object, const void* throw_info);
static void** __current_exception(void);
static void* RtlLookupFunctionEntry(u64 pc, u64* image_base, void* history);
static u32 FormatMessageA(u32 flags, const void* source, u32 msg_id, u32 lang_id, char* buf, u32 size, void* args);
static void* LocalFree(void* h);
#else
extern char __ImageBase;

__declspec(dllimport) NORETURN void _CxxThrowException(void* object, const void* throw_info);
__declspec(dllimport) void** __current_exception(void);
__declspec(dllimport) void* RtlLookupFunctionEntry(u64 pc, u64* image_base, void* history);
__declspec(dllimport) u32 FormatMessageA(u32 flags, const void* source, u32 msg_id, u32 lang_id, char* buf, u32 size,
                                         void* args);
__declspec(dllimport) void* LocalFree(void* h);
#endif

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

static u64 rva_resolve(u64 base, i32 rva)
{
#ifdef DUETOS_MSVCP140_HOST_TEST
    /* Host tests place __ImageBase in .bss, so .text symbols have negative offsets. */
    return (u64)((long long)base + (long long)rva);
#else
    return base + (u64)(u32)rva;
#endif
}

/* ------------------------------------------------------------------
 * std::error_category, _Syserror_map, _Winerror_map, _Winerror_message,
 * and MSVC __std_system_error_* ABI helpers.
 *
 * Matches MSVC x64 <system_error> / syserror.cpp / syserror_import_lib.cpp:
 *   - std::error_category is 16 bytes: { vptr, uintptr_t _Addr } where
 *     _Generic_addr = 3, _Iostream_addr = 5, _System_addr = 7. MSVC's
 *     inline operator== compares _Addr, so categories created inside
 *     msvcp140.dll compare equal to header-inline instances in any PE.
 *   - std::error_category vftable order (MSVC reverses overloaded virtuals):
 *       [0] scalar/vector deleting dtor
 *       [1] const char* name() const noexcept
 *       [2] std::string message(int) const               (sret in RDX)
 *       [3] error_condition default_error_condition(int) (sret in RDX)
 *       [4] bool equivalent(const error_code&, int) const
 *       [5] bool equivalent(int, const error_condition&) const
 * ------------------------------------------------------------------ */

enum
{
    MSVC_ERRCAT_GENERIC_ADDR = 3,
    MSVC_ERRCAT_IOSTREAM_ADDR = 5,
    MSVC_ERRCAT_SYSTEM_ADDR = 7
};

typedef struct MsvcErrorCategory MsvcErrorCategory;

typedef struct
{
    i32 val;
    i32 pad;
    const MsvcErrorCategory* cat;
} MsvcErrorCode;

typedef struct
{
    i32 val;
    i32 pad;
    const MsvcErrorCategory* cat;
} MsvcErrorCondition;

struct MsvcErrorCategory
{
    const void* vptr;
    u64 addr;
};

/* Release x64 MSVC std::string (32 bytes, SSO capacity 15). */
typedef struct
{
    union
    {
        char buf[16];
        char* ptr;
    } bx;
    u64 size;
    u64 res;
} MsvcString;

_Static_assert(sizeof(MsvcErrorCategory) == 16, "MSVC std::error_category is 16 bytes on x64");
_Static_assert(sizeof(MsvcErrorCode) == 16, "MSVC std::error_code is 16 bytes on x64");
_Static_assert(sizeof(MsvcErrorCondition) == 16, "MSVC std::error_condition is 16 bytes on x64");
_Static_assert(sizeof(MsvcString) == 32, "MSVC std::string is 32 bytes on x64");

typedef struct
{
    i32 code;
    const char* name;
} SysErrEntry;

/* MSVC xerrc.h + syserror.cpp _Sys_errtab[] (79 entries). */
static const SysErrEntry k_sys_errtab[] = {
    {0, "success"},
    {1, "operation not permitted"},
    {2, "no such file or directory"},
    {3, "no such process"},
    {4, "interrupted"},
    {5, "io error"},
    {6, "no such device or address"},
    {7, "argument list too long"},
    {8, "executable format error"},
    {9, "bad file descriptor"},
    {10, "no child process"},
    {11, "resource unavailable try again"},
    {12, "not enough memory"},
    {13, "permission denied"},
    {14, "bad address"},
    {16, "device or resource busy"},
    {17, "file exists"},
    {18, "cross device link"},
    {19, "no such device"},
    {20, "not a directory"},
    {21, "is a directory"},
    {22, "invalid argument"},
    {23, "too many files open in system"},
    {24, "too many files open"},
    {25, "inappropriate io control operation"},
    {27, "file too large"},
    {28, "no space on device"},
    {29, "invalid seek"},
    {30, "read only file system"},
    {31, "too many links"},
    {32, "broken pipe"},
    {33, "argument out of domain"},
    {34, "result out of range"},
    {36, "resource deadlock would occur"},
    {38, "filename too long"},
    {39, "no lock available"},
    {40, "function not supported"},
    {41, "directory not empty"},
    {42, "illegal byte sequence"},
    {100, "address in use"},
    {101, "address not available"},
    {102, "address family not supported"},
    {103, "connection already in progress"},
    {104, "bad message"},
    {105, "operation canceled"},
    {106, "connection aborted"},
    {107, "connection refused"},
    {108, "connection reset"},
    {109, "destination address required"},
    {110, "host unreachable"},
    {111, "identifier removed"},
    {112, "operation in progress"},
    {113, "already connected"},
    {114, "too many symbolic link levels"},
    {115, "message size"},
    {116, "network down"},
    {117, "network reset"},
    {118, "network unreachable"},
    {119, "no buffer space"},
    {120, "no message available"},
    {121, "no link"},
    {122, "no message"},
    {123, "no protocol option"},
    {124, "no stream resources"},
    {125, "not a stream"},
    {126, "not connected"},
    {127, "state not recoverable"},
    {128, "not a socket"},
    {129, "not supported"},
    {130, "operation not supported"},
    {132, "value too large"},
    {133, "owner dead"},
    {134, "protocol error"},
    {135, "protocol not supported"},
    {136, "wrong protocol type"},
    {137, "stream timeout"},
    {138, "timed out"},
    {139, "text file busy"},
    {140, "operation would block"},
};

typedef struct
{
    i32 win_code;
    i32 posix_code;
} WinErrEntry;

/* MSVC syserror.cpp _Win_errtab[] (84 entries, Win32/WSA -> MSVC errc). */
static const WinErrEntry k_win_errtab[] = {
    {1, 40},      /* ERROR_INVALID_FUNCTION -> function_not_supported */
    {2, 2},       /* ERROR_FILE_NOT_FOUND -> no_such_file_or_directory */
    {3, 2},       /* ERROR_PATH_NOT_FOUND -> no_such_file_or_directory */
    {4, 24},      /* ERROR_TOO_MANY_OPEN_FILES -> too_many_files_open */
    {5, 13},      /* ERROR_ACCESS_DENIED -> permission_denied */
    {6, 22},      /* ERROR_INVALID_HANDLE -> invalid_argument */
    {8, 12},      /* ERROR_NOT_ENOUGH_MEMORY -> not_enough_memory */
    {12, 13},     /* ERROR_INVALID_ACCESS -> permission_denied */
    {14, 12},     /* ERROR_OUTOFMEMORY -> not_enough_memory */
    {15, 19},     /* ERROR_INVALID_DRIVE -> no_such_device */
    {16, 13},     /* ERROR_CURRENT_DIRECTORY -> permission_denied */
    {17, 18},     /* ERROR_NOT_SAME_DEVICE -> cross_device_link */
    {19, 13},     /* ERROR_WRITE_PROTECT -> permission_denied */
    {20, 19},     /* ERROR_BAD_UNIT -> no_such_device */
    {21, 11},     /* ERROR_NOT_READY -> resource_unavailable_try_again */
    {25, 5},      /* ERROR_SEEK -> io_error */
    {29, 5},      /* ERROR_WRITE_FAULT -> io_error */
    {30, 5},      /* ERROR_READ_FAULT -> io_error */
    {32, 13},     /* ERROR_SHARING_VIOLATION -> permission_denied */
    {33, 39},     /* ERROR_LOCK_VIOLATION -> no_lock_available */
    {39, 28},     /* ERROR_HANDLE_DISK_FULL -> no_space_on_device */
    {50, 129},    /* ERROR_NOT_SUPPORTED -> not_supported */
    {53, 2},      /* ERROR_BAD_NETPATH -> no_such_file_or_directory */
    {55, 19},     /* ERROR_DEV_NOT_EXIST -> no_such_device */
    {67, 2},      /* ERROR_BAD_NET_NAME -> no_such_file_or_directory */
    {80, 17},     /* ERROR_FILE_EXISTS -> file_exists */
    {82, 13},     /* ERROR_CANNOT_MAKE -> permission_denied */
    {87, 22},     /* ERROR_INVALID_PARAMETER -> invalid_argument */
    {109, 32},    /* ERROR_BROKEN_PIPE -> broken_pipe */
    {110, 5},     /* ERROR_OPEN_FAILED -> io_error */
    {111, 38},    /* ERROR_BUFFER_OVERFLOW -> filename_too_long */
    {112, 28},    /* ERROR_DISK_FULL -> no_space_on_device */
    {121, 138},   /* ERROR_SEM_TIMEOUT -> timed_out */
    {123, 2},     /* ERROR_INVALID_NAME -> no_such_file_or_directory */
    {131, 22},    /* ERROR_NEGATIVE_SEEK -> invalid_argument */
    {142, 16},    /* ERROR_BUSY_DRIVE -> device_or_resource_busy */
    {145, 41},    /* ERROR_DIR_NOT_EMPTY -> directory_not_empty */
    {170, 16},    /* ERROR_BUSY -> device_or_resource_busy */
    {183, 17},    /* ERROR_ALREADY_EXISTS -> file_exists */
    {206, 38},    /* ERROR_FILENAME_EXCED_RANGE -> filename_too_long */
    {212, 39},    /* ERROR_LOCKED -> no_lock_available */
    {258, 138},   /* WAIT_TIMEOUT -> timed_out */
    {267, 22},    /* ERROR_DIRECTORY -> invalid_argument */
    {995, 105},   /* ERROR_OPERATION_ABORTED -> operation_canceled */
    {998, 13},    /* ERROR_NOACCESS -> permission_denied */
    {1011, 5},    /* ERROR_CANTOPEN -> io_error */
    {1012, 5},    /* ERROR_CANTREAD -> io_error */
    {1013, 5},    /* ERROR_CANTWRITE -> io_error */
    {1237, 11},   /* ERROR_RETRY -> resource_unavailable_try_again */
    {1460, 138},  /* ERROR_TIMEOUT -> timed_out */
    {2401, 16},   /* ERROR_OPEN_FILES -> device_or_resource_busy */
    {2404, 16},   /* ERROR_DEVICE_IN_USE -> device_or_resource_busy */
    {4393, 22},   /* ERROR_REPARSE_TAG_INVALID -> invalid_argument */
    {10004, 4},   /* WSAEINTR -> interrupted */
    {10009, 9},   /* WSAEBADF -> bad_file_descriptor */
    {10013, 13},  /* WSAEACCES -> permission_denied */
    {10014, 14},  /* WSAEFAULT -> bad_address */
    {10022, 22},  /* WSAEINVAL -> invalid_argument */
    {10024, 24},  /* WSAEMFILE -> too_many_files_open */
    {10035, 140}, /* WSAEWOULDBLOCK -> operation_would_block */
    {10036, 112}, /* WSAEINPROGRESS -> operation_in_progress */
    {10037, 103}, /* WSAEALREADY -> connection_already_in_progress */
    {10038, 128}, /* WSAENOTSOCK -> not_a_socket */
    {10039, 109}, /* WSAEDESTADDRREQ -> destination_address_required */
    {10040, 115}, /* WSAEMSGSIZE -> message_size */
    {10041, 136}, /* WSAEPROTOTYPE -> wrong_protocol_type */
    {10042, 123}, /* WSAENOPROTOOPT -> no_protocol_option */
    {10043, 135}, /* WSAEPROTONOSUPPORT -> protocol_not_supported */
    {10045, 130}, /* WSAEOPNOTSUPP -> operation_not_supported */
    {10047, 102}, /* WSAEAFNOSUPPORT -> address_family_not_supported */
    {10048, 100}, /* WSAEADDRINUSE -> address_in_use */
    {10049, 101}, /* WSAEADDRNOTAVAIL -> address_not_available */
    {10050, 116}, /* WSAENETDOWN -> network_down */
    {10051, 118}, /* WSAENETUNREACH -> network_unreachable */
    {10052, 117}, /* WSAENETRESET -> network_reset */
    {10053, 106}, /* WSAECONNABORTED -> connection_aborted */
    {10054, 108}, /* WSAECONNRESET -> connection_reset */
    {10055, 119}, /* WSAENOBUFS -> no_buffer_space */
    {10056, 113}, /* WSAEISCONN -> already_connected */
    {10057, 126}, /* WSAENOTCONN -> not_connected */
    {10060, 138}, /* WSAETIMEDOUT -> timed_out */
    {10061, 107}, /* WSAECONNREFUSED -> connection_refused */
    {10063, 38},  /* WSAENAMETOOLONG -> filename_too_long */
    {10065, 110}, /* WSAEHOSTUNREACH -> host_unreachable */
};

__declspec(dllexport) const char* msvcp_syserror_map(int errcode)
{
    for (u64 i = 0; i < sizeof(k_sys_errtab) / sizeof(k_sys_errtab[0]); ++i)
    {
        if (k_sys_errtab[i].code == errcode)
        {
            return k_sys_errtab[i].name;
        }
    }
    return "unknown error";
}

__declspec(dllexport) int msvcp_winerror_map(int errcode)
{
    for (u64 i = 0; i < sizeof(k_win_errtab) / sizeof(k_win_errtab[0]); ++i)
    {
        if (k_win_errtab[i].win_code == errcode)
        {
            return k_win_errtab[i].posix_code;
        }
    }
    return 0;
}

enum
{
    MSVC_FORMAT_MESSAGE_ALLOCATE_BUFFER = 0x00000100u,
    MSVC_FORMAT_MESSAGE_IGNORE_INSERTS = 0x00000200u,
    MSVC_FORMAT_MESSAGE_FROM_SYSTEM = 0x00001000u
};

__declspec(dllexport) u64 __std_get_string_size_without_trailing_whitespace(const char* str, u64 size)
{
    if (!str)
    {
        return 0;
    }
    while (size != 0)
    {
        const char ch = str[size - 1];
        if (ch != ' ' && ch != '\n' && ch != '\r' && ch != '\t' && ch != '\0')
        {
            break;
        }
        --size;
    }
    return size;
}

/* Matches MSVC syserror.cpp / syserror_import_lib.cpp: route Win32 error text
 * through kernel32!FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | IGNORE_INSERTS)
 * and strip trailing whitespace/newlines. */
// GAP: DuetOS's kernel32!FormatMessageA currently ships canned US-English text
// for codes 0, 2, 3, and 5 and a generic fallback for all other Win32 codes,
// rather than the full Windows system message table.
__declspec(dllexport) u32 msvcp_winerror_message(u32 msg_id, char* narrow, u32 size)
{
    if (!narrow || size == 0)
    {
        return 0;
    }
    const u32 chars = FormatMessageA(MSVC_FORMAT_MESSAGE_FROM_SYSTEM | MSVC_FORMAT_MESSAGE_IGNORE_INSERTS,
                                     (const void*)0, msg_id, 0u, narrow, size, (void*)0);
    if (chars == 0u)
    {
        narrow[0] = '\0';
        return 0u;
    }
    const u64 trimmed = __std_get_string_size_without_trailing_whitespace(narrow, (u64)chars);
    if (trimmed < (u64)size)
    {
        narrow[trimmed] = '\0';
    }
    return (u32)trimmed;
}

__declspec(dllexport) u64 __std_system_error_allocate_message(u32 msg_id, char** ptr_str)
{
    if (!ptr_str)
    {
        return 0;
    }
    *ptr_str = (char*)0;
    const u32 flags =
        MSVC_FORMAT_MESSAGE_ALLOCATE_BUFFER | MSVC_FORMAT_MESSAGE_FROM_SYSTEM | MSVC_FORMAT_MESSAGE_IGNORE_INSERTS;
    u32 chars = FormatMessageA(flags, (const void*)0, msg_id, 0x0409u, (char*)ptr_str, 0u, (void*)0);
    if (chars == 0u)
    {
        chars = FormatMessageA(flags, (const void*)0, msg_id, 0u, (char*)ptr_str, 0u, (void*)0);
    }
    if (chars == 0u || !*ptr_str)
    {
        return 0;
    }
    return __std_get_string_size_without_trailing_whitespace(*ptr_str, (u64)chars);
}

__declspec(dllexport) void __std_system_error_deallocate_message(char* str)
{
    if (str)
    {
        (void)LocalFree(str);
    }
}

static MsvcString* msvc_string_init_len(MsvcString* out, const char* s, u64 len)
{
    if (!out)
    {
        return (MsvcString*)0;
    }
    const char* src = s ? s : "";
    if (len <= 15u)
    {
        if (len > 0u)
        {
            mcopy(out->bx.buf, src, len);
        }
        out->bx.buf[len] = '\0';
        out->size = len;
        out->res = 15u;
        return out;
    }
    const u64 cap = len | 15u; /* MSVC _Alloc_mask = 15 -> multiple of 16 bytes allocated */
    char* heap = (char*)msvcp_alloc(cap + 1u);
    if (!heap)
    {
        out->bx.buf[0] = '\0';
        out->size = 0;
        out->res = 15u;
        return out;
    }
    mcopy(heap, src, len);
    heap[len] = '\0';
    out->bx.ptr = heap;
    out->size = len;
    out->res = cap;
    return out;
}

static MsvcString* msvc_string_init_cstr(MsvcString* out, const char* s)
{
    const char* src = s ? s : "";
    return msvc_string_init_len(out, src, cstr_len(src));
}

static const MsvcErrorCategory g_generic_category;
static const MsvcErrorCategory g_iostream_category;
static const MsvcErrorCategory g_system_category;

static void* errcat_dtor(void* self, u32 flags)
{
    (void)flags;
    return self; /* immortal static singletons are never heap-freed */
}

static const char* generic_cat_name(const MsvcErrorCategory* self)
{
    (void)self;
    return "generic";
}

static const char* iostream_cat_name(const MsvcErrorCategory* self)
{
    (void)self;
    return "iostream";
}

static const char* system_cat_name(const MsvcErrorCategory* self)
{
    (void)self;
    return "system";
}

static MsvcString* generic_cat_message(const MsvcErrorCategory* self, MsvcString* out, int errval)
{
    (void)self;
    return msvc_string_init_cstr(out, msvcp_syserror_map(errval));
}

static MsvcString* iostream_cat_message(const MsvcErrorCategory* self, MsvcString* out, int errval)
{
    (void)self;
    if (errval == 1)
    {
        return msvc_string_init_cstr(out, "iostream stream error");
    }
    return msvc_string_init_cstr(out, msvcp_syserror_map(errval));
}

static MsvcString* system_cat_message(const MsvcErrorCategory* self, MsvcString* out, int errval)
{
    (void)self;
    char* msg = (char*)0;
    const u64 len = __std_system_error_allocate_message((u32)errval, &msg);
    MsvcString* ret =
        (msg && len != 0u) ? msvc_string_init_len(out, msg, len) : msvc_string_init_cstr(out, "unknown error");
    __std_system_error_deallocate_message(msg);
    return ret;
}

static MsvcErrorCondition* errcat_default_error_condition(const MsvcErrorCategory* self, MsvcErrorCondition* out,
                                                          int errval)
{
    if (out)
    {
        out->val = errval;
        out->pad = 0;
        out->cat = self;
    }
    return out;
}

static MsvcErrorCondition* system_cat_default_error_condition(const MsvcErrorCategory* self, MsvcErrorCondition* out,
                                                              int errval)
{
    (void)self;
    if (!out)
    {
        return (MsvcErrorCondition*)0;
    }
    out->pad = 0;
    if (errval == 0)
    {
        out->val = 0;
        out->cat = &g_generic_category;
        return out;
    }
    const int posix = msvcp_winerror_map(errval);
    if (posix == 0)
    {
        out->val = errval;
        out->cat = &g_system_category;
    }
    else
    {
        out->val = posix;
        out->cat = &g_generic_category;
    }
    return out;
}

/* Slot 4: virtual bool equivalent(const error_code&, int) const noexcept */
static u8 errcat_equivalent_code(const MsvcErrorCategory* self, const MsvcErrorCode* code, int errval)
{
    if (!self || !code || !code->cat)
    {
        return 0;
    }
    return (self->addr == code->cat->addr && code->val == errval) ? 1u : 0u;
}

/* Slot 5: virtual bool equivalent(int, const error_condition&) const noexcept */
static u8 errcat_equivalent_cond(const MsvcErrorCategory* self, int errval, const MsvcErrorCondition* cond)
{
    if (!self || !cond || !cond->cat)
    {
        return 0;
    }
    typedef MsvcErrorCondition* (*DefCondFn)(const MsvcErrorCategory*, MsvcErrorCondition*, int);
    const void* const* vt = (const void* const*)self->vptr;
    MsvcErrorCondition def;
    ((DefCondFn)vt[3])(self, &def, errval);
    return (def.cat && def.cat->addr == cond->cat->addr && def.val == cond->val) ? 1u : 0u;
}

static void eh_ensure(void);

/* vtables: index 0 is the MSVC x64 RTTI CompleteObjectLocator slot, populated
 * by eh_build() before any category pointer is returned; vptr points to &vt[1]. */
static const void* g_generic_cat_vt[7] = {
    (const void*)0,
    (const void*)errcat_dtor,
    (const void*)generic_cat_name,
    (const void*)generic_cat_message,
    (const void*)errcat_default_error_condition,
    (const void*)errcat_equivalent_code,
    (const void*)errcat_equivalent_cond,
};

static const void* g_iostream_cat_vt[7] = {
    (const void*)0,
    (const void*)errcat_dtor,
    (const void*)iostream_cat_name,
    (const void*)iostream_cat_message,
    (const void*)errcat_default_error_condition,
    (const void*)errcat_equivalent_code,
    (const void*)errcat_equivalent_cond,
};

static const void* g_system_cat_vt[7] = {
    (const void*)0,
    (const void*)errcat_dtor,
    (const void*)system_cat_name,
    (const void*)system_cat_message,
    (const void*)system_cat_default_error_condition,
    (const void*)errcat_equivalent_code,
    (const void*)errcat_equivalent_cond,
};

static const MsvcErrorCategory g_generic_category = {&g_generic_cat_vt[1], MSVC_ERRCAT_GENERIC_ADDR};
static const MsvcErrorCategory g_iostream_category = {&g_iostream_cat_vt[1], MSVC_ERRCAT_IOSTREAM_ADDR};
static const MsvcErrorCategory g_system_category = {&g_system_cat_vt[1], MSVC_ERRCAT_SYSTEM_ADDR};

__declspec(dllexport) const MsvcErrorCategory* msvcp_generic_category(void)
{
    eh_ensure();
    return &g_generic_category;
}

__declspec(dllexport) const MsvcErrorCategory* msvcp_iostream_category(void)
{
    eh_ensure();
    return &g_iostream_category;
}

__declspec(dllexport) const MsvcErrorCategory* msvcp_system_category(void)
{
    eh_ensure();
    return &g_system_category;
}

/* ------------------------------------------------------------------
 * MSVC EH metadata (x64 layouts, all links are image-relative i32)
 * ------------------------------------------------------------------ */

#define MAX_CHAIN 4 /* class + bases: system_error -> _System_error -> runtime_error -> exception */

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
    i32 err; /* regex_error::error_type OR _System_error::_Mycode._Myval */
    i32 pad2;
    const MsvcErrorCategory* cat; /* _System_error::_Mycode._Mycat (size 40) */
} ExcObj;

_Static_assert(sizeof(ExcObj) == 40, "MSVC std::system_error is 40 bytes on x64");
_Static_assert(__builtin_offsetof(ExcObj, err) == 24, "error_code._Myval sits at +24");
_Static_assert(__builtin_offsetof(ExcObj, cat) == 32, "error_code._Mycat sits at +32");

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
    CLS_SYSTEM_ERROR_BASE,
    CLS_SYSTEM_ERROR,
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
    {".?AV_System_error@std@@", CLS_RUNTIME_ERROR, 40},
    {".?AVsystem_error@std@@", CLS_SYSTEM_ERROR_BASE, 40},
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

/* RTTI metadata for the std::error_category hierarchy so vptr[-1] in
 * g_{generic,iostream,system}_cat_vt points to a valid CompleteObjectLocator
 * (needed by dynamic_cast / typeid). */
enum CatRttiClass
{
    CAT_RTTI_BASE = 0,
    CAT_RTTI_GENERIC,
    CAT_RTTI_IOSTREAM,
    CAT_RTTI_SYSTEM,
    CAT_RTTI_COUNT
};

static const char* const k_cat_rtti_names[CAT_RTTI_COUNT] = {
    ".?AVerror_category@std@@",
    ".?AV_Generic_error_category@std@@",
    ".?AV_Iostream_error_category2@std@@",
    ".?AV_System_error_category@std@@",
};

static TypeDesc g_cat_td[CAT_RTTI_COUNT];
static CompleteObjectLocator g_cat_col[CAT_RTTI_COUNT];
static ClassHierarchy g_cat_chd[CAT_RTTI_COUNT];
static BaseClassDesc g_cat_bcd[CAT_RTTI_COUNT][2];
static BaseClassArray g_cat_bca[CAT_RTTI_COUNT];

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

/* ThrowInfo.pmfnUnwind: ~T(), called through a `void (*)(void*)`. */
static void exc_dtor(void* self)
{
    exc_destroy_members((ExcObj*)self);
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

/* CatchableType.copy_function targets: the ABI copy constructor, which returns
 * `this`. The signature must be exactly the one clone_thrown calls through. */
static void* exc_copy24(void* self, const void* other)
{
    exc_copy_common((ExcObj*)self, (const ExcObj*)other);
    return self;
}

static void* exc_copy32(void* self, const void* other)
{
    ExcObj* dst = (ExcObj*)self;
    const ExcObj* src = (const ExcObj*)other;
    exc_copy_common(dst, src);
    dst->err = src->err;
    return dst;
}

static void* exc_copy40(void* self, const void* other)
{
    ExcObj* dst = (ExcObj*)self;
    const ExcObj* src = (const ExcObj*)other;
    exc_copy_common(dst, src);
    dst->err = src->err;
    dst->pad2 = 0;
    dst->cat = src->cat;
    return dst;
}

static void* exc_copy_fn_for_size(u32 size)
{
    if (size == 40u)
    {
        return (void*)exc_copy40;
    }
    if (size == 32u)
    {
        return (void*)exc_copy32;
    }
    return (void*)exc_copy24;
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
            ct->copy_function = rva_of(exc_copy_fn_for_size(k_class[cls].size));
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

    for (int c = 0; c < CAT_RTTI_COUNT; ++c)
    {
        const char* nm = k_cat_rtti_names[c];
        mcopy(g_cat_td[c].name, nm, cstr_len(nm) + 1u);
    }
    for (int c = 0; c < CAT_RTTI_COUNT; ++c)
    {
        const int n = (c == CAT_RTTI_BASE) ? 1 : 2;
        const int chain[2] = {c, CAT_RTTI_BASE};
        for (int j = 0; j < n; ++j)
        {
            BaseClassDesc* bd = &g_cat_bcd[c][j];
            bd->type_descriptor = rva_of(&g_cat_td[chain[j]]);
            bd->contained_bases = (u32)(n - j - 1);
            bd->mdisp = 0;
            bd->pdisp = -1;
            bd->vdisp = 0;
            bd->attributes = 0;
            bd->hierarchy = rva_of(&g_cat_chd[c]);
            g_cat_bca[c].bases[j] = rva_of(bd);
        }
        g_cat_chd[c].signature = 0;
        g_cat_chd[c].attributes = 0;
        g_cat_chd[c].base_count = (u32)n;
        g_cat_chd[c].base_array = rva_of(&g_cat_bca[c]);

        g_cat_col[c].signature = 1;
        g_cat_col[c].offset = 0;
        g_cat_col[c].cd_offset = 0;
        g_cat_col[c].type_descriptor = rva_of(&g_cat_td[c]);
        g_cat_col[c].hierarchy = rva_of(&g_cat_chd[c]);
        g_cat_col[c].self = rva_of(&g_cat_col[c]);
    }
    g_generic_cat_vt[0] = &g_cat_col[CAT_RTTI_GENERIC];
    g_iostream_cat_vt[0] = &g_cat_col[CAT_RTTI_IOSTREAM];
    g_system_cat_vt[0] = &g_cat_col[CAT_RTTI_SYSTEM];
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
static NORETURN void throw_class_cat(int cls, const char* message, int own, int err, const MsvcErrorCategory* cat)
{
    eh_ensure();
    ExcObj obj;
    obj.vptr = &g_vt[cls][1];
    obj.what = message;
    obj.do_free = 0;
    obj.pad = 0;
    obj.err = err;
    obj.pad2 = 0;
    obj.cat = cat;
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

static NORETURN void throw_class(int cls, const char* message, int own, int err)
{
    throw_class_cat(cls, message, own, err, (const MsvcErrorCategory*)0);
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

/* MSVC STL regex_constants::error_type (0..14) diagnostic messages matching
 * microsoft/STL v143 (VS 2022 17.13+ / MSVC Build Tools 14.43+,
 * post-microsoft/STL#5025) _Xregex_error table, including legacy _Error_parse
 * (13) and _Error_syntax (14). */
static const char* const k_regex_error_msgs[] = {
    "regex_error(error_collate): The expression contained an invalid collating element name.",
    "regex_error(error_ctype): The expression contained an invalid character class name.",
    "regex_error(error_escape): The expression contained an invalid escaped character, or a trailing escape.",
    "regex_error(error_backref): The expression contained an invalid back reference.",
    "regex_error(error_brack): The expression contained mismatched [ and ].",
    "regex_error(error_paren): The expression contained mismatched ( and ).",
    "regex_error(error_brace): The expression contained mismatched { and }.",
    "regex_error(error_badbrace): The expression contained an invalid range in a {} expression.",
    "regex_error(error_range): The expression contained an invalid character range, such as [b-a] in most encodings.",
    "regex_error(error_space): There was insufficient memory to convert the expression into a finite state machine.",
    "regex_error(error_badrepeat): One of *?+{ was not preceded by a valid regular expression.",
    "regex_error(error_complexity): The complexity of an attempted match against a regular expression exceeded a "
    "pre-set level.",
    "regex_error(error_stack): There was insufficient memory to determine whether the regular expression could match "
    "the specified character sequence.",
    "regex_error(error_parse)",
    "regex_error(error_syntax)",
};

static const char* msvcp_regex_error_msg(int error_type)
{
    const int n = (int)(sizeof(k_regex_error_msgs) / sizeof(k_regex_error_msgs[0]));
    if (error_type >= 0 && error_type < n)
    {
        return k_regex_error_msgs[error_type];
    }
    return "regex_error";
}

__declspec(dllexport) NORETURN void msvcp_xregex_error(int error_type)
{
    throw_class(CLS_REGEX_ERROR, msvcp_regex_error_msg(error_type), 0, error_type);
}

/* _Throw_Cpp_error(int) takes MSVC's own error codes (microsoft/STL xthreads.h / thread0.cpp)
 * and throws std::system_error(codes[code], std::generic_category(), msgs[code]).
 * _System_error::_Makestr composes "<msg>: <category.message(code)>", which is static here so
 * even not_enough_memory throws without heap allocation. _Throw_C_error(int) maps a _Thrd_*
 * result onto those codes (success or unknown aborts via terminate). */
static const char* const k_cpp_error_full_msgs[] = {
    "device or resource busy: device or resource busy",             /* 0 _BUSY (EBUSY=16) */
    "invalid argument: invalid argument",                           /* 1 _INVALID_ARGUMENT (EINVAL=22) */
    "no such process: no such process",                             /* 2 _NO_SUCH_PROCESS (ESRCH=3) */
    "not enough memory: not enough memory",                         /* 3 _NOT_ENOUGH_MEMORY (ENOMEM=12) */
    "operation not permitted: operation not permitted",             /* 4 _OPERATION_NOT_PERMITTED (EPERM=1) */
    "resource deadlock would occur: resource deadlock would occur", /* 5 _RESOURCE_DEADLOCK_WOULD_OCCUR (EDEADLK=36) */
    "resource unavailable try again: resource unavailable try again", /* 6 _RESOURCE_UNAVAILABLE_TRY_AGAIN (EAGAIN=11) */
};

static const i32 k_cpp_error_posix[] = {
    16, /* errc::device_or_resource_busy */
    22, /* errc::invalid_argument */
    3,  /* errc::no_such_process */
    12, /* errc::not_enough_memory */
    1,  /* errc::operation_not_permitted */
    36, /* errc::resource_deadlock_would_occur */
    11, /* errc::resource_unavailable_try_again */
};

enum
{
    CPP_ERR_BUSY = 0,
    CPP_ERR_INVALID_ARGUMENT = 1,
    CPP_ERR_TRY_AGAIN = 6
};

__declspec(dllexport) NORETURN void msvcp_throw_cpp_error(int code)
{
    if (code < 0 || code >= (int)(sizeof(k_cpp_error_full_msgs) / sizeof(k_cpp_error_full_msgs[0])))
    {
        msvcp_terminate();
    }
    throw_class_cat(CLS_SYSTEM_ERROR, k_cpp_error_full_msgs[code], 0, k_cpp_error_posix[code], &g_generic_category);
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
#define CT_HAS_VIRTUAL_BASE 0x4u /* ehdata_values.h CT_HasVirtualBase */

static u32 clone_thrown(void* dst, const void* src, const ThrowInfo* ti, u64 base)
{
    const i32* arr = (const i32*)rva_resolve(base, ti->catchable_array);
    if (arr[0] <= 0)
    {
        return 0;
    }
    const CatchableType* ct = (const CatchableType*)rva_resolve(base, arr[1]);
    const u32 size = (u32)ct->size_or_offset;
    if (ct->copy_function && (ct->properties & CT_HAS_VIRTUAL_BASE))
    {
        /* The extra argument says "construct the virtual bases too". */
        typedef void* (*CopyVbFn)(void*, const void*, int);
        ((CopyVbFn)rva_resolve(base, ct->copy_function))(dst, src, 1);
    }
    else if (ct->copy_function)
    {
        typedef void* (*CopyFn)(void*, const void*);
        ((CopyFn)rva_resolve(base, ct->copy_function))(dst, src);
    }
    else
    {
        mcopy(dst, src, size);
    }
    return size;
}

static u32 thrown_size(const ThrowInfo* ti, u64 base)
{
    const i32* arr = (const i32*)rva_resolve(base, ti->catchable_array);
    if (arr[0] <= 0)
    {
        return 0;
    }
    const CatchableType* ct = (const CatchableType*)rva_resolve(base, arr[1]);
    return (u32)ct->size_or_offset;
}

static void eptr_set(u64* dst, EptrBlock* b)
{
    dst[0] = b ? (u64)&b->rec : 0;
    dst[1] = (u64)b;
}

static void eptr_retain(EptrBlock* b)
{
    if (b && __atomic_load_n(&b->refs, __ATOMIC_RELAXED) >= 0)
    {
        __atomic_fetch_add(&b->refs, 1, __ATOMIC_RELAXED);
    }
}

static void eptr_release(EptrBlock* b)
{
    if (!b || __atomic_load_n(&b->refs, __ATOMIC_RELAXED) < 0)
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
            ((DtorFn)rva_resolve(b->rec.info[3], ti->unwind))(eptr_block_object(b));
        }
    }
    msvcp_free(b);
}

/* Pre-built immortal std::bad_alloc control block handed back by eptr_capture
 * when heap allocation fails (matching MSVC STL's __ExceptionPtrCurrentException
 * OOM fallback). refs == -1 marks it immortal so retain/release never free it. */
typedef struct
{
    _Alignas(16) EptrBlock hdr;
    u8 pad[EPTR_OBJECT_OFFSET - sizeof(EptrBlock)];
    ExcObj obj;
} StaticBadAllocEptr;

_Static_assert(_Alignof(StaticBadAllocEptr) == 16, "StaticBadAllocEptr must be 16-byte aligned");
_Static_assert(__builtin_offsetof(StaticBadAllocEptr, obj) == EPTR_OBJECT_OFFSET,
               "StaticBadAllocEptr::obj must sit at EPTR_OBJECT_OFFSET");

static StaticBadAllocEptr g_bad_alloc_eptr_storage;
static volatile i32 g_bad_alloc_eptr_state; /* 0 = uninit, 1 = building, 2 = ready */

static EptrBlock* eptr_bad_alloc_singleton(void)
{
    if (__atomic_load_n(&g_bad_alloc_eptr_state, __ATOMIC_ACQUIRE) == 2)
    {
        return &g_bad_alloc_eptr_storage.hdr;
    }
    eh_ensure();
    i32 expected = 0;
    if (__atomic_compare_exchange_n(&g_bad_alloc_eptr_state, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
        EptrBlock* b = &g_bad_alloc_eptr_storage.hdr;
        ExcObj* obj = &g_bad_alloc_eptr_storage.obj;
        for (u32 i = 0; i < sizeof(g_bad_alloc_eptr_storage); ++i)
        {
            ((u8*)&g_bad_alloc_eptr_storage)[i] = 0;
        }
        obj->vptr = &g_vt[CLS_BAD_ALLOC][1];
        obj->what = "bad allocation";
        obj->do_free = 0;
        obj->pad = 0;
        obj->err = 0;
        obj->pad2 = 0;
        obj->cat = (const MsvcErrorCategory*)0;

        b->refs = -1;
        b->object_size = 24u;
        b->rec.code = CXX_EXCEPTION_CODE;
        b->rec.flags = 1; /* EH_NONCONTINUABLE */
        b->rec.num_params = 4;
        b->rec.info[0] = 0x19930522u;
        b->rec.info[1] = (u64)obj;
        b->rec.info[2] = (u64)&g_ti[CLS_BAD_ALLOC];
        b->rec.info[3] = (u64)&__ImageBase;
        __atomic_store_n(&g_bad_alloc_eptr_state, 2, __ATOMIC_RELEASE);
        return b;
    }
    while (__atomic_load_n(&g_bad_alloc_eptr_state, __ATOMIC_ACQUIRE) != 2)
    {
        msvcp_yield();
    }
    return &g_bad_alloc_eptr_storage.hdr;
}

/* Capture a record (and, for a C++ throw, a copy of its object) into a
 * fresh control block. Returns the pre-built std::bad_alloc singleton when
 * the heap is exhausted. */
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
        return eptr_bad_alloc_singleton();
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
