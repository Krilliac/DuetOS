/*
 * userland/libs/kernel32/kernel32_internal.h
 *
 * Shared declarations for the split kernel32.dll translation
 * units. Each kernel32_*.c includes this so the per-domain
 * slices see the common Win32 scalar typedefs / macros and the
 * handful of helpers that legitimately cross a TU boundary.
 *
 * Layout rationale and the provably-clean cut points live in the
 * commit that introduced the split. The freestanding build
 * (clang --target=x86_64-pc-windows-msvc, -nostdlib) compiles
 * every TU listed in tools/build/build-kernel32-dll.sh and
 * lld-link's them into one DLL.
 *
 * Scalar typedefs and object-like macros below are *also* still
 * spelled inline in the slice that originally owned them; C
 * permits an identical typedef / macro redefinition, so the
 * duplicates are harmless and kept to minimise slice churn.
 */
#pragma once

typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef void* HANDLE;
typedef unsigned long ULONG;
typedef unsigned long long UINT_PTR; /* 64-bit on x64 windows-msvc; DWORD is 32 */
typedef long long ll_;
typedef unsigned long long ULONGLONG;
typedef long LONG;
typedef long long LONG64;
typedef unsigned short WCHAR_t;
typedef unsigned long long SIZE_T;
typedef unsigned int PROT;
typedef unsigned short wchar_t16; /* Win32 wchar_t is UTF-16 */

#define WIN32_NORETURN __attribute__((noreturn))
#define DUET_USER_TRAP_UNREACHABLE()                                                                                   \
    do                                                                                                                 \
    {                                                                                                                  \
        __asm__ volatile("ud2" ::: "memory");                                                                          \
        __builtin_unreachable();                                                                                       \
    } while (0)

#define NO_BUILTIN_LSTR __attribute__((no_builtin("strlen", "strcmp", "strcpy")))

#define DUETOS_COMPAT_BIT_IGNORE_DEBUGGER (1ull << 0)
#define DUETOS_COMPAT_BIT_IGNORE_ETW (1ull << 1)
#define DUETOS_COMPAT_BIT_FAKE_OK_STACK_GUARANTEE (1ull << 2)
#define DUETOS_COMPAT_BIT_APPLIED (1ull << 3)
/* Top bit marks the cache primed. Reserved high so the kernel
 * never sets it on its own. Multiple threads can race the syscall
 * — every call returns the same answer, so the worst case is two
 * trips on first use. */
#define DUETOS_COMPAT_CACHE_PRIMED (1ull << 63)

/* Config macros consumed across a slice boundary (also still
 * spelled in their owning slice; identical redefinition is legal). */
#define DUETOS_ENV_MAX 16
#define DUETOS_ENV_NAME 32
#define DUETOS_ENV_VAL 96
#define STARTF_USESTDHANDLES 0x00000100

typedef DWORD (*ThreadStartFn)(void*);
typedef void(__stdcall* PAPCFUNC)(unsigned long long ulData);

/* Helpers that cross a slice boundary. Defined non-static in
 * kernel32.c (the common TU). */
unsigned long long duet_compat_query(void);
long long syscall_get_tid(void);
void syscall_yield(void);

/* Console cross-TU helpers.
 * kernel32_console_mode_of — per-std-handle console mode word
 * (kernel32_interlocked.c owns the mode table). Returns the
 * stdout-shaped default 0x03 for non-console handles.
 * kernel32_console_vt_observe — feed bytes just written to a
 * console OUTPUT handle into the screen-buffer mirror's VT tracker
 * (kernel32_locale.c owns the mirror). No-op unless the handle is
 * stdout/stderr with ENABLE_VIRTUAL_TERMINAL_PROCESSING (0x4) set. */
DWORD kernel32_console_mode_of(HANDLE h);
void kernel32_console_vt_observe(HANDLE h, const void* buf, DWORD len);

/* Remember where a DLL came from, for GetModuleFileName (kernel32_env.c).
 * `subpath` relative to the EXE's directory; NULL or a bare name forgets the
 * entry. Call with the loader lock held. */
void kernel32_note_module_path(unsigned long long base, const char* subpath);
/* Whether the module at `base` was loaded from `subpath`, a name relative to the
 * EXE's directory with '/' between its parts. A bare name fits every module
 * that is not known to come from a subdirectory. */
int kernel32_module_came_from(unsigned long long base, const char* subpath);

/* Exported entry points called from a different slice than the one
 * that defines them — declared here so the caller's TU sees a
 * prototype (the definition stays in its domain slice). */
__declspec(dllexport) DWORD GetCurrentProcessId(void);
__declspec(dllexport) DWORD GetCurrentThreadId(void);
__declspec(dllexport) HANDLE GetCurrentProcess(void);
__declspec(dllexport) HANDLE GetCurrentThread(void);
__declspec(dllexport) BOOL FreeLibrary(void* hModule);
__declspec(dllexport) void* GetModuleHandleW(const wchar_t16* name);
__declspec(dllexport) void SetLastError(DWORD err);
__declspec(dllexport) void Sleep(DWORD ms);
__declspec(dllexport) ULONGLONG GetTickCount64(void);
__declspec(dllexport) DWORD ExpandEnvironmentStringsW(const wchar_t16* src, wchar_t16* dst, DWORD size);
__declspec(dllexport) HANDLE CreateThread(void* lpThreadAttributes, SIZE_T dwStackSize, ThreadStartFn lpStartAddress,
                                          void* lpParameter, DWORD dwCreationFlags, DWORD* lpThreadId);
__declspec(dllexport) HANDLE LocalAlloc(UINT flags, SIZE_T cb);
__declspec(dllexport) HANDLE LocalFree(HANDLE h);
__declspec(dllexport) BOOL FindClose(HANDLE h);
__declspec(dllexport) DWORD GetFullPathNameW(const wchar_t16* name, DWORD size, wchar_t16* buf, wchar_t16** part);
__declspec(dllexport) DWORD GetCurrentDirectoryW(DWORD size, wchar_t16* buf);
__declspec(dllexport) BOOL CloseHandle(HANDLE h);
__declspec(dllexport) void* VirtualAlloc(void* lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect);
__declspec(dllexport) BOOL VirtualFree(void* lpAddress, SIZE_T dwSize, DWORD dwFreeType);
__declspec(dllexport) BOOL VirtualProtect(void* lpAddress, SIZE_T dwSize, DWORD flNewProtect, DWORD* lpflOldProtect);

/* kernel32_timer.c: CloseHandle calls it first, with every handle. */
void kernel32_timer_closed(HANDLE h);
/* kernel32_sync.c */
__declspec(dllexport) HANDLE CreateEventW(void* sec, BOOL bManualReset, BOOL bInitialState, const WCHAR_t* name);
__declspec(dllexport) BOOL SetEvent(HANDLE h);
__declspec(dllexport) BOOL ResetEvent(HANDLE h);
__declspec(dllexport) DWORD QueueUserAPC(PAPCFUNC pfn, HANDLE hThread, unsigned long long dwData);
__declspec(dllexport) void GetSystemTimeAsFileTime(long long* lpFileTime);
DWORD kernel32_wait_multiple_objects_ex(DWORD nCount, const HANDLE* lpHandles, BOOL bWaitAll, DWORD dwMilliseconds,
                                        BOOL bAlertable);

/* What the kernel says about a file handle (kernel32_io.c). out = {FILE_TYPE_*
 * (1 disk, 2 terminal, 3 pipe), flags (1 write end, 2 nobody on the other
 * side), bytes in the pipe, bytes copied to buf}. The copied bytes stay in the
 * pipe. 0 on success, negative for a dead handle. */
long long kernel32_pipe_state(HANDLE h, void* buf, DWORD cap, unsigned int out[4]);
/* A SYS_WIN32_EXT_OP with two arguments (kernel32_io.c). */
long long kernel32_pipe_ext_op(unsigned long long op, unsigned long long a, unsigned long long b);
/* For a CRITICAL_SECTION of this DLL that ExitProcess needs and may take from
 * its owner (kernel32_sync.c). Its third 8-byte field is a count that the owner
 * raises as it works. */
void kernel32_critsec_take_at_exit(void* cs); /* always returns */
int kernel32_critsec_owned(void* cs);         /* 1 while the calling thread has it */
void kernel32_critsec_leave_owned(void* cs);  /* nothing when the caller has lost it */

/* From a file or directory name to a kernel path (kernel32_path.c). Every call
 * of this DLL that takes a name goes through kernel32_resolve_name: `kpath` is
 * then the one path GetFullPathName's answer names, or the result is the Win32
 * error, `kpath` is empty and nothing may be asked of the kernel. Never build a
 * path from the program's name, and never try a second spelling.
 * *ends_in_sep: the name ends in a separator, so only a directory is meant;
 * calls for files pass NULL and such a name is refused. */
#define K32_KERNEL_PATH_CAP 256
#define K32_NAME_CAP 520
DWORD kernel32_resolve_name(const char* name, char kpath[K32_KERNEL_PATH_CAP], int* ends_in_sep);
/* The current directory as a full name; a root ends in a separator. */
void kernel32_current_directory(char out[K32_NAME_CAP]);
/* GetFullPathName's answer: its length, or 0 when it is too long. */
/* The same and the full name with it, both from one look at the current
 * directory. A name that ends in a separator is for the caller to refuse. */
DWORD kernel32_resolve_full(const char* name, char full[K32_NAME_CAP], char kpath[K32_KERNEL_PATH_CAP],
                            int* ends_in_sep);
int kernel32_full_name(const char* name, char* out, int cap);
/* A wide name as bytes: 1, or 0 with the last error set. */
int kernel32_narrow_name(const wchar_t16* name, char* out, int cap);
/* FILE_ATTRIBUTE_* of a kernel path, or 0xFFFFFFFF with the last error set
 * (kernel32_fs.c). */
DWORD kernel32_path_attributes(const char* kpath);

/* Std-handle and file-handle predicates shared across kernel32 TUs.
 * Accept both zero-extended (GetStdHandle: 0x00000000FFFFFFF4..6) and
 * sign-extended (CRT / (HANDLE)-11: 0xFFFFFFFFFFFFFFF4..6) sentinels. */
static inline int kernel32_is_std_in_raw(unsigned long long raw)
{
    return raw == 0x00000000FFFFFFF6ULL || raw == 0xFFFFFFFFFFFFFFF6ULL;
}

static inline int kernel32_is_std_out_raw(unsigned long long raw)
{
    return raw == 0x00000000FFFFFFF5ULL || raw == 0xFFFFFFFFFFFFFFF5ULL;
}

static inline int kernel32_is_std_err_raw(unsigned long long raw)
{
    return raw == 0x00000000FFFFFFF4ULL || raw == 0xFFFFFFFFFFFFFFF4ULL;
}

static inline int kernel32_is_std_handle_raw(unsigned long long raw)
{
    return kernel32_is_std_in_raw(raw) || kernel32_is_std_out_raw(raw) || kernel32_is_std_err_raw(raw);
}

static inline int kernel32_is_file_handle_raw(unsigned long long raw)
{
    const unsigned long long tag = raw & 0xFFFULL;
    const unsigned long long generation = raw >> 12;
    return raw <= 0x7FFFFFFFULL && generation != 0 && tag >= 0x100ULL && tag < 0x110ULL;
}
