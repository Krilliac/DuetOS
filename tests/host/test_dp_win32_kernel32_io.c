/* Deep Pass FIX-dp-win32-libs (gm:s60:02, gm:s60:03, gm:s60:05, gm:s60:06, gm:s60:23):
 *  - gm:s60:02: ExpandEnvironmentStringsA must NOT read past stack wdst[768]
 *    when ExpandEnvironmentStringsW expands beyond 768 chars.
 *  - gm:s60:03: LCMapStringW(LCMAP_SORTKEY) / nls_sortkey_core must reject
 *    cchSrc == INT_MAX / negative / NULL without signed overflow UB.
 *  - gm:s60:05: CreateFileA/W must update active_path on /disk/0 fallback,
 *    never unlink+recreate on truncate failure, and enforce dwDesiredAccess /
 *    dwShareMode on newly created files via WIN32_FILE_OPEN_FLAGS.
 *  - gm:s60:23: CreateFileA("D:\\...") must route to /disk/1/..., not /disk/0/.
 *  - gm:s60:06: OpenProcess/OpenThread must fail closed for foreign IDs when
 *    SYS_PROCESS_OPEN / SYS_THREAD_OPEN denies, and return self pseudo-handle
 *    only for the caller's own PID/TID. */
#include "w2a_c_check.h"

#include <limits.h>
#include <stdlib.h>

#define DUETOS_K32_IO_HOST_TEST 1

typedef struct
{
    int used;
    char path[256];
    int size;
} IoFile;

typedef struct
{
    int open;
    int fidx;
    unsigned int access;
    unsigned int share;
} IoHandle;

static IoFile g_ifiles[16];
static IoHandle g_ihandles[16];
static int g_io_unlink_calls = 0;
static int g_io_create_calls = 0;
static int g_io_truncate_calls = 0;
static int g_io_open_calls = 0;
static int g_io_fail_trunc_on_readonly = 0;
static int g_io_fail_all_trunc = 0;
static char g_last_open_path[256];
static unsigned int g_last_open_access = 0;
static unsigned int g_last_open_share = 0;
static int g_last_open_had_flags = 0;
static int g_proc_open_calls = 0;
static int g_thr_open_calls = 0;
static long long g_proc_open_rv = 0;
static long long g_thr_open_rv = 0;

static void reset_io_vfs(void)
{
    memset(g_ifiles, 0, sizeof(g_ifiles));
    memset(g_ihandles, 0, sizeof(g_ihandles));
    g_io_unlink_calls = 0;
    g_io_create_calls = 0;
    g_io_truncate_calls = 0;
    g_io_open_calls = 0;
    g_io_fail_trunc_on_readonly = 0;
    g_io_fail_all_trunc = 0;
    g_last_open_path[0] = '\0';
    g_last_open_access = 0;
    g_last_open_share = 0;
    g_last_open_had_flags = 0;
    g_proc_open_calls = 0;
    g_thr_open_calls = 0;
    g_proc_open_rv = 0;
    g_thr_open_rv = 0;
    g_w2a_last_error = 0u;
}

static int ifind(const char* p, int len)
{
    for (int i = 0; i < 16; ++i)
    {
        if (g_ifiles[i].used && (int)strlen(g_ifiles[i].path) == len && memcmp(g_ifiles[i].path, p, (size_t)len) == 0)
            return i;
    }
    return -1;
}

static void iseed(const char* p, int sz)
{
    for (int i = 0; i < 16; ++i)
    {
        if (!g_ifiles[i].used)
        {
            g_ifiles[i].used = 1;
            strncpy(g_ifiles[i].path, p, sizeof(g_ifiles[i].path) - 1u);
            g_ifiles[i].size = sz;
            return;
        }
    }
}

static long long ialloc_h(int fidx, unsigned int acc, unsigned int share)
{
    for (int i = 0; i < 16; ++i)
    {
        if (!g_ihandles[i].open)
        {
            g_ihandles[i].open = 1;
            g_ihandles[i].fidx = fidx;
            g_ihandles[i].access = acc;
            g_ihandles[i].share = share;
            return (long long)((1ULL << 12) | (0x100ULL + (unsigned long long)i));
        }
    }
    return -1;
}

static int ih_slot(long long h)
{
    unsigned long long raw = (unsigned long long)h;
    unsigned long long tag = raw & 0xFFFULL;
    if ((raw >> 12) == 0 || tag < 0x100ULL || tag >= 0x110ULL)
        return -1;
    int s = (int)(tag - 0x100ULL);
    return g_ihandles[s].open ? s : -1;
}

static long long k32_io_sys_query_attrs(const char* path, int path_len, unsigned char* fni, long long cap)
{
    (void)path;
    (void)path_len;
    if (fni && cap > 0)
        memset(fni, 0, (size_t)cap);
    return -1; /* not a directory */
}

static long long k32_io_sys_file_open(const char* path, unsigned long long flags_len, unsigned int desired_access,
                                      unsigned int share_mode)
{
    ++g_io_open_calls;
    int len = (int)(flags_len & 0x3FFFFFFFULL);
    g_last_open_had_flags = ((flags_len & 0xC0000000ULL) == 0xC0000000ULL);
    g_last_open_access = desired_access;
    g_last_open_share = share_mode;
    size_t n = (len > 0 && (size_t)len < sizeof(g_last_open_path)) ? (size_t)len : 0u;
    if (n > 0)
        memcpy(g_last_open_path, path, n);
    g_last_open_path[n] = '\0';

    int idx = ifind(path, len);
    if (idx < 0)
        return -1;
    return ialloc_h(idx, desired_access, share_mode);
}

static long long k32_io_sys_file_truncate(long long h, long long sz)
{
    ++g_io_truncate_calls;
    if (g_io_fail_all_trunc)
        return -1;
    int s = ih_slot(h);
    if (s < 0)
        return -1;
    if (g_io_fail_trunc_on_readonly && (g_ihandles[s].access & 0x40000000u /* GENERIC_WRITE */) == 0u)
        return -1;
    g_ifiles[g_ihandles[s].fidx].size = (int)sz;
    return 0;
}

static __attribute__((unused)) long long k32_io_sys_file_unlink(const char* path, int path_len)
{
    ++g_io_unlink_calls;
    int idx = ifind(path, path_len);
    if (idx < 0)
        return -1;
    g_ifiles[idx].used = 0;
    return 0;
}

static long long k32_io_sys_file_create(const char* path, int path_len)
{
    ++g_io_create_calls;
    if (ifind(path, path_len) >= 0)
        return -1;
    for (int i = 0; i < 16; ++i)
    {
        if (!g_ifiles[i].used)
        {
            g_ifiles[i].used = 1;
            size_t n =
                (size_t)path_len < sizeof(g_ifiles[i].path) - 1u ? (size_t)path_len : sizeof(g_ifiles[i].path) - 1u;
            memcpy(g_ifiles[i].path, path, n);
            g_ifiles[i].path[n] = '\0';
            g_ifiles[i].size = 0;
            return ialloc_h(i, 0xC0000000u, 0x7u);
        }
    }
    return -1;
}

static long long k32_io_sys_process_open(unsigned int pid)
{
    (void)pid;
    ++g_proc_open_calls;
    return g_proc_open_rv;
}

static long long k32_io_sys_thread_open(unsigned int tid)
{
    (void)tid;
    ++g_thr_open_calls;
    return g_thr_open_rv;
}

#define __declspec(x)
#define __stdcall
#define asm __asm__
#include "../../userland/libs/kernel32/kernel32_io.c"
#undef asm
#undef __stdcall
#undef __declspec

/* Cross-TU stubs for kernel32_io.c */
void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}
DWORD GetCurrentProcessId(void)
{
    return 100u;
}
DWORD GetCurrentThreadId(void)
{
    return 200u;
}
HANDLE GetCurrentProcess(void)
{
    return (HANDLE)(long long)-1;
}
HANDLE GetCurrentThread(void)
{
    return (HANDLE)(long long)-2;
}
HANDLE LocalAlloc(UINT flags, SIZE_T cb)
{
    (void)flags;
    return (HANDLE)calloc(1u, cb ? (size_t)cb : 1u);
}
HANDLE LocalFree(HANDLE h)
{
    free(h);
    return (HANDLE)0;
}
void* VirtualAlloc(void* addr, SIZE_T sz, DWORD at, DWORD prot)
{
    (void)addr;
    (void)at;
    (void)prot;
    return calloc(1u, sz ? (size_t)sz : 1u);
}
BOOL VirtualFree(void* addr, SIZE_T sz, DWORD ft)
{
    (void)sz;
    (void)ft;
    free(addr);
    return 1;
}
BOOL VirtualProtect(void* addr, SIZE_T sz, DWORD np, DWORD* op)
{
    (void)addr;
    (void)sz;
    (void)np;
    if (op)
        *op = 0x04u;
    return 1;
}
void kernel32_console_vt_observe(HANDLE h, const void* buf, DWORD len)
{
    (void)h;
    (void)buf;
    (void)len;
}
long long syscall_get_tid(void)
{
    return 200LL;
}
static int g_nt_close_calls = 0;
NTSTATUS NtClose(HANDLE h)
{
    ++g_nt_close_calls;
    int s = ih_slot((long long)h);
    if (s >= 0)
        g_ihandles[s].open = 0;
    return STATUS_SUCCESS;
}
NTSTATUS NtCreateJobObject(HANDLE* j, ULONG a, void* oa)
{
    (void)j;
    (void)a;
    (void)oa;
    return 0;
}
NTSTATUS NtAssignProcessToJobObject(HANDLE j, HANDLE p)
{
    (void)j;
    (void)p;
    return 0;
}
NTSTATUS NtIsProcessInJob(HANDLE p, HANDLE j)
{
    (void)p;
    (void)j;
    return 0;
}
NTSTATUS NtTerminateJobObject(HANDLE j, NTSTATUS e)
{
    (void)j;
    (void)e;
    return 0;
}
NTSTATUS NtQueryInformationJobObject(HANDLE j, ULONG c, void* i, ULONG l, ULONG* r)
{
    (void)j;
    (void)c;
    (void)i;
    (void)l;
    (void)r;
    return 0;
}
ULONG RtlNtStatusToDosError(NTSTATUS s)
{
    return (ULONG)s;
}
unsigned int kernel32_drain_user_apcs(void)
{
    return 0u;
}
NTSTATUS kernel32_test_alert(void)
{
    return 0;
}
DWORD WaitForSingleObjectEx(HANDLE h, DWORD ms, BOOL al)
{
    (void)h;
    (void)ms;
    (void)al;
    return 0u;
}
int duetos_heap_info_recorded(HANDLE heap, DWORD* compat, DWORD* toc)
{
    (void)heap;
    (void)compat;
    (void)toc;
    return 0;
}
int kernel32_path_has_dotdot(const char* s)
{
    (void)s;
    return 0;
}
int kernel32_collapse_dot_segments(char* p)
{
    return (int)strlen(p);
}
int kernel32_make_disk0_fallback(const char* path, int path_len, char* out, int out_cap)
{
    if (!path || !out || path_len <= 0 || path[0] == '/' || path[0] == '\\')
        return 0;
    if (8 + path_len + 1 > out_cap)
        return 0;
    memcpy(out, "/disk/0/", 8u);
    memcpy(out + 8, path, (size_t)path_len);
    out[8 + path_len] = '\0';
    return 8 + path_len;
}

/* Mock ExpandEnvironmentStringsW returning 900 chars (> 768 kScratch!) */
DWORD ExpandEnvironmentStringsW(const wchar_t16* src, wchar_t16* dst, DWORD size)
{
    (void)src;
    const DWORD total = 900u; /* 899 'E' chars + NUL */
    if (!dst || size < total)
        return total;
    for (DWORD i = 0; i < total - 1u; ++i)
        dst[i] = (wchar_t16)'E';
    dst[total - 1u] = 0;
    return total;
}

static void test_expand_env_a_over_768_no_oob(void)
{
    char out[1024];
    memset(out, 0, sizeof(out));
    DWORD r = ExpandEnvironmentStringsA("%BIG%", out, (DWORD)sizeof(out));
    W2A_EXPECT(r == 900u);
    W2A_EXPECT(strlen(out) == 899u);
    W2A_EXPECT(out[0] == 'E' && out[898] == 'E');
}

static void test_lcmapstring_sortkey_int_max_guard(void)
{
    static const wchar_t16 kSrc[] = {'a', 'b', 'c', 0};
    wchar_t16 dst[16];
    /* cchSrc = INT_MAX must fail cleanly with 0 (no signed overflow `src_len + 1` UB!). */
    g_w2a_last_error = 0u;
    W2A_EXPECT(LCMapStringW(0x0409UL, 0x00000400u /* LCMAP_SORTKEY */, kSrc, INT_MAX, dst, 16) == 0);
    W2A_EXPECT(g_w2a_last_error == 87u);

    /* Negative cchDest must also fail cleanly. */
    W2A_EXPECT(LCMapStringW(0x0409UL, 0x00000400u, kSrc, 3, dst, -1) == 0);
}

static void test_createfile_fallback_no_unlink_access_and_drive_d(void)
{
    /* 1. Drive D: maps to /disk/1/data.bin (gm:s60:23). */
    reset_io_vfs();
    iseed("/disk/1/data.bin", 12);
    HANDLE hd = CreateFileA("D:\\data.bin", 0x80000000u /* GENERIC_READ */, 1u, (void*)0, 3u /* OPEN_EXISTING */, 0u,
                            (HANDLE)0);
    W2A_EXPECT(hd != (HANDLE)(long long)-1);
    W2A_EXPECT(strcmp(g_last_open_path, "/disk/1/data.bin") == 0);
    if (hd != (HANDLE)(long long)-1)
        NtClose(hd);

    /* 2. Relative CREATE_ALWAYS on file existing only at /disk/0/sub/cfg.ini,
     *    opened GENERIC_READ so initial truncate fails: must truncate /disk/0/sub/cfg.ini
     *    in place via temporary write handle with 0 unlinks! (gm:s60:05). */
    reset_io_vfs();
    iseed("/disk/0/sub/cfg.ini", 99);
    g_io_fail_trunc_on_readonly = 1;
    HANDLE hca = CreateFileA("sub/cfg.ini", 0x80000000u /* GENERIC_READ */, 0x7u, (void*)0, 2u /* CREATE_ALWAYS */, 0u,
                             (HANDLE)0);
    W2A_EXPECT(hca != (HANDLE)(long long)-1);
    W2A_EXPECT(g_io_unlink_calls == 0);
    W2A_EXPECT(g_io_create_calls == 0);
    int idx = ifind("/disk/0/sub/cfg.ini", 19);
    W2A_EXPECT(idx >= 0 && g_ifiles[idx].size == 0);
    if (hca != (HANDLE)(long long)-1)
        NtClose(hca);

    /* 3. TRUNCATE_EXISTING when truncate fails must fail closed with 0 unlinks (gm:s60:05). */
    reset_io_vfs();
    iseed("/disk/0/keep.txt", 50);
    g_io_fail_all_trunc = 1;
    HANDLE hte = CreateFileA("C:\\keep.txt", 0x40000000u, 0u, (void*)0, 5u /* TRUNCATE_EXISTING */, 0u, (HANDLE)0);
    W2A_EXPECT(hte == (HANDLE)(long long)-1);
    W2A_EXPECT(g_io_unlink_calls == 0);
    W2A_EXPECT(ifind("/disk/0/keep.txt", 16) >= 0);

    /* 4. Newly created file (CREATE_NEW) must re-open via SYS_FILE_OPEN with
     *    WIN32_FILE_OPEN_FLAGS so dwDesiredAccess & dwShareMode are enforced (gm:s60:05). */
    reset_io_vfs();
    HANDLE hnew = CreateFileA("C:\\brandnew.bin", 0x80000000u /* GENERIC_READ */, 0x0u /* exclusive */, (void*)0,
                              1u /* CREATE_NEW */, 0u, (HANDLE)0);
    W2A_EXPECT(hnew != (HANDLE)(long long)-1);
    W2A_EXPECT(g_io_create_calls == 1);
    W2A_EXPECT(g_last_open_had_flags == 1);
    W2A_EXPECT(g_last_open_access == 0x80000000u && g_last_open_share == 0x0u);
    if (hnew != (HANDLE)(long long)-1)
        NtClose(hnew);
}

static void test_open_process_and_thread_fail_closed(void)
{
    reset_io_vfs();
    /* PID 0 / TID 0 -> NULL + ERROR_INVALID_PARAMETER */
    W2A_EXPECT(OpenProcess(0x0400u, 0, 0u) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 87u);
    W2A_EXPECT(OpenThread(0x0040u, 0, 0u) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 87u);

    /* Self PID / TID -> self pseudo-handle */
    W2A_EXPECT(OpenProcess(0x0400u, 0, 100u) == (HANDLE)(long long)-1);
    W2A_EXPECT(OpenThread(0x0040u, 0, 200u) == (HANDLE)(long long)-2);

    /* Foreign PID / TID when kernel denies -> NULL + ERROR_ACCESS_DENIED (never self!) */
    g_proc_open_rv = 0;
    g_thr_open_rv = 0;
    g_w2a_last_error = 0u;
    W2A_EXPECT(OpenProcess(0x0400u, 0, 9999u) == (HANDLE)0);
    W2A_EXPECT(g_proc_open_calls == 1 && g_w2a_last_error == 5u);

    g_w2a_last_error = 0u;
    W2A_EXPECT(OpenThread(0x0040u, 0, 8888u) == (HANDLE)0);
    W2A_EXPECT(g_thr_open_calls == 1 && g_w2a_last_error == 5u);
}

/* A process handle has one kernel row. DuplicateHandle hands back the same
 * value, so the row must stay open until the last alias is closed. */
static void test_duplicated_process_handle_survives_one_close(void)
{
    reset_io_vfs();
    const HANDLE process = (HANDLE)((5ULL << 12) | 0x709ULL);
    HANDLE dup = (HANDLE)0;
    g_nt_close_calls = 0;
    W2A_EXPECT(DuplicateHandle((HANDLE)-1, process, (HANDLE)-1, &dup, 0, 0, 0x2u /* SAME_ACCESS */));
    W2A_EXPECT(dup == process);
    W2A_EXPECT(CloseHandle(process));
    W2A_EXPECT(g_nt_close_calls == 0);
    W2A_EXPECT(CloseHandle(dup));
    W2A_EXPECT(g_nt_close_calls == 1);

    /* DUPLICATE_CLOSE_SOURCE moves the handle: one close releases it. */
    g_nt_close_calls = 0;
    W2A_EXPECT(DuplicateHandle((HANDLE)-1, process, (HANDLE)-1, &dup, 0, 0, 0x1u | 0x2u));
    W2A_EXPECT(CloseHandle(dup));
    W2A_EXPECT(g_nt_close_calls == 1);

    /* Aliases belong to one handle value, not to its table slot. */
    const HANDLE next = (HANDLE)((6ULL << 12) | 0x709ULL);
    g_nt_close_calls = 0;
    W2A_EXPECT(DuplicateHandle((HANDLE)-1, process, (HANDLE)-1, &dup, 0, 0, 0x2u));
    W2A_EXPECT(CloseHandle(next));
    W2A_EXPECT(g_nt_close_calls == 1);
}

int main(void)
{
    test_duplicated_process_handle_survives_one_close();
    test_expand_env_a_over_768_no_oob();
    test_lcmapstring_sortkey_int_max_guard();
    test_createfile_fallback_no_unlink_access_and_drive_d();
    test_open_process_and_thread_fail_closed();
    return w2a_finish("dp_win32_kernel32_io");
}
