/* Deep Pass FIX-dp-win32-libs (gm:s60:02, gm:s60:03, gm:s60:05, gm:s60:06, gm:s60:23):
 *  - gm:s60:02: ExpandEnvironmentStringsA must NOT read past stack wdst[768]
 *    when ExpandEnvironmentStringsW expands beyond 768 chars.
 *  - gm:s60:03: LCMapStringW(LCMAP_SORTKEY) / nls_sortkey_core must reject
 *    cchSrc == INT_MAX / negative / NULL without signed overflow UB.
 *  - gm:s60:05: CreateFileA/W must open and create one path only,
 *    never unlink+recreate on truncate failure, and enforce dwDesiredAccess /
 *    dwShareMode on newly created files via WIN32_FILE_OPEN_FLAGS.
 *  - gm:s60:23: CreateFileA("D:\\...") must route to /disk/1/..., not /disk/0/.
 *  - gm:s60:06: OpenProcess/OpenThread must fail closed for foreign IDs when
 *    SYS_PROCESS_OPEN / SYS_THREAD_OPEN denies, and return self pseudo-handle
 *    only for the caller's own PID/TID. */
#include "w2a_c_check.h"

#include <setjmp.h>

#include <limits.h>
#include <stdlib.h>

#define DUETOS_K32_IO_HOST_TEST 1

typedef struct
{
    int used;
    char path[256];
    int size;
    unsigned char data[8192]; /* contents for the mapping and pipe-free I/O tests */
} IoFile;

typedef struct
{
    int open;
    int fidx;
    unsigned int access;
    unsigned int share;
    long long pos;
    int pipe; /* 0 a file, 1 read end, 2 write end of the one fake pipe */
} IoHandle;

static IoFile g_ifiles[16];
static IoHandle g_ihandles[16];
/* Per slot and never reset: like the kernel, no handle value is used twice. */
static unsigned int g_ihandle_generation[16];
static int g_io_unlink_calls = 0;
static int g_io_create_calls = 0;
static int g_io_truncate_calls = 0;
static int g_io_open_calls = 0;
static int g_io_fail_trunc_on_readonly = 0;
static int g_io_fail_all_trunc = 0;
static unsigned char g_fake_pipe[8192];
static int g_fake_pipe_len = 0;
static int g_fake_pipe_peer_open = 1;
static int g_fake_pipe_parked = 0; /* reads that would wait for the writer */
static int g_create_pipe_ok = 0;
static int g_io_fail_writes = 0;
static int g_io_fail_reads = 0;
static int g_io_write_at_calls = 0;
static int g_cs_lost = 0;          /* ExitProcess took it from the thread inside */
static int g_cs_lost_at_write = 0; /* ... while this positional write runs */
static int g_io_create_denied = 0;
static int g_io_bad_closes = 0; /* NtClose of something that is no handle */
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
    g_io_create_denied = 0;
    g_io_bad_closes = 0;
    g_last_open_path[0] = '\0';
    g_last_open_access = 0;
    g_last_open_share = 0;
    g_last_open_had_flags = 0;
    g_proc_open_calls = 0;
    g_thr_open_calls = 0;
    g_proc_open_rv = 0;
    g_thr_open_rv = 0;
    g_io_fail_writes = 0;
    g_io_fail_reads = 0;
    g_io_write_at_calls = 0;
    g_fake_pipe_len = 0;
    g_fake_pipe_peer_open = 1;
    g_fake_pipe_parked = 0;
    g_create_pipe_ok = 0;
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
            g_ihandles[i].pos = 0;
            g_ihandles[i].pipe = 0;
            g_ihandle_generation[i] += 1u;
            return ((long long)g_ihandle_generation[i] << 12) | (0x100LL + i);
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
    return g_ihandles[s].open && (raw >> 12) == g_ihandle_generation[s] ? s : -1;
}

static int io_open_handles(void)
{
    int n = 0;
    for (int i = 0; i < 16; ++i)
        n += g_ihandles[i].open;
    return n;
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
    if (sz < 0 || sz > (long long)sizeof(g_ifiles[0].data))
        return -1;
    IoFile* file = &g_ifiles[g_ihandles[s].fidx];
    if (sz > file->size)
        memset(file->data + file->size, 0, (size_t)(sz - file->size));
    file->size = (int)sz;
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
    if (g_io_create_denied)
        return -13; /* -EACCES, as the central syscall gate answers */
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

static long long kernel32_raw_sys_dir_open(const char* path)
{
    (void)path;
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

static long long kernel32_raw_sys_file_fstat(unsigned long long raw, long long* size_out)
{
    int s = ih_slot((long long)raw);
    if (s < 0)
        return -1;
    *size_out = g_ihandles[s].pipe != 0 ? 0 : g_ifiles[g_ihandles[s].fidx].size;
    return 0;
}

/* Like the kernel, one call moves at most 4 KiB. */
static long long io_read_at(int s, void* buf, unsigned long long n, long long pos)
{
    const IoFile* file = &g_ifiles[g_ihandles[s].fidx];
    if (g_io_fail_reads)
        return -1;
    if (pos >= file->size)
        return 0;
    if (n > 4096u)
        n = 4096u;
    if (n > (unsigned long long)(file->size - pos))
        n = (unsigned long long)(file->size - pos);
    memcpy(buf, file->data + pos, (size_t)n);
    return (long long)n;
}

/* A positional write past the end is refused, as SYS_FILE_WRITE_AT does. */
static long long io_write_at(int s, const void* buf, unsigned long long n, long long pos)
{
    IoFile* file = &g_ifiles[g_ihandles[s].fidx];
    if (g_io_fail_writes || (g_ihandles[s].access & 0x50000002u) == 0u || pos > file->size)
        return -1;
    if (n > 4096u)
        n = 4096u;
    if (pos + (long long)n > (long long)sizeof(file->data))
        return -1;
    memcpy(file->data + pos, buf, (size_t)n);
    if (pos + (long long)n > file->size)
        file->size = (int)(pos + (long long)n);
    return (long long)n;
}

static long long k32_io_sys_file_read(unsigned long long h, void* buf, unsigned long long n)
{
    int s = ih_slot((long long)h);
    if (s < 0)
        return -1;
    if (g_ihandles[s].pipe != 0)
    {
        if (g_ihandles[s].pipe != 1)
            return -1;
        if (g_fake_pipe_len == 0 && g_fake_pipe_peer_open)
        {
            ++g_fake_pipe_parked;
            return -1;
        }
        int got = g_fake_pipe_len < 4096 ? g_fake_pipe_len : 4096;
        if ((unsigned long long)got > n)
            got = (int)n;
        memcpy(buf, g_fake_pipe, (size_t)got);
        g_fake_pipe_len -= got;
        memmove(g_fake_pipe, g_fake_pipe + got, (size_t)g_fake_pipe_len);
        return got;
    }
    long long got = io_read_at(s, buf, n, g_ihandles[s].pos);
    if (got > 0)
        g_ihandles[s].pos += got;
    return got;
}

static long long k32_io_sys_file_write(unsigned long long h, const void* buf, unsigned long long n)
{
    int s = ih_slot((long long)h);
    if (s < 0)
        return -1;
    if (g_ihandles[s].pipe != 0)
    {
        if (g_ihandles[s].pipe != 2 || !g_fake_pipe_peer_open)
            return -1;
        int put = n < 4096u ? (int)n : 4096;
        if (put > (int)sizeof(g_fake_pipe) - g_fake_pipe_len)
            put = (int)sizeof(g_fake_pipe) - g_fake_pipe_len;
        memcpy(g_fake_pipe + g_fake_pipe_len, buf, (size_t)put);
        g_fake_pipe_len += put;
        return put;
    }
    long long put = io_write_at(s, buf, n, g_ihandles[s].pos);
    if (put > 0)
        g_ihandles[s].pos += put;
    return put;
}

static long long win32_file_xfer_at(long long nr, unsigned long long h, const void* buf, unsigned long long n,
                                    unsigned long long off)
{
    int s = ih_slot((long long)h);
    if (s < 0 || g_ihandles[s].pipe != 0) /* a pipe has no position */
        return -1;
    if (nr == 242)
        return io_read_at(s, (void*)(size_t)buf, n, (long long)off);
    ++g_io_write_at_calls;
    if (g_io_write_at_calls == g_cs_lost_at_write)
        g_cs_lost = 1;
    return io_write_at(s, buf, n, (long long)off);
}

static long long k32_io_sys_create_pipe(unsigned long long* read_h, unsigned long long* write_h)
{
    if (!g_create_pipe_ok)
        return -1;
    *read_h = (unsigned long long)ialloc_h(0, 0x80000000u, 0u);
    *write_h = (unsigned long long)ialloc_h(0, 0x40000000u, 0u);
    g_ihandles[ih_slot((long long)*read_h)].pipe = 1;
    g_ihandles[ih_slot((long long)*write_h)].pipe = 2;
    return 0;
}

/* The kernel's answer about a handle: {FILE_TYPE_*, flags (1 write end, 2 the
 * other side has gone), bytes available, bytes copied}. */
long long kernel32_pipe_state(void* h, void* buf, unsigned int cap, unsigned int out[4]);
long long kernel32_pipe_state(void* h, void* buf, unsigned int cap, unsigned int out[4])
{
    (void)buf;
    (void)cap;
    const int s = ih_slot((long long)(size_t)h);
    if (s < 0)
        return -1;
    memset(out, 0, 4u * sizeof(out[0]));
    out[0] = g_ihandles[s].pipe != 0 ? 3u : 1u;
    if (g_ihandles[s].pipe != 0)
    {
        out[1] = (g_ihandles[s].pipe == 2 ? 1u : 0u) | (g_fake_pipe_peer_open ? 0u : 2u);
        out[2] = g_ihandles[s].pipe == 1 ? (unsigned int)g_fake_pipe_len : 0u;
    }
    return 0;
}

/* A named pipe as the kernel reports it: 0 a client can connect, 1 another
 * client is there, -1 no such name. It gets free after g_np_busy_polls. */
static long long g_np_state = -1;
static int g_np_busy_polls = 0;
static int g_np_polls = 0;
static long long g_thread_alive = 1;
static long long k32_io_sys_named_pipe_open(const char* name, int name_len)
{
    (void)name;
    (void)name_len;
    return g_np_state == 0 ? 0x1100 : g_np_state == 1 ? -2 : -1;
}
long long kernel32_pipe_ext_op(unsigned long long op, unsigned long long a, unsigned long long b);
long long kernel32_pipe_ext_op(unsigned long long op, unsigned long long a, unsigned long long b)
{
    (void)b;
    if (op == 21u) /* kWin32ExtFileDuplicate */
    {
        const int s = ih_slot((long long)a);
        const long long dup = s < 0 ? -1 : ialloc_h(g_ihandles[s].fidx, g_ihandles[s].access, g_ihandles[s].share);
        if (dup > 0)
        {
            g_ihandles[ih_slot(dup)].pos = g_ihandles[s].pos;
            g_ihandles[ih_slot(dup)].pipe = g_ihandles[s].pipe;
        }
        return dup;
    }
    if (op == 9u) /* kWin32ExtThreadAlive */
        return g_thread_alive;
    if (op != 17u) /* kWin32ExtNamedPipeListed */
        return -1;
    ++g_np_polls;
    if (g_np_state == 1 && g_np_busy_polls > 0 && --g_np_busy_polls == 0)
        g_np_state = 0;
    return g_np_state;
}

/* The lock over the mapping tables. One thread here, so it only has to be
 * given back on every path: main checks the depth at the end. */
static int g_cs_depth = 0;
static int g_cs_abandoned = 0; /* its owner was terminated: a plain Enter never returns */
static int g_cs_hangs = 0;
static int g_cs_exit_takes = 0;
static void (*g_on_exit_take)(void) = (void (*)(void))0;
int kernel32_critsec_owned(void* cs);
int kernel32_critsec_owned(void* cs)
{
    (void)cs;
    return !g_cs_lost;
}
void kernel32_critsec_leave_owned(void* cs);
void kernel32_critsec_leave_owned(void* cs)
{
    (void)cs;
    --g_cs_depth;
}
void EnterCriticalSection(void* cs);
void LeaveCriticalSection(void* cs);
void EnterCriticalSection(void* cs)
{
    (void)cs;
    if (g_cs_abandoned)
        ++g_cs_hangs;
    ++g_cs_depth;
}
void kernel32_critsec_take_at_exit(void* cs);
void kernel32_critsec_take_at_exit(void* cs)
{
    (void)cs;
    ++g_cs_exit_takes;
    if (g_on_exit_take)
        g_on_exit_take();
    ++g_cs_depth;
}
void LeaveCriticalSection(void* cs)
{
    (void)cs;
    --g_cs_depth;
}

#define __declspec(x)
#define __stdcall
#define asm __asm__
#include "../../userland/libs/kernel32/kernel32_io.c"
#undef asm
#undef __stdcall
#undef __declspec

/* Cross-TU stubs for kernel32_io.c. Names go through the shipping resolver. */
#include "../../userland/libs/common/duet_win32_path.h"
static const char* g_io_directory = "C:\\";
DWORD kernel32_resolve_name(const char* name, char kpath[K32_KERNEL_PATH_CAP], int* ends_in_sep)
{
    return duet_resolve_path(g_io_directory, name, kpath, ends_in_sep);
}
int kernel32_narrow_name(const wchar_t16* name, char* out, int cap)
{
    return Win32WidePathToNarrow(name, out, cap) >= 0;
}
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
static unsigned long long g_now_ms = 0u;
ULONGLONG GetTickCount64(void)
{
    return g_now_ms;
}
static void (*g_on_sleep)(void) = (void (*)(void))0;
void kernel32_timer_closed(HANDLE h)
{
    (void)h;
}
void Sleep(DWORD ms)
{
    g_now_ms += ms;
    if (g_on_sleep)
        g_on_sleep();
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
static int g_alloc_fail_at = 0; /* n: the n-th VirtualAlloc from now fails */
void* VirtualAlloc(void* addr, SIZE_T sz, DWORD at, DWORD prot)
{
    (void)addr;
    (void)at;
    (void)prot;
    if (g_alloc_fail_at > 0 && --g_alloc_fail_at == 0)
        return (void*)0;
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
    else
        ++g_io_bad_closes;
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

/* Without kCapFsWrite the syscall gate answers -EACCES. That is not a handle:
 * it must not be closed or re-opened, and the caller must see "access denied". */
static void test_createfile_new_reports_denied(void)
{
    for (DWORD disposition = 1u; disposition <= 4u; ++disposition)
    {
        if (disposition == 3u) /* OPEN_EXISTING creates nothing */
            continue;
        reset_io_vfs();
        g_io_create_denied = 1;
        g_w2a_last_error = 0u;
        W2A_EXPECT(CreateFileA("X:\\new.bin", 0x40000000u, 0u, (void*)0, disposition, 0u, (HANDLE)0) ==
                   (HANDLE)(long long)-1);
        W2A_EXPECT(g_w2a_last_error == 5u);
        W2A_EXPECT(g_io_create_calls == 1);
        W2A_EXPECT(g_io_bad_closes == 0);
    }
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

static HANDLE open_rw(const char* path)
{
    return CreateFileA(path, 0xC0000000u /* GENERIC_READ | GENERIC_WRITE */, 0u, (void*)0, 3u /* OPEN_EXISTING */, 0u,
                       (HANDLE)0);
}

/* The view of the first test outlives the file handle, as in most programs
 * that save through a mapping. */
static void test_mapping_writes_reach_the_file(void)
{
    reset_io_vfs();
    iseed("/disk/0/map.bin", 4);
    memcpy(g_ifiles[0].data, "AAAA", 4u);
    HANDLE f = open_rw("C:\\map.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u /* PAGE_READWRITE */, 0u, 0u, (const WCHAR_t*)0);
    char* view = (char*)MapViewOfFile(m, 0x0002u /* FILE_MAP_WRITE */, 0u, 0u, 0u);
    W2A_EXPECT(view != (char*)0);
    if (view == (char*)0)
        return;
    view[0] = 'B';
    W2A_EXPECT(CloseHandle(f));
    W2A_EXPECT(UnmapViewOfFile(view));
    W2A_EXPECT(memcmp(g_ifiles[0].data, "BAAA", 4u) == 0 && g_ifiles[0].size == 4);
    W2A_EXPECT(CloseHandle(m));
    /* The mapping held the last handle to the file. */
    W2A_EXPECT(io_open_handles() == 0);
}

/* _close, fclose and NtClose close a file with the system call; kernel32 does
 * not see it. */
static void close_past_kernel32(HANDLE h)
{
    W2A_EXPECT(ih_slot((long long)h) >= 0);
    (void)NtClose(h);
}

static void test_mapping_outlives_a_close_past_kernel32(void)
{
    reset_io_vfs();
    iseed("/disk/0/crt.bin", 4);
    memcpy(g_ifiles[0].data, "AAAA", 4u);

    /* The usual mmap wrapper: map, close the file, store, unmap. */
    HANDLE f = open_rw("C:\\crt.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    char* view = (char*)MapViewOfFile(m, 0x0002u, 0u, 0u, 0u);
    W2A_EXPECT(view != (char*)0);
    if (view == (char*)0)
        return;
    close_past_kernel32(f);
    view[0] = 'B';
    W2A_EXPECT(UnmapViewOfFile(view));
    W2A_EXPECT(memcmp(g_ifiles[0].data, "BAAA", 4u) == 0);
    W2A_EXPECT(CloseHandle(m));
    W2A_EXPECT(io_open_handles() == 0);

    /* Closed before the view exists, by a handle kernel32 never opened, and
     * the mapping handle goes before the view does. */
    f = (HANDLE)k32_io_sys_file_open("/disk/0/crt.bin", 15u, 0xC0000000u, 0u);
    m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    close_past_kernel32(f);
    view = (char*)MapViewOfFile(m, 0x0002u, 0u, 0u, 0u);
    W2A_EXPECT(view != (char*)0);
    if (view == (char*)0)
        return;
    W2A_EXPECT(CloseHandle(m));
    view[1] = 'C';
    W2A_EXPECT(FlushViewOfFile(view, 0u));
    W2A_EXPECT(memcmp(g_ifiles[0].data, "BCAA", 4u) == 0);
    view[2] = 'D';
    kernel32_flush_mapped_views(); /* what ExitProcess runs */
    W2A_EXPECT(memcmp(g_ifiles[0].data, "BCDA", 4u) == 0);
    view[3] = 'E';
    W2A_EXPECT(UnmapViewOfFile(view));
    W2A_EXPECT(memcmp(g_ifiles[0].data, "BCDE", 4u) == 0);
    W2A_EXPECT(io_open_handles() == 0);
}

/* What kernel32 notes about a file must not stay behind for a closed handle. */
static void test_closes_past_kernel32_leave_the_tables_usable(void)
{
    reset_io_vfs();
    iseed("/disk/0/many.bin", 1);
    int lost = 0;
    for (int i = 0; i < 200; ++i)
    {
        const HANDLE f = open_rw("C:\\many.bin");
        const HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
        unsigned char* view = (unsigned char*)MapViewOfFile(m, 0x0002u, 0u, 0u, 0u);
        if (view == (unsigned char*)0)
        {
            ++lost;
            break;
        }
        view[0] = (unsigned char)(i + 1);
        /* Half of the time the harmless order: the file goes last. */
        if ((i & 1) != 0)
            close_past_kernel32(f);
        (void)UnmapViewOfFile(view);
        (void)CloseHandle(m);
        if ((i & 1) == 0)
            close_past_kernel32(f);
        lost += g_ifiles[0].data[0] != (unsigned char)(i + 1);
    }
    W2A_EXPECT(lost == 0);
    W2A_EXPECT(io_open_handles() == 0);

    /* A handle opened for reading is still known as that... */
    HANDLE f = CreateFileA("C:\\many.bin", 0x80000000u /* GENERIC_READ */, 0u, (void*)0, 3u, 0u, (HANDLE)0);
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 5u);
    /* ...and its aliases are still counted. */
    HANDLE dup = (HANDLE)0;
    W2A_EXPECT(DuplicateHandle((HANDLE)-1, f, (HANDLE)-1, &dup, 0, 0, 0x2u));
    W2A_EXPECT(CloseHandle(f) && io_open_handles() == 1);
    W2A_EXPECT(CloseHandle(dup) && io_open_handles() == 0);

    /* An alias of a file that a C runtime opened does not make it read-only. */
    f = (HANDLE)k32_io_sys_file_open("/disk/0/many.bin", 16u, 0xC0000000u, 0u);
    W2A_EXPECT(DuplicateHandle((HANDLE)-1, f, (HANDLE)-1, &dup, 0, 0, 0x2u));
    const HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    W2A_EXPECT(m != (HANDLE)0);
    W2A_EXPECT(CloseHandle(m) && CloseHandle(f) && CloseHandle(dup) && io_open_handles() == 0);

    /* The same for completion ports, which know 16 files at a time. */
    g_iocp[0].in_use = 1;
    g_iocp[0].refs = 1;
    int unbound = 0;
    for (int i = 0; i < 40; ++i)
    {
        /* One file stays open, so the others move through the slots. */
        const HANDLE file = open_rw("C:\\many.bin");
        (void)CreateIoCompletionPort(file, (HANDLE)0x8000, 7u, 0u);
        unbound += win32_iocp_lookup_binding(file) < 0;
        if (i != 20)
            (void)CloseHandle(file);
    }
    W2A_EXPECT(unbound == 0);
    /* A handle closed long ago does not take the place of an open one. */
    const HANDLE now = open_rw("C:\\many.bin");
    const HANDLE before = (HANDLE)((unsigned long long)(size_t)now - 0x1000ULL);
    (void)CreateIoCompletionPort(now, (HANDLE)0x8000, 7u, 0u);
    (void)CreateIoCompletionPort(before, (HANDLE)0x8000, 7u, 0u);
    W2A_EXPECT(win32_iocp_lookup_binding(now) >= 0);
    W2A_EXPECT(DuplicateHandle((HANDLE)-1, now, (HANDLE)-1, &dup, 0, 0, 0x2u));
    (void)DuplicateHandle((HANDLE)-1, before, (HANDLE)-1, &dup, 0, 0, 0x2u);
    W2A_EXPECT(CloseHandle(now) && ih_slot((long long)now) >= 0);
    W2A_EXPECT(CloseHandle(now) && ih_slot((long long)now) < 0);
    W2A_EXPECT(CloseHandle((HANDLE)0x8000));
}

/* A mapping that cannot be made leaves no handle and an unchanged file. */
static void test_failed_mapping_keeps_no_handle(void)
{
    reset_io_vfs();
    iseed("/disk/0/fail.bin", 4);
    HANDLE f = open_rw("C:\\fail.bin");

    /* No memory for the mapping's buffer. */
    g_alloc_fail_at = 1;
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateFileMappingW(f, (void*)0, 0x04u, 0u, 5000u, (const WCHAR_t*)0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 8u && io_open_handles() == 1 && g_ifiles[0].size == 4);
    g_alloc_fail_at = 0;

    /* The copy that tells the program's changes apart is made with the first
     * writable view: without it there is no such view, and nothing leaks. */
    const HANDLE no_copy = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    g_alloc_fail_at = 1;
    g_w2a_last_error = 0u;
    W2A_EXPECT(no_copy != (HANDLE)0 && MapViewOfFile(no_copy, 0x0002u /* FILE_MAP_WRITE */, 0u, 0u, 0u) == (void*)0);
    W2A_EXPECT(g_w2a_last_error == 8u);
    g_alloc_fail_at = 0;
    W2A_EXPECT(CloseHandle(no_copy) && io_open_handles() == 1 && g_ifiles[0].size == 4);

    /* Every change of size refused: the handle cannot write (the cases are
     * told apart in test_mapping_growth_refusal_says_why). */
    g_io_fail_all_trunc = 1;
    W2A_EXPECT(CreateFileMappingW(f, (void*)0, 0x04u, 0u, 5000u, (const WCHAR_t*)0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 5u /* ERROR_ACCESS_DENIED */ && io_open_handles() == 1);
    g_io_fail_all_trunc = 0;

    g_io_fail_reads = 1;
    W2A_EXPECT(CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 30u && io_open_handles() == 1);
    g_io_fail_reads = 0;

    /* The process has no file handle left: refused at once, not lost later. */
    long long last = 0;
    for (long long h; (h = ialloc_h(0, 0xC0000000u, 0u)) > 0;)
        last = h;
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateFileMappingW(f, (void*)0, 0x04u, 0u, 5000u, (const WCHAR_t*)0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 8u && g_ifiles[0].size == 4);
    /* A read-only mapping has read all it needs and takes no handle. */
    const HANDLE m = CreateFileMappingW(f, (void*)0, 0x02u /* PAGE_READONLY */, 0u, 0u, (const WCHAR_t*)0);
    W2A_EXPECT(m != (HANDLE)0 && CloseHandle(m));

    /* One handle is enough, also for the file in the last slot. */
    W2A_EXPECT((last & 0xFFFLL) == 0x10FLL && CloseHandle(f));
    f = (HANDLE)last;
    const HANDLE own = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    W2A_EXPECT(own != (HANDLE)0 && io_open_handles() == 16);
    W2A_EXPECT(CloseHandle(own) && io_open_handles() == 15);
    HANDLE dup = (HANDLE)0;
    W2A_EXPECT(DuplicateHandle((HANDLE)-1, f, (HANDLE)-1, &dup, 0, 0, 0x2u));
    W2A_EXPECT(CloseHandle(f) && io_open_handles() == 15);
    W2A_EXPECT(CloseHandle(dup) && io_open_handles() == 14);
    /* A closed handle cannot be mapped. */
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateFileMappingW(f, (void*)0, 0x04u, 0u, 4u, (const WCHAR_t*)0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 6u && io_open_handles() == 14);
}

/* A flush saves at once, writes only what changed, and reports a failure. */
static void test_flush_view_of_file(void)
{
    reset_io_vfs();
    iseed("/disk/0/two.bin", 8192);
    memset(g_ifiles[0].data, 'A', 8192u);
    HANDLE f = open_rw("C:\\two.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    char* view = (char*)MapViewOfFile(m, 0x0002u, 0u, 0u, 0u);
    W2A_EXPECT(view != (char*)0);
    if (view == (char*)0)
        return;
    view[4096] = 'B';
    /* An ordinary write to the first page, after the mapping was made. */
    DWORD put = 0;
    W2A_EXPECT(WriteFile(f, "W", 1u, &put, (void*)0) && put == 1u);
    W2A_EXPECT(FlushViewOfFile(view, 0u));
    W2A_EXPECT(g_io_write_at_calls == 1);
    W2A_EXPECT(g_ifiles[0].data[0] == 'W' && g_ifiles[0].data[4096] == 'B');
    W2A_EXPECT(FlushViewOfFile(view, 0u));
    W2A_EXPECT(g_io_write_at_calls == 1);

    /* Two sign flips in neighbouring doubles must not hash to "unchanged". */
    view[4096 + 15] ^= (char)0x80;
    view[4096 + 23] ^= (char)0x80;
    W2A_EXPECT(FlushViewOfFile(view, 0u));
    W2A_EXPECT(g_ifiles[0].data[4096 + 23] == (unsigned char)('A' ^ 0x80));

    /* A failed write is reported and tried again later. */
    view[4097] = 'C';
    g_io_fail_writes = 1;
    g_w2a_last_error = 0u;
    W2A_EXPECT(!FlushViewOfFile(view, 0u));
    W2A_EXPECT(g_w2a_last_error == 29u);
    g_io_fail_writes = 0;
    kernel32_flush_mapped_views(); /* what ExitProcess runs */
    W2A_EXPECT(g_ifiles[0].data[4097] == 'C');

    view[4098] = 'D';
    g_io_fail_writes = 1;
    g_w2a_last_error = 0u;
    W2A_EXPECT(!UnmapViewOfFile(view));
    W2A_EXPECT(g_w2a_last_error == 29u);
    CloseHandle(m);
    CloseHandle(f);
    W2A_EXPECT(!FlushViewOfFile((const void*)0x1000, 0u) && g_w2a_last_error == 487u);
}

/* TerminateThread can end a thread inside FlushViewOfFile, which holds the
 * mapping lock. ExitProcess still ends, and the views still reach the file. */
static void test_exit_with_an_abandoned_mapping_lock(void)
{
    reset_io_vfs();
    iseed("/disk/0/left.bin", 4);
    HANDLE f = open_rw("C:\\left.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    char* view = (char*)MapViewOfFile(m, 0x0002u, 0u, 0u, 0u);
    W2A_EXPECT(view != (char*)0);
    if (view == (char*)0)
        return;
    view[1] = 'E';
    g_cs_abandoned = 1;
    g_cs_hangs = 0;
    kernel32_flush_mapped_views();
    W2A_EXPECT(g_cs_hangs == 0 && g_cs_exit_takes > 0);
    W2A_EXPECT(g_ifiles[0].data[1] == 'E');
    g_cs_abandoned = 0;
    W2A_EXPECT(UnmapViewOfFile(view));
    CloseHandle(m);
    CloseHandle(f);
}

/* The lock says how far its owner has come: every entry and every transfer
 * count, so that ExitProcess can tell a slow flush from a thread that stands
 * still. An owner that lost the lock writes nothing more, and keeps what it did
 * not write marked as changed. */
static void test_flush_shows_progress_and_stops_without_the_lock(void)
{
    const long long* const steps = (const long long*)(const void*)g_dfm_cs + 2;
    reset_io_vfs();
    iseed("/disk/0/slow.bin", 8192);
    memset(g_ifiles[0].data, 'o', 8192u);
    HANDLE f = open_rw("C:\\slow.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    char* view = (char*)MapViewOfFile(m, 0x0002u, 0u, 0u, 0u);
    W2A_EXPECT(view != (char*)0);
    if (view == (char*)0)
        return;
    long long before = *steps;
    W2A_EXPECT(FlushViewOfFile(view, 0u) && *steps > before);
    memset(view, 'N', 8192u);
    before = *steps;
    int writes = g_io_write_at_calls;
    W2A_EXPECT(FlushViewOfFile(view, 0u) && g_io_write_at_calls == writes + 4 && *steps >= before + 5);

    /* Four chunks again; ExitProcess gets in during the second. */
    memset(view, 'M', 8192u);
    writes = g_io_write_at_calls;
    g_cs_lost_at_write = writes + 2;
    W2A_EXPECT(!FlushViewOfFile(view, 0u) && g_io_write_at_calls == writes + 2);
    W2A_EXPECT(g_ifiles[0].data[2047] == 'M' && g_ifiles[0].data[4096] == 'N');
    /* The lock is gone before the first one: nothing is written at all. */
    W2A_EXPECT(!FlushViewOfFile(view, 0u) && g_io_write_at_calls == writes + 2);
    /* An unmap that lost it leaves the view for the exit to write. */
    W2A_EXPECT(!UnmapViewOfFile(view) && g_filemappings[0].view_refs == 1);
    g_cs_lost_at_write = 0;
    g_cs_lost = 0;
    /* The second chunk still counts as changed. */
    W2A_EXPECT(FlushViewOfFile(view, 0u) && g_io_write_at_calls == writes + 5);
    W2A_EXPECT(g_ifiles[0].data[2048] == 'M' && g_ifiles[0].data[8191] == 'M');
    W2A_EXPECT(UnmapViewOfFile(view));
    CloseHandle(m);
    CloseHandle(f);
}

/* While ExitProcess waits for the lock nobody else takes it anew, so a program
 * that maps and flushes without a break cannot keep the process alive. The other
 * thread is played by a call from inside ExitProcess's wait. */
static jmp_buf g_late_waits;
static const void* g_late_view;
static int g_late_nested, g_late_waited, g_late_ran;
static void late_thread_naps(void)
{
    g_late_waited = 1;
    longjmp(g_late_waits, 1);
}
static void late_thread_flushes(void)
{
    const int depth = g_cs_depth;
    ((long long*)(void*)g_dfm_cs)[1] = g_late_nested ? 2 : 1;
    g_on_sleep = late_thread_naps;
    if (setjmp(g_late_waits) == 0)
        g_late_ran = FlushViewOfFile(g_late_view, 0u);
    g_on_sleep = (void (*)(void))0;
    ((long long*)(void*)g_dfm_cs)[1] = 0;
    W2A_EXPECT(g_cs_depth == depth);
}
static void test_exit_goes_before_new_owners(void)
{
    reset_io_vfs();
    iseed("/disk/0/late.bin", 16);
    HANDLE f = open_rw("C:\\late.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    g_late_view = MapViewOfFile(m, 0x0002u, 0u, 0u, 0u);
    W2A_EXPECT(g_late_view != (const void*)0);
    g_on_exit_take = late_thread_flushes;
    kernel32_flush_mapped_views();
    W2A_EXPECT(g_late_waited == 1 && g_late_ran == 0);
    /* A nested entry goes through: its thread has to finish. */
    g_late_waited = 0;
    g_late_nested = 1;
    kernel32_flush_mapped_views();
    W2A_EXPECT(g_late_waited == 0 && g_late_ran == 1);
    g_on_exit_take = (void (*)(void))0;
    /* Afterwards the lock is there for everybody again. */
    g_on_sleep = late_thread_naps;
    if (setjmp(g_late_waits) == 0)
        W2A_EXPECT(FlushViewOfFile(g_late_view, 0u));
    g_on_sleep = (void (*)(void))0;
    W2A_EXPECT(g_late_waited == 0);
    W2A_EXPECT(UnmapViewOfFile(g_late_view));
    CloseHandle(m);
    CloseHandle(f);
}

/* A copy view is as long as asked for, in whole pages, not the whole rest of
 * the mapping. */
static void test_copy_view_length(void)
{
    reset_io_vfs();
    iseed("/disk/0/long.bin", 8192);
    memset(g_ifiles[0].data, 'L', 8192u);
    HANDLE f = open_rw("C:\\long.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x08u, 0u, 4u * 4096u, (const WCHAR_t*)0);
    static const struct
    {
        unsigned offset;
        unsigned long long bytes, size;
    } kViews[] = {{0u, 0u, 16384u},         {0u, 1u, 4096u},       {0u, 4096u, 4096u},
                  {0u, 4097u, 8192u},       {8192u, 8192u, 8192u}, {8192u, 8193u, 8192u},
                  {12288u, 100000u, 4096u}, {0u, ~0ULL, 16384u},   {4096u, ~0ULL - 4094u, 12288u}};
    for (unsigned i = 0; i < sizeof(kViews) / sizeof(kViews[0]); ++i)
    {
        char* v = (char*)MapViewOfFile(m, 0x0001u /* FILE_MAP_COPY */, 0u, kViews[i].offset, kViews[i].bytes);
        W2A_EXPECT(v != (char*)0);
        if (v == (char*)0)
            continue;
        W2A_EXPECT(g_copy_views[0].base == v && g_copy_views[0].size == kViews[i].size);
        W2A_EXPECT(v[0] == (kViews[i].offset < 8192u ? 'L' : '\0'));
        W2A_EXPECT(FlushViewOfFile(v, kViews[i].size) && !FlushViewOfFile(v, kViews[i].size + 1u));
        W2A_EXPECT(UnmapViewOfFile(v));
    }
    CloseHandle(m);
    CloseHandle(f);
}

/* Windows extends the file when the mapping is larger. */
static void test_mapping_grows_the_file(void)
{
    reset_io_vfs();
    iseed("/disk/0/new.bin", 0);
    HANDLE f = open_rw("C:\\new.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 6000u, (const WCHAR_t*)0);
    char* view = (char*)MapViewOfFile(m, 0x0002u, 0u, 0u, 0u);
    W2A_EXPECT(view != (char*)0);
    if (view == (char*)0)
        return;
    W2A_EXPECT(g_ifiles[0].size == 6000);
    view[5999] = 'Z';
    W2A_EXPECT(UnmapViewOfFile(view));
    W2A_EXPECT(g_ifiles[0].data[5999] == 'Z' && g_ifiles[0].size == 6000);
    CloseHandle(m);
    CloseHandle(f);
}

/* Copy-on-write data stays private to the view. */
static void test_writecopy_mapping_leaves_the_file(void)
{
    reset_io_vfs();
    iseed("/disk/0/cow.bin", 4);
    memcpy(g_ifiles[0].data, "AAAA", 4u);
    HANDLE f = open_rw("C:\\cow.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x08u /* PAGE_WRITECOPY */, 0u, 0u, (const WCHAR_t*)0);
    char* view = (char*)MapViewOfFile(m, 0x0001u /* FILE_MAP_COPY */, 0u, 0u, 0u);
    W2A_EXPECT(view != (char*)0);
    if (view == (char*)0)
        return;
    view[0] = 'B';
    W2A_EXPECT(UnmapViewOfFile(view));
    CloseHandle(m);
    W2A_EXPECT(memcmp(g_ifiles[0].data, "AAAA", 4u) == 0);

    /* Same for a copy view of a shared mapping: its writes reach neither the
     * file nor the other views. */
    m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    char* shared = (char*)MapViewOfFile(m, 0x0002u, 0u, 0u, 0u);
    view = (char*)MapViewOfFile(m, 0x0001u, 0u, 0u, 0u);
    W2A_EXPECT(shared != (char*)0 && view != (char*)0);
    if (shared == (char*)0 || view == (char*)0)
        return;
    view[1] = 'C';
    W2A_EXPECT(shared[1] == 'A');
    W2A_EXPECT(UnmapViewOfFile(view));
    W2A_EXPECT(UnmapViewOfFile(shared));
    CloseHandle(m);
    CloseHandle(f);
    W2A_EXPECT(memcmp(g_ifiles[0].data, "AAAA", 4u) == 0);
}

static void test_file_type_of_a_pipe(void)
{
    HANDLE rd = (HANDLE)0;
    HANDLE wr = (HANDLE)0;
    reset_io_vfs();
    g_create_pipe_ok = 1;
    W2A_EXPECT(CreatePipe(&rd, &wr, (void*)0, 0u) != 0);
    W2A_EXPECT(GetFileType(rd) == 3u && GetFileType(wr) == 3u);
    iseed("/disk/0/type", 1);
    HANDLE f = CreateFileA("C:\\type", 0x80000000u, 1u, (void*)0, 3u, 0u, (HANDLE)0);
    W2A_EXPECT(GetFileType(f) == 1u);
}

static unsigned long long ov_field(const unsigned char* ov, int off)
{
    unsigned long long v;
    memcpy(&v, ov + off, sizeof(v));
    return v;
}

static void test_pipe_read_and_write(void)
{
    static unsigned char buf[4096];
    unsigned char ov[32] = {0};
    HANDLE rd = (HANDLE)0;
    HANDLE wr = (HANDLE)0;
    DWORD n = 0u;
    reset_io_vfs();
    g_create_pipe_ok = 1;
    W2A_EXPECT(CreatePipe(&rd, &wr, (void*)0, 0u) != 0);

    /* A read returns what is there; it does not wait to fill the buffer. */
    W2A_EXPECT(WriteFile(wr, "abcdef", 6u, &n, (void*)0) != 0 && n == 6u);
    W2A_EXPECT(ReadFile(rd, buf, sizeof(buf), &n, (void*)0) != 0 && n == 6u && memcmp(buf, "abcdef", 6) == 0);
    W2A_EXPECT(g_fake_pipe_parked == 0);

    /* OVERLAPPED on a pipe: the offset is ignored, the transfer completes. */
    W2A_EXPECT(WriteFile(wr, "xyz", 3u, &n, ov) != 0 && n == 3u && ov_field(ov, 0) == 0u && ov_field(ov, 8) == 3u);
    memset(ov, 0, sizeof(ov));
    W2A_EXPECT(ReadFile(rd, buf, sizeof(buf), &n, ov) != 0 && n == 3u && ov_field(ov, 0) == 0u &&
               ov_field(ov, 8) == 3u);

    /* The writer has gone: what is left, then broken pipe, not end of file. */
    W2A_EXPECT(WriteFile(wr, "q", 1u, &n, (void*)0) != 0);
    g_fake_pipe_peer_open = 0;
    W2A_EXPECT(ReadFile(rd, buf, sizeof(buf), &n, (void*)0) != 0 && n == 1u);
    g_w2a_last_error = 0u;
    W2A_EXPECT(ReadFile(rd, buf, sizeof(buf), &n, (void*)0) == 0 && n == 0u && g_w2a_last_error == 109u);
    memset(ov, 0, sizeof(ov));
    g_w2a_last_error = 0u;
    W2A_EXPECT(ReadFile(rd, buf, sizeof(buf), &n, ov) == 0 && g_w2a_last_error == 109u);
    W2A_EXPECT((unsigned int)ov_field(ov, 0) == 0xC000014Bu /* STATUS_PIPE_BROKEN */);

    /* Writing after the reader has gone. */
    g_w2a_last_error = 0u;
    W2A_EXPECT(WriteFile(wr, "q", 1u, &n, (void*)0) == 0 && n == 0u && g_w2a_last_error == 109u);

    /* A disk file at its end still reads 0 bytes with success. */
    iseed("/disk/0/empty", 0);
    HANDLE f = CreateFileA("C:\\empty", 0x80000000u, 1u, (void*)0, 3u, 0u, (HANDLE)0);
    W2A_EXPECT(ReadFile(f, buf, sizeof(buf), &n, (void*)0) != 0 && n == 0u);
}

static void test_create_pipe_refused(void)
{
    HANDLE rd = (HANDLE)0;
    HANDLE wr = (HANDLE)0;
    reset_io_vfs();
    W2A_EXPECT(CreatePipe(&rd, &wr, (void*)0, 0u) == 0);
    W2A_EXPECT(g_w2a_last_error == 1450u /* ERROR_NO_SYSTEM_RESOURCES */);
    W2A_EXPECT(rd == (HANDLE)0 && wr == (HANDLE)0);
}

/* A pipe with a client is busy, not missing, and WaitNamedPipe waits for the
 * server to be free again. */
static void test_named_pipe_busy(void)
{
    static const char name[] = "\\\\.\\pipe\\x";
    const HANDLE bad = (HANDLE)(long long)-1;
    g_np_state = 1;
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateFileA(name, 0x40000000u, 0u, (void*)0, 3u, 0u, (HANDLE)0) == bad);
    W2A_EXPECT(g_w2a_last_error == 231u /* ERROR_PIPE_BUSY */);
    g_np_state = -1;
    W2A_EXPECT(CreateFileA(name, 0x40000000u, 0u, (void*)0, 3u, 0u, (HANDLE)0) == bad);
    W2A_EXPECT(g_w2a_last_error == 2u /* ERROR_FILE_NOT_FOUND */);

    g_np_polls = 0;
    W2A_EXPECT(WaitNamedPipeA(name, 1000u) == 0 && g_w2a_last_error == 2u && g_np_polls == 1);
    g_np_state = 1;
    g_np_busy_polls = 3;
    W2A_EXPECT(WaitNamedPipeA(name, 1000u) != 0 && g_np_busy_polls == 0);
    g_np_state = 1;
    g_now_ms = 0u;
    W2A_EXPECT(WaitNamedPipeA(name, 100u) == 0 && g_w2a_last_error == 121u /* ERROR_SEM_TIMEOUT */);
    W2A_EXPECT(g_now_ms >= 100u && g_now_ms < 200u);
    g_np_state = 0;
    W2A_EXPECT(CreateFileA(name, 0x40000000u, 0u, (void*)0, 3u, 0u, (HANDLE)0) == (HANDLE)0x1100);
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

static void test_createfile_uses_the_current_directory(void)
{
    reset_io_vfs();
    iseed("/disk/0/sub/a.txt", 3);
    g_io_directory = "C:\\sub";
    HANDLE h = CreateFileA("a.txt", 0x80000000u, 1u, (void*)0, 3u /* OPEN_EXISTING */, 0u, (HANDLE)0);
    W2A_EXPECT(h != (HANDLE)(long long)-1);
    W2A_EXPECT(strcmp(g_last_open_path, "/disk/0/sub/a.txt") == 0);
    if (h != (HANDLE)(long long)-1)
        CloseHandle(h);

    /* A name that gets too long under the current directory opens nothing. */
    char longest[256];
    memset(longest, 'n', sizeof(longest) - 1u);
    longest[255] = '\0';
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateFileA(longest, 0x80000000u, 1u, (void*)0, 3u, 0u, (HANDLE)0) == (HANDLE)(long long)-1);
    W2A_EXPECT(g_w2a_last_error == 206u /* ERROR_FILENAME_EXCED_RANGE */);
    g_io_directory = "C:\\";
}

/* A view is a private copy of the file. Flush and unmap send the bytes the
 * program changed and leave what reached the same page of the file since. */
static void test_view_write_back_keeps_newer_file_data(void)
{
    reset_io_vfs();
    iseed("/disk/0/map.bin", 8);
    memcpy(g_ifiles[0].data, "AAAAAAAA", 8u);
    HANDLE f = open_rw("C:\\map.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u /* PAGE_READWRITE */, 0u, 0u, (const WCHAR_t*)0);
    char* view = (char*)MapViewOfFile(m, 0xF001Fu /* FILE_MAP_ALL_ACCESS */, 0u, 0u, 0u);
    W2A_EXPECT(view != (char*)0);
    if (view == (char*)0)
        return;
    DWORD put = 0;
    W2A_EXPECT(WriteFile(f, "w", 1u, &put, (void*)0) && put == 1u);
    view[1] = 'v';
    W2A_EXPECT(FlushViewOfFile(view, 0u));
    W2A_EXPECT(memcmp(g_ifiles[0].data, "wvAAAAAA", 8u) == 0);

    /* Two changes with a byte between them that another writer replaced. */
    g_ifiles[0].data[5] = 'x';
    view[2] = 'y';
    view[7] = 'z';
    W2A_EXPECT(UnmapViewOfFile(view));
    W2A_EXPECT(memcmp(g_ifiles[0].data, "wvyAAxAz", 8u) == 0 && g_ifiles[0].size == 8);

    /* A second view of the mapping starts from the mapping's bytes and still
     * sends only its own change. */
    view = (char*)MapViewOfFile(m, 0x0002u /* FILE_MAP_WRITE */, 0u, 0u, 0u);
    W2A_EXPECT(view != (char*)0);
    if (view != (char*)0)
    {
        g_ifiles[0].data[0] = 'W';
        view[3] = 'q';
        W2A_EXPECT(UnmapViewOfFile(view));
        W2A_EXPECT(memcmp(g_ifiles[0].data, "WvyqAxAz", 8u) == 0);
    }
    W2A_EXPECT(CloseHandle(m) && CloseHandle(f));
    W2A_EXPECT(io_open_handles() == 0);
}

/* DuplicateHandle of a file handle value that names no open file fails; it
 * must not leave a note that a later real handle in that slot would inherit. */
static void test_duplicate_handle_refuses_a_dead_file_handle(void)
{
    reset_io_vfs();
    HANDLE out = (HANDLE)0;
    g_w2a_last_error = 0u;
    W2A_EXPECT(DuplicateHandle((HANDLE)(long long)-1, (HANDLE)(size_t)0x7FFFF105ULL, (HANDLE)(long long)-1, &out, 0u, 0,
                               0u) == 0);
    W2A_EXPECT(g_w2a_last_error == 6u /* ERROR_INVALID_HANDLE */);
    iseed("/disk/0/a.txt", 3);
    HANDLE f = open_rw("C:\\a.txt");
    W2A_EXPECT(DuplicateHandle((HANDLE)(long long)-1, f, (HANDLE)(long long)-1, &out, 0u, 0, 0u) == 1 && out == f);
    W2A_EXPECT(CloseHandle(f) && io_open_handles() == 1); /* the duplicate keeps it open */
    W2A_EXPECT(CloseHandle(out) && io_open_handles() == 0);
}

/* A mapping that must grow its file, and the kernel refuses without a reason.
 * A handle that may not write is ERROR_ACCESS_DENIED, also when kernel32 did
 * not open it and has no note of its access; a size the volume cannot hold is
 * ERROR_DISK_FULL. Neither leaves a handle or a changed file. */
static void test_mapping_growth_refusal_says_why(void)
{
    reset_io_vfs();
    iseed("/disk/0/ro.bin", 4);
    /* Opened past kernel32, as a C runtime does, for reading only. */
    const HANDLE crt = (HANDLE)(size_t)ialloc_h(0, 0x80000000u /* GENERIC_READ */, 1u);
    g_io_fail_trunc_on_readonly = 1;
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateFileMappingW(crt, (void*)0, 0x04u, 0u, 5000u, (const WCHAR_t*)0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 5u /* ERROR_ACCESS_DENIED */);
    W2A_EXPECT(io_open_handles() == 1 && g_ifiles[0].size == 4);

    /* The file's own size is fine for it; only growing is refused. */
    const HANDLE whole = CreateFileMappingW(crt, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    W2A_EXPECT(whole != (HANDLE)0 && CloseHandle(whole) && io_open_handles() == 1);

    /* A writable handle and more than the volume holds (8192 bytes here), at
     * the limit and one past it. */
    const HANDLE f = open_rw("C:\\ro.bin");
    const HANDLE fits = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 8192u, (const WCHAR_t*)0);
    W2A_EXPECT(fits != (HANDLE)0 && g_ifiles[0].size == 8192 && CloseHandle(fits));
    g_w2a_last_error = 0u;
    W2A_EXPECT(CreateFileMappingW(f, (void*)0, 0x04u, 0u, 8193u, (const WCHAR_t*)0) == (HANDLE)0);
    W2A_EXPECT(g_w2a_last_error == 112u /* ERROR_DISK_FULL */);
    W2A_EXPECT(io_open_handles() == 2 && g_ifiles[0].size == 8192);
}

/* The write-back works on 2048 bytes at a time and the kernel moves 4096 a
 * call: changes on both sides of those edges, with bytes that another writer
 * changed right beside them. */
static void test_view_write_back_across_chunk_edges(void)
{
    static const int kEdges[] = {0, 2047, 2048, 4095, 4096, 6143, 6144, 8191};
    reset_io_vfs();
    iseed("/disk/0/edge.bin", 8192);
    memset(g_ifiles[0].data, 'A', 8192u);
    HANDLE f = open_rw("C:\\edge.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    char* view = (char*)MapViewOfFile(m, 0x0002u, 0u, 0u, 0u);
    W2A_EXPECT(view != (char*)0);
    if (view == (char*)0)
        return;
    for (unsigned i = 0; i < sizeof(kEdges) / sizeof(kEdges[0]); ++i)
        view[kEdges[i]] = 'v';
    g_ifiles[0].data[1] = 'x';
    g_ifiles[0].data[2046] = 'x';
    g_ifiles[0].data[2049] = 'x';
    g_ifiles[0].data[4097] = 'x';
    g_ifiles[0].data[8190] = 'x';
    W2A_EXPECT(UnmapViewOfFile(view));
    int wrong = 0;
    for (int at = 0; at < 8192; ++at)
    {
        char want = 'A';
        for (unsigned i = 0; i < sizeof(kEdges) / sizeof(kEdges[0]); ++i)
            want = at == kEdges[i] ? 'v' : want;
        if (at == 1 || at == 2046 || at == 2049 || at == 4097 || at == 8190)
            want = 'x';
        wrong += g_ifiles[0].data[at] != (unsigned char)want;
    }
    W2A_EXPECT(wrong == 0 && g_ifiles[0].size == 8192);
    W2A_EXPECT(CloseHandle(m) && CloseHandle(f) && io_open_handles() == 0);
}

/* A thread terminated inside ExitProcess's flush: the process may go on (another
 * thread ended it), and its mapping calls must not wait for the dead one. */
static jmp_buf g_exit_thread;
static jmp_buf g_waiting_thread;
static int g_naps_left = 0;
static void exit_thread_dies(void)
{
    longjmp(g_exit_thread, 1);
}
static void give_up_waiting(void)
{
    if (--g_naps_left == 0)
        longjmp(g_waiting_thread, 1);
}
static void test_thread_that_died_in_the_exit_flush(void)
{
    reset_io_vfs();
    iseed("/disk/0/dead.bin", 8);
    HANDLE f = open_rw("C:\\dead.bin");
    HANDLE m = CreateFileMappingW(f, (void*)0, 0x04u, 0u, 0u, (const WCHAR_t*)0);
    unsigned char* const view = (unsigned char*)MapViewOfFile(m, 0x2u, 0u, 0u, 0u);
    W2A_EXPECT(view != (unsigned char*)0);
    g_on_exit_take = exit_thread_dies;
    if (setjmp(g_exit_thread) == 0)
        kernel32_flush_mapped_views();
    g_on_exit_take = (void (*)(void))0;

    /* While the exit runs, others wait for it. */
    g_on_sleep = give_up_waiting;
    g_naps_left = 50;
    int waited = setjmp(g_waiting_thread);
    if (waited == 0)
        (void)FlushViewOfFile(view, 0);
    W2A_EXPECT(waited == 1);

    g_thread_alive = 0;
    g_naps_left = 50;
    volatile BOOL flushed = 0;
    waited = setjmp(g_waiting_thread);
    if (waited == 0)
        flushed = FlushViewOfFile(view, 0);
    W2A_EXPECT(waited == 0 && flushed);
    g_thread_alive = 1;
    g_on_sleep = (void (*)(void))0;
    if (waited == 0)
        W2A_EXPECT(UnmapViewOfFile(view) && CloseHandle(m) && CloseHandle(f));
}

/* A long copy or comparison counts as work, or ExitProcess takes the lock from
 * the thread that is in it. */
static int g_view_io_calls = 0;
static long long g_view_io_answer = 0;
static long long count_view_io(void* file, int write, void* buf, unsigned int len, unsigned long long off)
{
    (void)file;
    (void)write;
    (void)buf;
    (void)off;
    W2A_EXPECT(len == 0u);
    ++g_view_io_calls;
    return g_view_io_answer;
}
static void test_long_copies_count_as_work(void)
{
    const unsigned size = 1u << 20;
    reset_io_vfs();
    HANDLE m = CreateFileMappingW((HANDLE)(long long)-1, (void*)0, 0x04u, 0u, size, (const WCHAR_t*)0);
    const long long before = g_dfm_cs[2];
    void* const copy = MapViewOfFile(m, 0x1u /* FILE_MAP_COPY */, 0u, 0u, 0u);
    W2A_EXPECT(copy != (void*)0 && g_dfm_cs[2] - before >= 16);
    W2A_EXPECT(UnmapViewOfFile(copy) && CloseHandle(m));

    unsigned char* const view = (unsigned char*)calloc(2u, size);
    W2A_EXPECT(duet_view_write_back(view, view + size, size, 0u, size, count_view_io, (void*)0) == 1);
    W2A_EXPECT(g_view_io_calls >= 15);
    g_view_io_answer = -1; /* the lock is gone */
    W2A_EXPECT(duet_view_write_back(view, view + size, size, 0u, size, count_view_io, (void*)0) == 0);
    free(view);
}

int main(void)
{
    test_createfile_uses_the_current_directory();
    test_mapping_writes_reach_the_file();
    test_view_write_back_keeps_newer_file_data();
    test_view_write_back_across_chunk_edges();
    test_duplicate_handle_refuses_a_dead_file_handle();
    test_mapping_outlives_a_close_past_kernel32();
    test_closes_past_kernel32_leave_the_tables_usable();
    test_failed_mapping_keeps_no_handle();
    test_flush_view_of_file();
    test_exit_with_an_abandoned_mapping_lock();
    test_flush_shows_progress_and_stops_without_the_lock();
    test_exit_goes_before_new_owners();
    test_copy_view_length();
    test_mapping_grows_the_file();
    test_mapping_growth_refusal_says_why();
    test_writecopy_mapping_leaves_the_file();
    test_duplicated_process_handle_survives_one_close();
    test_expand_env_a_over_768_no_oob();
    test_lcmapstring_sortkey_int_max_guard();
    test_createfile_fallback_no_unlink_access_and_drive_d();
    test_createfile_new_reports_denied();
    test_open_process_and_thread_fail_closed();

    test_file_type_of_a_pipe();
    test_pipe_read_and_write();
    test_create_pipe_refused();
    test_named_pipe_busy();
    test_long_copies_count_as_work();
    test_thread_that_died_in_the_exit_flush();
    W2A_EXPECT(g_cs_depth == 0); /* no path kept the mapping lock */
    return w2a_finish("dp_win32_kernel32_io");
}
