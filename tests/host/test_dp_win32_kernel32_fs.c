/* Deep Pass FIX-dp-win32-libs (gm:s60:08, gm:s60:24):
 *  - gm:s60:24: DeleteFileA, MoveFileA, CreateDirectoryA, FindFirstFileA must
 *    reject truncated/over-long paths (>255 normalized bytes) with 0 syscalls.
 *  - gm:s60:08 + gm:s60:24: GetFileAttributesW, GetFileAttributesExW,
 *    SetFileAttributesW, CreateDirectoryW, SetCurrentDirectoryW, FindFirstFileW,
 *    GetTempFileNameW must reject unrepresentable wide code units (> 0xFF) and
 *    over-long paths instead of folding to '?'/'_' or masking `& 0xFF`. */
#include "w2a_c_check.h"

#define DUETOS_K32_FS_HOST_TEST 1

static int g_dir_open_calls = 0;
static int g_unlink_calls = 0;
static int g_rename_calls = 0;
static int g_mkdir_calls = 0;
static long long g_mkdir_rv = 0;
static int g_qattr_calls = 0;
static long long g_qattr_rv = 0; /* != 0: every query answers it */
static int g_setmode_calls = 0;
static int g_spawn_calls = 0;
static int g_qattr_truncated_hits = 0;
static char g_allow_dir_kpath[256];
static long long g_spawn_flags_seen = 0;

static long long DirOpenSyscall(const char* path)
{
    (void)path;
    ++g_dir_open_calls;
    return -1;
}
static long long DirNextSyscall(long long handle, void* report)
{
    (void)handle;
    (void)report;
    return 0;
}
static void k32_fs_sys_close(long long handle)
{
    (void)handle;
}
static long long k32_fs_sys_unlink(const char* kpath, int len)
{
    (void)kpath;
    (void)len;
    ++g_unlink_calls;
    return 0;
}
static long long k32_fs_sys_rename(const char* ksrc, int slen, const char* kdst, int dlen)
{
    (void)ksrc;
    (void)slen;
    (void)kdst;
    (void)dlen;
    ++g_rename_calls;
    return 0;
}
static long long k32_fs_sys_mkdir(const char* kpath, int len)
{
    (void)kpath;
    (void)len;
    ++g_mkdir_calls;
    return g_mkdir_rv;
}
static long long QueryAttrsSyscall(const char* kpath, int len, unsigned char* info56)
{
    ++g_qattr_calls;
    if (len >= 255)
        ++g_qattr_truncated_hits;
    if (info56)
        memset(info56, 0, 56u);
    if (g_allow_dir_kpath[0] != '\0' && (int)strlen(g_allow_dir_kpath) == len &&
        memcmp(g_allow_dir_kpath, kpath, (size_t)len) == 0)
    {
        if (info56)
            *(unsigned*)(info56 + 48) = 0x10u; /* FILE_ATTRIBUTE_DIRECTORY */
        return 0;
    }
    return g_qattr_rv != 0 ? g_qattr_rv : -1;
}
static long long SetModeSyscall(const char* kpath, int len, unsigned clear_bits, unsigned set_bits)
{
    (void)kpath;
    (void)len;
    (void)clear_bits;
    (void)set_bits;
    ++g_setmode_calls;
    return 0;
}

struct ProcessSpawnStdio_t;
struct ProcessSpawnThreadOut_t;
static long long k32_fs_sys_spawn(const char* path, long long spawn_flags, int have_bundle,
                                  const struct ProcessSpawnStdio_t* bundle, long long has_cmdline,
                                  long long cmdline_arg, int use_ex, long long has_cwd, const char* cwd_ptr,
                                  long long want_thread, struct ProcessSpawnThreadOut_t* thread_out)
{
    (void)path;
    (void)have_bundle;
    (void)bundle;
    (void)has_cmdline;
    (void)cmdline_arg;
    (void)use_ex;
    (void)has_cwd;
    (void)cwd_ptr;
    (void)want_thread;
    ++g_spawn_calls;
    g_spawn_flags_seen = spawn_flags;
    if (thread_out)
    {
        /* The kernel's out layout: {thread_handle, tid}, followed by the
         * process handle when OutThread and OutProcess are both set. */
        unsigned long long* out = (unsigned long long*)thread_out;
        out[0] = 0x800ULL;
        out[1] = 101ULL;
        if ((spawn_flags & 8) != 0 && (spawn_flags & 16) != 0)
            out[2] = 0x1700ULL;
    }
    return 100LL;
}

#define __declspec(x)
#include "../../userland/libs/kernel32/kernel32_fs.c"
#undef __declspec

void SetLastError(DWORD err)
{
    g_w2a_last_error = err;
}

/* What the kernel says about a handle: {FILE_TYPE_*, flags (1 write end, 2 the
 * other side has gone), bytes available, bytes copied}. */
static long long g_pipe_state_rv = 0;
static unsigned int g_pipe_state[4];
long long kernel32_pipe_state(HANDLE h, void* buf, DWORD cap, unsigned int out[4])
{
    (void)h;
    memcpy(out, g_pipe_state, sizeof(g_pipe_state));
    if (g_pipe_state_rv == 0 && buf != (void*)0)
        memcpy(buf, "xyz", cap < out[3] ? cap : out[3]);
    return g_pipe_state_rv;
}
/* kWin32ExtPipeFlush: 0 the reader has everything (or no pipe), 1 it left. */
static long long g_ext_op_rv = 0;
static unsigned long long g_ext_op = 0;
long long kernel32_pipe_ext_op(unsigned long long op, unsigned long long a, unsigned long long b)
{
    (void)a;
    (void)b;
    g_ext_op = op;
    return g_ext_op_rv;
}
long long syscall_get_tid(void)
{
    return 1LL;
}
/* GetProcessId queries a process handle; this test only spawns. */
unsigned long NtQueryInformationProcess(void* handle, unsigned long info_class, void* info, unsigned long len,
                                        unsigned long* got)
{
    (void)handle;
    (void)info_class;
    (void)info;
    (void)len;
    (void)got;
    return 0xC0000008ul;
}
DWORD GetEnvironmentVariableW(const wchar_t16* n, wchar_t16* b, DWORD s)
{
    (void)n;
    (void)b;
    (void)s;
    return 0u;
}
DWORD GetModuleFileNameW(HANDLE h, wchar_t16* b, DWORD s)
{
    (void)h;
    (void)b;
    (void)s;
    return 0u;
}
BOOL GetFileSizeEx(HANDLE h, long long* sz)
{
    (void)h;
    if (sz)
        *sz = 0;
    return 1;
}
BOOL GetFileTime(HANDLE f, void* c, void* a, void* w)
{
    (void)f;
    (void)c;
    (void)a;
    (void)w;
    return 1;
}
BOOL GetFileInformationByHandle(HANDLE f, void* i)
{
    (void)f;
    (void)i;
    return 1;
}
DWORD GetFinalPathNameByHandleW(HANDLE h, wchar_t16* p, DWORD c, DWORD f)
{
    (void)h;
    (void)p;
    (void)c;
    (void)f;
    return 0u;
}
HANDLE CreateFileMappingW(HANDLE h, void* s, DWORD p, DWORD hi, DWORD lo, const WCHAR_t* n)
{
    (void)h;
    (void)s;
    (void)p;
    (void)hi;
    (void)lo;
    (void)n;
    return (HANDLE)0;
}
HANDLE OpenFileMappingW(DWORD d, BOOL i, const WCHAR_t* n)
{
    (void)d;
    (void)i;
    (void)n;
    return (HANDLE)0;
}
int GetLocaleInfoW(unsigned long lcid, unsigned long lctype, wchar_t16* b, int c)
{
    (void)lcid;
    (void)lctype;
    (void)b;
    (void)c;
    return 0;
}
int kernel32_file_times_op(unsigned long long op, HANDLE f, unsigned long long times[3])
{
    (void)op;
    (void)f;
    (void)times;
    return 0;
}

static void reset_fs_mock(void)
{
    g_dir_open_calls = 0;
    g_unlink_calls = 0;
    g_rename_calls = 0;
    g_mkdir_calls = 0;
    g_mkdir_rv = 0;
    g_qattr_calls = 0;
    g_qattr_rv = 0;
    g_setmode_calls = 0;
    g_spawn_calls = 0;
    g_qattr_truncated_hits = 0;
    g_allow_dir_kpath[0] = '\0';
    g_w2a_last_error = 0u;
}

/* A caller without kCapFsWrite is stopped by the central syscall gate, which
 * returns -EACCES: that is "access denied", not a missing parent directory. */
static void test_create_directory_reports_denied(void)
{
    static const wchar_t16 kWide[] = {'X', ':', '\\', 'n', 'e', 'w', 0};

    reset_fs_mock();
    g_mkdir_rv = -13; /* -EACCES */
    W2A_EXPECT(CreateDirectoryA("X:\\new", (void*)0) == 0);
    W2A_EXPECT(g_mkdir_calls == 1); /* the fallback path would only be refused again */
    W2A_EXPECT(g_w2a_last_error == 5u);
    W2A_EXPECT(CreateDirectoryW(kWide, (void*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 5u);

    reset_fs_mock();
    g_mkdir_rv = (long long)0xC0000035ULL; /* the handler's own failure status */
    W2A_EXPECT(CreateDirectoryA("X:\\none\\new", (void*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 3u);
}

/* A caller without kCapFsRead gets -EACCES from the central syscall gate. "Not
 * found" would tell it that the file is not there. */
static void test_file_attributes_report_denied(void)
{
    unsigned char data[36];

    reset_fs_mock();
    W2A_EXPECT(GetFileAttributesA("X:\\d\\there.txt") == 0xFFFFFFFFu);
    W2A_EXPECT(g_w2a_last_error == 2u);

    g_qattr_rv = -13; /* -EACCES */
    W2A_EXPECT(GetFileAttributesA("X:\\d\\there.txt") == 0xFFFFFFFFu);
    W2A_EXPECT(g_w2a_last_error == 5u);
    g_w2a_last_error = 0u;
    W2A_EXPECT(GetFileAttributesExA("X:\\d\\there.txt", 0, data) == 0);
    W2A_EXPECT(g_w2a_last_error == 5u);
    W2A_EXPECT(GetFileAttributesA("X:\\") == 0x10u); /* a drive root needs no lookup */

    /* The setter asks first, and its question can be refused too. */
    static const wchar_t16 kWide[] = {'X', ':', '\\', 'd', '\\', 'a', 0};
    g_w2a_last_error = 0u;
    W2A_EXPECT(SetFileAttributesA("X:\\d\\there.txt", 1u) == 0);
    W2A_EXPECT(g_w2a_last_error == 5u);
    g_w2a_last_error = 0u;
    W2A_EXPECT(SetFileAttributesW(kWide, 1u) == 0);
    W2A_EXPECT(g_w2a_last_error == 5u);
    g_qattr_rv = 0;
    W2A_EXPECT(SetFileAttributesA("X:\\d\\there.txt", 1u) == 0);
    W2A_EXPECT(g_w2a_last_error == 2u);
    W2A_EXPECT(g_setmode_calls == 0);
}

static void test_overlong_a_paths_fail_closed(void)
{
    char over[300];
    over[0] = 'C';
    over[1] = ':';
    over[2] = '\\';
    for (int i = 3; i < 290; ++i)
        over[i] = 'a';
    over[290] = '\0';

    reset_fs_mock();
    W2A_EXPECT(DeleteFileA(over) == 0);
    W2A_EXPECT(g_unlink_calls == 0);

    W2A_EXPECT(MoveFileA(over, "C:\\dst.txt") == 0);
    W2A_EXPECT(MoveFileA("C:\\src.txt", over) == 0);
    W2A_EXPECT(g_rename_calls == 0);

    W2A_EXPECT(CreateDirectoryA(over, (void*)0) == 0);
    W2A_EXPECT(g_mkdir_calls == 0);

    struct Win32FindDataA_t fd;
    W2A_EXPECT(FindFirstFileA(over, &fd) == (HANDLE)(long long)-1);
    W2A_EXPECT(g_dir_open_calls == 0);
}

static void test_wide_paths_reject_non_latin1_and_overflow(void)
{
    static const wchar_t16 kBad[] = {'C', ':', '\\', 'd', 'i', 'r', '\\', 0x0141u, 0};
    struct Win32FileAttributeData_t fad;
    struct Win32FindDataW_t fdw;
    wchar_t16 tmp_out[260];
    static const wchar_t16 kPre[] = {'t', 'm', 0};

    reset_fs_mock();
    W2A_EXPECT(GetFileAttributesW(kBad) == 0xFFFFFFFFu);
    W2A_EXPECT(g_qattr_calls == 0);

    W2A_EXPECT(GetFileAttributesExW(kBad, 0, &fad) == 0);
    W2A_EXPECT(g_qattr_calls == 0);

    W2A_EXPECT(SetFileAttributesW(kBad, 0x01u) == 0);
    W2A_EXPECT(g_qattr_calls == 0 && g_setmode_calls == 0);

    W2A_EXPECT(CreateDirectoryW(kBad, (void*)0) == 0);
    W2A_EXPECT(g_mkdir_calls == 0 && g_qattr_calls == 0);

    W2A_EXPECT(SetCurrentDirectoryW(kBad) == 0);
    W2A_EXPECT(g_qattr_calls == 0);

    W2A_EXPECT(FindFirstFileW(kBad, &fdw) == (HANDLE)(long long)-1);
    W2A_EXPECT(g_dir_open_calls == 0);

    W2A_EXPECT(GetTempFileNameW(kBad, kPre, 1u, tmp_out) == 0u);
}

static void test_createprocess_w_and_long_cwd_query(void)
{
    static const wchar_t16 kApp[] = {'C', ':', '\\', 'a', 'p', 'p', '.', 'e', 'x', 'e', 0};
    static wchar_t16 kBadCmd[] = {'C', ':', '\\', 'a', 'p', 'p', '.', 'e', 'x', 'e', ' ', 0x0141u, 0};
    static const wchar_t16 kBadCwd[] = {'C', ':', '\\', 0x0141u, 0};
    wchar_t16 long_cmd[420];
    for (int i = 0; i < 410; ++i)
        long_cmd[i] = 'a';
    long_cmd[410] = 0;
    wchar_t16 long_cwd[160];
    long_cwd[0] = 'C';
    long_cwd[1] = ':';
    long_cwd[2] = '\\';
    for (int i = 3; i < 150; ++i)
        long_cwd[i] = 'd';
    long_cwd[150] = 0;

    /* CreateProcessW must fail closed on non-Latin1 or overlong cmdline / cwd (0 spawns). */
    reset_fs_mock();
    W2A_EXPECT(CreateProcessW(kApp, kBadCmd, (void*)0, (void*)0, 0, 0u, (void*)0, (const wchar_t16*)0, (void*)0,
                              (void*)0) == 0);
    W2A_EXPECT(g_spawn_calls == 0);
    W2A_EXPECT(CreateProcessW(kApp, long_cmd, (void*)0, (void*)0, 0, 0u, (void*)0, (const wchar_t16*)0, (void*)0,
                              (void*)0) == 0);
    W2A_EXPECT(g_spawn_calls == 0);
    W2A_EXPECT(CreateProcessW(kApp, (wchar_t16*)0, (void*)0, (void*)0, 0, 0u, (void*)0, kBadCwd, (void*)0, (void*)0) ==
               0);
    W2A_EXPECT(g_spawn_calls == 0);
    W2A_EXPECT(CreateProcessW(kApp, (wchar_t16*)0, (void*)0, (void*)0, 0, 0u, (void*)0, long_cwd, (void*)0, (void*)0) ==
               0);
    W2A_EXPECT(g_spawn_calls == 0);

    /* QueryNetworkOpenInfoResolvedA: long CWD + relative leaf where abs_cwd fits 260 B
     * (252 B "C:\...") but NormalizePathA expands "C:\" -> "/disk/0/" (257 B > 255 B)
     * must NOT call QueryAttrsSyscall with a truncated 255-byte path! */
    reset_fs_mock();
    char long_win_cwd[230];
    long_win_cwd[0] = 'C';
    long_win_cwd[1] = ':';
    long_win_cwd[2] = '\\';
    for (int i = 3; i < 220; ++i)
        long_win_cwd[i] = 'p';
    long_win_cwd[220] = '\0';
    memcpy(g_allow_dir_kpath, "/disk/0/", 8u);
    for (int i = 0; i < 217; ++i)
        g_allow_dir_kpath[8 + i] = 'p';
    g_allow_dir_kpath[225] = '\0';
    W2A_EXPECT(SetCurrentDirectoryA(long_win_cwd) == 1);

    g_qattr_truncated_hits = 0;
    W2A_EXPECT(GetFileAttributesA("relative_leaf_thirty_two_bytes_x") == 0xFFFFFFFFu);
    W2A_EXPECT(g_qattr_truncated_hits == 0);
}

static void set_pipe_state(long long rv, unsigned int kind, unsigned int flags, unsigned int avail, unsigned int copied)
{
    g_pipe_state_rv = rv;
    g_pipe_state[0] = kind;
    g_pipe_state[1] = flags;
    g_pipe_state[2] = avail;
    g_pipe_state[3] = copied;
    g_w2a_last_error = 0u;
}

static void test_peek_named_pipe_reports_the_pipe(void)
{
    const HANDLE h = (HANDLE)0x1100;
    char buf[8] = {0};
    DWORD copied = 77u;
    DWORD avail = 77u;
    DWORD left = 77u;

    set_pipe_state(0, 3u, 0u, 3u, 3u);
    W2A_EXPECT(PeekNamedPipe(h, buf, sizeof(buf), &copied, &avail, &left) != 0);
    W2A_EXPECT(copied == 3u && avail == 3u && left == 0u && memcmp(buf, "xyz", 3) == 0);

    /* Empty with the writer still there: fine, nothing to read. */
    set_pipe_state(0, 3u, 0u, 0u, 0u);
    W2A_EXPECT(PeekNamedPipe(h, (void*)0, 0u, (DWORD*)0, &avail, (DWORD*)0) != 0 && avail == 0u);

    /* The writer has gone: data that is left still counts, then broken pipe. */
    set_pipe_state(0, 3u, 2u, 3u, 0u);
    W2A_EXPECT(PeekNamedPipe(h, (void*)0, 0u, (DWORD*)0, &avail, (DWORD*)0) != 0 && avail == 3u);
    set_pipe_state(0, 3u, 2u, 0u, 0u);
    W2A_EXPECT(PeekNamedPipe(h, (void*)0, 0u, (DWORD*)0, &avail, (DWORD*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 109u /* ERROR_BROKEN_PIPE */);

    set_pipe_state(0, 3u, 1u, 0u, 0u); /* the write end */
    W2A_EXPECT(PeekNamedPipe(h, (void*)0, 0u, (DWORD*)0, &avail, (DWORD*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 5u /* ERROR_ACCESS_DENIED */);
    set_pipe_state(0, 1u, 0u, 0u, 0u); /* a disk file */
    W2A_EXPECT(PeekNamedPipe(h, (void*)0, 0u, (DWORD*)0, &avail, (DWORD*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 6u /* ERROR_INVALID_HANDLE */);
    set_pipe_state(-1, 0u, 0u, 0u, 0u); /* no such handle */
    W2A_EXPECT(PeekNamedPipe(h, (void*)0, 0u, (DWORD*)0, &avail, (DWORD*)0) == 0);
    W2A_EXPECT(g_w2a_last_error == 6u);
}

/* The kernel waits until the other side has read everything. */
static void test_flush_waits_for_the_reader(void)
{
    const HANDLE h = (HANDLE)0x1100;
    g_ext_op_rv = 0;
    W2A_EXPECT(FlushFileBuffers(h) != 0);
    W2A_EXPECT(g_ext_op == 18u);
    g_ext_op_rv = 1;
    g_w2a_last_error = 0u;
    W2A_EXPECT(FlushFileBuffers(h) == 0);
    W2A_EXPECT(g_w2a_last_error == 109u /* ERROR_BROKEN_PIPE */);
}

/* CreateProcess must hand back a process handle, not the child's PID: a PID
 * is not waitable, so a launcher that waits on it continues at once. */
static void test_createprocess_returns_process_handle(void)
{
    struct
    {
        void* hProcess;
        void* hThread;
        unsigned int dwProcessId;
        unsigned int dwThreadId;
    } pi = {0, 0, 0u, 0u};

    reset_fs_mock();
    W2A_EXPECT(CreateProcessA("C:\\app.exe", (char*)0, (void*)0, (void*)0, 0, 0u, (void*)0, (const char*)0, (void*)0,
                              &pi) == 1);
    W2A_EXPECT(g_spawn_calls == 1);
    W2A_EXPECT((g_spawn_flags_seen & 8) != 0);  /* OutThread */
    W2A_EXPECT((g_spawn_flags_seen & 16) != 0); /* OutProcess */
    W2A_EXPECT(pi.hProcess == (void*)0x1700);
    W2A_EXPECT(pi.hThread == (void*)0x800);
    W2A_EXPECT(pi.dwProcessId == 100u);
    W2A_EXPECT(pi.dwThreadId == 101u);
}

int main(void)
{
    test_flush_waits_for_the_reader();
    test_createprocess_returns_process_handle();
    test_create_directory_reports_denied();
    test_file_attributes_report_denied();
    test_overlong_a_paths_fail_closed();
    test_wide_paths_reject_non_latin1_and_overflow();
    test_createprocess_w_and_long_cwd_query();
    test_peek_named_pipe_reports_the_pipe();
    return w2a_finish("dp_win32_kernel32_fs");
}
