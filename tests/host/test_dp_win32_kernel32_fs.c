/* Deep Pass FIX-dp-win32-libs (gm:s60:08, gm:s60:24):
 *  - gm:s60:24: DeleteFileA, MoveFileA, CreateDirectoryA, FindFirstFileA must
 *    reject truncated/over-long paths (>255 normalized bytes) with 0 syscalls.
 *  - gm:s60:08 + gm:s60:24: GetFileAttributesW, GetFileAttributesExW,
 *    SetFileAttributesW, CreateDirectoryW, SetCurrentDirectoryW, FindFirstFileW,
 *    GetTempFileNameW must reject unrepresentable wide code units (> 0xFF) and
 *    over-long paths instead of folding to '?'/'_' or masking `& 0xFF`. */
#include "w2a_c_check.h"

#include <stdlib.h>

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
static char g_unlink_path[256];
static char g_rename_src[256];
static char g_rename_dst[256];
static char g_mkdir_path[256];
static char g_setmode_path[256];
static char g_spawn_path[256];
static char g_spawn_cwd[260];
static char g_dir_open_path[256];

typedef struct
{
    int used;
    char name[64];
    unsigned char data[12000];
    unsigned size;
    unsigned pos;
} MemFile;
static MemFile g_mem[4];
static unsigned g_mem_write_limit = 0xFFFFFFFFu; /* bytes a target may hold */
static int g_dir_has_entry = 0;
static int g_dir_pending = 0;
static int g_rmdir_calls = 0;
static long long g_rmdir_rv = 0;
static char g_rmdir_path[256];
/* When set, only /disk/... takes a new directory and only this one exists. */
static const char* g_only_rmdir_path = (const char*)0;
static char g_file_kpath[256];
static unsigned long long g_set_write_time = 0;

static const char* mem_leaf(const char* path)
{
    const char* leaf = path;
    for (; *path; ++path)
        if (*path == '\\' || *path == '/')
            leaf = path + 1;
    return leaf;
}
static MemFile* mem_find(const char* path)
{
    for (int i = 0; i < 4; ++i)
        if (g_mem[i].used && strcmp(g_mem[i].name, mem_leaf(path)) == 0)
            return &g_mem[i];
    return (MemFile*)0;
}
static MemFile* mem_add(const char* path, unsigned size)
{
    for (int i = 0; i < 4; ++i)
    {
        if (!g_mem[i].used)
        {
            g_mem[i].used = 1;
            strncpy(g_mem[i].name, mem_leaf(path), sizeof(g_mem[i].name) - 1u);
            g_mem[i].size = size;
            g_mem[i].pos = 0;
            for (unsigned k = 0; k < size; ++k)
                g_mem[i].data[k] = (unsigned char)(k * 11u + 3u);
            return &g_mem[i];
        }
    }
    return (MemFile*)0;
}

static long long k32_fs_sys_rmdir(const char* kpath, int len)
{
    ++g_rmdir_calls;
    memcpy(g_rmdir_path, kpath, (size_t)len);
    g_rmdir_path[len] = '\0';
    if (g_only_rmdir_path && strcmp(g_rmdir_path, g_only_rmdir_path) != 0)
        return -1;
    return g_rmdir_rv;
}

static long long DirOpenSyscall(const char* path)
{
    ++g_dir_open_calls;
    strncpy(g_dir_open_path, path, sizeof(g_dir_open_path) - 1u);
    g_dir_pending = g_dir_has_entry;
    return g_dir_has_entry ? 5 : -1;
}
static long long DirNextSyscall(long long handle, void* report)
{
    (void)handle;
    if (!g_dir_pending)
        return 0;
    g_dir_pending = 0;
    memset(report, 0, 96u);
    memcpy(report, "x", 2u);
    return 1;
}
static void k32_fs_sys_close(long long handle)
{
    (void)handle;
}
static long long k32_fs_sys_unlink(const char* kpath, int len)
{
    ++g_unlink_calls;
    memcpy(g_unlink_path, kpath, (size_t)len);
    g_unlink_path[len] = '\0';
    if (mem_find(g_unlink_path))
        mem_find(g_unlink_path)->used = 0;
    return 0;
}
static long long k32_fs_sys_rename(const char* ksrc, int slen, const char* kdst, int dlen)
{
    ++g_rename_calls;
    memcpy(g_rename_src, ksrc, (size_t)slen);
    g_rename_src[slen] = '\0';
    memcpy(g_rename_dst, kdst, (size_t)dlen);
    g_rename_dst[dlen] = '\0';
    return 0;
}
static long long k32_fs_sys_mkdir(const char* kpath, int len)
{
    ++g_mkdir_calls;
    memcpy(g_mkdir_path, kpath, (size_t)len);
    g_mkdir_path[len] = '\0';
    if (g_only_rmdir_path && strncmp(kpath, "/disk/", 6u) != 0)
        return -1;
    return g_mkdir_rv;
}
static long long QueryAttrsSyscall(const char* kpath, int len, unsigned char* info56)
{
    ++g_qattr_calls;
    if (len >= 255)
        ++g_qattr_truncated_hits;
    if (info56)
        memset(info56, 0, 56u);
    if (g_file_kpath[0] != '\0' && (int)strlen(g_file_kpath) == len && memcmp(g_file_kpath, kpath, (size_t)len) == 0)
    {
        if (info56)
            *(unsigned*)(info56 + 48) = 0x80u; /* FILE_ATTRIBUTE_NORMAL */
        return 0;
    }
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
    (void)clear_bits;
    (void)set_bits;
    ++g_setmode_calls;
    memcpy(g_setmode_path, kpath, (size_t)len);
    g_setmode_path[len] = '\0';
    return 0;
}

struct ProcessSpawnStdio_t;
struct ProcessSpawnThreadOut_t;
static long long k32_fs_sys_spawn(const char* path, long long spawn_flags, int have_bundle,
                                  const struct ProcessSpawnStdio_t* bundle, long long has_cmdline,
                                  long long cmdline_arg, int use_ex, long long has_cwd, const char* cwd_ptr,
                                  long long want_thread, struct ProcessSpawnThreadOut_t* thread_out)
{
    (void)have_bundle;
    (void)bundle;
    (void)has_cmdline;
    (void)cmdline_arg;
    (void)use_ex;
    (void)has_cwd;
    (void)want_thread;
    ++g_spawn_calls;
    snprintf(g_spawn_path, sizeof(g_spawn_path), "%s", path);
    snprintf(g_spawn_cwd, sizeof(g_spawn_cwd), "%s", cwd_ptr ? cwd_ptr : "");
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
#include "../../userland/libs/kernel32/kernel32_path.c"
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
    if (c)
        *(unsigned long long*)c = 0;
    if (a)
        *(unsigned long long*)a = 0;
    if (w)
        *(unsigned long long*)w = 0x1122334455ULL;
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
    (void)f;
    if (op == 3u /* FileSetTimes */)
        g_set_write_time = times[2];
    return 1;
}

DWORD GetLastError(void)
{
    return g_w2a_last_error;
}
HANDLE CreateFileA(const char* name, DWORD access, DWORD share, void* sa, DWORD disposition, DWORD flags, HANDLE tmpl)
{
    (void)access;
    (void)share;
    (void)sa;
    (void)flags;
    (void)tmpl;
    MemFile* f = mem_find(name);
    if (disposition == 3u /* OPEN_EXISTING */ && !f)
    {
        g_w2a_last_error = 2u;
        return (HANDLE)(long long)-1;
    }
    if (disposition == 1u /* CREATE_NEW */ && f)
    {
        g_w2a_last_error = 80u;
        return (HANDLE)(long long)-1;
    }
    if (!f)
        f = mem_add(name, 0u);
    else if (disposition == 2u /* CREATE_ALWAYS */)
        f->size = 0;
    f->pos = 0;
    return (HANDLE)(long long)(0x1100 + (int)(f - g_mem));
}
BOOL ReadFile(HANDLE h, void* buf, DWORD n, DWORD* got, void* ov)
{
    (void)ov;
    MemFile* f = &g_mem[(long long)h - 0x1100];
    DWORD take = f->size - f->pos < n ? f->size - f->pos : n;
    memcpy(buf, f->data + f->pos, take);
    f->pos += take;
    *got = take;
    return 1;
}
BOOL WriteFile(HANDLE h, const void* buf, DWORD n, DWORD* wrote, void* ov)
{
    (void)ov;
    MemFile* f = &g_mem[(long long)h - 0x1100];
    if (f->pos + n > g_mem_write_limit || f->pos + n > sizeof(f->data))
    {
        g_w2a_last_error = 112u; /* ERROR_DISK_FULL */
        *wrote = 0;
        return 0;
    }
    memcpy(f->data + f->pos, buf, n);
    f->pos += n;
    if (f->pos > f->size)
        f->size = f->pos;
    *wrote = n;
    return 1;
}
BOOL CloseHandle(HANDLE h)
{
    (void)h;
    return 1;
}
void* VirtualAlloc(void* addr, SIZE_T size, DWORD type, DWORD protect)
{
    (void)addr;
    (void)type;
    (void)protect;
    return calloc(1u, (size_t)size);
}
BOOL VirtualFree(void* addr, SIZE_T size, DWORD type)
{
    (void)size;
    (void)type;
    free(addr);
    return 1;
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
    W2A_EXPECT(g_mkdir_calls == 1);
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

static void test_relative_names_follow_the_current_directory(void)
{
    char full[64];
    reset_fs_mock();
    strcpy(g_allow_dir_kpath, "/disk/0/sub");
    W2A_EXPECT(SetCurrentDirectoryA("C:\\sub") == 1);

    W2A_EXPECT(DeleteFileA("a.txt") == 1);
    W2A_EXPECT(strcmp(g_unlink_path, "/disk/0/sub/a.txt") == 0);
    W2A_EXPECT(MoveFileA("a.txt", "..\\b.txt") == 1);
    W2A_EXPECT(strcmp(g_rename_src, "/disk/0/sub/a.txt") == 0);
    W2A_EXPECT(strcmp(g_rename_dst, "/disk/0/b.txt") == 0);
    /* An absolute name is left alone. */
    W2A_EXPECT(DeleteFileA("C:\\other\\a.txt") == 1);
    W2A_EXPECT(strcmp(g_unlink_path, "/disk/0/other/a.txt") == 0);

    W2A_EXPECT(GetFullPathNameA("..\\b", sizeof(full), full, (char**)0) == 4u);
    W2A_EXPECT(strcmp(full, "C:\\b") == 0);
    {
        char* part = (char*)0;
        W2A_EXPECT(GetFullPathNameA("x\\.\\y.txt", sizeof(full), full, &part) == 14u);
        W2A_EXPECT(strcmp(full, "C:\\sub\\x\\y.txt") == 0 && part == full + 9);
        W2A_EXPECT(GetFullPathNameA("x\\", sizeof(full), full, &part) == 9u);
        W2A_EXPECT(strcmp(full, "C:\\sub\\x\\") == 0 && part == (char*)0);
        W2A_EXPECT(GetFullPathNameA("/t", sizeof(full), full, (char**)0) == 4u && strcmp(full, "C:\\t") == 0);
        W2A_EXPECT(GetFullPathNameA("C:t", sizeof(full), full, (char**)0) == 8u);
        W2A_EXPECT(strcmp(full, "C:\\sub\\t") == 0);
        W2A_EXPECT(GetFullPathNameA("\\\\.\\pipe\\p", sizeof(full), full, (char**)0) == 10u);
        W2A_EXPECT(strcmp(full, "\\\\.\\pipe\\p") == 0);
        /* Too small: the required size, terminator included. */
        W2A_EXPECT(GetFullPathNameA("..\\b", 4u, full, (char**)0) == 5u);
        static const wchar_t16 kRel[] = {'.', '.', '\\', 'b', 0};
        wchar_t16 wide[16];
        wchar_t16* wpart = (wchar_t16*)0;
        W2A_EXPECT(GetFullPathNameW(kRel, 16u, wide, &wpart) == 4u);
        W2A_EXPECT(wide[0] == 'C' && wide[3] == 'b' && wide[4] == 0 && wpart == wide + 3);
    }

    /* The root is a directory like any other: no name goes to the RAM file
     * system, and none is tried a second time. */
    strcpy(g_allow_dir_kpath, "/disk/0");
    W2A_EXPECT(SetCurrentDirectoryA("C:\\") == 1);
    g_unlink_calls = 0;
    W2A_EXPECT(DeleteFileA("a.txt") == 1);
    W2A_EXPECT(g_unlink_calls == 1 && strcmp(g_unlink_path, "/disk/0/a.txt") == 0);
}

static const wchar_t16 kSrcW[] = {'C', ':', '\\', 's', 'r', 'c', 0};
static const wchar_t16 kDstW[] = {'C', ':', '\\', 'd', 's', 't', 0};

static void test_copy_file(void)
{
    reset_fs_mock();
    memset(g_mem, 0, sizeof(g_mem));
    MemFile* src = mem_add("src", 10000u);
    g_set_write_time = 0;
    W2A_EXPECT(CopyFileW(kSrcW, kDstW, 0) == 1);
    MemFile* dst = mem_find("dst");
    W2A_EXPECT(dst && dst->size == 10000u && memcmp(dst->data, src->data, 10000u) == 0);
    W2A_EXPECT(g_set_write_time == 0x1122334455ULL);

    g_w2a_last_error = 0;
    W2A_EXPECT(CopyFileW(kSrcW, kDstW, 1) == 0 && g_w2a_last_error == 80u);
    W2A_EXPECT(mem_find("dst") != (MemFile*)0); /* an existing target survives */

    /* Onto itself, however the name is spelled: refused, content kept. */
    g_w2a_last_error = 0;
    W2A_EXPECT(CopyFileA("C:\\src", "c:\\.\\SRC", 0) == 0 && g_w2a_last_error == 32u);
    W2A_EXPECT(src->size == 10000u);

    /* A failed write leaves no partial target and keeps the first error. */
    if (dst)
        dst->used = 0;
    g_mem_write_limit = 4096u;
    g_w2a_last_error = 0;
    W2A_EXPECT(CopyFileW(kSrcW, kDstW, 0) == 0 && g_w2a_last_error == 112u);
    W2A_EXPECT(mem_find("dst") == (MemFile*)0);
    g_mem_write_limit = 0xFFFFFFFFu;

    g_w2a_last_error = 0;
    W2A_EXPECT(CopyFileA("C:\\nothere", "C:\\dst", 0) == 0 && g_w2a_last_error == 2u);
}

static void test_remove_directory(void)
{
    reset_fs_mock();
    g_rmdir_calls = 0;
    g_rmdir_rv = 0;
    W2A_EXPECT(RemoveDirectoryA("C:\\t\\d\\") == 1);
    W2A_EXPECT(g_rmdir_calls == 1 && strcmp(g_rmdir_path, "/disk/0/t/d") == 0);

    g_rmdir_rv = -1;
    strcpy(g_allow_dir_kpath, "/disk/0/t");
    g_w2a_last_error = 0;
    W2A_EXPECT(RemoveDirectoryA("C:\\t\\none") == 0 && g_w2a_last_error == 2u);
    g_w2a_last_error = 0;
    W2A_EXPECT(RemoveDirectoryA("C:\\gone\\none") == 0 && g_w2a_last_error == 3u);
    strcpy(g_file_kpath, "/disk/0/t/f.txt");
    g_w2a_last_error = 0;
    W2A_EXPECT(RemoveDirectoryA("C:\\t\\f.txt") == 0 && g_w2a_last_error == 267u);
    g_file_kpath[0] = '\0';
    g_dir_has_entry = 1;
    g_w2a_last_error = 0;
    W2A_EXPECT(RemoveDirectoryA("C:\\t") == 0 && g_w2a_last_error == 145u);
    g_dir_has_entry = 0;
    g_w2a_last_error = 0;
    W2A_EXPECT(RemoveDirectoryA("C:\\t") == 0 && g_w2a_last_error == 5u);

    /* A name rooted on the current drive: what CreateDirectoryA("\\name")
     * makes under /disk/0, RemoveDirectoryA("\\name") removes. */
    reset_fs_mock();
    g_rmdir_rv = 0;
    g_only_rmdir_path = "/disk/0/rooted";
    W2A_EXPECT(CreateDirectoryA("\\rooted", (void*)0) == 1);
    strcpy(g_allow_dir_kpath, "/disk/0/rooted");
    W2A_EXPECT(RemoveDirectoryA("\\rooted") == 1);
    W2A_EXPECT(strcmp(g_rmdir_path, "/disk/0/rooted") == 0);
    g_dir_has_entry = 1;
    g_rmdir_rv = -1;
    g_w2a_last_error = 0;
    W2A_EXPECT(RemoveDirectoryA("\\rooted") == 0 && g_w2a_last_error == 145u);
    g_dir_has_entry = 0;
    g_only_rmdir_path = (const char*)0;
}

/* A relative name that does not fit behind the current directory is refused. It
 * must not turn into the same name in the root, which can be another directory. */
static void test_overlong_relative_directory_names(void)
{
    static const char kLeaf[] = "a_name_longer_than_twenty_chars";
    char cwd[241];
    wchar_t16 wide[sizeof(kLeaf)];
    for (unsigned i = 0; i < sizeof(kLeaf); ++i)
        wide[i] = (wchar_t16)kLeaf[i];
    reset_fs_mock();
    memset(cwd, 'd', 240u);
    memcpy(cwd, "C:\\", 3u);
    cwd[240] = '\0';
    memcpy(g_allow_dir_kpath, "/disk/0/", 8u);
    memset(g_allow_dir_kpath + 8, 'd', 237u);
    g_allow_dir_kpath[245] = '\0';
    W2A_EXPECT(SetCurrentDirectoryA(cwd) == 1);

    g_rmdir_calls = 0;
    g_rmdir_rv = 0;
    g_mkdir_calls = 0;
    g_w2a_last_error = 0;
    W2A_EXPECT(RemoveDirectoryA(kLeaf) == 0 && g_w2a_last_error == 206u);
    g_w2a_last_error = 0;
    W2A_EXPECT(RemoveDirectoryW(wide) == 0 && g_w2a_last_error == 206u);
    W2A_EXPECT(g_rmdir_calls == 0);
    g_w2a_last_error = 0;
    W2A_EXPECT(CreateDirectoryA(kLeaf, (void*)0) == 0 && g_w2a_last_error == 206u);
    g_w2a_last_error = 0;
    W2A_EXPECT(CreateDirectoryW(wide, (void*)0) == 0 && g_w2a_last_error == 206u);
    W2A_EXPECT(g_mkdir_calls == 0);

    /* 255 bytes in the kernel's spelling is the longest that fits. */
    W2A_EXPECT(RemoveDirectoryA("123456789") == 1 && g_rmdir_calls == 1);
    W2A_EXPECT(strlen(g_rmdir_path) == 255u && strcmp(g_rmdir_path + 245, "/123456789") == 0);
    g_w2a_last_error = 0;
    W2A_EXPECT(RemoveDirectoryA("1234567890") == 0 && g_w2a_last_error == 206u && g_rmdir_calls == 1);
    /* An absolute name does not depend on the current directory. */
    W2A_EXPECT(RemoveDirectoryA("C:\\t") == 1 && strcmp(g_rmdir_path, "/disk/0/t") == 0);

    strcpy(g_allow_dir_kpath, "/disk/0");
    W2A_EXPECT(SetCurrentDirectoryA("C:\\") == 1);
    W2A_EXPECT(RemoveDirectoryA("t") == 1 && strcmp(g_rmdir_path, "/disk/0/t") == 0);
}

/* Make `win` the current directory; `kpath` is the kernel's name for it. */
static void enter_directory(const char* win, const char* kpath)
{
    reset_fs_mock();
    strcpy(g_allow_dir_kpath, kpath);
    W2A_EXPECT(SetCurrentDirectoryA(win) == 1);
    g_allow_dir_kpath[0] = '\0';
}

/* The slot that all DLLs read has 128 bytes. A longer directory stays in
 * kernel32, and another DLL must then fail rather than use the last short one. */
static void test_directory_too_long_for_the_slot(void)
{
    char win[160] = "C:";
    char kpath[160] = "/disk/0";
    char now[260];
    char elsewhere[DUET_KERNEL_PATH_CAP];
    for (int i = 0; i < 70; ++i)
    {
        strcat(win, "\\q");
        strcat(kpath, "/q");
    }
    g_rmdir_rv = 0;
    enter_directory("D:\\short", "/disk/1/short");
    enter_directory(win, kpath);
    W2A_EXPECT(GetCurrentDirectoryA(sizeof(now), now) == 142u && strcmp(now, win) == 0);
    W2A_EXPECT(GetCurrentDirectoryA(142u, now) == 143u);
    W2A_EXPECT(RemoveDirectoryA("..\\x") == 1); /* 70 levels, and none is lost */
    kpath[strlen(kpath) - 1u] = 'x';
    W2A_EXPECT(strcmp(g_rmdir_path, kpath) == 0);
    W2A_EXPECT(duet_resolve_process_path("x", elsewhere, (int*)0) == 2u && elsewhere[0] == '\0');
    W2A_EXPECT(duet_resolve_process_path("\\x", elsewhere, (int*)0) == 2u);
    W2A_EXPECT(duet_resolve_process_path("C:\\x", elsewhere, (int*)0) == 0u);
    g_w2a_last_error = 0;
    W2A_EXPECT(CreateProcessA("C:\\a.exe", (char*)0, (void*)0, (void*)0, 0, 0u, (void*)0, (const char*)0, (void*)0,
                              (void*)0) == 0);
    W2A_EXPECT(g_spawn_calls == 0 && g_w2a_last_error == 206u);

    /* Back to one that fits: everybody sees it again. */
    kpath[strlen(kpath) - 2u] = '\0';
    enter_directory("..", kpath);
    enter_directory("D:\\short", "/disk/1/short");
    W2A_EXPECT(duet_resolve_process_path("x", elsewhere, (int*)0) == 0u && strcmp(elsewhere, "/disk/1/short/x") == 0);
    W2A_EXPECT(DeleteFileA("x") == 1 && strcmp(g_unlink_path, "/disk/1/short/x") == 0);
}

/* "name\\" is a directory's name: a file of that name is not touched. */
static void test_separator_means_a_directory(void)
{
    enter_directory("C:\\work", "/disk/0/work");
    strcpy(g_file_kpath, "/disk/0/work/f");
    W2A_EXPECT(MoveFileA("f\\", "g") == 0 && g_w2a_last_error == 123u);
    W2A_EXPECT(MoveFileA("f", "g\\") == 0 && g_w2a_last_error == 123u);
    W2A_EXPECT(DeleteFileA("f\\") == 0 && g_w2a_last_error == 123u);
    W2A_EXPECT(CopyFileA("f\\", "g", 0) == 0 && g_w2a_last_error == 123u);
    W2A_EXPECT(GetFileAttributesA("f\\") == 0xFFFFFFFFu && g_w2a_last_error == 123u);
    W2A_EXPECT(SetFileAttributesA("f\\", 1u) == 0 && g_w2a_last_error == 123u);
    W2A_EXPECT(SetCurrentDirectoryA("f") == 0 && g_w2a_last_error == 267u);
    W2A_EXPECT(g_rename_calls == 0 && g_unlink_calls == 0 && g_setmode_calls == 0);
    g_file_kpath[0] = '\0';
    strcpy(g_allow_dir_kpath, "/disk/0/work/d");
    W2A_EXPECT(MoveFileA("d\\", "e\\") == 1 && strcmp(g_rename_src, "/disk/0/work/d") == 0);
    W2A_EXPECT(strcmp(g_rename_dst, "/disk/0/work/e") == 0);
}

/* The wildcards of FindFirstFile stand in the last part only, and what is in
 * front of it is a directory's name like any other. */
static void test_find_patterns(void)
{
    static const struct
    {
        const char *name, *kpath;
        unsigned error;
    } kCases[] = {
        {"*", "/disk/1/work", 0},
        {"*.txt", "/disk/1/work", 0},
        {".\\*", "/disk/1/work", 0},
        {"..\\*", "/disk/1", 0},
        {"\\*", "/disk/1", 0},
        {"D:*", "/disk/1/work", 0},
        {"C:*", "/disk/0", 0},
        {"C:\\t.\\?", "/disk/0/t", 0},
        {"/etc/*", "/disk/1/etc", 0},
        {"\\\\?\\C:\\t\\*", "/disk/0/t", 0},
        {"\\\\?\\GLOBALROOT\\etc\\*", "/etc", 0},
        {"\\\\?\\GLOBALROOT\\*", "/", 0},
        {"\\\\server\\share\\*", "", 53},
        {"\\\\?\\*", "", 2},
        {"C:\\a*\\b", "", 123},
        {"C:\\a*\\*", "", 123},
        {"C:\\t\\", "", 2},
        {"", "", 3},
    };
    struct Win32FindDataA_t fd;
    char pattern[80] = "C:\\*";
    enter_directory("D:\\work", "/disk/1/work");
    g_dir_has_entry = 1;
    for (unsigned i = 0; i < sizeof(kCases) / sizeof(kCases[0]); ++i)
    {
        const int before = g_dir_open_calls;
        memset(g_dir_open_path, 0, sizeof(g_dir_open_path));
        g_w2a_last_error = 0;
        const HANDLE h = FindFirstFileA(kCases[i].name, &fd);
        const int right = kCases[i].error != 0u
                              ? h == (HANDLE)-1 && g_w2a_last_error == kCases[i].error && g_dir_open_calls == before
                              : strcmp(g_dir_open_path, kCases[i].kpath) == 0;
        if (!right)
            printf("  FindFirstFileA(\"%s\") opened \"%s\", error %u\n", kCases[i].name, g_dir_open_path,
                   (unsigned)g_w2a_last_error);
        W2A_EXPECT(right);
        if (h != (HANDLE)-1)
            (void)FindClose(h);
    }
    /* 63 characters of a pattern fit; a cut one would match other names. */
    memset(pattern + 4, '?', 62u);
    pattern[66] = '\0';
    g_w2a_last_error = 0;
    (void)FindFirstFileA(pattern, &fd);
    W2A_EXPECT(g_w2a_last_error != 206u);
    strcat(pattern, "?");
    W2A_EXPECT(FindFirstFileA(pattern, &fd) == (HANDLE)-1 && g_w2a_last_error == 206u);
    g_dir_has_entry = 0;
}

static void test_temp_search_and_volume_names(void)
{
    static const wchar_t16 kDotName[] = {'.', '\\', 'x', 0};
    static const wchar_t16 kName[] = {'x', 0};
    static const wchar_t16 kList[] = {'n', 'o', ';', 'D', ':', 0};
    static const wchar_t16 kUnc[] = {'\\', '\\', 's', '\\', 't', '\\', 'x', 0};
    static const wchar_t16 kLong[] = {'\\', '\\', '?', '\\', 'D', ':', '\\', 'x', 0};
    char out[260];
    wchar_t16 wide[260];
    wchar_t16* part = (wchar_t16*)0;
    enter_directory("D:\\work", "/disk/1/work");
    W2A_EXPECT(GetTempFileNameA("C:", "abcd", 0x1234Fu, out) == 0x1234Fu && strcmp(out, "C:\\abc234F.tmp") == 0);
    W2A_EXPECT(GetTempFileNameA(".", "", 1u, out) == 1u && strcmp(out, "D:\\work\\0001.tmp") == 0);
    W2A_EXPECT(GetTempFileNameA(".", "..\\", 1u, out) == 0u && g_w2a_last_error == 123u && out[0] == '\0');
    const UINT first = GetTempFileNameA(".", "a", 0u, out);
    W2A_EXPECT(first != 0u && GetTempFileNameA(".", "a", 0u, out) != first);

    strcpy(g_file_kpath, "/disk/1/work/x");
    W2A_EXPECT(SearchPathW((const wchar_t16*)0, kDotName, (const wchar_t16*)0, 260u, wide, &part) == 9u);
    W2A_EXPECT(wide[0] == 'D' && wide[3] == 'w' && part == wide + 8);
    W2A_EXPECT(SearchPathW(kList, kName, (const wchar_t16*)0, 260u, wide, &part) == 0u && g_w2a_last_error == 2u);
    strcpy(g_file_kpath, "/disk/1/x"); /* "D:" and a name make "D:\\x" */
    W2A_EXPECT(SearchPathW(kList, kName, (const wchar_t16*)0, 260u, wide, &part) == 4u && part == wide + 3);
    g_file_kpath[0] = '\0';

    W2A_EXPECT(GetVolumePathNameW(kName, wide, 260u) == 1 && wide[0] == 'D' && wide[3] == 0);
    W2A_EXPECT(GetVolumePathNameW(kLong, wide, 260u) == 1 && wide[0] == 'D');
    W2A_EXPECT(GetVolumePathNameW(kUnc, wide, 260u) == 0 && g_w2a_last_error == 53u);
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
    test_relative_names_follow_the_current_directory();
    test_copy_file();
    test_remove_directory();
    test_overlong_relative_directory_names();
    test_directory_too_long_for_the_slot();
    test_separator_means_a_directory();
    test_find_patterns();
    test_temp_search_and_volume_names();
    return w2a_finish("dp_win32_kernel32_fs");
}
