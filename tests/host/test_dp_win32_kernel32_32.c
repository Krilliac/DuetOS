/* Deep Pass FIX-dp-win32-libs (dual:s61:3+10, db:s61:02, db:s61:04):
 *  - dual:s61:3+10: unify PE32 drive normalization (C:/X: -> /disk/0,
 *    D:..Z: -> /disk/<N>, drive-less /... unchanged) across kernel32_32 and
 *    msvcrt_32.
 *  - db:s61:02: reject path buffer overflow cleanly with 0 syscalls.
 *  - db:s61:04: kernel32_32!MapViewOfFile + UnmapViewOfFile must write back
 *    writable file-backed mappings, preserve the file cursor, enforce
 *    read-only protection / 32-bit offset limits, and fail with
 *    ERROR_WRITE_FAULT on writeback failure. */
#include "w2a_c_check.h"

#include <setjmp.h>
#include <stdlib.h>

#define DUETOS_K32_32_HOST_TEST 1
#define DUETOS_COMMON_DUET32_SYSCALL_H /* the test supplies duet_syscall* */

typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

static unsigned int g_last_err = 0;
static int g_mkdir_calls = 0;
static int g_unlink_calls = 0;
static char g_last_path[320];

static unsigned char g_backing[4096];
static unsigned int g_backing_size = 128;
static unsigned int g_backing_cursor = 17;
static int g_fail_write = 0;

static void SetLastError(DWORD err)
{
    g_last_err = err;
}
static DWORD GetLastError(void)
{
    return g_last_err;
}
static HANDLE GetModuleHandleA(const char* n)
{
    (void)n;
    return (HANDLE)0;
}
static HANDLE GetModuleHandleW(const wchar_t16* n)
{
    (void)n;
    return (HANDLE)0;
}
static DWORD GetModuleFileNameA(HANDLE h, char* b, DWORD sz)
{
    (void)h;
    (void)b;
    (void)sz;
    return 0;
}
static HANDLE LoadLibraryA(const char* n)
{
    (void)n;
    return (HANDLE)0;
}
static HANDLE LoadLibraryW(const wchar_t16* n)
{
    (void)n;
    return (HANDLE)0;
}
static void OutputDebugStringA(const char* s)
{
    (void)s;
}
static BOOL IsDebuggerPresent(void)
{
    return 0;
}
static DWORD GetTickCount(void)
{
    return 1u;
}
DWORD SleepEx(DWORD ms, BOOL al)
{
    (void)ms;
    (void)al;
    return 0u;
}
DWORD WaitForSingleObject(HANDLE h, DWORD ms)
{
    (void)h;
    (void)ms;
    return 0u;
}
DWORD WaitForSingleObjectEx(HANDLE h, DWORD ms, BOOL al)
{
    (void)h;
    (void)ms;
    (void)al;
    return 0u;
}
void GetSystemTime(void* st)
{
    (void)st;
}
HANDLE OpenMutexW(DWORD acc, BOOL inh, const wchar_t16* name)
{
    (void)acc;
    (void)inh;
    (void)name;
    return (HANDLE)0;
}
static int Duet32IsFileHandle(HANDLE h)
{
    unsigned raw = (unsigned)(unsigned long)h;
    return raw == 0x1100u;
}
void Duet32FileIoLock(unsigned hf)
{
    (void)hf;
}
void Duet32FileIoUnlock(unsigned hf)
{
    (void)hf;
}
static void* VirtualAlloc(void* addr, unsigned sz, DWORD atype, DWORD prot)
{
    (void)addr;
    (void)atype;
    (void)prot;
    return calloc(1u, sz ? sz : 1u);
}
static BOOL VirtualFree(void* addr, unsigned sz, DWORD ftype)
{
    (void)sz;
    (void)ftype;
    free(addr);
    return 1;
}
static BOOL VirtualProtect(void* addr, unsigned sz, DWORD np, DWORD* op)
{
    (void)addr;
    (void)sz;
    (void)np;
    if (op)
        *op = 0x04u;
    return 1;
}

/* The last SYS_EXIT (0) or SYS_PROCESS_TERMINATE (145), which do not return. */
static jmp_buf g_exit_back;
static unsigned g_exit_nr = ~0u;
static unsigned g_exit_a1 = 0;
static unsigned g_exit_a2 = 0;

static int mock_syscall(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3)
{
    if (nr == 0u || nr == 145u)
    {
        g_exit_nr = nr;
        g_exit_a1 = (unsigned)a1;
        g_exit_a2 = (unsigned)a2;
        longjmp(g_exit_back, 1);
    }
    if (nr == 180u /* SYS_FILE_MKDIR */)
    {
        ++g_mkdir_calls;
        size_t n = (size_t)a2 < sizeof(g_last_path) - 1u ? (size_t)a2 : sizeof(g_last_path) - 1u;
        memcpy(g_last_path, (const void*)a1, n);
        g_last_path[n] = '\0';
        return 0;
    }
    if (nr == 143u /* SYS_FILE_UNLINK */)
    {
        ++g_unlink_calls;
        size_t n = (size_t)a2 < sizeof(g_last_path) - 1u ? (size_t)a2 : sizeof(g_last_path) - 1u;
        memcpy(g_last_path, (const void*)a1, n);
        g_last_path[n] = '\0';
        return 0;
    }
    if (nr == 24u /* SYS_FILE_FSTAT */)
    {
        unsigned long long sz = g_backing_size;
        memcpy((void*)a2, &sz, sizeof(sz));
        return 0;
    }
    if (nr == 23u /* SYS_FILE_SEEK */)
    {
        unsigned int off = (unsigned int)a2;
        unsigned int whence = (unsigned int)a3;
        if (whence == 0u)
            g_backing_cursor = off;
        else if (whence == 1u)
            g_backing_cursor += off;
        else
            g_backing_cursor = g_backing_size + off;
        return (int)g_backing_cursor;
    }
    if (nr == 21u /* SYS_FILE_READ */)
    {
        unsigned int n = (unsigned int)a3;
        if (g_backing_cursor >= g_backing_size)
            return 0;
        unsigned int avail = g_backing_size - g_backing_cursor;
        if (n > avail)
            n = avail;
        memcpy((void*)a2, g_backing + g_backing_cursor, n);
        g_backing_cursor += n;
        return (int)n;
    }
    if (nr == 43u /* SYS_FILE_WRITE */)
    {
        if (g_fail_write)
            return -1;
        unsigned int n = (unsigned int)a3;
        if (g_backing_cursor + n > sizeof(g_backing))
            n = (unsigned int)sizeof(g_backing) - g_backing_cursor;
        memcpy(g_backing + g_backing_cursor, (const void*)a2, n);
        g_backing_cursor += n;
        if (g_backing_cursor > g_backing_size)
            g_backing_size = g_backing_cursor;
        return (int)n;
    }
    return 0;
}

static int duet_syscall0(unsigned nr)
{
    return mock_syscall(nr, 0, 0, 0);
}
static int duet_syscall1(unsigned nr, unsigned long long a1)
{
    return mock_syscall(nr, a1, 0, 0);
}
static int duet_syscall2(unsigned nr, unsigned long long a1, unsigned long long a2)
{
    return mock_syscall(nr, a1, a2, 0);
}
static int duet_syscall3(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3)
{
    return mock_syscall(nr, a1, a2, a3);
}
static int duet_syscall4(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4)
{
    (void)a4;
    return mock_syscall(nr, a1, a2, a3);
}
static int duet_syscall5(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5)
{
    (void)a4;
    (void)a5;
    return mock_syscall(nr, a1, a2, a3);
}
static int duet_syscall6(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5, unsigned long long a6)
{
    (void)a4;
    (void)a5;
    (void)a6;
    return mock_syscall(nr, a1, a2, a3);
}

#include "../../userland/libs/kernel32_32/kernel32_32_paths.h"
#include "../../userland/libs/msvcrt_32/msvcrt_32_stdio.h"

#define __declspec(x)
#define __stdcall
#include "../../userland/libs/kernel32_32/kernel32_32_misc.c"
#undef __stdcall
#undef __declspec

static void test_unified_drive_paths_and_overflow(void)
{
    char out[64];
    W2A_EXPECT(Duet32NormalizePathA("C:\\dir\\file.txt", out, sizeof(out)) > 0u);
    W2A_EXPECT(strcmp(out, "/disk/0/dir/file.txt") == 0);

    W2A_EXPECT(Duet32NormalizePathA("X:\\dir\\file.txt", out, sizeof(out)) > 0u);
    W2A_EXPECT(strcmp(out, "/disk/0/dir/file.txt") == 0);

    W2A_EXPECT(Duet32NormalizePathA("D:\\dir\\file.txt", out, sizeof(out)) > 0u);
    W2A_EXPECT(strcmp(out, "/disk/1/dir/file.txt") == 0);

    W2A_EXPECT(Duet32NormalizePathA("/etc/version", out, sizeof(out)) > 0u);
    W2A_EXPECT(strcmp(out, "/etc/version") == 0);

    /* Small buffer must fail closed (return 0), NOT silently truncate. */
    char tiny[8];
    W2A_EXPECT(Duet32NormalizePathA("C:\\long\\name.txt", tiny, sizeof(tiny)) == 0u);

    /* msvcrt_32 must agree identically on C: and D:. */
    W2A_EXPECT(msvcrt32_normalize_path("C:\\dir\\file.txt", out, sizeof(out)) > 0u);
    W2A_EXPECT(strcmp(out, "/disk/0/dir/file.txt") == 0);
    W2A_EXPECT(msvcrt32_normalize_path("D:\\dir\\file.txt", out, sizeof(out)) > 0u);
    W2A_EXPECT(strcmp(out, "/disk/1/dir/file.txt") == 0);

    /* CreateDirectoryA / DeleteFileA in kernel32_32_misc.c must map D: -> /disk/1 and reject overflow. */
    g_mkdir_calls = 0;
    g_unlink_calls = 0;
    W2A_EXPECT(CreateDirectoryA("D:\\sub", (void*)0) == 1);
    W2A_EXPECT(g_mkdir_calls == 1 && strcmp(g_last_path, "/disk/1/sub") == 0);
    W2A_EXPECT(DeleteFileA("D:\\sub\\f.bin") == 1);
    W2A_EXPECT(g_unlink_calls == 1 && strcmp(g_last_path, "/disk/1/sub/f.bin") == 0);

    char over[300];
    over[0] = 'C';
    over[1] = ':';
    over[2] = '\\';
    for (int i = 3; i < 290; ++i)
        over[i] = 'x';
    over[290] = '\0';
    g_mkdir_calls = 0;
    g_unlink_calls = 0;
    W2A_EXPECT(CreateDirectoryA(over, (void*)0) == 0);
    W2A_EXPECT(DeleteFileA(over) == 0);
    W2A_EXPECT(g_mkdir_calls == 0 && g_unlink_calls == 0);
}

static void test_file_mapping_writeback_and_guards(void)
{
    memset(g_backing, 0x11, sizeof(g_backing));
    memcpy(g_backing, "INIT_CONTENT_HERE", 17u);
    g_backing_size = 64u;
    g_backing_cursor = 23u;
    g_fail_write = 0;

    HANDLE hf = (HANDLE)(unsigned long)0x1100u;
    /* Read-only mapping must reject FILE_MAP_WRITE (0x0002). */
    HANDLE hro = CreateFileMappingA(hf, (void*)0, 0x02u /* PAGE_READONLY */, 0u, 32u, (const char*)0);
    W2A_EXPECT(hro != (HANDLE)0);
    W2A_EXPECT(MapViewOfFile(hro, 0x0002u /* FILE_MAP_WRITE */, 0u, 0u, 16u) == (void*)0);
    k32_32_close_mapping((unsigned)(unsigned long)hro);

    /* PAGE_WRITECOPY (0x08) must reject FILE_MAP_WRITE (without FILE_MAP_COPY) with ERROR_ACCESS_DENIED,
     * while allowing FILE_MAP_COPY (0x0001) without writing back to the backing file. */
    HANDLE hwc = CreateFileMappingA(hf, (void*)0, 0x08u /* PAGE_WRITECOPY */, 0u, 32u, (const char*)0);
    W2A_EXPECT(hwc != (HANDLE)0);
    g_last_err = 0;
    W2A_EXPECT(MapViewOfFile(hwc, 0x0002u /* FILE_MAP_WRITE */, 0u, 0u, 16u) == (void*)0);
    W2A_EXPECT(g_last_err == 5u /* ERROR_ACCESS_DENIED */);
    {
        unsigned char* cow = (unsigned char*)MapViewOfFile(hwc, 0x0001u /* FILE_MAP_COPY */, 0u, 0u, 16u);
        W2A_EXPECT(cow != (unsigned char*)0);
        if (cow)
        {
            memcpy(cow, "PRIVATE_COW_DATA", 16u);
            W2A_EXPECT(UnmapViewOfFile(cow) == 1);
        }
        W2A_EXPECT(memcmp(g_backing, "INIT_CONTENT_HERE", 17u) == 0);
    }
    k32_32_close_mapping((unsigned)(unsigned long)hwc);

    /* Writable mapping: mutate bytes at offset 4, UnmapViewOfFile writes back and preserves cursor! */
    HANDLE hrw = CreateFileMappingA(hf, (void*)0, 0x04u /* PAGE_READWRITE */, 0u, 64u, (const char*)0);
    W2A_EXPECT(hrw != (HANDLE)0);
    /* Non-zero high offset must fail closed. */
    W2A_EXPECT(MapViewOfFile(hrw, 0x0002u, 1u, 0u, 16u) == (void*)0);

    unsigned char* view = (unsigned char*)MapViewOfFile(hrw, 0x0002u /* FILE_MAP_WRITE */, 0u, 4u, 12u);
    W2A_EXPECT(view != (unsigned char*)0);
    W2A_EXPECT(g_backing_cursor == 23u); /* cursor preserved across MapViewOfFile */
    if (view)
    {
        memcpy(view, "WRITTEN_BACK", 12u);
        W2A_EXPECT(UnmapViewOfFile(view) == 1);
    }
    W2A_EXPECT(memcmp(g_backing + 4, "WRITTEN_BACK", 12u) == 0);
    W2A_EXPECT(g_backing_cursor == 23u); /* cursor preserved across UnmapViewOfFile */

    /* Writeback failure must report FALSE + ERROR_WRITE_FAULT (29). */
    view = (unsigned char*)MapViewOfFile(hrw, 0x0002u, 0u, 0u, 8u);
    W2A_EXPECT(view != (unsigned char*)0);
    if (view)
    {
        memcpy(view, "FAILBYTE", 8u);
        g_fail_write = 1;
        g_last_err = 0;
        W2A_EXPECT(UnmapViewOfFile(view) == 0);
        W2A_EXPECT(g_last_err == 29u /* ERROR_WRITE_FAULT */);
    }
    k32_32_close_mapping((unsigned)(unsigned long)hrw);
}

/* A fatal application error ends the program, not only the calling thread. */
static void test_fatal_app_exit_ends_the_process(void)
{
    if (setjmp(g_exit_back) == 0)
        FatalAppExitA(0, (const char*)0);
    W2A_EXPECT(g_exit_nr == 145u && g_exit_a1 == 0xFFFFFFFFu && g_exit_a2 == 1u);
}

int main(void)
{
    test_fatal_app_exit_ends_the_process();
    test_unified_drive_paths_and_overflow();
    test_file_mapping_writeback_and_guards();
    return w2a_finish("dp_win32_kernel32_32");
}
