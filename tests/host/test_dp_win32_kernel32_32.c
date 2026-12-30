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

#include "k32_name_runtimes.h"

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

/* The file behind every handle. Only the window [g_backing_base, + 4096) is
 * stored, so a test can use positions of 2 GiB and more; the rest reads as
 * zeros and drops what is written. */
#define KERNEL_STAGE 4096u /* bytes one file syscall moves at most */
static unsigned char g_backing[4096];
static unsigned long long g_backing_base = 0;
static unsigned long long g_backing_size = 128;
/* The open handles on that one file. The tests' own is slot 0, 0x1100. */
static struct
{
    int open;
    unsigned int generation;
    unsigned long long cursor;
} g_handles[16] = {{1, 1u, 17u}};
#define g_backing_cursor g_handles[0].cursor
static int g_fail_write = 0;
static int g_write_calls = 0;
static int g_fail_read = 0;
static int g_reads_before_failure = -1; /* reads accepted before every later one fails */
static void (*g_on_read)(void);         /* what another thread does during the next file read */
static int g_dir_entries_left = 0;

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
    return raw >= 0x1000u && raw <= 0x7FFFFFFFu && (raw & 0xFFFu) >= 0x100u && (raw & 0xFFFu) < 0x110u;
}

/* Slot of an open handle, or -1. */
static int handle_slot(unsigned long long h)
{
    const unsigned slot = (unsigned)(h & 0xFFFu) - 0x100u;
    return slot < 16u && g_handles[slot].open && g_handles[slot].generation == (unsigned)(h >> 12) ? (int)slot : -1;
}

static int open_handle(unsigned long long cursor)
{
    for (unsigned i = 0; i < 16u; ++i)
    {
        if (!g_handles[i].open)
        {
            g_handles[i].open = 1;
            g_handles[i].generation += 1u;
            g_handles[i].cursor = cursor;
            return (int)((g_handles[i].generation << 12) | (0x100u + i));
        }
    }
    return -1;
}

static int open_handles(void)
{
    int n = 0;
    for (int i = 0; i < 16; ++i)
        n += g_handles[i].open;
    return n;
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

/* One transfer at `off`, as SYS_FILE_READ(_AT) / SYS_FILE_WRITE(_AT). */
static int backing_move(int is_write, unsigned char* buf, unsigned long long count, unsigned long long off)
{
    const unsigned int n = count < KERNEL_STAGE ? (unsigned int)count : KERNEL_STAGE;
    unsigned int i;
    if (is_write)
    {
        ++g_write_calls;
        if (g_fail_write || off > g_backing_size) /* no holes */
            return -1;
        for (i = 0; i < n; ++i)
        {
            if (off + i >= g_backing_base && off + i - g_backing_base < sizeof(g_backing))
                g_backing[off + i - g_backing_base] = buf[i];
        }
        if (off + n > g_backing_size)
            g_backing_size = off + n;
        return (int)n;
    }
    if (g_fail_read || g_reads_before_failure == 0)
        return -1;
    if (g_reads_before_failure > 0)
        --g_reads_before_failure;
    void (*const run)(void) = g_on_read;
    g_on_read = (void (*)(void))0;
    if (run)
        run();
    for (i = 0; i < n && off + i < g_backing_size; ++i)
    {
        const int stored = off + i >= g_backing_base && off + i - g_backing_base < sizeof(g_backing);
        buf[i] = stored ? g_backing[off + i - g_backing_base] : 0u;
    }
    return (int)i;
}

/* The last SYS_EXIT (0) or SYS_PROCESS_TERMINATE (145), which do not return. */
static jmp_buf g_exit_back;
static unsigned g_exit_nr = ~0u;
static unsigned g_exit_a1 = 0;
static unsigned g_exit_a2 = 0;

static int mock_syscall(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                        unsigned long long a4, unsigned long long a5)
{
    if (nr == 0u || nr == 145u)
    {
        g_exit_nr = nr;
        g_exit_a1 = (unsigned)a1;
        g_exit_a2 = (unsigned)a2;
        longjmp(g_exit_back, 1);
    }
    if (nr == 154u /* SYS_DIR_OPEN */)
    {
        name_seen((const char*)a1, strlen((const char*)a1));
        g_dir_entries_left = 1;
        return 5;
    }
    if (nr == 155u /* SYS_DIR_NEXT */)
    {
        /* One folder without a dot in its name. */
        if (g_dir_entries_left == 0)
            return 0;
        --g_dir_entries_left;
        memset((void*)a2, 0, 96u);
        memcpy((void*)a2, "encodings", 10u);
        ((unsigned char*)a2)[64] = 0x10u; /* FILE_ATTRIBUTE_DIRECTORY */
        return 1;
    }
    if (nr == 180u /* SYS_FILE_MKDIR */)
    {
        ++g_mkdir_calls;
        name_seen((const char*)a1, a2);
        size_t n = (size_t)a2 < sizeof(g_last_path) - 1u ? (size_t)a2 : sizeof(g_last_path) - 1u;
        memcpy(g_last_path, (const void*)a1, n);
        g_last_path[n] = '\0';
        return 0;
    }
    if (nr == 143u /* SYS_FILE_UNLINK */)
    {
        ++g_unlink_calls;
        name_seen((const char*)a1, a2);
        size_t n = (size_t)a2 < sizeof(g_last_path) - 1u ? (size_t)a2 : sizeof(g_last_path) - 1u;
        memcpy(g_last_path, (const void*)a1, n);
        g_last_path[n] = '\0';
        return 0;
    }
    if (nr == 240u /* SYS_WIN32_EXT_OP */ && a1 == 21u /* FileDuplicate */)
        return handle_slot(a2) < 0 ? -1 : open_handle(g_handles[handle_slot(a2)].cursor);
    if (nr == 240u /* SYS_WIN32_EXT_OP */ && a1 == 1u /* FileSeek64 */)
    {
        /* The position travels through memory, all 64 bits of it. */
        const int at = handle_slot(a2);
        long long io = 0;
        if (at < 0)
            return -1;
        memcpy(&io, (const void*)a3, sizeof(io));
        io += (long long)(a4 == 0u ? 0u : (a4 == 1u ? g_handles[at].cursor : g_backing_size));
        if (io < 0)
            return -1;
        g_handles[at].cursor = (unsigned long long)io;
        memcpy((void*)a3, &io, sizeof(io));
        return 0;
    }
    /* A closed handle is refused by every file call. */
    const int slot = handle_slot(a1);
    if (((nr >= 21u && nr <= 24u) || nr == 43u || nr == 232u || nr == 242u || nr == 243u) && slot < 0)
        return nr == 22u ? 0 : -1;
    if (nr == 22u /* SYS_FILE_CLOSE */)
    {
        g_handles[slot].open = 0;
        return 0;
    }
    if (nr == 24u /* SYS_FILE_FSTAT */)
    {
        memcpy((void*)a2, &g_backing_size, sizeof(g_backing_size));
        return 0;
    }
    if (nr == 23u /* SYS_FILE_SEEK */)
    {
        /* The new position travels back in eax: its low 32 bits, as an int. */
        const unsigned long long base = a3 == 0u ? 0u : (a3 == 1u ? g_handles[slot].cursor : g_backing_size);
        g_handles[slot].cursor = base + a2;
        return (int)(unsigned int)g_handles[slot].cursor;
    }
    if (nr == 232u /* SYS_FILE_TRUNCATE */)
    {
        g_backing_size = a2;
        return 0;
    }
    if (nr == 21u /* SYS_FILE_READ */ || nr == 43u /* SYS_FILE_WRITE */)
    {
        const int n = backing_move(nr == 43u, (unsigned char*)a2, a3, g_handles[slot].cursor);
        if (n > 0)
            g_handles[slot].cursor += (unsigned int)n;
        return n;
    }
    if (nr == 242u /* SYS_FILE_READ_AT */ || nr == 243u /* SYS_FILE_WRITE_AT */)
    {
        if ((a4 >> 32) != 0u || (a5 >> 32) != 0u)
            return -1; /* each half is one 32-bit register */
        return backing_move(nr == 243u, (unsigned char*)a2, a3, (a5 << 32) | a4);
    }
    return 0;
}

static int duet_syscall0(unsigned nr)
{
    return mock_syscall(nr, 0, 0, 0, 0, 0);
}
static int duet_syscall1(unsigned nr, unsigned long long a1)
{
    return mock_syscall(nr, a1, 0, 0, 0, 0);
}
static int duet_syscall2(unsigned nr, unsigned long long a1, unsigned long long a2)
{
    return mock_syscall(nr, a1, a2, 0, 0, 0);
}
static int duet_syscall3(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3)
{
    return mock_syscall(nr, a1, a2, a3, 0, 0);
}
static int duet_syscall4(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4)
{
    return mock_syscall(nr, a1, a2, a3, a4, 0);
}
static int duet_syscall5(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5)
{
    return mock_syscall(nr, a1, a2, a3, a4, a5);
}
static int duet_syscall6(unsigned nr, unsigned long long a1, unsigned long long a2, unsigned long long a3,
                         unsigned long long a4, unsigned long long a5, unsigned long long a6)
{
    (void)a6;
    return mock_syscall(nr, a1, a2, a3, a4, a5);
}

#include "../../userland/libs/kernel32_32/kernel32_32_paths.h"
#include "../../userland/libs/msvcrt_32/msvcrt_32_stdio.h"

#define __declspec(x)
#define __stdcall
#include "../../userland/libs/kernel32_32/kernel32_32_misc.c"

/* TLS slots behind the fiber-local storage calls (kernel32_32.c in the DLL). */
static void* g_tls[64];
static unsigned g_tls_next = 0;
DWORD TlsAlloc(void)
{
    return g_tls_next < 64u ? g_tls_next++ : 0xFFFFFFFFu;
}
BOOL TlsFree(DWORD slot)
{
    g_tls[slot] = 0;
    return 1;
}
void* TlsGetValue(DWORD slot)
{
    return g_tls[slot];
}
BOOL TlsSetValue(DWORD slot, void* value)
{
    g_tls[slot] = value;
    return 1;
}
/* A host pointer does not fit SLIST_HEADER's 32 bits: entries live in an
 * arena and travel as offsets + 1. */
static unsigned g_sl_arena[16];
#define DUET32_SLIST_ENCODE(p) ((unsigned)((unsigned*)(p) - g_sl_arena) + 1u)
#define DUET32_SLIST_DECODE(v) ((v) != 0u ? (void*)(g_sl_arena + (v) - 1u) : (void*)0)
#include "../../userland/libs/kernel32_32/kernel32_32_startup.c"
#undef __stdcall
#undef __declspec

static void test_unified_drive_paths_and_overflow(void)
{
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
    g_fail_write = 0;
    k32_32_close_mapping((unsigned)(unsigned long)hrw);
}

/* A fatal application error ends the program, not only the calling thread. */
static void test_fatal_app_exit_ends_the_process(void)
{
    if (setjmp(g_exit_back) == 0)
        FatalAppExitA(0, (const char*)0);
    W2A_EXPECT(g_exit_nr == 145u && g_exit_a1 == 0xFFFFFFFFu && g_exit_a2 == 1u);
}

/* CloseHandle, _close, fclose and NtClose all end in SYS_FILE_CLOSE. */
static void close_file(HANDLE h)
{
    W2A_EXPECT(handle_slot((unsigned long)h) >= 0);
    (void)mock_syscall(22u, (unsigned long)h, 0u, 0u, 0u, 0u);
}

static void test_mapping_outlives_the_file_handle(void)
{
    memset(g_backing, 0, sizeof(g_backing));
    memcpy(g_backing, "AAAABBBB", 8u);
    g_backing_size = 8u;
    g_fail_write = 0;
    memset(g_handles, 0, sizeof(g_handles));

    /* The usual mmap wrapper: map, close the file, store, unmap. */
    HANDLE f = (HANDLE)(long)open_handle(3u);
    HANDLE m = CreateFileMappingA(f, (void*)0, 0x04u, 0u, 0u, (const char*)0);
    char* v = (char*)MapViewOfFile(m, 0x0002u, 0u, 0u, 0u);
    W2A_EXPECT(v != (char*)0);
    if (v == (char*)0)
        return;
    close_file(f);
    v[0] = 'X';
    W2A_EXPECT(UnmapViewOfFile(v) == 1);
    W2A_EXPECT(memcmp(g_backing, "XAAABBBB", 8u) == 0);
    k32_32_close_mapping((unsigned)(unsigned long)m);
    W2A_EXPECT(open_handles() == 0);

    /* A view is read from the file when it is made, also a read-only one. */
    f = (HANDLE)(long)open_handle(0u);
    m = CreateFileMappingA(f, (void*)0, 0x02u /* PAGE_READONLY */, 0u, 0u, (const char*)0);
    close_file(f);
    v = (char*)MapViewOfFile(m, 0x0004u /* FILE_MAP_READ */, 0u, 0u, 0u);
    W2A_EXPECT(v != (char*)0 && memcmp(v, "XAAABBBB", 8u) == 0);
    W2A_EXPECT(UnmapViewOfFile(v) == 1);
    k32_32_close_mapping((unsigned)(unsigned long)m);
    W2A_EXPECT(open_handles() == 0);

    /* The views outlive the mapping handle, and the last one ends it. */
    f = (HANDLE)(long)open_handle(0u);
    m = CreateFileMappingA(f, (void*)0, 0x04u, 0u, 0u, (const char*)0);
    v = (char*)MapViewOfFile(m, 0x0002u, 0u, 0u, 4u);
    char* const v2 = (char*)MapViewOfFile(m, 0x0002u, 0u, 4u, 4u);
    W2A_EXPECT(v != (char*)0 && v2 != (char*)0);
    if (v == (char*)0 || v2 == (char*)0)
        return;
    close_file(f);
    k32_32_close_mapping((unsigned)(unsigned long)m);
    k32_32_close_mapping((unsigned)(unsigned long)m); /* twice: no second close */
    W2A_EXPECT(open_handles() == 1);
    v[1] = 'Y';
    v2[3] = 'Z';
    W2A_EXPECT(UnmapViewOfFile(v) == 1);
    W2A_EXPECT(open_handles() == 1);
    W2A_EXPECT(UnmapViewOfFile(v2) == 1);
    W2A_EXPECT(memcmp(g_backing, "XYAABBBZ", 8u) == 0);
    W2A_EXPECT(open_handles() == 0);
}

static void test_failed_mapping_keeps_no_handle(void)
{
    memset(g_handles, 0, sizeof(g_handles));
    g_backing_size = 8u;
    const HANDLE f = (HANDLE)(long)open_handle(0u);

    /* Every mapping slot taken by a mapping without a file. */
    HANDLE taken[16];
    for (int i = 0; i < 16; ++i)
        taken[i] = CreateFileMappingA((HANDLE)-1, (void*)0, 0x04u, 0u, 16u, (const char*)0);
    g_last_err = 0u;
    W2A_EXPECT(CreateFileMappingA(f, (void*)0, 0x04u, 0u, 0u, (const char*)0) == (HANDLE)0);
    W2A_EXPECT(g_last_err == 8u && open_handles() == 1);
    for (int i = 0; i < 16; ++i)
        k32_32_close_mapping((unsigned)(unsigned long)taken[i]);

    /* The process has no file handle left: refused at once, not lost later. */
    while (open_handle(0u) > 0)
    {
    }
    g_last_err = 0u;
    W2A_EXPECT(CreateFileMappingA(f, (void*)0, 0x04u, 0u, 0u, (const char*)0) == (HANDLE)0);
    W2A_EXPECT(g_last_err == 8u && open_handles() == 16);

    /* A closed file cannot be mapped. */
    close_file(f);
    g_last_err = 0u;
    W2A_EXPECT(CreateFileMappingA(f, (void*)0, 0x04u, 0u, 16u, (const char*)0) == (HANDLE)0);
    W2A_EXPECT(g_last_err == 6u && open_handles() == 15);
}

static void test_all_access_view_is_written_back(void)
{
    memset(g_backing, 0x33, sizeof(g_backing));
    g_backing_size = 64u;
    HANDLE hf = (HANDLE)(unsigned long)0x1100u;

    HANDLE hm = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 64u, (const char*)0);
    unsigned char* v = (unsigned char*)MapViewOfFile(hm, 0xF001Fu /* FILE_MAP_ALL_ACCESS */, 0u, 0u, 16u);
    W2A_EXPECT(v != (unsigned char*)0);
    if (v)
    {
        v[3] = 0x77;
        W2A_EXPECT(UnmapViewOfFile(v) == 1);
    }
    W2A_EXPECT(g_backing[3] == 0x77);
    k32_32_close_mapping((unsigned)(unsigned long)hm);
}

static void test_views_that_cannot_be_made_fail(void)
{
    g_backing_size = 64u;
    HANDLE hf = (HANDLE)(unsigned long)0x1100u;

    HANDLE big = CreateFileMappingA(hf, (void*)0, 0x02u, 0u, 65u * 1024u * 1024u, (const char*)0);
    g_last_err = 0;
    W2A_EXPECT(MapViewOfFile(big, 0x0004u /* FILE_MAP_READ */, 0u, 0u, 0u) == (void*)0);
    W2A_EXPECT(g_last_err == 8u /* ERROR_NOT_ENOUGH_MEMORY */);
    k32_32_close_mapping((unsigned)(unsigned long)big);

    HANDLE hm = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 64u, (const char*)0);
    g_fail_read = 1;
    g_last_err = 0;
    W2A_EXPECT(MapViewOfFile(hm, 0x0002u, 0u, 0u, 16u) == (void*)0);
    W2A_EXPECT(g_last_err != 0u);
    g_fail_read = 0;
    k32_32_close_mapping((unsigned)(unsigned long)hm);

    /* A read error after the first 4 KiB is an error too, not a zero tail. */
    g_backing_size = 6000u;
    hm = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 0u, (const char*)0);
    g_reads_before_failure = 1;
    g_last_err = 0;
    W2A_EXPECT(MapViewOfFile(hm, 0x0002u, 0u, 0u, 0u) == (void*)0);
    W2A_EXPECT(g_last_err == 5u /* ERROR_ACCESS_DENIED */);
    g_reads_before_failure = -1;
    k32_32_close_mapping((unsigned)(unsigned long)hm);
}

/* None of the mapping calls may move the program's file cursor, wherever it
 * is: a position of 2 GiB or more is legal and is negative as an int. */
static void test_mapping_keeps_a_high_cursor(void)
{
    static const unsigned long long kCursors[] = {0ull,          0x7FFFFFFFull, 0x80000000ull,
                                                  0x90000000ull, 0xFFFFFFFFull, 0x100000003ull};
    HANDLE hf = (HANDLE)(unsigned long)0x1100u;
    for (unsigned i = 0; i < sizeof(kCursors) / sizeof(kCursors[0]); ++i)
    {
        const unsigned long long cursor = kCursors[i];
        memset(g_backing, 'a', sizeof(g_backing));
        g_backing_size = 16u;
        g_backing_cursor = cursor;
        HANDLE hm = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 48u, (const char*)0);
        W2A_EXPECT(hm != (HANDLE)0 && g_backing_size == 48u);
        W2A_EXPECT(g_backing_cursor == cursor);
        g_backing_cursor = cursor;
        unsigned char* v = (unsigned char*)MapViewOfFile(hm, 0x0002u, 0u, 0u, 0u);
        W2A_EXPECT(g_backing_cursor == cursor);
        W2A_EXPECT(v != (unsigned char*)0 && v[15] == 'a' && v[16] == 0);
        if (v)
        {
            v[1] = 'F';
            g_backing_cursor = cursor;
            W2A_EXPECT(FlushViewOfFile(v, 0u) == 1 && g_backing[1] == 'F');
            W2A_EXPECT(g_backing_cursor == cursor);
            v[2] = 'U';
            g_backing_cursor = cursor;
            W2A_EXPECT(UnmapViewOfFile(v) == 1 && g_backing[2] == 'U');
            W2A_EXPECT(g_backing_cursor == cursor);
        }
        k32_32_close_mapping((unsigned)(unsigned long)hm);
    }
}

/* Views, write-back and growth at file positions of 2 GiB and more. */
static void test_mapping_at_high_file_offsets(void)
{
    /* Straddling 2 GiB, above it, and up to the last byte a 32-bit size names. */
    static const unsigned kOffsets[] = {0x7FFFFF00u, 0x80000000u, 0x90000000u, 0xFFFFE000u};
    HANDLE hf = (HANDLE)(unsigned long)0x1100u;
    for (unsigned i = 0; i < sizeof(kOffsets) / sizeof(kOffsets[0]); ++i)
    {
        const unsigned off = kOffsets[i];
        memset(g_backing, 'h', sizeof(g_backing));
        g_backing_base = off;
        g_backing_size = 0x100000010ull; /* the mapping covers its first 4 GiB - 1 */
        g_backing_cursor = 7u;
        HANDLE hm = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 0u, (const char*)0);
        g_last_err = 0;
        unsigned char* v = (unsigned char*)MapViewOfFile(hm, 0x0002u, 0u, off, 8191u);
        W2A_EXPECT(v != (unsigned char*)0);
        if (v)
        {
            W2A_EXPECT(v[0] == 'h' && v[4095] == 'h' && v[4096] == 0);
            v[0x100] = 'W';
            v[4095] = 'E';
            W2A_EXPECT(UnmapViewOfFile(v) == 1);
        }
        W2A_EXPECT(g_backing[0x100] == 'W' && g_backing[4095] == 'E' && g_backing[0xFF] == 'h');
        W2A_EXPECT(g_backing_cursor == 7u && g_backing_size == 0x100000010ull);
        k32_32_close_mapping((unsigned)(unsigned long)hm);
    }

    static const unsigned kOld[] = {0x7FFFF800u, 0x90000000u, 0xFFFFF000u};
    static const unsigned kNew[] = {0x80000800u, 0x90001801u, 0xFFFFFFFFu};
    for (unsigned i = 0; i < sizeof(kOld) / sizeof(kOld[0]); ++i)
    {
        memset(g_backing, 'h', sizeof(g_backing));
        g_backing_base = kOld[i] - 16u;
        g_backing_size = kOld[i];
        g_last_err = 0;
        HANDLE hm = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, kNew[i], (const char*)0);
        W2A_EXPECT(hm != (HANDLE)0 && g_last_err == 0u);
        W2A_EXPECT(g_backing_size == kNew[i]);
        W2A_EXPECT(g_backing[15] == 'h' && g_backing[16] == 0);
        k32_32_close_mapping((unsigned)(unsigned long)hm);
    }
    g_backing_base = 0;
}

/* A positional write leaves no hole, so a change behind the end of the file
 * needs the gap filled first: an empty file, or one cut short under its view. */
static void test_change_behind_the_end_of_file(void)
{
    HANDLE hf = (HANDLE)(unsigned long)0x1100u;
    memset(g_backing, 'x', sizeof(g_backing));
    g_backing_size = 0u;
    HANDLE hm = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 0u, (const char*)0);
    unsigned char* v = (unsigned char*)MapViewOfFile(hm, 0x0002u, 0u, 100u, 16u);
    W2A_EXPECT(v != (unsigned char*)0);
    if (v)
    {
        v[5] = 'P';
        W2A_EXPECT(FlushViewOfFile(v, 0u) == 1);
        W2A_EXPECT(g_backing_size == 106u && g_backing[0] == 0 && g_backing[104] == 0 && g_backing[105] == 'P');
        g_backing_size = 3u;
        v[7] = 'Q';
        W2A_EXPECT(FlushViewOfFile(v, 0u) == 1);
        W2A_EXPECT(g_backing_size == 108u && g_backing[3] == 0 && g_backing[106] == 0 && g_backing[107] == 'Q');
        g_backing_size = 3u;
        v[8] = 'R';
        g_fail_write = 1;
        g_last_err = 0;
        W2A_EXPECT(UnmapViewOfFile(v) == 0 && g_last_err == 29u /* ERROR_WRITE_FAULT */);
        g_fail_write = 0;
    }
    k32_32_close_mapping((unsigned)(unsigned long)hm);
}

/* SetEndOfFile cuts at the cursor. 4 GiB and more does not fit the argument of
 * SYS_FILE_TRUNCATE from PE32: refuse, never cut at the low 32 bits. */
static void test_set_end_of_file_at_a_high_cursor(void)
{
    static const unsigned kCuts[] = {0u, 0x7FFFFFFFu, 0x80000000u, 0x90000000u, 0xFFFFFFFFu};
    HANDLE hf = (HANDLE)(unsigned long)0x1100u;
    for (unsigned i = 0; i < sizeof(kCuts) / sizeof(kCuts[0]); ++i)
    {
        g_backing_size = 0x100001000ull;
        g_backing_cursor = kCuts[i];
        W2A_EXPECT(SetEndOfFile(hf) == 1);
        W2A_EXPECT(g_backing_size == kCuts[i] && g_backing_cursor == kCuts[i]);
    }
    g_backing_size = 0x100001000ull;
    g_backing_cursor = 0x100000100ull;
    g_last_err = 0;
    W2A_EXPECT(SetEndOfFile(hf) == 0);
    W2A_EXPECT(g_last_err == 50u /* ERROR_NOT_SUPPORTED */);
    W2A_EXPECT(g_backing_size == 0x100001000ull && g_backing_cursor == 0x100000100ull);
    g_handles[0].open = 0;
    g_last_err = 0;
    W2A_EXPECT(SetEndOfFile(hf) == 0 && g_last_err == 6u /* ERROR_INVALID_HANDLE */);
    g_handles[0].open = 1;
}

static void test_flush_view(void)
{
    memset(g_backing, 0x44, sizeof(g_backing));
    g_backing_size = 64u;
    HANDLE hf = (HANDLE)(unsigned long)0x1100u;

    HANDLE hm = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 64u, (const char*)0);
    unsigned char* v = (unsigned char*)MapViewOfFile(hm, 0x0002u, 0u, 0u, 16u);
    W2A_EXPECT(v != (unsigned char*)0);
    if (!v)
        return;
    k32_32_close_mapping((unsigned)(unsigned long)hm);

    v[2] = 0x55;
    W2A_EXPECT(FlushViewOfFile(v + 1, 0u) == 1);
    W2A_EXPECT(g_backing[2] == 0x55);
    v[4] = 0x66;
    k32_32_flush_views(); /* the ExitProcess path */
    W2A_EXPECT(g_backing[4] == 0x66);
    g_last_err = 0;
    W2A_EXPECT(FlushViewOfFile((const void*)0, 0u) == 0);
    W2A_EXPECT(g_last_err == 487u /* ERROR_INVALID_ADDRESS */);

    W2A_EXPECT(UnmapViewOfFile(v) == 1);
    W2A_EXPECT(open_handles() == 1); /* the mapping's own handle is closed again */
}

/* ExitProcess while another thread is in MapViewOfFile: that view has its file
 * and its kept copy already, but no address yet. */
static void test_exit_skips_a_view_being_made(void)
{
    static unsigned char kept[16];
    s_map_views[31].hfile = (HANDLE)(unsigned long)0x1100u;
    s_map_views[31].baseline = kept;
    s_map_views[31].file_offset = 0u;
    s_map_views[31].size = sizeof(kept);
    s_map_views[31].writable = 1;
    s_map_views[31].base = (void*)0;
    s_map_views[31].in_use = 1;
    k32_32_flush_views();
    s_map_views[31].in_use = 0;
    s_map_views[31].baseline = (unsigned char*)0;
    s_map_views[31].hfile = (HANDLE)-1;
}

/* Unmap and ExitProcess write what the program changed through the view, not
 * the whole private copy: anything written to the file since stays. */
static void test_write_back_keeps_newer_file_data(void)
{
    memset(g_backing, 'a', sizeof(g_backing));
    g_backing_size = 64u;
    HANDLE hf = (HANDLE)(unsigned long)0x1100u;

    HANDLE hm = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 64u, (const char*)0);
    unsigned char* v = (unsigned char*)MapViewOfFile(hm, 0x0002u, 0u, 0u, 0u);
    unsigned char* v2 = (unsigned char*)MapViewOfFile(hm, 0x0002u, 0u, 0u, 0u);
    W2A_EXPECT(v != (unsigned char*)0 && v2 != (unsigned char*)0);
    if (!v || !v2)
        return;
    g_backing[10] = 'W'; /* WriteFile after the views were made */
    v[1] = 'Z';
    v2[40] = 'B';
    v[5] = 'F';
    W2A_EXPECT(FlushViewOfFile(v, 0u) == 1);
    g_backing[5] = 'N'; /* newer than the flush */
    v[6] = 'G';
    k32_32_flush_views();
    W2A_EXPECT(UnmapViewOfFile(v) == 1);
    W2A_EXPECT(UnmapViewOfFile(v2) == 1);
    W2A_EXPECT(g_backing[10] == 'W' && g_backing[5] == 'N');
    W2A_EXPECT(g_backing[1] == 'Z' && g_backing[6] == 'G' && g_backing[40] == 'B');
    k32_32_close_mapping((unsigned)(unsigned long)hm);

    /* A mapping longer than the file grows the file when it is made. */
    g_backing_size = 16u;
    g_backing_cursor = 3u;
    hm = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 48u, (const char*)0);
    W2A_EXPECT(hm != (HANDLE)0);
    W2A_EXPECT(g_backing_size == 48u && g_backing[16] == 0 && g_backing[47] == 0);
    W2A_EXPECT(g_backing_cursor == 3u);
    k32_32_close_mapping((unsigned)(unsigned long)hm);
}

/* Growing a file for a mapping uses the kernel's 4096-byte stage, and a write
 * refused from the start is a lack of access, not a full disk. */
static void test_mapping_growth_cost_and_refusal(void)
{
    memset(g_backing, 'a', sizeof(g_backing));
    HANDLE hf = (HANDLE)(unsigned long)0x1100u;

    g_backing_size = 0u;
    g_write_calls = 0;
    HANDLE hm = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 4096u, (const char*)0);
    W2A_EXPECT(hm != (HANDLE)0);
    W2A_EXPECT(g_backing_size == 4096u && g_backing[0] == 0 && g_backing[4095] == 0);
    W2A_EXPECT(g_write_calls == 1);
    k32_32_close_mapping((unsigned)(unsigned long)hm);

    g_backing_size = 16u;
    g_fail_write = 1; /* a handle opened without write access */
    g_last_err = 0;
    W2A_EXPECT(CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 64u, (const char*)0) == (HANDLE)0);
    W2A_EXPECT(g_last_err == 5u /* ERROR_ACCESS_DENIED */);
    W2A_EXPECT(open_handles() == 1);
    g_fail_write = 0;
}

static void test_find_matches_dotless_names(void)
{
    unsigned char fd[320];
    HANDLE h = FindFirstFileA("C:\\lib\\*.*", fd);
    W2A_EXPECT(h != (HANDLE)-1);
    W2A_EXPECT(h == (HANDLE)-1 || strcmp((const char*)fd + 44, "encodings") == 0);
    if (h != (HANDLE)-1)
        (void)FindClose(h);
}

static int g_fls_callbacks = 0;
static void* g_fls_value = 0;
static void fls_callback(void* value)
{
    ++g_fls_callbacks;
    g_fls_value = value;
}

static void test_startup_set(void)
{
    static unsigned long long head;
    InitializeSListHead(&head);
    W2A_EXPECT(InterlockedPopEntrySList(&head) == (void*)0);
    W2A_EXPECT(InterlockedPushEntrySList(&head, &g_sl_arena[2]) == (void*)0);
    W2A_EXPECT(InterlockedPushEntrySList(&head, &g_sl_arena[5]) == (void*)&g_sl_arena[2]);
    W2A_EXPECT(QueryDepthSList(&head) == 2u);
    W2A_EXPECT(InterlockedPopEntrySList(&head) == (void*)&g_sl_arena[5]);
    W2A_EXPECT(InterlockedFlushSList(&head) == (void*)&g_sl_arena[2]);
    W2A_EXPECT(QueryDepthSList(&head) == 0u && InterlockedPopEntrySList(&head) == (void*)0);

    const DWORD a = FlsAlloc(fls_callback);
    const DWORD b = FlsAlloc(fls_callback);
    W2A_EXPECT(a != 0xFFFFFFFFu && b != a);
    W2A_EXPECT(FlsSetValue(a, &head) == 1 && FlsGetValue(a) == (void*)&head);
    k32_32_fls_thread_exit();
    W2A_EXPECT(g_fls_callbacks == 1 && g_fls_value == (void*)&head && FlsGetValue(a) == (void*)0);
    W2A_EXPECT(FlsSetValue(b, &head) == 1 && FlsFree(b) == 1 && g_fls_callbacks == 2);
    g_last_err = 0;
    W2A_EXPECT(FlsFree(b) == 0 && g_last_err == 87u);

    static const wchar_t16 kGlob[] = {'C', ':', '\\', 'l', 'i', 'b', '\\', '*', '.', '*', 0};
    static const wchar_t16 kBad[] = {'C', ':', '\\', 0x0141u, 0};
    static const wchar_t16 kFile[] = {'C', ':', '\\', 'd', '\\', 'f', 0};
    unsigned char fd[592];
    HANDLE h = FindFirstFileExW(kGlob, 0, fd, 0, (void*)0, 0u);
    W2A_EXPECT(h != (HANDLE)-1);
    const wchar_t16* name = (const wchar_t16*)(fd + 44);
    W2A_EXPECT(name[0] == 'e' && name[8] == 's' && name[9] == 0 && fd[0] == 0x10u);
    if (h != (HANDLE)-1)
        (void)FindClose(h);
    g_unlink_calls = 0;
    W2A_EXPECT(DeleteFileW(kBad) == 0 && g_last_err == 123u && g_unlink_calls == 0);
    W2A_EXPECT(DeleteFileW(kFile) == 1 && strcmp(g_last_path, "/disk/0/d/f") == 0);
    W2A_EXPECT(CreateDirectoryW(kFile, (void*)0) == 1);

    wchar_t16 full[16];
    wchar_t16* part = 0;
    W2A_EXPECT(GetFullPathNameW(kFile, 0u, (wchar_t16*)0, (wchar_t16**)0) == 7u);
    W2A_EXPECT(GetFullPathNameW(kFile, 16u, full, &part) == 6u && part == full + 5 && full[5] == 'f');
    static const wchar_t16 kAbc[] = {'a', 'b', 'c', 0};
    static const wchar_t16 kAbd[] = {'a', 'b', 'd', 0};
    W2A_EXPECT(lstrcmpW(kAbc, kAbd) == -1 && lstrlenW(kAbc) == 3 && lstrcmpA("b", "a") == 1);
}

/* As Windows: FILE_MAP_WRITE decides. FILE_MAP_ALL_ACCESS contains bit 0 too,
 * and its changes were dropped with a success. */
static void test_view_access_values(void)
{
    static const DWORD kAccess[] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 0xF001Fu};
    const HANDLE hf = (HANDLE)(unsigned long)0x1100u;
    for (unsigned i = 0; i < sizeof(kAccess) / sizeof(kAccess[0]); ++i)
    {
        const int writes = (kAccess[i] & 2u) != 0u;
        memcpy(g_backing, "0123456789", 10u);
        g_backing_size = 10u;
        HANDLE h = CreateFileMappingA(hf, (void*)0, 0x04u /* PAGE_READWRITE */, 0u, 0u, (const char*)0);
        unsigned char* const v = (unsigned char*)MapViewOfFile(h, kAccess[i], 0u, 0u, 0u);
        W2A_EXPECT(v != (unsigned char*)0);
        if (v)
        {
            v[0] = 'A';
            W2A_EXPECT(UnmapViewOfFile(v) == 1);
        }
        W2A_EXPECT(memcmp(g_backing, writes ? "A123456789" : "0123456789", 10u) == 0);
        k32_32_close_mapping((unsigned)(unsigned long)h);

        /* PAGE_WRITECOPY and PAGE_READONLY never write, so they grant no write access. */
        for (DWORD prot = 0x02u; prot <= 0x08u; prot += 0x06u)
        {
            h = CreateFileMappingA(hf, (void*)0, prot, 0u, 0u, (const char*)0);
            g_last_err = 0;
            unsigned char* const c = (unsigned char*)MapViewOfFile(h, kAccess[i], 0u, 0u, 0u);
            W2A_EXPECT(writes ? c == (unsigned char*)0 && g_last_err == 5u : c != (unsigned char*)0);
            if (c)
                UnmapViewOfFile(c);
            k32_32_close_mapping((unsigned)(unsigned long)h);
        }
        W2A_EXPECT(open_handles() == 1);
    }
}

static HANDLE g_race_mapping;
static unsigned char* g_race_view;
static void map_another_view(void)
{
    g_race_view = (unsigned char*)MapViewOfFile(g_race_mapping, 0x0002u, 0u, 0u, 0u);
}

/* Two threads map a view at the same time: each gets its own entry and both
 * views write back. */
static void test_two_views_at_once(void)
{
    memcpy(g_backing, "0123456789", 10u);
    g_backing_size = 10u;
    g_race_view = (unsigned char*)0;
    g_race_mapping = CreateFileMappingA((HANDLE)(unsigned long)0x1100u, (void*)0, 0x04u, 0u, 0u, (const char*)0);
    g_on_read = map_another_view;
    unsigned char* const v = (unsigned char*)MapViewOfFile(g_race_mapping, 0x0002u, 0u, 0u, 0u);
    W2A_EXPECT(v != (unsigned char*)0 && g_race_view != (unsigned char*)0 && v != g_race_view);
    if (v && g_race_view && v != g_race_view)
    {
        v[0] = 'A';
        g_race_view[9] = 'B';
        W2A_EXPECT(UnmapViewOfFile(g_race_view) == 1 && UnmapViewOfFile(v) == 1);
        W2A_EXPECT(memcmp(g_backing, "A12345678B", 10u) == 0);
    }
    k32_32_close_mapping((unsigned)(unsigned long)g_race_mapping);
    W2A_EXPECT(open_handles() == 1);
}

/* A failed GetComputerNameA says why, and leaves the buffer alone. */
static void test_computer_name_errors(void)
{
    char name[16];
    DWORD size = 3u;
    memset(name, 0x5A, sizeof(name));
    g_last_err = 0;
    W2A_EXPECT(GetComputerNameA(name, &size) == 0);
    W2A_EXPECT(size == 7u && name[0] == 0x5A);
    W2A_EXPECT(g_last_err == 111u /* ERROR_BUFFER_OVERFLOW */);
    g_last_err = 0;
    W2A_EXPECT(GetComputerNameA(name, (DWORD*)0) == 0);
    W2A_EXPECT(g_last_err == 87u /* ERROR_INVALID_PARAMETER */);
    size = sizeof(name);
    W2A_EXPECT(GetComputerNameA(name, &size) == 1);
    W2A_EXPECT(size == 6u && strcmp(name, "DUETOS") == 0 && name[7] == 0x5A);
}

/* The view table: a view that cannot be made gives its entry and its hold on
 * the file back, 32 views fit, and the 33rd is refused without a leak. */
static void test_view_table_limits(void)
{
    const HANDLE hf = (HANDLE)(unsigned long)0x1100u;
    unsigned char* views[32];
    memcpy(g_backing, "0123456789", 10u);
    g_backing_size = 10u;
    const HANDLE h = CreateFileMappingA(hf, (void*)0, 0x04u, 0u, 0u, (const char*)0);
    W2A_EXPECT(h != (HANDLE)0 && open_handles() == 2);
    for (int i = 0; i < 40; ++i)
    {
        g_fail_read = 1;
        W2A_EXPECT(MapViewOfFile(h, 0x0002u, 0u, 0u, 0u) == (void*)0);
        g_fail_read = 0;
    }
    int made = 0;
    for (int i = 0; i < 32; ++i)
    {
        views[i] = (unsigned char*)MapViewOfFile(h, 0x0002u, 0u, 0u, 0u);
        made += views[i] != (unsigned char*)0;
    }
    W2A_EXPECT(made == 32);
    g_last_err = 0;
    W2A_EXPECT(MapViewOfFile(h, 0x0002u, 0u, 0u, 0u) == (void*)0 && g_last_err == 8u);
    /* The views keep the file after the mapping handle is gone. */
    k32_32_close_mapping((unsigned)(unsigned long)h);
    W2A_EXPECT(open_handles() == 2);
    for (int i = 0; i < 32; ++i)
    {
        if (views[i])
        {
            views[i][i % 10] = (unsigned char)('a' + i % 10);
            W2A_EXPECT(UnmapViewOfFile(views[i]) == 1);
        }
    }
    W2A_EXPECT(memcmp(g_backing, "abcdefghij", 10u) == 0);
    W2A_EXPECT(open_handles() == 1);
}

/* The real one is in kernel32_32_fs.c; here every directory exists. */
DWORD GetFileAttributesA(const char* name)
{
    return name[0] != '\0' ? 0x10u : 0xFFFFFFFFu;
}
static void name_delete(const char* name)
{
    (void)DeleteFileA(name);
}
static void name_mkdir(const char* name)
{
    (void)CreateDirectoryA(name, (void*)0);
}
static void name_find(const char* name)
{
    unsigned char fd[320];
    const HANDLE h = FindFirstFileA(name, fd);
    if (h != (HANDLE)-1)
        (void)FindClose(h);
}
static void name_chdir(const char* name)
{
    char now[600];
    char kpath[600];
    if (SetCurrentDirectoryA(name) && GetCurrentDirectoryA(sizeof(now), now) < sizeof(now))
    {
        kpath_of_full(now, kpath);
        name_seen(kpath, strlen(kpath));
    }
}
static void name_temp(const char* name)
{
    char out[260];
    char kpath[600];
    if (GetTempFileNameA(name, "pre", 1u, out) == 0u)
        return;
    *strrchr(out, '\\') = '\0';
    strcat(out, "\\");
    kpath_of_full(out, kpath);
    name_seen(kpath, strlen(kpath));
}
static void no_reset(void) {}
/* Every name means the file the PE32+ kernel32 takes it for. */
static void test_names(void)
{
    static const RuntimeCall kCalls[] = {
        {"DeleteFileA", name_delete, 0, 0, 0},      {"CreateDirectoryA", name_mkdir, 1, 0, 0},
        {"FindFirstFileA", name_find, 0, 1, 0},     {"SetCurrentDirectoryA", name_chdir, 1, 0, 127},
        {"GetTempFileNameA", name_temp, 1, 0, 246},
    };
    char full[64];
    check_runtime_names(kCalls, 5, DUET_PROCESS_DIRECTORY_SLOT, no_reset);
    W2A_EXPECT(SetCurrentDirectoryA("D:\\work") == 1);
    W2A_EXPECT(GetFullPathNameA("sub\\..\\x.", sizeof(full), full, (char**)0) == 9u &&
               strcmp(full, "D:\\work\\x") == 0);
    W2A_EXPECT(SetCurrentDirectoryA("C:\\") == 1);
}

int main(void)
{
    test_fatal_app_exit_ends_the_process();
    test_unified_drive_paths_and_overflow();
    test_file_mapping_writeback_and_guards();
    test_all_access_view_is_written_back();
    test_views_that_cannot_be_made_fail();
    test_exit_skips_a_view_being_made();
    test_flush_view();
    test_write_back_keeps_newer_file_data();
    test_mapping_growth_cost_and_refusal();
    test_mapping_keeps_a_high_cursor();
    test_mapping_at_high_file_offsets();
    test_change_behind_the_end_of_file();
    test_set_end_of_file_at_a_high_cursor();
    test_find_matches_dotless_names();
    test_startup_set();
    test_view_access_values();
    test_two_views_at_once();
    test_view_table_limits();
    test_computer_name_errors();
    /* These two start from an empty handle table. */
    test_mapping_outlives_the_file_handle();
    test_failed_mapping_keeps_no_handle();
    test_names();
    return w2a_finish("dp_win32_kernel32_32");
}
