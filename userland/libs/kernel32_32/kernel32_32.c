/*
 * userland/libs/kernel32_32/kernel32_32.c
 *
 * Freestanding DuetOS kernel32.dll (i386 / PE32 variant) — ring-3
 * 32-bit code that implements the minimum Win32 entry surface a
 * PE32 image is likely to import.
 *
 * Companion to userland/libs/kernel32/kernel32.c (the PE32+ x86_64
 * variant). Both share the kernel-side syscall table (SYS_EXIT=0,
 * SYS_GETPID=1, SYS_GETPROCID=8, SYS_GETLASTERROR=9,
 * SYS_SETLASTERROR=10, ...) but use different ABIs to invoke it.
 *
 * Native 32-bit syscall ABI (mirrors Linux i386 because that's the
 * register set the i386 architecture exposes):
 *     int $0x80
 *     eax = syscall number
 *     ebx = arg1, ecx = arg2, edx = arg3, esi = arg4, edi = arg5, ebp = arg6
 *     eax = return value on exit
 *
 * The kernel's isr_common detects a 32-bit caller via CS=0x3B in the
 * trap frame and remaps these into the SysV AMD64 slots the C++
 * SyscallDispatch expects — see kernel/arch/x86_64/exceptions.S.
 *
 * Build target: i686-pc-windows-msvc (clang --target plus lld-link
 * /machine:x86 /dll /noentry /nodefaultlib). Result is a PE32 (i386)
 * DLL with Machine=0x014C, OptHdrMagic=0x10B.
 *
 * Layer-4 minimum surface: just the calls pe32_smoke uses. Future
 * slices grow this to the full ~150-export kernel32 footprint.
 *
 * File I/O (CreateFile / ReadFile / SetFilePointer / GetFileSize /
 * GetFileAttributes) lives in the sibling TU kernel32_32_fs.c; the
 * typedefs and syscall trampolines both TUs use live in
 * kernel32_32_internal.h.
 */

#include "kernel32_32_internal.h"
#include "kernel32_32_xfer.h"
#include "../common/pe_module_name.h"
#include "kernel32_32_paths.h"

/* ------------------------------------------------------------------
 * Process terminators (SYS_PROCESS_TERMINATE, duet32_process_exit.h)
 * ------------------------------------------------------------------ */

__declspec(dllexport) WIN32_NORETURN void __stdcall ExitProcess(UINT uExitCode)
{
    k32_32_flush_views();
    duet32_process_exit(uExitCode);
}

/* The kernel decides what the handle allows. On the caller's own process this
 * does not return; for another one it returns the number of threads it
 * signalled, or an NTSTATUS error. */
__declspec(dllexport) BOOL __stdcall TerminateProcess(HANDLE hProcess, UINT uExitCode)
{
    const int rv = duet_syscall2(145 /* SYS_PROCESS_TERMINATE */, (unsigned)(unsigned long)hProcess, uExitCode);
    return ((unsigned)rv & 0xC0000000u) != 0xC0000000u;
}

/* ------------------------------------------------------------------
 * Process / thread identity (syscall-backed)
 * ------------------------------------------------------------------ */

__declspec(dllexport) DWORD __stdcall GetCurrentProcessId(void)
{
    return (DWORD)duet_syscall0(8 /* SYS_GETPROCID */);
}

__declspec(dllexport) DWORD __stdcall GetCurrentThreadId(void)
{
    return (DWORD)duet_syscall0(1 /* SYS_GETPID */);
}

/* ------------------------------------------------------------------
 * Pseudo-handles (constant returns)
 * ------------------------------------------------------------------ */

__declspec(dllexport) HANDLE __stdcall GetCurrentProcess(void)
{
    return (HANDLE)(unsigned)-1;
}

__declspec(dllexport) HANDLE __stdcall GetCurrentThread(void)
{
    return (HANDLE)(unsigned)-2;
}

/* ------------------------------------------------------------------
 * Last-error slot (syscall-backed)
 * ------------------------------------------------------------------ */

__declspec(dllexport) DWORD __stdcall GetLastError(void)
{
    return (DWORD)duet_syscall0(9 /* SYS_GETLASTERROR */);
}

__declspec(dllexport) void __stdcall SetLastError(DWORD err)
{
    duet_syscall1(10 /* SYS_SETLASTERROR */, err);
}

/* ------------------------------------------------------------------
 * Standard-handle + console output
 *
 * GetStdHandle returns the magic sentinel values Windows itself
 * returns: STD_OUTPUT_HANDLE = (HANDLE)-11, STD_INPUT_HANDLE =
 * (HANDLE)-10, STD_ERROR_HANDLE = (HANDLE)-12. WriteFile recognises
 * those exact values and routes to SYS_WRITE(fd=1).
 * ------------------------------------------------------------------ */

__declspec(dllexport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle)
{
    /* Check whether the parent supplied an inheritable stdio handle via
     * CreateProcess(STARTF_USESTDHANDLES) through SYS_GET_INHERITED_STD
     * (191). Otherwise fall back to the legacy pseudo-handle sentinel:
     *   (DWORD)-11 = 0xFFFFFFF5 -> STD_OUTPUT_HANDLE
     *   (DWORD)-12 = 0xFFFFFFF4 -> STD_ERROR_HANDLE
     *   (DWORD)-10 = 0xFFFFFFF6 -> STD_INPUT_HANDLE */
    int idx = -1;
    if (nStdHandle == 0xFFFFFFF6u)
        idx = 0;
    else if (nStdHandle == 0xFFFFFFF5u)
        idx = 1;
    else if (nStdHandle == 0xFFFFFFF4u)
        idx = 2;
    if (idx >= 0)
    {
        const int rv = duet_syscall1(191 /* SYS_GET_INHERITED_STD */, (unsigned)idx);
        if (rv > 0 && rv != -1)
            return (HANDLE)(unsigned long)(unsigned)rv;
    }
    return (HANDLE)(unsigned)nStdHandle;
}

/* WriteFile dispatches by handle kind, mirroring the 64-bit kernel32:
 *   - opaque kernel file handles keep a low tag in 0x100..0x10F and
 *     carry a non-zero generation in bits 12..30. CreateFile* obtains
 *     them through SYS_FILE_OPEN / SYS_FILE_CREATE; valid handles route
 *     to SYS_FILE_WRITE, which walks
 *     the per-handle cursor under the kCapFsWrite gate.
 *   - the three std handles → SYS_WRITE(fd=1).
 *   - anything else → FALSE. No "dump it to stdout anyway" fallback:
 *     that masks stale-handle bugs in the caller.
 *
 * lpOverlapped on a kernel file handle completes synchronously at
 * OVERLAPPED.Offset through the positional SYS_FILE_WRITE_AT (no
 * per-handle lock, cursor untouched; see kernel32_32_fs.c::ReadFile for
 * the contract). Offset 0xFFFFFFFF:0xFFFFFFFF (FILE_WRITE_TO_END_OF_FILE)
 * is not a position: it appends at the current EOF, resolved through
 * SYS_FILE_FSTAT and written positionally so the cursor is left alone. A
 * byte stream (a pipe) keeps the cursor write. */
extern int Duet32OverlappedBegin(void* ov, unsigned* off_lo, unsigned* off_hi);
extern void Duet32OverlappedComplete(void* ov, unsigned status, unsigned bytes);
extern void Duet32OverlappedPostFile(unsigned h, void* ov, unsigned bytes);
extern void Duet32FileIoLock(unsigned h);
extern void Duet32FileIoUnlock(unsigned h);
__declspec(dllexport) BOOL __stdcall WriteFile(HANDLE h, const void* buf, DWORD n, DWORD* lpWritten, void* lpOverlapped)
{
    const unsigned h_low = (unsigned)(unsigned long)h;
    if (lpWritten != (DWORD*)0)
        *lpWritten = 0;

    if (Duet32IsFileHandle(h))
    {
        unsigned off_lo = 0u;
        unsigned off_hi = 0u;
        if (lpOverlapped != (void*)0)
            (void)Duet32OverlappedBegin(lpOverlapped, &off_lo, &off_hi);
        int frv;
        const int stream = Duet32HandleIsStream(h_low);
        int positional = !stream && lpOverlapped != (void*)0 && (off_lo & off_hi) != 0xFFFFFFFFu;
        // GAP: EOF append is size query + write, not atomic; two concurrent appenders can pick the same EOF - revisit with a kernel append-write op
        if (!stream && lpOverlapped != (void*)0 && !positional)
        {
            unsigned long long eof_size = 0ull;
            if (duet_syscall2(24 /* SYS_FILE_FSTAT */, h_low, (unsigned)(unsigned long)&eof_size) == 0)
            {
                off_lo = (unsigned)(eof_size & 0xFFFFFFFFull);
                off_hi = (unsigned)(eof_size >> 32);
                positional = 1;
            }
        }
        if (positional)
        {
            /* Positional: no cursor, so no per-handle lock. */
            frv = (int)Duet32FileTransfer(1, h_low, buf, n, 1, ((unsigned long long)off_hi << 32) | off_lo);
        }
        else if (stream)
        {
            /* No cursor to protect, and the write may wait for a reader. */
            frv = (int)Duet32FileTransfer(1, h_low, buf, n, 0, 0ULL);
        }
        else
        {
            /* Cursor write under the handle's lock (kernel32_32_fileio.h). */
            Duet32FileIoLock(h_low);
            frv = (int)Duet32FileTransfer(1, h_low, buf, n, 0, 0ULL);
            Duet32FileIoUnlock(h_low);
        }
        if (frv < 0)
        {
            unsigned status = 0xC0000001u; /* STATUS_UNSUCCESSFUL */
            unsigned state[4];
            if (stream && Duet32PipeState(h_low, (void*)0, 0u, state) == 0 && state[0] == 3u)
            {
                const int reader_gone = (state[1] & 3u) == 3u;
                status = reader_gone ? 0xC000014Bu /* STATUS_PIPE_BROKEN */ : 0xC0000022u /* STATUS_ACCESS_DENIED */;
                SetLastError(reader_gone ? 109 /* ERROR_BROKEN_PIPE */ : 5 /* ERROR_ACCESS_DENIED */);
            }
            if (lpOverlapped != (void*)0)
                Duet32OverlappedComplete(lpOverlapped, status, 0u);
            return 0;
        }
        if (lpWritten != (DWORD*)0)
            *lpWritten = (DWORD)frv;
        if (lpOverlapped != (void*)0)
        {
            Duet32OverlappedComplete(lpOverlapped, 0u, (unsigned)frv);
            Duet32OverlappedPostFile(h_low, lpOverlapped, (unsigned)frv);
        }
        return 1;
    }

    if (h_low != 0xFFFFFFF5u && h_low != 0xFFFFFFF4u && h_low != 0xFFFFFFF6u)
        return 0;

    const int rv = duet_syscall3(2 /* SYS_WRITE */, 1 /* fd=stdout */, (unsigned)(unsigned long)buf, n);
    if (lpWritten != (DWORD*)0)
        *lpWritten = rv >= 0 ? (DWORD)rv : 0;
    return rv >= 0 ? 1 : 0;
}

__declspec(dllexport) BOOL __stdcall WriteConsoleA(HANDLE hConsole, const void* buf, DWORD n, DWORD* lpWritten,
                                                   void* lpReserved)
{
    return WriteFile(hConsole, buf, n, lpWritten, lpReserved);
}

/* WriteConsoleW: same as A but each input char is a wchar_t16. Strip
 * to ASCII by taking the low byte; fine for ASCII/Latin-1 codepoints,
 * approximates the rest. (wchar_t16 comes from the internal header.) */
__declspec(dllexport) BOOL __stdcall WriteConsoleW(HANDLE hConsole, const wchar_t16* buf, DWORD n, DWORD* lpWritten,
                                                   void* lpReserved)
{
    (void)lpReserved;
    if (buf == (const wchar_t16*)0 || n == 0)
    {
        if (lpWritten != (DWORD*)0)
            *lpWritten = 0;
        return 1;
    }
    /* Stack-local 256-byte ASCII bounce. CRT writes are typically
     * line-at-a-time so a small cap suffices. */
    char ascii[256];
    DWORD cap = n > 256 ? 256 : n;
    for (DWORD i = 0; i < cap; ++i)
        ascii[i] = (char)(buf[i] & 0xFF);
    return WriteFile(hConsole, ascii, cap, lpWritten, (void*)0);
}

/* ------------------------------------------------------------------
 * Module-handle pseudo-API. Real Windows tracks LoadLibrary'd DLLs
 * per process; v0 returns sentinels:
 *   GetModuleHandleA(NULL)  -> the PE's ImageBase via SYS_DLL_BASE
 *   GetModuleHandleA(name)  -> the named DLL's load base, or NULL
 * Concrete callers (MSVC CRT, ntdll thunks) rely on these for the
 * "where am I" / "where's kernel32" boot-time queries.
 * ------------------------------------------------------------------ */

/* SYS_DLL_BASE_BY_NAME = 172 — kernel returns the loaded DLL's
 * post-ASLR base VA for the named module, or 0 if not loaded.
 * (This header said "= 79" until 2026-07-26 — stale residue from the
 * 2026-06-17 fix, which corrected the call below but not the comment
 * above it. 79 is SYS_WIN_SET_CURSOR.) */
__declspec(dllexport) HANDLE __stdcall GetModuleHandleA(const char* lpModuleName)
{
    /* SYS_DLL_BASE_BY_NAME (172): rdi = name ptr, rsi = name length.
     * A NULL/empty name returns the EXE image base, matching
     * GetModuleHandle(NULL) semantics and the 64-bit kernel32. (This
     * previously called syscall 79 — SYS_WIN_SET_CURSOR — with the name
     * pointer and no length, returning a garbage value the caller's CRT
     * then dereferenced as a module base.) */
    unsigned len = 0;
    if (lpModuleName != (const char*)0)
        while (lpModuleName[len] != 0)
            ++len;
    if (len > 63) /* cut to what the kernel takes it could be another module */
        return (HANDLE)0;
    return (HANDLE)(unsigned long)(unsigned)duet_syscall3(172 /* SYS_DLL_BASE_BY_NAME */,
                                                          (unsigned)(unsigned long)lpModuleName, len, 0);
}

__declspec(dllexport) HANDLE __stdcall GetModuleHandleW(const wchar_t16* lpModuleName)
{
    /* Flatten to ASCII for the syscall. The kernel's
     * SYS_DLL_BASE_BY_NAME takes an A-string. */
    if (lpModuleName == (const wchar_t16*)0)
        return GetModuleHandleA((const char*)0);
    char ascii[256];
    if (Duet32WideToAscii(lpModuleName, ascii, (int)sizeof(ascii)) == 0)
        return (HANDLE)0;
    return GetModuleHandleA(ascii);
}

/* GetProcAddress(hModule, lpProcName) - kernel asks the DLL loader
 * to look up `lpProcName` in `hModule`'s export table. Returns 0 on
 * miss; v0 callers (mostly LoadLibrary chasers) check for NULL.
 *
 * SYS_DLL_PROC_ADDRESS = 57: rdi = HMODULE (DLL base VA), rsi = user
 * VA of the NUL-terminated ASCII name. (This previously called
 * syscall 80, which is SYS_WIN_SET_CAPTURE, under a made-up name
 * "SYS_DLL_PROC_ADDR" that no enum entry ever had: every
 * GetProcAddress grabbed mouse capture for whatever HWND the module
 * base's bit pattern resembled, then returned the captured-HWND value
 * cast to FARPROC, so any dynamically-resolved call jumped to
 * garbage.) */
typedef void* FARPROC;
__declspec(dllexport) FARPROC __stdcall GetProcAddress(HANDLE hModule, const char* lpProcName)
{
    const int rv = duet_syscall2(57 /* SYS_DLL_PROC_ADDRESS */, (unsigned)(unsigned long)hModule,
                                 (unsigned)(unsigned long)lpProcName);
    return (FARPROC)(unsigned long)(unsigned)rv;
}

__declspec(dllexport) HANDLE __stdcall LoadLibraryA(const char* lpLibFileName)
{
    /* v0: defer to GetModuleHandleA — i.e., only DLLs that the
     * kernel preloaded are visible. Real LoadLibrary would chase
     * the named file via the FS. Acceptable v0 because every PE32
     * the kernel spawns has its preload set picked at spawn time. */
    return GetModuleHandleA(lpLibFileName);
}

__declspec(dllexport) HANDLE __stdcall LoadLibraryW(const wchar_t16* lpLibFileName)
{
    return GetModuleHandleW(lpLibFileName);
}

__declspec(dllexport) BOOL __stdcall FreeLibrary(HANDLE hLibModule)
{
    /* v0: no-op success. Preloaded DLLs live for the process
     * lifetime; releasing them mid-flight is a follow-up slice. */
    (void)hLibModule;
    return 1;
}

/* ------------------------------------------------------------------
 * Sleep / timing
 * ------------------------------------------------------------------ */

/* SYS_SLEEP_MS = 19 — rdi = milliseconds; the caller is moved to the
 * sleep queue and woken by the timer tick. rdi == 0 behaves like
 * SYS_YIELD.
 *
 * (This previously called syscall 11 under a made-up name "SYS_SLEEP"
 * that no enum entry ever had. 11 is SYS_HEAP_ALLOC, whose rdi is a
 * byte count — so every Sleep(ms) returned immediately without ever
 * blocking AND leaked an `ms`-byte heap allocation. A guest spin-loop
 * that paced itself with Sleep therefore burned its whole tick budget
 * while slowly exhausting its heap.) */
__declspec(dllexport) void __stdcall Sleep(DWORD dwMilliseconds)
{
    duet_syscall1(19 /* SYS_SLEEP_MS */, dwMilliseconds);
}

/* SYS_PERF_COUNTER = 13 — no args; returns the kernel tick counter,
 * which advances at 100 Hz. Win32 GetTickCount is milliseconds, so
 * scale by 10, exactly as the 64-bit GetTickCount64 does. Truncating
 * to DWORD is correct: Win32 documents GetTickCount as wrapping every
 * ~49.7 days.
 *
 * (This previously called syscall 70 under a made-up name
 * "SYS_GETTICKCOUNT" that no enum entry ever had. 70 is
 * SYS_WIN_GET_RECT, which expects rdi=HWND, rsi=selector, rdx=RECT* —
 * none of which were supplied, so the call returned a status flag
 * rather than a time and left the kernel reading a stale register as
 * the out-pointer.) */
__declspec(dllexport) DWORD __stdcall GetTickCount(void)
{
    return (DWORD)((unsigned)duet_syscall0(13 /* SYS_PERF_COUNTER */) * 10u);
}

/* ------------------------------------------------------------------
 * Heap — the handle-aware HEAPEX family, matching the 64-bit
 * kernel32 (userland/libs/kernel32/kernel32_sync.c) exactly:
 *
 *   SYS_HEAPEX_ALLOC   = 194 — rdi = heap handle (0 = default),
 *                              rsi = size.        Returns VA or 0.
 *   SYS_HEAPEX_FREE    = 195 — rdi = heap handle, rsi = ptr.
 *   SYS_HEAPEX_SIZE    = 196 — rdi = heap handle, rsi = ptr.
 *                              Returns payload bytes, 0 on bad ptr.
 *   SYS_HEAPEX_REALLOC = 197 — rdi = heap handle, rsi = ptr
 *                              (0 = alloc), rdx = new size
 *                              (0 = free). Returns new VA or 0.
 *
 * This whole block previously called syscalls 71 and 72 under the
 * names "SYS_HEAP_ALLOC" / "SYS_HEAP_FREE". Those numbers are
 * SYS_WIN_SET_TEXT and SYS_WIN_TIMER_SET: every HeapAlloc tried to
 * retitle a window using the byte count as a string pointer, and
 * every HeapFree tried to arm a window timer. Allocation always
 * failed and nothing was ever freed.
 *
 * The legacy 2-arg SYS_HEAP_ALLOC(11)/SYS_HEAP_FREE(12) pair would
 * also have been wrong here: it takes rdi = size with no heap
 * handle, so it cannot honour the HeapCreate handle the static MSVC
 * CRT allocates through. The 64-bit sibling uses HEAPEX for exactly
 * that reason.
 * ------------------------------------------------------------------ */

#define HEAP_ZERO_MEMORY 0x00000008u

/* The heap handle is the heap's base VA, not an opaque cookie:
 * Win32HeapResolveHandle (kernel/subsystems/win32/heap.cpp) accepts
 * proc->heap_base, 0, or kWin32HeapVa, and otherwise matches a
 * HeapCreate'd secondary heap by base_va.
 *
 * This used to return a made-up 0x12340000 sentinel, on the stated
 * assumption that "the kernel doesn't key on this value" — it does.
 * 0x50000000 is kWin32HeapVa, the value the 64-bit GetProcessHeap
 * returns, so every HEAPEX call now resolves instead of being
 * rejected. */
#define DUET32_PROCESS_HEAP_VA 0x50000000u

__declspec(dllexport) HANDLE __stdcall GetProcessHeap(void)
{
    return (HANDLE)DUET32_PROCESS_HEAP_VA;
}

/* Growable private heaps (HeapCreate with dwMaximumSize == 0) are served
 * in user mode by kernel32_32_heap.c; every other handle goes to HEAPEX. */
struct K32Heap;
extern struct K32Heap* k32_32_uheap_find(HANDLE h);
extern HANDLE k32_32_uheap_create(DWORD options, unsigned initial);
extern void* k32_32_uheap_alloc(struct K32Heap* h, DWORD flags, unsigned bytes);
extern BOOL k32_32_uheap_free(struct K32Heap* h, DWORD flags, void* p);
extern unsigned k32_32_uheap_size(struct K32Heap* h, DWORD flags, const void* p);
extern void* k32_32_uheap_realloc(struct K32Heap* h, DWORD flags, void* p, unsigned bytes);
extern BOOL k32_32_uheap_destroy(struct K32Heap* h);

__declspec(dllexport) void* __stdcall HeapAlloc(HANDLE hHeap, DWORD dwFlags, unsigned dwBytes)
{
    struct K32Heap* uh = k32_32_uheap_find(hHeap);
    if (uh != (struct K32Heap*)0)
        return k32_32_uheap_alloc(uh, dwFlags, dwBytes);
    const unsigned rv = (unsigned)duet_syscall2(194 /* SYS_HEAPEX_ALLOC */, (unsigned)(unsigned long)hHeap, dwBytes);
    /* HEAP_ZERO_MEMORY is honoured in the DLL, as on 64-bit — the
     * kernel hands back uninitialised heap bytes. */
    if (rv != 0 && (dwFlags & HEAP_ZERO_MEMORY) != 0)
    {
        unsigned char* dst = (unsigned char*)(unsigned long)rv;
        for (unsigned i = 0; i < dwBytes; ++i)
            dst[i] = 0;
    }
    return (void*)(unsigned long)rv;
}

__declspec(dllexport) BOOL __stdcall HeapFree(HANDLE hHeap, DWORD dwFlags, void* lpMem)
{
    struct K32Heap* uh = k32_32_uheap_find(hHeap);
    if (uh != (struct K32Heap*)0)
        return k32_32_uheap_free(uh, dwFlags, lpMem);
    /* Win32 treats HeapFree(NULL) as success; the kernel would
     * reject it as a bad pointer. Same guard as the 64-bit sibling. */
    if (lpMem == (void*)0)
        return 1;
    duet_syscall2(195 /* SYS_HEAPEX_FREE */, (unsigned)(unsigned long)hHeap, (unsigned)(unsigned long)lpMem);
    return 1;
}

__declspec(dllexport) unsigned __stdcall HeapSize(HANDLE hHeap, DWORD dwFlags, const void* lpMem)
{
    struct K32Heap* uh = k32_32_uheap_find(hHeap);
    if (uh != (struct K32Heap*)0)
        return k32_32_uheap_size(uh, dwFlags, lpMem);
    if (lpMem == (const void*)0)
        return 0;
    return (unsigned)duet_syscall2(196 /* SYS_HEAPEX_SIZE */, (unsigned)(unsigned long)hHeap,
                                   (unsigned)(unsigned long)lpMem);
}

/* HeapReAlloc(hHeap, flags, lpMem, dwBytes) — the kernel owns the
 * grow/shrink and the payload copy.
 *
 * The previous implementation allocated a fresh block and returned it
 * WITHOUT copying the old contents and without freeing the old block,
 * because no size oracle existed. Every CRT realloc therefore silently
 * lost the caller's data. HEAPEX_REALLOC has been available all along. */
__declspec(dllexport) void* __stdcall HeapReAlloc(HANDLE hHeap, DWORD dwFlags, void* lpMem, unsigned dwBytes)
{
    struct K32Heap* uh = k32_32_uheap_find(hHeap);
    if (uh != (struct K32Heap*)0)
        return k32_32_uheap_realloc(uh, dwFlags, lpMem, dwBytes);
    const unsigned rv = (unsigned)duet_syscall3(197 /* SYS_HEAPEX_REALLOC */, (unsigned)(unsigned long)hHeap,
                                                (unsigned)(unsigned long)lpMem, dwBytes);
    if (rv != 0 && (dwFlags & HEAP_ZERO_MEMORY) != 0 && lpMem == (void*)0)
    {
        unsigned char* dst = (unsigned char*)(unsigned long)rv;
        for (unsigned i = 0; i < dwBytes; ++i)
            dst[i] = 0;
    }
    return (void*)(unsigned long)rv;
}

/* ------------------------------------------------------------------
 * CRT-startup helpers
 * ------------------------------------------------------------------ */

#define DUET32_PROCENV_VA 0x65000000u

/* GetCommandLineA / GetCommandLineW — read the real per-process
 * command line populated by PeLoad in kProcEnvVa (0x65000000),
 * falling back to "a.exe" if empty. */
__declspec(dllexport) const char* __stdcall GetCommandLineA(void)
{
    static const char kCmdline[] = "a.exe";
    const unsigned char* env = (const unsigned char*)DUET32_PROCENV_VA;
    unsigned ptr = *(const unsigned*)(env + 0x520u);
    if (ptr >= DUET32_PROCENV_VA && ptr < DUET32_PROCENV_VA + 0x1000u && *(const char*)ptr != '\0')
        return (const char*)ptr;
    const char* s = (const char*)(env + 0x380u);
    if (s[0] != '\0')
        return s;
    return kCmdline;
}

__declspec(dllexport) const wchar_t16* __stdcall GetCommandLineW(void)
{
    static const wchar_t16 kCmdlineW[] = {'a', '.', 'e', 'x', 'e', 0};
    const unsigned char* env = (const unsigned char*)DUET32_PROCENV_VA;
    unsigned ptr = *(const unsigned*)(env + 0x528u);
    if (ptr >= DUET32_PROCENV_VA && ptr < DUET32_PROCENV_VA + 0x1000u && *(const wchar_t16*)ptr != 0)
        return (const wchar_t16*)ptr;
    const wchar_t16* s = (const wchar_t16*)(env + 0x300u);
    if (s[0] != 0)
        return s;
    return kCmdlineW;
}

/* GetStartupInfoA/W — populate a STARTUPINFO struct. v0 zero-fills
 * the caller-provided struct except for cb (its size) so the CRT
 * sees "no console redirection, no special handles". */
__declspec(dllexport) void __stdcall GetStartupInfoA(void* lpStartupInfo)
{
    if (lpStartupInfo == (void*)0)
        return;
    /* STARTUPINFOA is 68 bytes; zero everything then set cb at +0. */
    unsigned char* p = (unsigned char*)lpStartupInfo;
    for (int i = 0; i < 68; ++i)
        p[i] = 0;
    /* cb (DWORD at offset 0) — caller usually pre-fills this; if not,
     * leave 0 (real Windows tolerates either). */
}

__declspec(dllexport) void __stdcall GetStartupInfoW(void* lpStartupInfo)
{
    GetStartupInfoA(lpStartupInfo);
}

/* CreatePipe over SYS_WIN32_CREATE_PIPE (186), as in the PE32+ DLL. The
 * kernel writes two 64-bit handles; a file handle fits in 31 bits. */
__declspec(dllexport) BOOL __stdcall CreatePipe(HANDLE* rd, HANDLE* wr, void* sa, DWORD sz)
{
    (void)sa;
    (void)sz;
    unsigned long long read_h = 0;
    unsigned long long write_h = 0;
    if (rd == (HANDLE*)0 || wr == (HANDLE*)0 ||
        duet_syscall2(186, (unsigned)(unsigned long)&read_h, (unsigned)(unsigned long)&write_h) != 0)
    {
        SetLastError(8u /* ERROR_NOT_ENOUGH_MEMORY */);
        return 0;
    }
    *rd = (HANDLE)(unsigned long)read_h;
    *wr = (HANDLE)(unsigned long)write_h;
    return 1;
}

/* GetFileType — type of the named file handle:
 *   FILE_TYPE_CHAR (0x2) for the three std handles — what MSVC CRT's
 *     "is stdout a console?" check wants.
 *   FILE_TYPE_DISK (0x1) for kernel file handles, so a caller that
 *     gates seeking on "is this seekable?" gets the right answer for
 *     a CreateFile* handle.
 *   FILE_TYPE_PIPE (0x3) for a pipe end.
 *   FILE_TYPE_UNKNOWN (0x0) otherwise. */
__declspec(dllexport) DWORD __stdcall GetFileType(HANDLE hFile)
{
    const unsigned h = (unsigned)(unsigned long)hFile;
    if (h == 0xFFFFFFF5u || h == 0xFFFFFFF4u || h == 0xFFFFFFF6u)
        return 0x2; /* FILE_TYPE_CHAR */
    unsigned state[4];
    if (Duet32IsFileHandle(hFile) && Duet32PipeState(h, (void*)0, 0u, state) == 0)
        return state[0];
    SetLastError(6 /* ERROR_INVALID_HANDLE */);
    return 0x0; /* FILE_TYPE_UNKNOWN */
}

/* Critical sections, SRW locks, mutexes/events/semaphores, waits and
 * CreateThread live in the sibling TU kernel32_32_sync.c — including
 * the i386 struct-layout note that governs every caller-owned lock
 * struct in this DLL. */

/* ------------------------------------------------------------------
 * Per-process app-compat policy cache (mirrors kernel32.c)
 *
 * `SYS_COMPAT_QUERY = 206` returns the packed CompatPolicyBits
 * the PE loader baked in at spawn time. The policy never mutates,
 * so we read it once and cache the result. Bit layout matches
 * `enum CompatPolicyBits` in kernel/syscall/syscall.h — every
 * relevant bit fits in the low byte, so the 32-bit syscall
 * trampoline's eax return is wide enough.
 * ------------------------------------------------------------------ */
#define DUETOS_COMPAT_BIT_IGNORE_DEBUGGER (1u << 0)
#define DUETOS_COMPAT_BIT_IGNORE_ETW (1u << 1)
#define DUETOS_COMPAT_BIT_FAKE_OK_STACK_GUARANTEE (1u << 2)
#define DUETOS_COMPAT_BIT_APPLIED (1u << 3)
/* Top bit (within a u32) marks the cache primed; reserved high
 * so the kernel never sets it on its own. */
#define DUETOS_COMPAT_CACHE_PRIMED (1u << 31)

static unsigned g_duet_compat_cache = 0;

static unsigned duet_compat_query(void)
{
    unsigned cached = g_duet_compat_cache;
    if ((cached & DUETOS_COMPAT_CACHE_PRIMED) != 0)
        return cached;
    unsigned bits = (unsigned)duet_syscall0(206) | DUETOS_COMPAT_CACHE_PRIMED;
    g_duet_compat_cache = bits;
    return bits;
}

/* ------------------------------------------------------------------
 * IsDebuggerPresent / safe-ignore shims
 * ------------------------------------------------------------------ */

__declspec(dllexport) BOOL __stdcall IsDebuggerPresent(void)
{
    /* See kernel32.c::IsDebuggerPresent for the rationale: in v0
     * the production-build answer is FALSE either way; the policy
     * consultation wires the contract for a future debugger. */
    if ((duet_compat_query() & DUETOS_COMPAT_BIT_IGNORE_DEBUGGER) != 0)
        return 0;
    return 0;
}

__declspec(dllexport) BOOL __stdcall IsProcessorFeaturePresent(DWORD ProcessorFeature)
{
    (void)ProcessorFeature;
    return 0;
}

#define DUET32_UEF_SLOT_OFF 0x600u

typedef long(__stdcall* PTOP_LEVEL_EXCEPTION_FILTER32)(void*);

__declspec(dllexport) void* __stdcall SetUnhandledExceptionFilter(void* filter)
{
    unsigned* slot = (unsigned*)(DUET32_PROCENV_VA + DUET32_UEF_SLOT_OFF);
    unsigned prev = __atomic_exchange_n(slot, (unsigned)(unsigned long)filter, __ATOMIC_SEQ_CST);
    return (void*)(unsigned long)prev;
}

__declspec(dllexport) long __stdcall UnhandledExceptionFilter(void* info)
{
    unsigned* slot = (unsigned*)(DUET32_PROCENV_VA + DUET32_UEF_SLOT_OFF);
    unsigned cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (cur != 0u)
    {
        PTOP_LEVEL_EXCEPTION_FILTER32 fn = (PTOP_LEVEL_EXCEPTION_FILTER32)(unsigned long)cur;
        return fn(info);
    }
    return 1L; /* EXCEPTION_EXECUTE_HANDLER */
}

/* CloseHandle: kernel handles are per-process; the kernel32 path is a
 * thin wrapper around SYS_FILE_CLOSE = 22, which frees the handle
 * slot and treats an unknown handle as a documented no-op.
 *
 * (This previously called syscall 4 — SYS_STAT, not SYS_CLOSE; there
 * is no SYS_CLOSE. Every close therefore issued a path-stat with the
 * handle value reinterpreted as a user path pointer, leaked a
 * kCapFsRead denial on sandboxed callers, returned FALSE, and left
 * the file slot allocated until process exit. Same wrong-syscall-
 * number class as the GetModuleHandleA bug fixed 2026-06-17; the
 * 64-bit kernel32 has always used 22.) */
__declspec(dllexport) BOOL __stdcall CloseHandle(HANDLE hObject)
{
    unsigned raw = (unsigned)(unsigned long)hObject;
    if (raw >= 0xD04A0001u && raw < 0xD04A0011u)
    {
        k32_32_close_mapping(raw);
        return 1;
    }
    duet_syscall1(22 /* SYS_FILE_CLOSE */, raw);
    /* Match the 64-bit kernel32 and the flat-stub contract: always
     * TRUE. The kernel handles unknown handles as a no-op, and Win32
     * callers routinely close pseudo-handles. */
    return 1;
}

/* GetVersion / GetVersionExA — version pretend. v0 reports a fixed
 * Windows-5.1 (XP SP3) tuple, the lowest common denominator Win32
 * SDK build target. Real Windows queries this all over the place. */
__declspec(dllexport) DWORD __stdcall GetVersion(void)
{
    /* Low word = major + minor (5,1), high word = build number
     * (0xA28 = 2600, XP SP3). */
    return 0x0A280005u;
}

/* InterlockedXxx — SMP-safe hardware atomic ops via compiler builtins
 * (emit LOCK XADD / XCHG / CMPXCHG on i686). */
__declspec(dllexport) long __stdcall InterlockedIncrement(long volatile* p)
{
    if (p == (long volatile*)0)
        return 0;
    return __atomic_add_fetch(p, 1L, __ATOMIC_SEQ_CST);
}

__declspec(dllexport) long __stdcall InterlockedDecrement(long volatile* p)
{
    if (p == (long volatile*)0)
        return 0;
    return __atomic_sub_fetch(p, 1L, __ATOMIC_SEQ_CST);
}

__declspec(dllexport) long __stdcall InterlockedExchange(long volatile* p, long val)
{
    if (p == (long volatile*)0)
        return 0;
    return __atomic_exchange_n(p, val, __ATOMIC_SEQ_CST);
}

__declspec(dllexport) long __stdcall InterlockedCompareExchange(long volatile* p, long val, long cmp)
{
    if (p == (long volatile*)0)
        return 0;
    __atomic_compare_exchange_n(p, &cmp, val, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return cmp;
}

/* ------------------------------------------------------------------
 * Debug output
 * ------------------------------------------------------------------ */

/* OutputDebugStringA — route the NUL-terminated string to the kernel
 * debug sink via SYS_WRITE(fd=1), the same channel WriteFile uses for
 * stdout. On Windows with no debugger attached the string is simply
 * discarded; surfacing it on the serial console (the DuetOS debug
 * sink) is the more useful behaviour and is consistent with
 * IsDebuggerPresent returning the "no debugger" answer. A guest PE32's
 * static CRT may call this through an OutputDebugStringf-style wrapper
 * on its startup/diagnostics path, so a real implementation (not the
 * unresolved-import stub that SYS_EXITs) is required to clear CRT
 * init. */
__declspec(dllexport) void __stdcall OutputDebugStringA(const char* lpOutputString)
{
    if (lpOutputString == (const char*)0)
        return;
    unsigned n = 0;
    while (lpOutputString[n] != 0)
        ++n;
    if (n != 0)
        duet_syscall3(2 /* SYS_WRITE */, 1 /* fd = stdout/debug sink */, (unsigned)(unsigned long)lpOutputString, n);
}

/* ------------------------------------------------------------------
 * OS version
 * ------------------------------------------------------------------ */

/* GetVersionExA — fill the caller's OSVERSIONINFO(EX)A. Reports
 * Windows XP (5.1 build 2600, VER_PLATFORM_WIN32_NT), consistent with
 * the GetVersion export above and period-appropriate for the
 * early-2000s PE32 binaries this layer targets. The caller pre-sets
 * dwOSVersionInfoSize (offset 0) to 148 (OSVERSIONINFOA) or 156 (EX);
 * we reject anything smaller, then fill the five base DWORDs, zero
 * szCSDVersion[128], and zero the EX tail when present. A guest that
 * reads dwPlatformId after the call branches to its NT path on ==2. */
__declspec(dllexport) BOOL __stdcall GetVersionExA(void* lpVersionInformation)
{
    if (lpVersionInformation == (void*)0)
        return 0;
    DWORD* p = (DWORD*)lpVersionInformation;
    if (p[0] < 148) /* smaller than sizeof(OSVERSIONINFOA) — invalid */
        return 0;
    p[1] = 5;                                     /* dwMajorVersion */
    p[2] = 1;                                     /* dwMinorVersion */
    p[3] = 2600;                                  /* dwBuildNumber */
    p[4] = 2;                                     /* dwPlatformId = VER_PLATFORM_WIN32_NT */
    char* csd = (char*)lpVersionInformation + 20; /* szCSDVersion[128] */
    for (int i = 0; i < 128; ++i)
        csd[i] = 0;
    if (p[0] >= 156) /* OSVERSIONINFOEXA — zero the SP/suite/product tail */
    {
        unsigned char* ex = (unsigned char*)lpVersionInformation + 148;
        for (int i = 0; i < 8; ++i)
            ex[i] = 0;
    }
    return 1;
}

/* ------------------------------------------------------------------
 * Thread-local storage — SYS_TLS_ALLOC=34 / FREE=35 / GET=36 / SET=37.
 * The static CRT uses these for its per-thread errno / FPU-state and
 * its _onexit table. TLS_OUT_OF_INDEXES (0xFFFFFFFF) signals alloc
 * failure.
 * ------------------------------------------------------------------ */
__declspec(dllexport) DWORD __stdcall TlsAlloc(void)
{
    return (DWORD)duet_syscall0(34 /* SYS_TLS_ALLOC */);
}

__declspec(dllexport) BOOL __stdcall TlsFree(DWORD slot)
{
    return duet_syscall1(35 /* SYS_TLS_FREE */, slot) == 0 ? 1 : 0;
}

__declspec(dllexport) void* __stdcall TlsGetValue(DWORD slot)
{
    const int rv = duet_syscall1(36 /* SYS_TLS_GET */, slot);
    return (void*)(unsigned long)(unsigned)rv;
}

__declspec(dllexport) BOOL __stdcall TlsSetValue(DWORD slot, void* value)
{
    return duet_syscall3(37 /* SYS_TLS_SET */, slot, (unsigned)(unsigned long)value, 0) == 0 ? 1 : 0;
}

/* ------------------------------------------------------------------
 * Locale / code page — fixed en-US / Latin-1. Pure userland, no
 * syscalls. The static CRT queries the ANSI/OEM code pages during
 * startup to size its mbtowc tables.
 * ------------------------------------------------------------------ */
__declspec(dllexport) UINT __stdcall GetACP(void)
{
    return 1252; /* Western European (Latin-1) ANSI code page. */
}

__declspec(dllexport) UINT __stdcall GetOEMCP(void)
{
    return 437; /* OEM US. */
}

__declspec(dllexport) BOOL __stdcall IsValidCodePage(UINT codepage)
{
    return (codepage == 437 || codepage == 1252 || codepage == 65001) ? 1 : 0;
}

/* CPINFO: 32-bit layout is identical (no pointers). MaxCharSize=1 for
 * the SBCS code pages we report, 4 for UTF-8. */
typedef struct
{
    UINT MaxCharSize;
    unsigned char DefaultChar[2];
    unsigned char LeadByte[12];
} DUETOS_CPINFO32;

__declspec(dllexport) BOOL __stdcall GetCPInfo(UINT CodePage, DUETOS_CPINFO32* lpCPInfo)
{
    if (lpCPInfo == (DUETOS_CPINFO32*)0)
        return 0;
    for (int i = 0; i < 12; ++i)
        lpCPInfo->LeadByte[i] = 0; /* no DBCS lead-byte ranges */
    lpCPInfo->DefaultChar[0] = '?';
    lpCPInfo->DefaultChar[1] = 0;
    lpCPInfo->MaxCharSize = (CodePage == 65001) ? 4u : 1u;
    return 1;
}

/* ------------------------------------------------------------------
 * Heap creation / teardown
 * ------------------------------------------------------------------ */

/* HeapCreate - the static CRT creates its main heap here and then
 * routes every subsequent HeapAlloc/HeapFree through the returned
 * handle. Returning NULL would send the CRT down its abort path.
 *
 * A heap with a finite dwMaximumSize gets a real private arena from
 * SYS_HEAPEX_CREATE (192): sized from dwMaximumSize (clamped by the
 * kernel to its 1 MiB / 256-page slot) so allocations are isolated and
 * HeapDestroy (193) reclaims them. A growable heap (dwMaximumSize == 0,
 * which is what the static CRT's main heap asks for) is a user-mode
 * segment heap over VirtualAlloc (kernel32_32_heap.c /
 * kernel32_32_uheap.h): isolated, reclaimed by HeapDestroy, honouring
 * HEAP_NO_SERIALIZE / HEAP_GENERATE_EXCEPTIONS /
 * HEAP_CREATE_ENABLE_EXECUTE. Only when that cannot be created (all
 * registry slots taken, or no memory for the first segment) does it
 * fall back to aliasing the process heap, the handle every HEAPEX call
 * accepts. */
__declspec(dllexport) HANDLE __stdcall HeapCreate(DWORD flOptions, unsigned dwInitialSize, unsigned dwMaximumSize)
{
    if (dwMaximumSize != 0)
    {
        if (dwInitialSize > dwMaximumSize)
        {
            SetLastError(87 /* ERROR_INVALID_PARAMETER */);
            return (HANDLE)0;
        }
        /* Page count of the maximum, rounded up without overflow. */
        unsigned pages = (dwMaximumSize >> 12) + ((dwMaximumSize & 0xFFFu) != 0 ? 1u : 0u);
        if (pages == 0)
            pages = 1;
        const unsigned rv = (unsigned)duet_syscall1(192 /* SYS_HEAPEX_CREATE */, pages);
        if (rv == 0)
        {
            SetLastError(8 /* ERROR_NOT_ENOUGH_MEMORY */);
            return (HANDLE)0;
        }
        return (HANDLE)(unsigned long)rv;
    }
    const HANDLE uh = k32_32_uheap_create(flOptions, dwInitialSize);
    if (uh != (HANDLE)0)
        return uh;
    return (HANDLE)DUET32_PROCESS_HEAP_VA; /* fallback: alias of GetProcessHeap */
}

/* HeapDestroy - the process heap (and the growable-heap alias of it) is
 * never torn down; succeed. A private arena from HeapCreate is released
 * through SYS_HEAPEX_DESTROY; an unknown handle fails with
 * ERROR_INVALID_HANDLE. */
__declspec(dllexport) BOOL __stdcall HeapDestroy(HANDLE hHeap)
{
    const unsigned h = (unsigned)(unsigned long)hHeap;
    if (h == DUET32_PROCESS_HEAP_VA || h == 0)
        return 1;
    struct K32Heap* uh = k32_32_uheap_find(hHeap);
    if (uh != (struct K32Heap*)0)
        return k32_32_uheap_destroy(uh);
    if (duet_syscall1(193 /* SYS_HEAPEX_DESTROY */, h) == 0)
    {
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------
 * Environment / module path
 * ------------------------------------------------------------------ */

/* The environment-variable / environment-block exports (Get / Set /
 * Expand / GetEnvironmentStrings / Free) live in kernel32_32_env.c,
 * backed by the per-process table in kernel32_32_envtable.h. */

__declspec(dllexport) DWORD __stdcall GetFileAttributesA(const char* lpFileName);

/* Full path of a loaded module (NULL = the EXE) into out[cap]. Returns the
 * length, or 0 when `module` is not the base of a loaded module. The EXE path
 * is the name at kProcEnvVa+0x40, with "X:\\" in front when it has no drive. */
static DWORD k32_module_path(HANDLE module, char* out, DWORD cap)
{
    const char* name = (const char*)(DUET32_PROCENV_VA + 0x40u);
    const unsigned base = (unsigned)(unsigned long)module;
    char leaf[128];
    DWORD n = 0;
    DWORD dir = 0;
    if (name[0] == '\0')
        name = "a.exe";
    if (!(((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z')) && name[1] == ':'))
    {
        out[n++] = 'X';
        out[n++] = ':';
        out[n++] = '\\';
    }
    for (DWORD i = 0; name[i] != '\0' && n + 1 < cap; ++i)
        out[n++] = name[i] == '/' ? '\\' : name[i];
    out[n] = '\0';
    if (base == 0u || module == GetModuleHandleA((const char*)0))
        return n;

    if ((unsigned)duet_syscall1(207 /* SYS_MODULE_BASE_BY_VA */, base) != base ||
        duet_pe_module_name(module, leaf, sizeof(leaf)) == 0u)
        return 0;
    /* Beside the EXE if the file is there, otherwise in the system directory,
     * X:\, where our own DLLs live.
     * GAP: the directory of a DLL loaded from a subdirectory is not recorded, so
     * it is named X:\ too, where it is not - revisit when the kernel's image
     * table keeps the load path. */
    const DWORD error = GetLastError();
    for (DWORD i = 0; i < n; ++i)
        if (out[i] == '\\')
            dir = i + 1;
    for (int pass = 0; pass < 2; ++pass)
    {
        DWORD o = pass == 0 ? dir : 3u;
        if (pass == 1)
        {
            out[0] = 'X';
            out[1] = ':';
            out[2] = '\\';
        }
        for (DWORD i = 0; leaf[i] != '\0'; ++i)
        {
            if (o + 1 >= cap)
                return 0;
            out[o++] = leaf[i];
        }
        out[o] = '\0';
        n = o;
        if (GetFileAttributesA(out) != 0xFFFFFFFFu)
            break;
        SetLastError(error); /* the probe's, not the caller's */
    }
    return n;
}

/* GetModuleFileNameA: the length, or nSize with ERROR_INSUFFICIENT_BUFFER when
 * the path was cut, or 0 with ERROR_MOD_NOT_FOUND. */
__declspec(dllexport) DWORD __stdcall GetModuleFileNameA(HANDLE hModule, char* lpFilename, DWORD nSize)
{
    char path[260];
    if (lpFilename == (char*)0 || nSize == 0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    const DWORD len = k32_module_path(hModule, path, sizeof(path));
    if (len == 0)
    {
        SetLastError(126u /* ERROR_MOD_NOT_FOUND */);
        return 0;
    }
    DWORD i = 0;
    for (; i < len && i + 1 < nSize; ++i)
        lpFilename[i] = path[i];
    lpFilename[i] = '\0';
    if (len < nSize)
        return len;
    SetLastError(122u /* ERROR_INSUFFICIENT_BUFFER */);
    return nSize;
}

/* ------------------------------------------------------------------
 * Virtual-memory query / instruction cache
 * ------------------------------------------------------------------ */

/* MEMORY_BASIC_INFORMATION, classic pre-Win10 28-byte layout (no
 * PartitionId) — the shape a period PE32 passes (dwLength == 0x1c). */
typedef struct
{
    void* BaseAddress;
    void* AllocationBase;
    DWORD AllocationProtect;
    unsigned RegionSize;
    DWORD State;
    DWORD Protect;
    DWORD Type;
} DUETOS_MBI32;

_Static_assert(sizeof(DUETOS_MBI32) == 28u, "i386 MEMORY_BASIC_INFORMATION must be 28 bytes");
_Static_assert(__builtin_offsetof(DUETOS_MBI32, BaseAddress) == 0u, "BaseAddress@0");
_Static_assert(__builtin_offsetof(DUETOS_MBI32, AllocationBase) == 4u, "AllocationBase@4");
_Static_assert(__builtin_offsetof(DUETOS_MBI32, AllocationProtect) == 8u, "AllocationProtect@8");
_Static_assert(__builtin_offsetof(DUETOS_MBI32, RegionSize) == 12u, "RegionSize@12");
_Static_assert(__builtin_offsetof(DUETOS_MBI32, State) == 16u, "State@16");
_Static_assert(__builtin_offsetof(DUETOS_MBI32, Protect) == 20u, "Protect@20");
_Static_assert(__builtin_offsetof(DUETOS_MBI32, Type) == 24u, "Type@24");

/* 48-byte wire layout written by SYS_PROCESS_VM_QUERY (134). */
typedef struct
{
    unsigned long long BaseAddress;
    unsigned long long AllocationBase;
    DWORD AllocationProtect;
    DWORD _pad0;
    unsigned long long RegionSize;
    DWORD State;
    DWORD Protect;
    DWORD Type;
    DWORD _pad1;
} DUETOS_MBI64_WIRE;

_Static_assert(sizeof(DUETOS_MBI64_WIRE) == 48u, "SYS_PROCESS_VM_QUERY wire struct must be 48 bytes");
_Static_assert(__builtin_offsetof(DUETOS_MBI64_WIRE, BaseAddress) == 0u, "wire BaseAddress@0");
_Static_assert(__builtin_offsetof(DUETOS_MBI64_WIRE, AllocationBase) == 8u, "wire AllocationBase@8");
_Static_assert(__builtin_offsetof(DUETOS_MBI64_WIRE, AllocationProtect) == 16u, "wire AllocationProtect@16");
_Static_assert(__builtin_offsetof(DUETOS_MBI64_WIRE, RegionSize) == 24u, "wire RegionSize@24");
_Static_assert(__builtin_offsetof(DUETOS_MBI64_WIRE, State) == 32u, "wire State@32");
_Static_assert(__builtin_offsetof(DUETOS_MBI64_WIRE, Protect) == 36u, "wire Protect@36");
_Static_assert(__builtin_offsetof(DUETOS_MBI64_WIRE, Type) == 40u, "wire Type@40");

#define DUET32_MEM_FREE 0x00010000u
#define DUET32_PAGE_NOACCESS 0x00000001u
#define DUET32_VM_USER_LIMIT 0x80000000u
#define DUET32_VQ_COALESCE_COMMIT_PAGES 64u
#define DUET32_VQ_COALESCE_FREE_PAGES 16u

static void k32_32_zero_mbi_wire(DUETOS_MBI64_WIRE* wire)
{
    unsigned char* z = (unsigned char*)wire;
    for (unsigned i = 0; i < sizeof(*wire); ++i)
        z[i] = 0;
}

/* VirtualQuery — query the calling process's real page-table mapping
 * state via SYS_PROCESS_VM_QUERY (134) with the self pseudo-handle
 * (0xFFFFFFFF), unpacking the 48-byte kernel wire struct into the
 * 28-byte i386 MEMORY_BASIC_INFORMATION, normalising MEM_FREE fields
 * per Win32 contract, and coalescing contiguous identically-attributed
 * pages forward within a bounded probe cap. */
__declspec(dllexport) unsigned __stdcall VirtualQuery(const void* lpAddress, DUETOS_MBI32* lpBuffer, unsigned dwLength)
{
    if (lpBuffer == (DUETOS_MBI32*)0 || dwLength < sizeof(*lpBuffer))
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    DUETOS_MBI64_WIRE wire;
    k32_32_zero_mbi_wire(&wire);
    const int st = duet_syscall3(134 /* SYS_PROCESS_VM_QUERY */, 0xFFFFFFFFu, (unsigned)(unsigned long)lpAddress,
                                 (unsigned)(unsigned long)&wire);
    if (st != 0)
    {
        SetLastError(((unsigned)st == 0xC0000005u) ? 998u /* ERROR_NOACCESS */ : 87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }

    const unsigned base_va = (unsigned)wire.BaseAddress;
    unsigned region_size = (wire.RegionSize > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (unsigned)wire.RegionSize;
    const DWORD state = wire.State;
    const DWORD prot = (state == DUET32_MEM_FREE) ? DUET32_PAGE_NOACCESS : wire.Protect;
    const DWORD alloc_prot = (state == DUET32_MEM_FREE) ? 0u : wire.AllocationProtect;
    const DWORD type = (state == DUET32_MEM_FREE) ? 0u : wire.Type;

    /* Coalesce contiguous forward pages with matching (State, Protect, Type)
     * so multi-page VirtualAlloc regions report their full contiguous span. */
    const unsigned max_extra_pages =
        (state == DUET32_MEM_FREE) ? DUET32_VQ_COALESCE_FREE_PAGES : DUET32_VQ_COALESCE_COMMIT_PAGES;
    if (region_size != 0u && base_va < DUET32_VM_USER_LIMIT)
    {
        unsigned probed = 1u;
        while (probed < max_extra_pages)
        {
            const unsigned next_va = base_va + region_size;
            if (next_va <= base_va || next_va >= DUET32_VM_USER_LIMIT)
                break;
            DUETOS_MBI64_WIRE next_wire;
            k32_32_zero_mbi_wire(&next_wire);
            if (duet_syscall3(134 /* SYS_PROCESS_VM_QUERY */, 0xFFFFFFFFu, next_va,
                              (unsigned)(unsigned long)&next_wire) != 0)
                break;
            const DWORD next_state = next_wire.State;
            const DWORD next_prot = (next_state == DUET32_MEM_FREE) ? DUET32_PAGE_NOACCESS : next_wire.Protect;
            const DWORD next_type = (next_state == DUET32_MEM_FREE) ? 0u : next_wire.Type;
            const unsigned next_sz =
                (next_wire.RegionSize > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (unsigned)next_wire.RegionSize;
            if (next_state != state || next_prot != prot || next_type != type || next_sz == 0u)
                break;
            if (next_sz > DUET32_VM_USER_LIMIT - next_va)
                break;
            region_size += next_sz;
            ++probed;
        }
    }

    lpBuffer->BaseAddress = (void*)(unsigned long)base_va;
    lpBuffer->AllocationBase =
        (state == DUET32_MEM_FREE) ? (void*)0 : (void*)(unsigned long)(unsigned)wire.AllocationBase;
    lpBuffer->AllocationProtect = alloc_prot;
    lpBuffer->RegionSize = region_size;
    lpBuffer->State = state;
    lpBuffer->Protect = prot;
    lpBuffer->Type = type;
    return sizeof(*lpBuffer);
}

/* FlushInstructionCache — x86 keeps the I-cache coherent with normal
 * D-cache stores, so a self-modifying / JIT caller needs no explicit
 * flush; succeed. */
__declspec(dllexport) BOOL __stdcall FlushInstructionCache(HANDLE hProcess, const void* lpBaseAddress, unsigned dwSize)
{
    (void)hProcess;
    (void)lpBaseAddress;
    (void)dwSize;
    return 1;
}
