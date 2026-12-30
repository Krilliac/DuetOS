/*
 * userland/libs/kernel32_32/kernel32_32_fs.c
 *
 * File I/O for the i386 (PE32) kernel32 companion DLL. Companion to
 * userland/libs/kernel32/kernel32_io.c (the PE32+ x86_64 variant),
 * which is the reference for every syscall number and argument shape
 * used here:
 *
 *   SYS_FILE_OPEN             = 20  — rdi=ASCII path, rsi=path len
 *   SYS_FILE_READ             = 21  — rdi=handle, rsi=buf, rdx=count
 *   SYS_FILE_CLOSE            = 22  — rdi=handle
 *   SYS_FILE_SEEK             = 23  — rdi=handle, rsi=offset, rdx=whence
 *   SYS_FILE_FSTAT            = 24  — rdi=handle, rsi=u64* out size
 *   SYS_FILE_WRITE            = 43  — rdi=handle, rsi=buf, rdx=count
 *   SYS_FILE_CREATE           = 44  — rdi=path, rsi=path cap,
 *                                     rdx=initial bytes, r10=count
 *   SYS_FILE_QUERY_ATTRIBUTES = 151 — rdi=path, rsi=len, rdx=out buf,
 *                                     r10=buf cap
 *
 * Every one of these is cap-gated kernel-side (kCapFsRead on the read
 * family, kCapFsWrite on create/write). Nothing here re-implements a
 * filesystem or caches kernel state: the DLL translates the Win32 call
 * shape and hands the result back verbatim, so a PE32 guest gets
 * exactly the access the kernel granted its process — no more.
 *
 * Before this TU the 32-bit surface had no file I/O at all: WriteFile
 * accepted std handles only and CreateFile* / ReadFile did not exist.
 * A static-CRT PE32 that cleared startup (see kernel32_32.c) hit that
 * wall the first time it touched its own data files.
 */

#include "kernel32_32_internal.h"
#include "kernel32_32_fileio.h"
#include "kernel32_32_paths.h"
#include "kernel32_32_xfer.h"

/* Win32 constants used below. Declared locally — the DLL is
 * freestanding and does not include windows.h. */
#define DUET32_INVALID_HANDLE_VALUE ((HANDLE)(unsigned long)0xFFFFFFFFu)
#define DUET32_INVALID_SET_FILE_POINTER 0xFFFFFFFFu
#define DUET32_INVALID_FILE_SIZE 0xFFFFFFFFu
#define DUET32_INVALID_FILE_ATTRIBUTES 0xFFFFFFFFu

/* dwCreationDisposition */
#define DUET32_CREATE_NEW 1u
#define DUET32_CREATE_ALWAYS 2u
#define DUET32_OPEN_EXISTING 3u
#define DUET32_OPEN_ALWAYS 4u
#define DUET32_TRUNCATE_EXISTING 5u

/* dwMoveMethod comes from kernel32_32_paths.h — the resolution
 * arithmetic and the constants belong together. */

/* GetLastError codes we actually set. */
#define DUET32_ERROR_INVALID_PARAMETER 87u
#define DUET32_ERROR_INVALID_HANDLE 6u

/* SetLastError is defined (and exported) by kernel32_32.c and linked
 * into this same DLL — a plain declaration, not a dllimport. Declared
 * here rather than pulled through a header so the internal header
 * stays plumbing-only. */
void __stdcall SetLastError(DWORD err);

/* ------------------------------------------------------------------
 * CreateFile
 * ------------------------------------------------------------------ */

/* Open the normalised path with SYS_FILE_OPEN. Returns an opaque,
 * generation-tagged Win32 file handle whose low tag is 0x100..0x10F
 * and whose non-zero generation occupies bits 12..30, or (HANDLE)-1.
 * The syscall's u64(-1) failure value arrives in eax as 0xFFFFFFFF,
 * which is already INVALID_HANDLE_VALUE, so failure is a pass-through. */
/* rsi bit 31 tells the kernel edx carries dwDesiredAccess, which it
 * stores as the handle's granted-access mask and checks on every read /
 * write / truncate / SetFileTime (kernel/fs/win32_file_access.h).
 * rsi bit 30 tells it r10 (esi here, the fourth argument) carries
 * dwShareMode: a FAT32 file opened without FILE_SHARE_DELETE refuses
 * DeleteFile / MoveFile from anyone with a sharing violation until the
 * handle closes. */
#define DUET32_FILE_OPEN_ACCESS_PRESENT 0x80000000u
#define DUET32_FILE_OPEN_SHARE_MODE_PRESENT 0x40000000u

static HANDLE Duet32FileOpen(const char* path, int len, DWORD access, DWORD share_mode)
{
    return (HANDLE)(unsigned long)(unsigned)duet_syscall4(
        20 /* SYS_FILE_OPEN */, DUET32_XFER_ARG(path),
        (unsigned)len | DUET32_FILE_OPEN_ACCESS_PRESENT | DUET32_FILE_OPEN_SHARE_MODE_PRESENT, access, share_mode);
}

/* Create the file at `path` with zero initial bytes. `path_cap` is
 * the max string length the kernel will copy in (excluding the NUL),
 * i.e. the same strlen the open path passes. */
static HANDLE Duet32FileCreate(const char* path, int len)
{
    return (HANDLE)(unsigned long)(unsigned)duet_syscall4(44 /* SYS_FILE_CREATE */, DUET32_XFER_ARG(path),
                                                          (unsigned)len, 0u /* no initial bytes */, 0u);
}

/* Zero the length of an open file through SYS_FILE_TRUNCATE. On failure
 * the handle is closed (so no slot leaks), last-error is
 * ERROR_ACCESS_DENIED and 0 is returned. */
static int Duet32TruncateToZero(HANDLE h)
{
    const unsigned raw = (unsigned)(unsigned long)h;
    if (duet_syscall2(232 /* SYS_FILE_TRUNCATE */, raw, 0u) == 0)
        return 1;
    duet_syscall1(22 /* SYS_FILE_CLOSE */, raw);
    SetLastError(5 /* ERROR_ACCESS_DENIED */);
    return 0;
}

/*
 * CreateFileA — the disposition is honoured against the two
 * primitives the kernel actually provides (SYS_FILE_OPEN and
 * SYS_FILE_CREATE):
 *
 *   CREATE_NEW        create; fails if the file exists (exact Win32).
 *   CREATE_ALWAYS     create; when the name is taken, open it and
 *                     truncate to zero bytes through SYS_FILE_TRUNCATE
 *                     (232), setting last-error ERROR_ALREADY_EXISTS
 *                     on success as Win32 does.
 *   OPEN_EXISTING     open (exact Win32).
 *   OPEN_ALWAYS       open, then create on miss (exact Win32);
 *                     ERROR_ALREADY_EXISTS when it opened.
 *   TRUNCATE_EXISTING open, then truncate to zero bytes.
 *   anything else     open — Win32 rejects an out-of-range
 *                     disposition, but failing closed here would turn
 *                     a caller's sloppy constant into an unexplained
 *                     open failure.
 *
 * A truncation the kernel refuses (read-only backing, no kCapFsWrite)
 * closes the fresh handle and fails with ERROR_ACCESS_DENIED, matching
 * Win32's requirement that these dispositions need write access.
 *
 * dwDesiredAccess travels to SYS_FILE_OPEN, which stores it as the
 * handle's granted-access mask: a GENERIC_READ handle cannot write,
 * truncate or set times (the process's caps still gate each transfer
 * too). Handles made by SYS_FILE_CREATE (the create dispositions) keep
 * full access. dwShareMode travels to SYS_FILE_OPEN too; the kernel
 * enforces FILE_SHARE_DELETE (DeleteFile / MoveFile of a FAT32 file held
 * without it fail with ERROR_SHARING_VIOLATION). SYS_FILE_CREATE handles
 * share everything. lpSecurityAttributes / dwFlagsAndAttributes /
 * hTemplateFile are not consulted: ACLs have no kernel-side backing.
 */
__declspec(dllexport) HANDLE __stdcall CreateFileA(const char* lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
                                                   void* lpSecurityAttributes, DWORD dwCreationDisposition,
                                                   DWORD dwFlagsAndAttributes, HANDLE hTemplateFile)
{
    (void)lpSecurityAttributes;
    (void)dwFlagsAndAttributes;
    (void)hTemplateFile;

    char path[DUET_KERNEL_PATH_CAP];
    const DWORD name_error = duet_resolve_process_path(lpFileName, path, (int*)0);
    if (name_error != 0u)
    {
        SetLastError(name_error);
        return DUET32_INVALID_HANDLE_VALUE;
    }
    int len = 0;
    while (path[len] != '\0')
        ++len;

    HANDLE h;
    switch (dwCreationDisposition)
    {
    case DUET32_CREATE_NEW:
        return Duet32FileCreate(path, len);

    case DUET32_CREATE_ALWAYS:
        h = Duet32FileCreate(path, len);
        if (Duet32IsFileHandle(h))
            return h;
        h = Duet32FileOpen(path, len, dwDesiredAccess, dwShareMode);
        if (!Duet32IsFileHandle(h))
            return h;
        if (!Duet32TruncateToZero(h))
            return DUET32_INVALID_HANDLE_VALUE;
        SetLastError(183 /* ERROR_ALREADY_EXISTS */);
        return h;

    case DUET32_OPEN_ALWAYS:
        h = Duet32FileOpen(path, len, dwDesiredAccess, dwShareMode);
        if (Duet32IsFileHandle(h))
        {
            SetLastError(183 /* ERROR_ALREADY_EXISTS */);
            return h;
        }
        return Duet32FileCreate(path, len);

    case DUET32_OPEN_EXISTING:
        return Duet32FileOpen(path, len, dwDesiredAccess, dwShareMode);

    case DUET32_TRUNCATE_EXISTING:
        h = Duet32FileOpen(path, len, dwDesiredAccess, dwShareMode);
        if (!Duet32IsFileHandle(h))
            return h;
        if (!Duet32TruncateToZero(h))
            return DUET32_INVALID_HANDLE_VALUE;
        return h;

    default:
        SetLastError(DUET32_ERROR_INVALID_PARAMETER);
        return DUET32_INVALID_HANDLE_VALUE;
    }
}

__declspec(dllexport) HANDLE __stdcall CreateFileW(const wchar_t16* lpFileName, DWORD dwDesiredAccess,
                                                   DWORD dwShareMode, void* lpSecurityAttributes,
                                                   DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes,
                                                   HANDLE hTemplateFile)
{
    char ascii[256];
    if (Duet32WideToAscii(lpFileName, ascii, (int)sizeof(ascii)) == 0)
    {
        SetLastError(DUET32_ERROR_INVALID_PARAMETER);
        return DUET32_INVALID_HANDLE_VALUE;
    }
    return CreateFileA(ascii, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition,
                       dwFlagsAndAttributes, hTemplateFile);
}

/* ------------------------------------------------------------------
 * ReadFile
 * ------------------------------------------------------------------ */

/* i386 OVERLAPPED: Internal +0, InternalHigh +4, Offset +8,
 * OffsetHigh +12, hEvent +16. Shared with WriteFile in kernel32_32.c
 * (same DLL, not exported). */
#define DUET32_OV_INTERNAL 0u
#define DUET32_OV_INTERNAL_HIGH 4u
#define DUET32_OV_OFFSET 8u
#define DUET32_OV_OFFSET_HIGH 12u
#define DUET32_OV_HEVENT 16u

static unsigned Duet32OvRead(const void* ov, unsigned off)
{
    unsigned v;
    __builtin_memcpy(&v, (const unsigned char*)ov + off, sizeof(v));
    return v;
}

static void Duet32OvWrite(void* ov, unsigned off, unsigned v)
{
    __builtin_memcpy((unsigned char*)ov + off, &v, sizeof(v));
}

/* Per-handle transfer locks (kernel32_32_fileio.h). Every cursor-based
 * transfer or cursor move on a kernel file handle runs under its
 * handle's lock. Overlapped transfers do not: they use the positional
 * SYS_FILE_READ_AT / SYS_FILE_WRITE_AT, which neither use nor move the
 * cursor. Shared with kernel32_32.c (WriteFile) and kernel32_32_misc.c;
 * not exported. */
static volatile int s_file_io_locks[DUET32_FILE_IO_STRIPES];

void Duet32FileIoLock(unsigned h)
{
    Duet32FileIoAcquire(&s_file_io_locks[Duet32FileIoStripe(h)]);
}

void Duet32FileIoUnlock(unsigned h)
{
    Duet32FileIoRelease(&s_file_io_locks[Duet32FileIoStripe(h)]);
}

/* Start an overlapped transfer: copy OVERLAPPED.Offset / OffsetHigh
 * out of the caller's structure into `*off_lo` / `*off_hi` (read once,
 * before any syscall, so a caller rewriting its OVERLAPPED mid-call
 * cannot split the offset) and clear hEvent (Win32 resets it when the
 * operation begins). The transfer then runs through the positional
 * SYS_FILE_READ_AT / SYS_FILE_WRITE_AT, which take the full 64-bit
 * offset as two 32-bit halves and never touch the handle cursor, so no
 * per-handle lock is needed. Returns 1. */
int Duet32OverlappedBegin(void* ov, unsigned* off_lo, unsigned* off_hi)
{
    *off_lo = Duet32OvRead(ov, DUET32_OV_OFFSET);
    *off_hi = Duet32OvRead(ov, DUET32_OV_OFFSET_HIGH);
    const unsigned ev = Duet32OvRead(ov, DUET32_OV_HEVENT) & ~1u;
    if (ev != 0u)
        duet_syscall1(32 /* SYS_EVENT_RESET */, ev);
    return 1;
}

/* Finish a synchronously-completed overlapped transfer: stamp status
 * and byte count, then signal hEvent (low bit is the IOCP-suppress
 * flag, not part of the handle). */
void Duet32OverlappedComplete(void* ov, unsigned status, unsigned bytes)
{
    Duet32OvWrite(ov, DUET32_OV_INTERNAL, status);
    Duet32OvWrite(ov, DUET32_OV_INTERNAL_HIGH, bytes);
    const unsigned ev = Duet32OvRead(ov, DUET32_OV_HEVENT) & ~1u;
    if (ev != 0u)
        duet_syscall1(31 /* SYS_EVENT_SET */, ev);
}

/* Queue the IOCP completion packet of an overlapped transfer that just
 * finished successfully on kernel file handle `h` (SYS_WIN32_EXT_OP op 14,
 * FileIocpComplete). Win32 queues a packet for every overlapped success on
 * a handle bound to a port unless hEvent carries the low "skip port" bit;
 * an unbound handle (rv 1) needs nothing. A full port ring is reported to
 * the caller only through the missing packet -- the transfer itself
 * succeeded, so ReadFile / WriteFile still return TRUE (Win32 does the
 * same: the I/O result and the queueing are separate). */
void Duet32OverlappedPostFile(unsigned h, void* ov, unsigned bytes)
{
    if ((Duet32OvRead(ov, DUET32_OV_HEVENT) & 1u) != 0u)
        return;
    (void)duet_syscall5(240 /* SYS_WIN32_EXT_OP */, 14u /* kWin32ExtFileIocpComplete */, h, (unsigned)(unsigned long)ov,
                        bytes, 0u /* STATUS_SUCCESS */);
}

/* What the kernel says about a file handle: SYS_WIN32_EXT_OP op 15, out =
 * {FILE_TYPE_* (1 disk, 2 terminal, 3 pipe), flags (1 write end, 2 nobody on
 * the other side), bytes in the pipe, bytes copied to buf}. The copied bytes
 * stay in the pipe. 0 on success, negative for a dead handle. */
#ifndef DUETOS_K32_32_FS_HOST_TEST
int Duet32PipeState(unsigned h, void* buf, unsigned cap, unsigned out[4])
{
    return duet_syscall5(240 /* SYS_WIN32_EXT_OP */, 15u, h, (unsigned)(unsigned long)out, (unsigned)(unsigned long)buf,
                         cap);
}
#endif

/* A pipe or terminal: no position, no cursor to protect, and a transfer may
 * wait for the other side. A handle value names one object for its whole life
 * (it carries a generation), so a disk file is looked up once per handle. */
int Duet32HandleIsStream(unsigned h)
{
    static unsigned s_disk[16];
    unsigned* slot = &s_disk[h & 0xFu];
    unsigned state[4];
    if (__atomic_load_n(slot, __ATOMIC_RELAXED) == h)
        return 0;
    if (Duet32PipeState(h, (void*)0, 0u, state) != 0)
        return 0; /* a dead handle: the transfer itself reports it */
    if (state[0] != 1u)
        return 1;
    __atomic_store_n(slot, h, __ATOMIC_RELAXED);
    return 0;
}

/* On the write end of a pipe this waits until the other side has read it all. */
__declspec(dllexport) BOOL __stdcall FlushFileBuffers(HANDLE hFile)
{
    const int rv = duet_syscall5(240 /* SYS_WIN32_EXT_OP */, 18u /* kWin32ExtPipeFlush */,
                                 (unsigned)(unsigned long)hFile, 0u, 0u, 0u);
    if (rv == 1)
    {
        SetLastError(109 /* ERROR_BROKEN_PIPE */);
        return 0;
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall PeekNamedPipe(HANDLE hPipe, void* buf, DWORD sz, DWORD* read, DWORD* avail,
                                                   DWORD* left)
{
    unsigned int state[4] = {0u, 0u, 0u, 0u};
    if (Duet32PipeState((unsigned)(unsigned long)hPipe, buf, sz, state) != 0 || state[0] != 3u)
    {
        SetLastError(6 /* ERROR_INVALID_HANDLE */);
        return 0;
    }
    if ((state[1] & 1u) != 0u)
    {
        SetLastError(5 /* ERROR_ACCESS_DENIED: the write end */);
        return 0;
    }
    if (state[2] == 0u && (state[1] & 2u) != 0u)
    {
        SetLastError(109 /* ERROR_BROKEN_PIPE */);
        return 0;
    }
    if (read)
        *read = state[3];
    if (avail)
        *avail = state[2];
    if (left)
        *left = 0u; /* byte pipes have no messages */
    return 1;
}

/*
 * ReadFile — kernel file handles go to SYS_FILE_READ, which advances
 * the per-handle cursor and returns the byte count (0 at EOF).
 *
 * The std handles mirror the 64-bit contract: STDIN reports immediate
 * EOF (there is no keyboard-read syscall yet) and STDOUT / STDERR are
 * write-only, both reported as TRUE with *lpRead = 0 rather than a
 * failure — that is what a Win32 caller's EOF check expects.
 *
 * lpOverlapped on a kernel file handle is honoured with synchronous
 * completion, which Win32 permits: the read runs at OVERLAPPED.Offset
 * (full 64-bit) through the positional SYS_FILE_READ_AT, which neither
 * uses nor moves the handle cursor, so concurrent overlapped transfers
 * on one handle never use each other's offset and need no lock; then
 * Internal / InternalHigh are stamped, hEvent (low bit masked) is
 * signalled, and the call returns TRUE with *lpRead valid. A read that
 * starts at or past EOF returns FALSE with ERROR_HANDLE_EOF and
 * STATUS_END_OF_FILE in Internal. Non-overlapped reads use the cursor
 * (SYS_FILE_READ) under the handle's transfer lock
 * (kernel32_32_fileio.h).
 *
 * A successful overlapped transfer on a handle bound to an I/O
 * completion port (CreateIoCompletionPort(hFile, ...)) also queues a
 * completion packet {lpOverlapped, key, bytes, STATUS_SUCCESS} there
 * (Duet32OverlappedPostFile); failures and EOF complete synchronously
 * with FALSE and queue nothing, as on Windows.
 */
__declspec(dllexport) BOOL __stdcall ReadFile(HANDLE hFile, void* lpBuffer, DWORD nNumberOfBytesToRead, DWORD* lpRead,
                                              void* lpOverlapped)
{
    const unsigned h = (unsigned)(unsigned long)hFile;

    if (lpRead != (DWORD*)0)
        *lpRead = 0;

    /* Std handles — see contract note above. */
    if (h == 0xFFFFFFF6u || h == 0xFFFFFFF5u || h == 0xFFFFFFF4u)
        return 1;

    if (!Duet32IsFileHandle(hFile))
    {
        SetLastError(DUET32_ERROR_INVALID_HANDLE);
        return 0;
    }
    const int stream = Duet32HandleIsStream(h);
    int rv = -1;
    if (lpOverlapped != (void*)0)
    {
        unsigned off_lo = 0u;
        unsigned off_hi = 0u;
        (void)Duet32OverlappedBegin(lpOverlapped, &off_lo, &off_hi);
        if (!stream)
            rv = (int)Duet32FileTransfer(0, h, lpBuffer, nNumberOfBytesToRead, 1,
                                         ((unsigned long long)off_hi << 32) | off_lo);
    }
    else if (!stream)
    {
        Duet32FileIoLock(h);
        rv = (int)Duet32FileTransfer(0, h, lpBuffer, nNumberOfBytesToRead, 0, 0ULL);
        Duet32FileIoUnlock(h);
    }
    if (stream)
    {
        rv = duet_syscall3(21 /* SYS_FILE_READ */, h, DUET32_XFER_ARG(lpBuffer), nNumberOfBytesToRead);
        unsigned state[4];
        if (rv <= 0 && nNumberOfBytesToRead != 0 && Duet32PipeState(h, (void*)0, 0u, state) == 0 && state[0] == 3u)
        {
            const int write_end = (state[1] & 1u) != 0u;
            if (lpOverlapped != (void*)0)
                Duet32OverlappedComplete(lpOverlapped,
                                         write_end ? 0xC0000022u /* STATUS_ACCESS_DENIED */
                                                   : 0xC000014Bu /* STATUS_PIPE_BROKEN */,
                                         0u);
            SetLastError(write_end ? 5 /* ERROR_ACCESS_DENIED */ : 109 /* ERROR_BROKEN_PIPE */);
            return 0;
        }
    }
    if (rv < 0)
    {
        /* The kernel reports no reason; access is what it refuses. */
        SetLastError(5 /* ERROR_ACCESS_DENIED */);
        if (lpOverlapped != (void*)0)
            Duet32OverlappedComplete(lpOverlapped, 0xC0000001u /* STATUS_UNSUCCESSFUL */, 0u);
        return 0;
    }
    if (lpRead != (DWORD*)0)
        *lpRead = (DWORD)rv;
    if (lpOverlapped != (void*)0)
    {
        if (rv == 0 && nNumberOfBytesToRead != 0)
        {
            Duet32OverlappedComplete(lpOverlapped, 0xC0000011u /* STATUS_END_OF_FILE */, 0u);
            SetLastError(38 /* ERROR_HANDLE_EOF */);
            return 0;
        }
        Duet32OverlappedComplete(lpOverlapped, 0u, (unsigned)rv);
        Duet32OverlappedPostFile(h, lpOverlapped, (unsigned)rv);
    }
    return 1;
}

/* ------------------------------------------------------------------
 * Seek / size
 * ------------------------------------------------------------------ */

/* Fetch the file size via SYS_FILE_FSTAT. The kernel writes a full
 * u64 into the caller's slot, so the high dword survives even though
 * the syscall's own arguments are 32-bit. Returns 1 on success. */
static int Duet32FileSize(unsigned h, unsigned long long* out)
{
    *out = 0;
    return duet_syscall2(24 /* SYS_FILE_FSTAT */, h, (unsigned)(unsigned long)out) == 0;
}

/* SYS_WIN32_EXT_OP (240) op 1, FileSeek64: rsi = handle, rdx = i64*
 * in/out (signed distance in, new absolute position out), r10 =
 * whence. The distance travels through memory, so the full 64-bit
 * Win32 range survives the zero-extending `int $0x80` remap and the
 * position comes back without being squeezed through eax. Returns 1
 * and the new position on success. */
#define DUET32_SYS_WIN32_EXT_OP 240
#define DUET32_EXT_FILE_SEEK64 1u
#define DUET32_EXT_FILE_GET_TIMES 2u
#define DUET32_EXT_FILE_SET_TIMES 3u
#define DUET32_ERROR_NEGATIVE_SEEK 131u

static int Duet32FileSeek64(unsigned h, long long distance, unsigned whence, unsigned long long* out_pos)
{
    long long io = distance;
    Duet32FileIoLock(h);
    const int rc = duet_syscall4(DUET32_SYS_WIN32_EXT_OP /* SYS_WIN32_EXT_OP */, DUET32_EXT_FILE_SEEK64, h,
                                 (unsigned)(unsigned long)&io, whence);
    Duet32FileIoUnlock(h);
    if (rc != 0)
        return 0;
    *out_pos = (unsigned long long)io;
    return 1;
}

/* Shared tail of SetFilePointer / SetFilePointerEx: validate, seek,
 * and set the Win32 error on failure (ERROR_NEGATIVE_SEEK for a
 * backwards move the kernel refused, else ERROR_INVALID_PARAMETER). */
static int Duet32SetFilePointer64(HANDLE hFile, long long distance, DWORD dwMoveMethod, unsigned long long* out_pos)
{
    if (!Duet32IsFileHandle(hFile))
    {
        SetLastError(DUET32_ERROR_INVALID_HANDLE);
        return 0;
    }
    if (dwMoveMethod != DUET32_FILE_BEGIN && dwMoveMethod != DUET32_FILE_CURRENT && dwMoveMethod != DUET32_FILE_END)
    {
        SetLastError(DUET32_ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!Duet32FileSeek64((unsigned)(unsigned long)hFile, distance, dwMoveMethod, out_pos))
    {
        SetLastError(distance < 0 ? DUET32_ERROR_NEGATIVE_SEEK : DUET32_ERROR_INVALID_PARAMETER);
        return 0;
    }
    return 1;
}

/*
 * SetFilePointer - full 64-bit Win32 semantics through FileSeek64.
 * With lpDistanceToMoveHigh the (low, high) pair is one signed 64-bit
 * distance and the new position is split across the return value and
 * *lpDistanceToMoveHigh; without it the low dword is a signed 32-bit
 * move and a resulting position above 4 GiB fails (Win32 contract).
 * A successful position whose low dword is 0xFFFFFFFF sets
 * GetLastError to NO_ERROR so callers can tell it from failure.
 */
__declspec(dllexport) DWORD __stdcall SetFilePointer(HANDLE hFile, int lDistanceToMove, int* lpDistanceToMoveHigh,
                                                     DWORD dwMoveMethod)
{
    const long long distance = Duet32ComposeMoveDistance(lDistanceToMove, lpDistanceToMoveHigh);
    unsigned long long pos = 0;
    if (!Duet32SetFilePointer64(hFile, distance, dwMoveMethod, &pos))
        return DUET32_INVALID_SET_FILE_POINTER;
    unsigned low = 0;
    int high = 0;
    if (!Duet32SplitSeekResult(pos, lpDistanceToMoveHigh != (int*)0, &low, &high))
    {
        SetLastError(DUET32_ERROR_INVALID_PARAMETER);
        return DUET32_INVALID_SET_FILE_POINTER;
    }
    if (lpDistanceToMoveHigh != (int*)0)
        *lpDistanceToMoveHigh = high;
    if (low == DUET32_INVALID_SET_FILE_POINTER)
        SetLastError(0u /* NO_ERROR */);
    return (DWORD)low;
}

/* SetFilePointerEx - LARGE_INTEGER in, optional LARGE_INTEGER out. */
__declspec(dllexport) BOOL __stdcall SetFilePointerEx(HANDLE hFile, long long liDistanceToMove,
                                                      long long* lpNewFilePointer, DWORD dwMoveMethod)
{
    unsigned long long pos = 0;
    if (!Duet32SetFilePointer64(hFile, liDistanceToMove, dwMoveMethod, &pos))
        return 0;
    if (lpNewFilePointer != (long long*)0)
        *lpNewFilePointer = (long long)pos;
    return 1;
}

/* GetFileTime / SetFileTime - SYS_WIN32_EXT_OP ops 2 / 3 against the
 * kernel's per-file timestamp overlay (kernel/fs/file_times.h). The
 * kernel exchanges three u64 FILETIMEs {creation, access, write}; a
 * NULL FILETIME pointer on Set travels as 0, which the kernel treats as
 * "leave unchanged" (as does 0xFFFFFFFF'FFFFFFFF). Set requires
 * kCapFsWrite kernel-side. */
__declspec(dllexport) BOOL __stdcall GetFileTime(HANDLE hFile, DWORD* lpCreation, DWORD* lpAccess, DWORD* lpWrite)
{
    unsigned long long t[3] = {0, 0, 0};
    if (!Duet32IsFileHandle(hFile) ||
        duet_syscall3(DUET32_SYS_WIN32_EXT_OP /* SYS_WIN32_EXT_OP */, DUET32_EXT_FILE_GET_TIMES,
                      (unsigned)(unsigned long)hFile, (unsigned)(unsigned long)t) != 0)
    {
        SetLastError(DUET32_ERROR_INVALID_HANDLE);
        return 0;
    }
    DWORD* outs[3] = {lpCreation, lpAccess, lpWrite};
    for (int i = 0; i < 3; ++i)
    {
        if (outs[i] != (DWORD*)0)
        {
            outs[i][0] = (DWORD)(t[i] & 0xFFFFFFFFu);
            outs[i][1] = (DWORD)(t[i] >> 32);
        }
    }
    return 1;
}

__declspec(dllexport) BOOL __stdcall SetFileTime(HANDLE hFile, const void* c, const void* a, const void* w)
{
    if (!Duet32IsFileHandle(hFile))
    {
        SetLastError(DUET32_ERROR_INVALID_HANDLE);
        return 0;
    }
    const void* ins[3] = {c, a, w};
    unsigned long long t[3] = {0, 0, 0};
    for (int i = 0; i < 3; ++i)
    {
        if (ins[i] != (const void*)0)
        {
            const DWORD* ft = (const DWORD*)ins[i];
            t[i] = (unsigned long long)ft[0] | ((unsigned long long)ft[1] << 32);
        }
    }
    if (duet_syscall3(DUET32_SYS_WIN32_EXT_OP /* SYS_WIN32_EXT_OP */, DUET32_EXT_FILE_SET_TIMES,
                      (unsigned)(unsigned long)hFile, (unsigned)(unsigned long)t) != 0)
    {
        SetLastError(5u /* ERROR_ACCESS_DENIED */);
        return 0;
    }
    return 1;
}

__declspec(dllexport) DWORD __stdcall GetFileSize(HANDLE hFile, DWORD* lpFileSizeHigh)
{
    unsigned long long size;
    if (!Duet32IsFileHandle(hFile) || !Duet32FileSize((unsigned)(unsigned long)hFile, &size))
    {
        SetLastError(DUET32_ERROR_INVALID_HANDLE);
        return DUET32_INVALID_FILE_SIZE;
    }
    if (lpFileSizeHigh != (DWORD*)0)
        *lpFileSizeHigh = (DWORD)(size >> 32);
    return (DWORD)(size & 0xFFFFFFFFu);
}

/* GetFileSizeEx — LARGE_INTEGER out-parameter, so the full 64-bit
 * size the kernel reports survives unchanged. */
__declspec(dllexport) BOOL __stdcall GetFileSizeEx(HANDLE hFile, long long* lpFileSize)
{
    unsigned long long size;
    if (lpFileSize == (long long*)0 || !Duet32IsFileHandle(hFile))
    {
        SetLastError(DUET32_ERROR_INVALID_HANDLE);
        return 0;
    }
    if (!Duet32FileSize((unsigned)(unsigned long)hFile, &size))
        return 0;
    *lpFileSize = (long long)size;
    return 1;
}

/* ------------------------------------------------------------------
 * Path-based attribute query
 * ------------------------------------------------------------------ */

/*
 * GetFileAttributesA — SYS_FILE_QUERY_ATTRIBUTES fills a 56-byte
 * FILE_NETWORK_OPEN_INFORMATION; the attributes DWORD sits at offset
 * 48 (0x10 directory / 0x80 normal). Same shape the 64-bit kernel32
 * uses.
 *
 * The kernel routes this through fs::routing::StatPathForProcess,
 * which resolves through the VFS (ramvol and mounted volumes) and
 * falls back to the legacy /disk/<idx> FAT32 path, so any path
 * SYS_FILE_OPEN can open is also queryable here. Only the
 * directory / normal bits are reported (no read-only, hidden or
 * system attributes), which matches the 64-bit kernel32.
 */
__declspec(dllexport) DWORD __stdcall GetFileAttributesA(const char* lpFileName)
{
    char path[DUET_KERNEL_PATH_CAP];
    int ends_in_sep = 0;
    int len = 0;
    const DWORD name_error = duet_resolve_process_path(lpFileName, path, &ends_in_sep);
    if (name_error != 0u)
    {
        SetLastError(name_error);
        return DUET32_INVALID_FILE_ATTRIBUTES;
    }
    while (path[len] != '\0')
        ++len;

    unsigned char info[56];
    for (unsigned i = 0; i < sizeof(info); ++i)
        info[i] = 0;
    const int status = duet_syscall4(151 /* SYS_FILE_QUERY_ATTRIBUTES */, DUET32_XFER_ARG(path), (unsigned)len,
                                     DUET32_XFER_ARG(info), (unsigned)sizeof(info));
    if (status != 0 || (ends_in_sep && (info[48] & 0x10u) == 0u)) /* "file.txt\\" */
    {
        SetLastError(status != 0 ? 2u /* ERROR_FILE_NOT_FOUND */ : DUET_PATH_BAD_NAME);
        return DUET32_INVALID_FILE_ATTRIBUTES;
    }
    return (DWORD)info[48] | ((DWORD)info[49] << 8) | ((DWORD)info[50] << 16) | ((DWORD)info[51] << 24);
}

__declspec(dllexport) DWORD __stdcall GetFileAttributesW(const wchar_t16* lpFileName)
{
    char ascii[256];
    if (Duet32WideToAscii(lpFileName, ascii, (int)sizeof(ascii)) == 0)
        return DUET32_INVALID_FILE_ATTRIBUTES;
    return GetFileAttributesA(ascii);
}
