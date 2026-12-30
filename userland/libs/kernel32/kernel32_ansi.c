/*
 * kernel32_ansi.c - ANSI forms and small queries that had no body in this DLL.
 *
 * They used to fall through to constant rows of the kernel's thunk table
 * (kernel/subsystems/win32/thunks_table.inc): the call returned TRUE and left
 * the caller's buffer as it was, or the ANSI name ran the wide code. Each one
 * now does its job over the existing implementation, or fails with the
 * documented error.
 *
 * Context: runs in the calling thread; the only state is the process error
 * mode, which kernel32_io.c owns.
 */
#include "kernel32_internal.h"

#define ERROR_INVALID_PARAMETER 87u
#define ERROR_BUFFER_OVERFLOW 111u
#define ERROR_PRIVILEGE_NOT_HELD 1314u

/* Owned by the other kernel32 slices. */
__declspec(dllexport) BOOL GetDiskFreeSpaceExW(const wchar_t16* dir, void* avail, void* total, void* free_);
__declspec(dllexport) BOOL VerifyVersionInfoW(void* info, DWORD type_mask, unsigned long long cond_mask);
__declspec(dllexport) BOOL GetComputerNameW(wchar_t16* lpBuffer, DWORD* nSize);
__declspec(dllexport) HANDLE CreateSemaphoreA(void* sec, long initial, long maximum, const char* name);
__declspec(dllexport) char* GetEnvironmentStringsA(void);
__declspec(dllexport) UINT GetWindowsDirectoryA(char* out, UINT cb);
__declspec(dllexport) UINT GetACP(void);
__declspec(dllexport) UINT GetOEMCP(void);
__declspec(dllexport) BOOL IsValidCodePage(UINT codepage);
__declspec(dllexport) UINT SetErrorMode(UINT mode);
__declspec(dllexport) UINT GetErrorMode(void);

/* The W form reports one volume for every directory, so the name needs no
 * conversion here. */
__declspec(dllexport) BOOL GetDiskFreeSpaceExA(const char* dir, void* avail, void* total, void* free_)
{
    (void)dir;
    return GetDiskFreeSpaceExW((const wchar_t16*)0, avail, total, free_);
}

/* CPINFOEXA / CPINFOEXW (winnls.h). */
typedef struct
{
    UINT MaxCharSize;
    unsigned char DefaultChar[2];
    unsigned char LeadByte[12];
    wchar_t16 UnicodeDefaultChar;
    UINT CodePage;
} K32CpInfoExHead;
_Static_assert(sizeof(K32CpInfoExHead) == 24u, "CodePageName starts at offset 24");

/* Fill the part both forms share. Returns the display name of the page, or
 * NULL (last error set) when the page or the flags are not valid. */
static const char* k32_cpinfo_head(UINT code_page, DWORD flags, K32CpInfoExHead* head)
{
    if (code_page == 0u /* CP_ACP */ || code_page == 3u /* CP_THREAD_ACP */)
        code_page = GetACP();
    else if (code_page == 1u /* CP_OEMCP */)
        code_page = GetOEMCP();
    if (head == (K32CpInfoExHead*)0 || flags != 0u || !IsValidCodePage(code_page))
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return (const char*)0;
    }
    const int utf8 = code_page == 65001u;
    head->MaxCharSize = utf8 ? 4u : 1u;
    head->DefaultChar[0] = '?';
    head->DefaultChar[1] = 0;
    for (int i = 0; i < 12; ++i)
        head->LeadByte[i] = 0;
    head->UnicodeDefaultChar = utf8 ? (wchar_t16)0xFFFDu : (wchar_t16)'?';
    head->CodePage = code_page;
    if (utf8)
        return "65001 (UTF-8)";
    return code_page == 437u ? "437   (OEM - United States)" : "1252  (ANSI - Latin I)";
}

__declspec(dllexport) BOOL GetCPInfoExA(UINT code_page, DWORD flags, void* info)
{
    const char* name = k32_cpinfo_head(code_page, flags, (K32CpInfoExHead*)info);
    if (name == (const char*)0)
        return 0;
    char* out = (char*)info + sizeof(K32CpInfoExHead);
    unsigned int i = 0;
    do
        out[i] = name[i];
    while (name[i++] != 0);
    return 1;
}

__declspec(dllexport) BOOL GetCPInfoExW(UINT code_page, DWORD flags, void* info)
{
    const char* name = k32_cpinfo_head(code_page, flags, (K32CpInfoExHead*)info);
    if (name == (const char*)0)
        return 0;
    wchar_t16* out = (wchar_t16*)(void*)((char*)info + sizeof(K32CpInfoExHead));
    unsigned int i = 0;
    do
        out[i] = (wchar_t16)(unsigned char)name[i];
    while (name[i++] != 0);
    return 1;
}

/* GAP: the kernel has no call that sets the wall clock - give it one behind a
 * capability first. Until then this is what Windows answers a program whose
 * token lacks SeSystemtimePrivilege. */
__declspec(dllexport) BOOL SetSystemTime(const void* system_time)
{
    SetLastError(system_time == (const void*)0 ? ERROR_INVALID_PARAMETER : ERROR_PRIVILEGE_NOT_HELD);
    return 0;
}

/* OSVERSIONINFOEXA and OSVERSIONINFOEXW differ in szCSDVersion only, which no
 * comparison reads: 20 bytes of numbers in front of it, 8 bytes behind it. */
__declspec(dllexport) BOOL VerifyVersionInfoA(void* info, DWORD type_mask, unsigned long long cond_mask)
{
    enum
    {
        kHead = 20,
        kTail = 8,
        kSizeA = 148,
        kSizeExA = 156,
        kSizeW = 276,
        kSizeExW = 284
    };
    unsigned int wide[kSizeExW / 4]; /* DWORD aligned, like the real structure */
    unsigned char* w = (unsigned char*)wide;
    const unsigned char* a = (const unsigned char*)info;
    if (a == (const unsigned char*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    unsigned int size = 0;
    __builtin_memcpy(&size, a, sizeof(size));
    if (size != kSizeA && size != kSizeExA)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    for (unsigned int i = 0; i < kSizeExW; ++i)
        w[i] = 0;
    for (unsigned int i = 0; i < kHead; ++i)
        w[i] = a[i];
    if (size == kSizeExA)
    {
        for (unsigned int i = 0; i < kTail; ++i)
            w[kSizeW + i] = a[kSizeA + i];
    }
    wide[0] = size == kSizeExA ? kSizeExW : kSizeW;
    return VerifyVersionInfoW(wide, type_mask, cond_mask);
}

__declspec(dllexport) BOOL GetComputerNameA(char* buffer, DWORD* size)
{
    wchar_t16 wide[16]; /* MAX_COMPUTERNAME_LENGTH + 1 */
    DWORD len = 16u;
    if (size == (DWORD*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!GetComputerNameW(wide, &len))
        return 0;
    if (buffer == (char*)0 || *size <= len)
    {
        *size = len + 1u;
        SetLastError(ERROR_BUFFER_OVERFLOW);
        return 0;
    }
    for (DWORD i = 0; i < len; ++i)
        buffer[i] = wide[i] < 0x80u ? (char)wide[i] : '?';
    buffer[len] = 0;
    *size = len;
    return 1;
}

__declspec(dllexport) HANDLE CreateSemaphoreExA(void* security, long initial, long maximum, const char* name,
                                                DWORD flags, DWORD access)
{
    (void)flags;
    (void)access;
    return CreateSemaphoreA(security, initial, maximum, name);
}

/* The undecorated name is the ANSI block on Windows. */
__declspec(dllexport) char* GetEnvironmentStrings(void)
{
    return GetEnvironmentStringsA();
}

__declspec(dllexport) UINT GetSystemWindowsDirectoryA(char* out, UINT cb)
{
    return GetWindowsDirectoryA(out, cb);
}

/* GAP: one error mode per process, not per thread - revisit when something
 * here shows an error box. */
__declspec(dllexport) DWORD GetThreadErrorMode(void)
{
    return GetErrorMode();
}

__declspec(dllexport) BOOL SetThreadErrorMode(DWORD mode, DWORD* old_mode)
{
    /* SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX */
    if ((mode & ~0x8003u) != 0u)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    const UINT old = SetErrorMode(mode);
    if (old_mode != (DWORD*)0)
        *old_mode = old;
    return 1;
}

/* The scheduler keeps no ideal processor, and SetThreadIdealProcessor(Ex) is
 * refused, so every thread still has the initial one: group 0, number 0. */
__declspec(dllexport) BOOL GetThreadIdealProcessorEx(HANDLE thread, void* ideal)
{
    (void)thread;
    if (ideal == (void*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    unsigned char* p = (unsigned char*)ideal; /* PROCESSOR_NUMBER: WORD, BYTE, BYTE */
    for (int i = 0; i < 4; ++i)
        p[i] = 0;
    return 1;
}

/* File I/O completes inside the call that starts it, so there is never a
 * request to cancel.
 * GAP: a pending overlapped socket receive is not found either - revisit with
 * a cancel operation in the socket completion queue (sock_iocp.cpp). */
__declspec(dllexport) BOOL CancelIoEx(HANDLE file, void* overlapped)
{
    (void)file;
    (void)overlapped;
    SetLastError(1168u /* ERROR_NOT_FOUND */);
    return 0;
}

__declspec(dllexport) BOOL CancelSynchronousIo(HANDLE thread)
{
    (void)thread;
    SetLastError(1168u /* ERROR_NOT_FOUND */);
    return 0;
}
