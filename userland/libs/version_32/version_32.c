/*
 * userland/libs/version_32/version_32.c
 *
 * Freestanding DuetOS version.dll (i386 / PE32 companion) —
 * GetFileVersionInfoSize / GetFileVersionInfo / VerQueryValue.
 */

#include "../common/duet32_syscall.h"

typedef unsigned short WCHAR;
typedef unsigned int DWORD;
typedef unsigned int UINT;
typedef int BOOL;

#ifndef DUETOS_VERSION_HOST_TEST
#define DUET_FILE_SYSCALL(nr, a1, a2, a3, a4)                                                                          \
    ((long long)duet_syscall4((nr), (unsigned)(a1), (unsigned)(a2), (unsigned)(a3), (unsigned)(a4)))
#else
#define DUET_FILE_SYSCALL(nr, a1, a2, a3, a4)                                                                          \
    ver_syscall((nr), (long long)(a1), (long long)(a2), (long long)(a3), (long long)(a4))
#endif
#include "../common/duet_version_file.h"

/* The flags of the Ex forms choose between a file's own resource and its
 * language file (.mui); there are none here, so they change nothing. */

__declspec(dllexport) DWORD __stdcall GetFileVersionInfoSizeA(const char* file, DWORD* handle)
{
    return duet_ver_size(duet_file_open_a(file), handle);
}

__declspec(dllexport) DWORD __stdcall GetFileVersionInfoSizeW(const WCHAR* file, DWORD* handle)
{
    return duet_ver_size(duet_file_open_w(file), handle);
}

__declspec(dllexport) DWORD __stdcall GetFileVersionInfoSizeExA(DWORD flags, const char* file, DWORD* handle)
{
    (void)flags;
    return GetFileVersionInfoSizeA(file, handle);
}

__declspec(dllexport) DWORD __stdcall GetFileVersionInfoSizeExW(DWORD flags, const WCHAR* file, DWORD* handle)
{
    (void)flags;
    return GetFileVersionInfoSizeW(file, handle);
}

__declspec(dllexport) BOOL __stdcall GetFileVersionInfoA(const char* file, DWORD handle, DWORD len, void* data)
{
    (void)handle;
    return duet_ver_fill(duet_file_open_a(file), data, len);
}

__declspec(dllexport) BOOL __stdcall GetFileVersionInfoW(const WCHAR* file, DWORD handle, DWORD len, void* data)
{
    (void)handle;
    return duet_ver_fill(duet_file_open_w(file), data, len);
}

__declspec(dllexport) BOOL __stdcall GetFileVersionInfoExA(DWORD flags, const char* file, DWORD handle, DWORD len,
                                                           void* data)
{
    (void)flags;
    return GetFileVersionInfoA(file, handle, len, data);
}

__declspec(dllexport) BOOL __stdcall GetFileVersionInfoExW(DWORD flags, const WCHAR* file, DWORD handle, DWORD len,
                                                           void* data)
{
    (void)flags;
    return GetFileVersionInfoW(file, handle, len, data);
}

__declspec(dllexport) BOOL __stdcall VerQueryValueA(const void* block, const char* sub, void** ptr, UINT* len)
{
    return duet_ver_query_checked(block, sub, 0, ptr, len);
}

__declspec(dllexport) BOOL __stdcall VerQueryValueW(const void* block, const WCHAR* sub, void** ptr, UINT* len)
{
    return duet_ver_query_checked(block, sub, 1, ptr, len);
}
