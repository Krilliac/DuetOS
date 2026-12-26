/*
 * userland/libs/kernel32/kernel32_path.c
 *
 * The current directory, GetFullPathName, and the way from a file name to a
 * kernel path for every call of this DLL that takes one. The rules themselves
 * are in ../common/duet_win32_path.h; kernel32_internal.h has the contract.
 */
#include "kernel32_internal.h"

#include "../common/duet_win32_path.h"
#include "kernel32_wpath.h"

/* A current directory that does not fit the slot all DLLs read, valid while the
 * slot holds DUET_DIRECTORY_ELSEWHERE. There are no files under that name, so a
 * DLL that cannot see this one fails instead of taking a relative name for one in
 * another directory. Two copies, read and written with those of the slot. */
static char g_long_directory[2][DUET_LONG_DIRECTORY_CAP];

void kernel32_current_directory(char out[K32_NAME_CAP])
{
    char raw[DUET_PROCESS_DIRECTORY_CAP];
    char longer[DUET_LONG_DIRECTORY_CAP];
    duet_directory_read(raw, (const char(*)[DUET_LONG_DIRECTORY_CAP])g_long_directory, longer);
    duet_directory_name(raw, out);
    if (!duet_directory_is_elsewhere(out))
        return;
    int n = 0;
    for (; longer[n] != '\0'; ++n)
        out[n] = longer[n];
    out[n] = '\0';
}

DWORD kernel32_resolve_name(const char* name, char kpath[K32_KERNEL_PATH_CAP], int* ends_in_sep)
{
    char directory[DUET_FULL_PATH_CAP];
    _Static_assert(K32_KERNEL_PATH_CAP == DUET_KERNEL_PATH_CAP && K32_NAME_CAP == DUET_FULL_PATH_CAP, "same limits");
    kernel32_current_directory(directory);
    return duet_resolve_path(directory, name, kpath, ends_in_sep);
}

DWORD kernel32_resolve_full(const char* name, char full[K32_NAME_CAP], char kpath[K32_KERNEL_PATH_CAP],
                            int* ends_in_sep)
{
    char directory[DUET_FULL_PATH_CAP];
    if (name[0] == '\0')
        return DUET_PATH_NO_DRIVE;
    kernel32_current_directory(directory);
    return duet_name_paths(directory, name, full, kpath, ends_in_sep);
}

int kernel32_full_name(const char* name, char* out, int cap)
{
    char directory[DUET_FULL_PATH_CAP];
    kernel32_current_directory(directory);
    return duet_full_path(directory, name, out, cap);
}

int kernel32_narrow_name(const wchar_t16* name, char* out, int cap)
{
    const int n = Win32WidePathToNarrow(name, out, cap);
    if (n >= 0)
        return 1;
    SetLastError(n == WIN32_WPATH_TOO_LONG ? 206u /* ERROR_FILENAME_EXCED_RANGE */ : 123u /* ERROR_INVALID_NAME */);
    out[0] = '\0';
    return 0;
}

/* Offset of the last part of a full name, or -1 when it ends in a separator. */
static int k32_file_part(const char* full, int len)
{
    int i = len;
    while (i > 0 && !duet_name_is_sep(full[i - 1]))
        --i;
    return i < len ? i : -1;
}

/* The answer of GetFullPathName into full[1024]; 0 with the last error set. */
static int k32_full_path_answer(const char* name, char full[1024])
{
    if (name == (const char*)0 || name[0] == '\0')
    {
        SetLastError(123u /* ERROR_INVALID_NAME */);
        return 0;
    }
    const int n = kernel32_full_name(name, full, 1024);
    if (n == 0)
        SetLastError(duet_full_path_error(name));
    return n;
}

__declspec(dllexport) DWORD GetFullPathNameA(const char* lpFileName, DWORD nBufferLength, char* lpBuffer,
                                             char** lpFilePart)
{
    char full[1024];
    const int n = k32_full_path_answer(lpFileName, full);
    if (n == 0)
        return 0;
    if (lpBuffer == (char*)0 || nBufferLength <= (DWORD)n)
        return (DWORD)n + 1u;
    for (int i = 0; i <= n; ++i)
        lpBuffer[i] = full[i];
    if (lpFilePart != (char**)0)
    {
        const int part = k32_file_part(full, n);
        *lpFilePart = part >= 0 ? lpBuffer + part : (char*)0;
    }
    return (DWORD)n;
}

__declspec(dllexport) DWORD GetFullPathNameW(const wchar_t16* lpFileName, DWORD nBufferLength, wchar_t16* lpBuffer,
                                             wchar_t16** lpFilePart)
{
    char narrow[1024];
    char full[1024];
    if (lpFileName != (const wchar_t16*)0 && !kernel32_narrow_name(lpFileName, narrow, (int)sizeof(narrow)))
        return 0;
    const int n = k32_full_path_answer(lpFileName != (const wchar_t16*)0 ? narrow : (const char*)0, full);
    if (n == 0)
        return 0;
    if (lpBuffer == (wchar_t16*)0 || nBufferLength <= (DWORD)n)
        return (DWORD)n + 1u;
    for (int i = 0; i <= n; ++i)
        lpBuffer[i] = (wchar_t16)(unsigned char)full[i];
    if (lpFilePart != (wchar_t16**)0)
    {
        const int part = k32_file_part(full, n);
        *lpFilePart = part >= 0 ? lpBuffer + part : (wchar_t16*)0;
    }
    return (DWORD)n;
}

__declspec(dllexport) DWORD GetCurrentDirectoryA(DWORD cb, char* out)
{
    char directory[DUET_FULL_PATH_CAP];
    DWORD len = 0;
    kernel32_current_directory(directory);
    while (directory[len] != '\0')
        ++len;
    if (out == (char*)0 || cb <= len)
        return len + 1u;
    for (DWORD i = 0; i <= len; ++i)
        out[i] = directory[i];
    return len;
}

__declspec(dllexport) DWORD GetCurrentDirectoryW(DWORD cb, wchar_t16* out)
{
    char directory[DUET_FULL_PATH_CAP];
    DWORD len = 0;
    kernel32_current_directory(directory);
    while (directory[len] != '\0')
        ++len;
    if (out == (wchar_t16*)0 || cb <= len)
        return len + 1u;
    for (DWORD i = 0; i <= len; ++i)
        out[i] = (wchar_t16)(unsigned char)directory[i];
    return len;
}

__declspec(dllexport) BOOL SetCurrentDirectoryA(const char* path)
{
    char directory[K32_NAME_CAP];
    char kpath[K32_KERNEL_PATH_CAP];
    char full[K32_NAME_CAP];
    int n = 0;
    if (path == (const char*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    kernel32_current_directory(directory);
    DWORD error = duet_directory_names(directory, path, full, kpath);
    while (error == 0u && full[n] != '\0')
        ++n;
    if (n >= DUET_LONG_DIRECTORY_CAP)
        error = 206u /* ERROR_FILENAME_EXCED_RANGE */;
    if (error == 0u)
    {
        const DWORD attributes = kernel32_path_attributes(kpath);
        if (attributes == 0xFFFFFFFFu)
            error = 3u /* ERROR_PATH_NOT_FOUND */;
        else if ((attributes & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) == 0u)
            error = 267u /* ERROR_DIRECTORY */;
    }
    SetLastError(error);
    if (error != 0u)
        return 0;
    duet_directory_write(n < DUET_PROCESS_DIRECTORY_CAP ? full : DUET_DIRECTORY_ELSEWHERE, g_long_directory, full);
    return 1;
}

__declspec(dllexport) BOOL SetCurrentDirectoryW(const wchar_t16* path)
{
    char narrow[DUET_FULL_PATH_CAP];
    if (path == (const wchar_t16*)0)
    {
        SetLastError(87u /* ERROR_INVALID_PARAMETER */);
        return 0;
    }
    return kernel32_narrow_name(path, narrow, (int)sizeof(narrow)) ? SetCurrentDirectoryA(narrow) : 0;
}
