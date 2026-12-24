/* version.dll - the version resource of a PE file (../common/duet_version_info.h). */
typedef int BOOL;
typedef unsigned int DWORD;
typedef void* HANDLE;
typedef unsigned short wchar_t16;

#ifndef DUETOS_VERSION_HOST_TEST
static long long ver_syscall(long long nr, long long a1, long long a2, long long a3, long long a4)
{
    long long rv;
    register long long r10 __asm__("r10") = a4;
    __asm__ volatile("int $0x80" : "=a"(rv) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "memory");
    return rv;
}
#endif

#define DUET_FILE_SYSCALL(nr, a1, a2, a3, a4)                                                                          \
    ver_syscall((nr), (long long)(a1), (long long)(a2), (long long)(a3), (long long)(a4))
#include "../common/duet_version_file.h"

/* The flags of the Ex forms choose between a file's own resource and its
 * language file (.mui); there are none here, so they change nothing. */

__declspec(dllexport) DWORD GetFileVersionInfoSizeA(const char* file, DWORD* hnd)
{
    return duet_ver_size(duet_file_open_a(file), hnd);
}
__declspec(dllexport) DWORD GetFileVersionInfoSizeW(const wchar_t16* file, DWORD* hnd)
{
    return duet_ver_size(duet_file_open_w(file), hnd);
}
__declspec(dllexport) DWORD GetFileVersionInfoSizeExA(DWORD flags, const char* file, DWORD* hnd)
{
    (void)flags;
    return GetFileVersionInfoSizeA(file, hnd);
}
__declspec(dllexport) DWORD GetFileVersionInfoSizeExW(DWORD flags, const wchar_t16* file, DWORD* hnd)
{
    (void)flags;
    return GetFileVersionInfoSizeW(file, hnd);
}
__declspec(dllexport) BOOL GetFileVersionInfoA(const char* file, DWORD hnd, DWORD len, void* data)
{
    (void)hnd;
    return duet_ver_fill(duet_file_open_a(file), data, len);
}
__declspec(dllexport) BOOL GetFileVersionInfoW(const wchar_t16* file, DWORD hnd, DWORD len, void* data)
{
    (void)hnd;
    return duet_ver_fill(duet_file_open_w(file), data, len);
}
__declspec(dllexport) BOOL GetFileVersionInfoExA(DWORD flags, const char* file, DWORD hnd, DWORD len, void* data)
{
    (void)flags;
    return GetFileVersionInfoA(file, hnd, len, data);
}
__declspec(dllexport) BOOL GetFileVersionInfoExW(DWORD flags, const wchar_t16* file, DWORD hnd, DWORD len, void* data)
{
    (void)flags;
    return GetFileVersionInfoW(file, hnd, len, data);
}
__declspec(dllexport) BOOL VerQueryValueA(const void* block, const char* sub, void** ptr, unsigned int* len)
{
    return duet_ver_query_checked(block, sub, 0, ptr, len);
}
__declspec(dllexport) BOOL VerQueryValueW(const void* block, const wchar_t16* sub, void** ptr, unsigned int* len)
{
    return duet_ver_query_checked(block, sub, 1, ptr, len);
}

/* VerLanguageNameA/W: human-readable name for a language ID.
 * STUB: "Language Neutral" for every locale; matches what
 * Windows returns for LANG_NEUTRAL (0). */
__declspec(dllexport) DWORD VerLanguageNameA(DWORD lang, char* buf, DWORD buf_size)
{
    static const char kName[] = "Language Neutral";
    const DWORD need = sizeof(kName) - 1;
    (void)lang;
    if (!buf || buf_size == 0)
        return need;
    DWORD i = 0;
    for (; i + 1 < buf_size && kName[i]; ++i)
        buf[i] = kName[i];
    buf[i] = 0;
    return i;
}

__declspec(dllexport) DWORD VerLanguageNameW(DWORD lang, wchar_t16* buf, DWORD buf_size)
{
    static const char kName[] = "Language Neutral";
    const DWORD need = sizeof(kName) - 1;
    (void)lang;
    if (!buf || buf_size == 0)
        return need;
    DWORD i = 0;
    for (; i + 1 < buf_size && kName[i]; ++i)
        buf[i] = (wchar_t16)kName[i];
    buf[i] = 0;
    return i;
}

/* VerFindFileA / W - installer helper.
 * STUB: never looks for the file; names the caller's directory, or none. */
__declspec(dllexport) DWORD VerFindFileA(DWORD flags, const char* file_name, const char* win_dir, const char* app_dir,
                                         char* cur_dir, DWORD* cur_dir_len, char* dest_dir, DWORD* dest_dir_len)
{
    (void)flags;
    (void)file_name;
    (void)win_dir;
    if (cur_dir && cur_dir_len && *cur_dir_len > 0)
    {
        cur_dir[0] = 0;
    }
    if (cur_dir_len)
        *cur_dir_len = 0;
    if (dest_dir && dest_dir_len && *dest_dir_len > 0)
    {
        DWORD i = 0;
        if (app_dir)
        {
            for (; app_dir[i] != 0 && i + 1 < *dest_dir_len; ++i)
                dest_dir[i] = app_dir[i];
        }
        dest_dir[i] = 0;
    }
    if (dest_dir_len)
        *dest_dir_len = 0;
    return 0; /* VFF_CURNEDEST = neither set */
}

__declspec(dllexport) DWORD VerFindFileW(DWORD flags, const wchar_t16* file_name, const wchar_t16* win_dir,
                                         const wchar_t16* app_dir, wchar_t16* cur_dir, DWORD* cur_dir_len,
                                         wchar_t16* dest_dir, DWORD* dest_dir_len)
{
    (void)flags;
    (void)file_name;
    (void)win_dir;
    (void)app_dir;
    if (cur_dir && cur_dir_len && *cur_dir_len > 0)
        cur_dir[0] = 0;
    if (cur_dir_len)
        *cur_dir_len = 0;
    if (dest_dir && dest_dir_len && *dest_dir_len > 0)
        dest_dir[0] = 0;
    if (dest_dir_len)
        *dest_dir_len = 0;
    return 0;
}

/* VerInstallFileA / W - installer helper.
 * STUB: installs nothing and still reports "ok, no extra work needed". */
__declspec(dllexport) DWORD VerInstallFileA(DWORD flags, const char* src_file_name, const char* dest_file_name,
                                            const char* src_dir, const char* dest_dir, const char* cur_dir,
                                            char* tmp_file, DWORD* tmp_file_len)
{
    (void)flags;
    (void)src_file_name;
    (void)dest_file_name;
    (void)src_dir;
    (void)dest_dir;
    (void)cur_dir;
    if (tmp_file && tmp_file_len && *tmp_file_len > 0)
        tmp_file[0] = 0;
    if (tmp_file_len)
        *tmp_file_len = 0;
    return 0;
}

__declspec(dllexport) DWORD VerInstallFileW(DWORD flags, const wchar_t16* src_file_name,
                                            const wchar_t16* dest_file_name, const wchar_t16* src_dir,
                                            const wchar_t16* dest_dir, const wchar_t16* cur_dir, wchar_t16* tmp_file,
                                            DWORD* tmp_file_len)
{
    (void)flags;
    (void)src_file_name;
    (void)dest_file_name;
    (void)src_dir;
    (void)dest_dir;
    (void)cur_dir;
    if (tmp_file && tmp_file_len && *tmp_file_len > 0)
        tmp_file[0] = 0;
    if (tmp_file_len)
        *tmp_file_len = 0;
    return 0;
}
