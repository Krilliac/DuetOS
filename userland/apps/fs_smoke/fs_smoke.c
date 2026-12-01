/*
 * fs_smoke — exercise kernel32 filesystem APIs.
 *
 * Probes the file-I/O surface every Windows app uses:
 *   CreateFileW (open existing for READ)
 *   GetFileSizeEx
 *   ReadFile
 *   SetFilePointer / SetFilePointerEx
 *   GetFileAttributesW
 *   GetCurrentDirectoryW
 *   GetFullPathNameW
 *   FindFirstFileW / FindNextFileW / FindClose
 *   CloseHandle
 *
 * Targets `/etc/version` which exists in the kernel ramfs as
 * `\etc\version` — the previous winkill smoke verified
 * CreateFileW + ReadFile + Close against this exact path, so
 * we know that branch works. Adds attribute / find / pointer
 * coverage on top.
 */
#include <windows.h>

static void Out(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    WriteConsoleA(h, s, len, &n, 0);
}

static void OutDec(unsigned long long v)
{
    char buf[32];
    int len = 0;
    if (v == 0)
        buf[len++] = '0';
    else
    {
        char rev[32];
        int r = 0;
        while (v != 0)
        {
            rev[r++] = (char)('0' + (v % 10));
            v /= 10;
        }
        for (int j = 0; j < r; ++j)
            buf[len++] = rev[r - 1 - j];
    }
    buf[len] = '\0';
    Out(buf);
}

static int CheckSeek(HANDLE f, const char* buf, DWORD got, LARGE_INTEGER size)
{
    char slice[4];
    DWORD n = 0;
    DWORD count = got > 2 ? got - 2 : 0;
    if (count > sizeof(slice))
        count = sizeof(slice);
    if (count == 0 || SetFilePointer(f, 2, NULL, FILE_BEGIN) != 2 || !ReadFile(f, slice, count, &n, NULL) || n != count)
        return 0;
    for (DWORD i = 0; i < count; ++i)
        if (slice[i] != buf[i + 2])
            return 0;
    return SetFilePointer(f, -1, NULL, FILE_CURRENT) == 1 + n && size.QuadPart >= 1 &&
           SetFilePointer(f, -1, NULL, FILE_END) == size.LowPart - 1;
}

static int CheckMapping(HANDLE f, const char* bytes, DWORD count)
{
    HANDLE mapping = CreateFileMappingW(f, NULL, PAGE_READONLY, 0, 0, NULL);
    const char* view = mapping ? MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0) : NULL;
    int ok = view != NULL && count != 0;
    if (view)
    {
        for (DWORD i = 0; i < count; ++i)
            if (view[i] != bytes[i])
                ok = 0;
        if (!UnmapViewOfFile(view))
            ok = 0;
    }
    if (mapping && !CloseHandle(mapping))
        ok = 0;
    if (!ok)
        Out("[fs_smoke] FAIL read-only file mapping\r\n");

    HANDLE executable = CreateFileMappingW(f, NULL, PAGE_EXECUTE_READ, 0, 0, NULL);
    if (executable)
    {
        CloseHandle(executable);
        Out("[fs_smoke] FAIL executable file mapping accepted\r\n");
        ok = 0;
    }
    return ok;
}

void __cdecl mainCRTStartup(void)
{
    int all_ok = 1;
    Out("[fs_smoke] starting\r\n");

    /* CreateFileW + GetFileSizeEx + ReadFile. */
    HANDLE f =
        CreateFileW(L"/etc/version", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    Out("[fs_smoke] CreateFileW(/etc/version)  = ");
    if (f == INVALID_HANDLE_VALUE)
    {
        Out("FAIL\r\n");
        Out("[fs_smoke] done\r\n");
        Out("[ring3-fs-smoke] FAIL createfile\r\n");
        ExitProcess(1);
    }
    Out("PASS\r\n");

    LARGE_INTEGER sz = {0};
    BOOL gz = GetFileSizeEx(f, &sz);
    Out("[fs_smoke] GetFileSizeEx              = ");
    if (gz)
    {
        Out("PASS sz=");
        OutDec((unsigned long long)sz.QuadPart);
        Out("\r\n");
    }
    else
    {
        Out("FAIL\r\n");
        all_ok = 0;
    }

    char buf[64] = {0};
    DWORD got = 0;
    BOOL rok = ReadFile(f, buf, sizeof(buf) - 1, &got, NULL);
    Out("[fs_smoke] ReadFile                   = ");
    if (rok && got > 0 && got < sizeof(buf))
    {
        Out("PASS got=");
        OutDec(got);
        Out(" content=\"");
        /* Trim at first newline for readability. */
        DWORD end = 0;
        while (end < got && buf[end] != '\r' && buf[end] != '\n')
            ++end;
        char saved = buf[end];
        buf[end] = '\0';
        Out(buf);
        buf[end] = saved;
        Out("\"\r\n");
    }
    else
    {
        Out("FAIL\r\n");
        all_ok = 0;
        got = 0;
    }

    /* SetFilePointer back to start. */
    DWORD pos = SetFilePointer(f, 0, NULL, FILE_BEGIN);
    Out("[fs_smoke] SetFilePointer(0,BEGIN)    = ");
    Out(pos == 0 ? "PASS\r\n" : "FAIL\r\n");
    all_ok &= pos == 0;

    if (!CheckSeek(f, buf, got, sz))
    {
        Out("[fs_smoke] FAIL non-zero file seek or readback\r\n");
        all_ok = 0;
    }
    all_ok &= CheckMapping(f, buf, got);

    HANDLE dup = NULL;
    LARGE_INTEGER sz2;
    if (!DuplicateHandle(GetCurrentProcess(), f, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) || !dup ||
        !CloseHandle(dup) || !GetFileSizeEx(f, &sz2) || sz2.QuadPart != sz.QuadPart)
    {
        Out("[fs_smoke] FAIL duplicate close or original file size\r\n");
        all_ok = 0;
    }
    if (CloseHandle(f))
        Out("[fs_smoke] CloseHandle                = PASS (returned)\r\n");
    else
    {
        Out("[fs_smoke] FAIL CloseHandle(file)\r\n");
        all_ok = 0;
    }

    /* GetFileAttributesW. */
    DWORD attr = GetFileAttributesW(L"/etc/version");
    Out("[fs_smoke] GetFileAttributesW         = ");
    if (attr == INVALID_FILE_ATTRIBUTES)
    {
        Out("FAIL\r\n");
        all_ok = 0;
    }
    else
    {
        Out("PASS attr=0x");
        char hex[12];
        const char* h = "0123456789abcdef";
        DWORD v = attr;
        for (int i = 7; i >= 0; --i)
            hex[7 - i] = h[(v >> (i * 4)) & 0xF];
        hex[8] = '\0';
        Out(hex);
        Out("\r\n");
    }

    WIN32_FILE_ATTRIBUTE_DATA data = {0};
    if (!GetFileAttributesExA("/etc/version", GetFileExInfoStandard, &data) || data.nFileSizeLow != sz.LowPart ||
        GetFileAttributesExA("/does/not/exist", GetFileExInfoStandard, &data))
    {
        Out("[fs_smoke] FAIL GetFileAttributesExA\r\n");
        all_ok = 0;
    }
    data.nFileSizeLow = ~sz.LowPart;
    if (!GetFileAttributesExW(L"/etc/version", GetFileExInfoStandard, &data) || data.nFileSizeLow != sz.LowPart ||
        GetFileAttributesExW(L"/does/not/exist", GetFileExInfoStandard, &data))
    {
        Out("[fs_smoke] FAIL GetFileAttributesExW\r\n");
        all_ok = 0;
    }

    /* GetCurrentDirectoryW. */
    {
        WCHAR dir[260] = {0};
        DWORD n = GetCurrentDirectoryW(260, dir);
        Out("[fs_smoke] GetCurrentDirectoryW     = ");
        Out(n > 0 ? "PASS\r\n" : "FAIL\r\n");
        all_ok &= n > 0;
    }

    /* Short-buffer counts include the terminator. Success counts exclude it. */
    {
        char full[MAX_PATH] = {0};
        char* part = NULL;
        DWORD needed = GetFullPathNameA("/etc/version", 1, full, NULL);
        DWORD n = GetFullPathNameA("/etc/version", MAX_PATH, full, &part);
        if (needed <= 1 || n < 7 || n >= MAX_PATH || needed != n + 1 || part != full + n - 7 ||
            lstrcmpA(part, "version") != 0)
        {
            Out("[fs_smoke] FAIL GetFullPathNameA length or file part\r\n");
            all_ok = 0;
        }
    }
    {
        WCHAR full[MAX_PATH] = {0};
        WCHAR* part = NULL;
        DWORD needed = GetFullPathNameW(L"/etc/version", 1, full, NULL);
        DWORD n = GetFullPathNameW(L"/etc/version", MAX_PATH, full, &part);
        int ok = needed > 1 && n >= 7 && n < MAX_PATH && needed == n + 1 && part == full + n - 7 &&
                 lstrcmpW(part, L"version") == 0;
        Out("[fs_smoke] GetFullPathNameW         = ");
        Out(ok ? "PASS\r\n" : "FAIL\r\n");
        all_ok &= ok;
    }

    /* FindFirstFileW / FindNextFileW / FindClose. */
    {
        WIN32_FIND_DATAW fd = {0};
        HANDLE h = FindFirstFileW(L"/etc/*", &fd);
        Out("[fs_smoke] FindFirstFileW(/etc/*)   = ");
        if (h == INVALID_HANDLE_VALUE)
        {
            Out("FAIL\r\n");
            all_ok = 0;
        }
        else
        {
            int count = 1;
            while (FindNextFileW(h, &fd))
                ++count;
            if (!FindClose(h))
                all_ok = 0;
            Out("PASS entries=");
            OutDec((unsigned long long)count);
            Out("\r\n");
        }
    }

    Out("[fs_smoke] done\r\n");
    if (!all_ok)
    {
        Out("[ring3-fs-smoke] FAIL\r\n");
        ExitProcess(1);
    }
    Out("[ring3-fs-smoke] PASS\r\n");
    ExitProcess(0);
}
