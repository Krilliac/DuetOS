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
 * Saves through a read-write file mapping on /tmp and reads the file back.
 *
 * Targets `/etc/version` which exists in the kernel ramfs as
 * `\etc\version` — the previous winkill smoke verified
 * CreateFileW + ReadFile + Close against this exact path, so
 * we know that branch works. Adds attribute / find / pointer
 * coverage on top.
 */
#include "smoke_common.h"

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
    SmokeOut(buf);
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
        SmokeFail("[fs_smoke] FAIL read-only file mapping\r\n");

    HANDLE executable = CreateFileMappingW(f, NULL, PAGE_EXECUTE_READ, 0, 0, NULL);
    if (executable)
    {
        CloseHandle(executable);
        SmokeFail("[fs_smoke] FAIL executable file mapping accepted\r\n");
        ok = 0;
    }
    return ok;
}

/* Changes made in a view must be in the file after the last unmap, also when
 * the program closed its file handle first. `past_kernel32` closes it with
 * NtClose, which like the C runtimes' _close does not go through kernel32. */
static int CheckMappingSave(int past_kernel32)
{
    typedef LONG(NTAPI * NtCloseFn)(HANDLE);
    static const WCHAR path[] = L"\\\\?\\GLOBALROOT\\tmp\\fs_smoke_map.tmp";
    const char* why = NULL;
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD n = 0;
    if (f == INVALID_HANDLE_VALUE)
    {
        SmokeFail("[fs_smoke] FAIL mapping save: create\r\n");
        return 0;
    }
    if (!WriteFile(f, "AAAA", 4, &n, NULL) || n != 4)
        why = "[fs_smoke] FAIL mapping save: seed write\r\n";
    HANDLE m = why ? NULL : CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 5000, NULL);
    char* view = m ? MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    if (past_kernel32)
    {
        NtCloseFn nt_close = (NtCloseFn)(void*)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtClose");
        if (!nt_close || nt_close(f) != 0)
            why = "[fs_smoke] FAIL mapping save: NtClose\r\n";
    }
    else
        CloseHandle(f);
    if (!why && !view)
        why = "[fs_smoke] FAIL mapping save: map\r\n";
    if (view)
    {
        view[0] = 'B';
        if (!FlushViewOfFile(view, 0))
            why = "[fs_smoke] FAIL mapping save: flush\r\n";
        view[4999] = 'Z';
        if (!UnmapViewOfFile(view))
            why = "[fs_smoke] FAIL mapping save: unmap\r\n";
    }
    if (m)
        CloseHandle(m);
    if (!why)
    {
        char head[4] = {0};
        char tail = 0;
        LARGE_INTEGER size = {0};
        f = CreateFileW(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE || !GetFileSizeEx(f, &size) || size.QuadPart != 5000 ||
            !ReadFile(f, head, 4, &n, NULL) || n != 4 || head[0] != 'B' || head[1] != 'A' ||
            SetFilePointer(f, 4999, NULL, FILE_BEGIN) != 4999 || !ReadFile(f, &tail, 1, &n, NULL) || n != 1 ||
            tail != 'Z')
            why = "[fs_smoke] FAIL mapping save: file content\r\n";
        if (f != INVALID_HANDLE_VALUE)
            CloseHandle(f);
    }
    DeleteFileW(path);
    if (why)
        SmokeFail(why);
    else
        SmokeOut(past_kernel32 ? "[fs_smoke] mapping save after NtClose = PASS\r\n"
                               : "[fs_smoke] save through a mapping     = PASS\r\n");
    return why == NULL;
}

/* CopyFile, then a read/write view of the copy. A byte written with WriteFile
 * after the view was made survives the unmap; the byte changed through the
 * view reaches the file. */
static int CheckCopyAndWriteBack(void)
{
    static const char kPath[] = "\\\\?\\GLOBALROOT\\tmp\\fs_smoke_copy";
    char first[2] = {0};
    char now[2] = {0};
    DWORD n = 0;
    int ok = CopyFileA("\\\\?\\GLOBALROOT\\etc\\version", kPath, FALSE);
    SmokeExpect(ok, "[fs_smoke] CopyFileA = PASS\r\n", "[fs_smoke] CopyFileA = FAIL\r\n");

    HANDLE f =
        ok ? CreateFileA(kPath, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE;
    ok = f != INVALID_HANDLE_VALUE && ReadFile(f, first, 2, &n, NULL) && n == 2;
    HANDLE mapping = ok ? CreateFileMappingW(f, NULL, PAGE_READWRITE, 0, 0, NULL) : NULL;
    char* view = mapping ? MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    ok = view != NULL && SetFilePointer(f, 0, NULL, FILE_BEGIN) == 0 && WriteFile(f, "w", 1, &n, NULL) && n == 1;
    if (ok)
        view[1] = 'v';
    ok = ok && UnmapViewOfFile(view) && SetFilePointer(f, 0, NULL, FILE_BEGIN) == 0 && ReadFile(f, now, 2, &n, NULL) &&
         n == 2 && now[0] == 'w' && now[1] == 'v';
    if (mapping)
        CloseHandle(mapping);
    if (f != INVALID_HANDLE_VALUE)
        CloseHandle(f);
    DeleteFileA(kPath);
    SmokeExpect(ok, "[fs_smoke] mapped write-back = PASS\r\n", "[fs_smoke] mapped write-back = FAIL\r\n");
    return ok;
}

void __cdecl mainCRTStartup(void)
{
    int all_ok = 1;
    SmokeOut("[fs_smoke] starting\r\n");

    /* CreateFileW + GetFileSizeEx + ReadFile. */
    HANDLE f = CreateFileW(L"\\\\?\\GLOBALROOT\\etc\\version", GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    SmokeOut("[fs_smoke] CreateFileW(/etc/version)  = ");
    if (f == INVALID_HANDLE_VALUE)
    {
        SmokeFail("FAIL\r\n");
        SmokeOut("[fs_smoke] done\r\n");
        SmokeAbort("ring3-fs-smoke", "createfile");
    }
    SmokeOut("PASS\r\n");

    LARGE_INTEGER sz = {0};
    BOOL gz = GetFileSizeEx(f, &sz);
    SmokeOut("[fs_smoke] GetFileSizeEx              = ");
    if (gz)
    {
        SmokeOut("PASS sz=");
        OutDec((unsigned long long)sz.QuadPart);
        SmokeOut("\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
        all_ok = 0;
    }

    char buf[64] = {0};
    DWORD got = 0;
    BOOL rok = ReadFile(f, buf, sizeof(buf) - 1, &got, NULL);
    SmokeOut("[fs_smoke] ReadFile                   = ");
    if (rok && got > 0 && got < sizeof(buf))
    {
        SmokeOut("PASS got=");
        OutDec(got);
        SmokeOut(" content=\"");
        /* Trim at first newline for readability. */
        DWORD end = 0;
        while (end < got && buf[end] != '\r' && buf[end] != '\n')
            ++end;
        char saved = buf[end];
        buf[end] = '\0';
        SmokeOut(buf);
        buf[end] = saved;
        SmokeOut("\"\r\n");
    }
    else
    {
        SmokeFail("FAIL\r\n");
        all_ok = 0;
        got = 0;
    }

    /* SetFilePointer back to start. */
    DWORD pos = SetFilePointer(f, 0, NULL, FILE_BEGIN);
    SmokeOut("[fs_smoke] SetFilePointer(0,BEGIN)    = ");
    SmokeExpect(pos == 0, "PASS\r\n", "FAIL\r\n");
    all_ok &= pos == 0;

    if (!CheckSeek(f, buf, got, sz))
    {
        SmokeFail("[fs_smoke] FAIL non-zero file seek or readback\r\n");
        all_ok = 0;
    }
    all_ok &= CheckMapping(f, buf, got);
    all_ok &= CheckMappingSave(0);
    all_ok &= CheckMappingSave(1);

    HANDLE dup = NULL;
    LARGE_INTEGER sz2;
    if (!DuplicateHandle(GetCurrentProcess(), f, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) || !dup ||
        !CloseHandle(dup) || !GetFileSizeEx(f, &sz2) || sz2.QuadPart != sz.QuadPart)
    {
        SmokeFail("[fs_smoke] FAIL duplicate close or original file size\r\n");
        all_ok = 0;
    }
    if (CloseHandle(f))
        SmokeOut("[fs_smoke] CloseHandle                = returned\r\n");
    else
    {
        SmokeFail("[fs_smoke] FAIL CloseHandle(file)\r\n");
        all_ok = 0;
    }

    /* GetFileAttributesW. */
    DWORD attr = GetFileAttributesW(L"\\\\?\\GLOBALROOT\\etc\\version");
    SmokeOut("[fs_smoke] GetFileAttributesW         = ");
    if (attr == INVALID_FILE_ATTRIBUTES)
    {
        SmokeFail("FAIL\r\n");
        all_ok = 0;
    }
    else
    {
        SmokeOut("PASS attr=0x");
        char hex[12];
        const char* h = "0123456789abcdef";
        DWORD v = attr;
        for (int i = 7; i >= 0; --i)
            hex[7 - i] = h[(v >> (i * 4)) & 0xF];
        hex[8] = '\0';
        SmokeOut(hex);
        SmokeOut("\r\n");
    }

    WIN32_FILE_ATTRIBUTE_DATA data = {0};
    if (!GetFileAttributesExA("\\\\?\\GLOBALROOT\\etc\\version", GetFileExInfoStandard, &data) ||
        data.nFileSizeLow != sz.LowPart ||
        GetFileAttributesExA("\\\\?\\GLOBALROOT\\does\\not\\exist", GetFileExInfoStandard, &data))
    {
        SmokeFail("[fs_smoke] FAIL GetFileAttributesExA\r\n");
        all_ok = 0;
    }
    data.nFileSizeLow = ~sz.LowPart;
    if (!GetFileAttributesExW(L"\\\\?\\GLOBALROOT\\etc\\version", GetFileExInfoStandard, &data) ||
        data.nFileSizeLow != sz.LowPart ||
        GetFileAttributesExW(L"\\\\?\\GLOBALROOT\\does\\not\\exist", GetFileExInfoStandard, &data))
    {
        SmokeFail("[fs_smoke] FAIL GetFileAttributesExW\r\n");
        all_ok = 0;
    }

    /* CreateDirectoryA / RemoveDirectoryA round trips: an absolute name, and
     * a name rooted on the current drive. */
    {
        int ok = CreateDirectoryA("\\\\?\\GLOBALROOT\\tmp\\fs_smoke_rmdir", NULL) &&
                 RemoveDirectoryA("\\\\?\\GLOBALROOT\\tmp\\fs_smoke_rmdir") &&
                 GetFileAttributesA("\\\\?\\GLOBALROOT\\tmp\\fs_smoke_rmdir") == INVALID_FILE_ATTRIBUTES;
        SmokeExpect(ok, "[fs_smoke] RemoveDirectoryA = PASS\r\n", "[fs_smoke] RemoveDirectoryA = FAIL\r\n");
        all_ok &= ok;
        ok = CreateDirectoryA("\\fs_smoke_rooted", NULL) && RemoveDirectoryA("\\fs_smoke_rooted");
        SmokeExpect(ok, "[fs_smoke] RemoveDirectoryA(rooted) = PASS\r\n",
                    "[fs_smoke] RemoveDirectoryA(rooted) = FAIL\r\n");
        all_ok &= ok;
    }
    all_ok &= CheckCopyAndWriteBack();

    /* GetCurrentDirectoryW. */
    {
        WCHAR dir[260] = {0};
        DWORD n = GetCurrentDirectoryW(260, dir);
        SmokeOut("[fs_smoke] GetCurrentDirectoryW     = ");
        SmokeExpect(n > 0, "PASS\r\n", "FAIL\r\n");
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
            SmokeFail("[fs_smoke] FAIL GetFullPathNameA length or file part\r\n");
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
        SmokeOut("[fs_smoke] GetFullPathNameW         = ");
        SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
        all_ok &= ok;
    }

    /* FindFirstFileW / FindNextFileW / FindClose. */
    {
        WIN32_FIND_DATAW fd = {0};
        HANDLE h = FindFirstFileW(L"\\\\?\\GLOBALROOT\\etc\\*", &fd);
        SmokeOut("[fs_smoke] FindFirstFileW(/etc/*)   = ");
        if (h == INVALID_HANDLE_VALUE)
        {
            SmokeFail("FAIL\r\n");
            all_ok = 0;
        }
        else
        {
            int count = 1;
            while (FindNextFileW(h, &fd))
                ++count;
            if (!FindClose(h))
                all_ok = 0;
            SmokeOut("PASS entries=");
            OutDec((unsigned long long)count);
            SmokeOut("\r\n");
        }
    }

    SmokeOut("[fs_smoke] done\r\n");
    if (!all_ok)
    {
        SmokeAbort("ring3-fs-smoke", "");
    }
    SmokeFinish("ring3-fs-smoke");
}
