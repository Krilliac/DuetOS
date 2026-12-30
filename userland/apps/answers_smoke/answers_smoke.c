/*
 * answers_smoke - Windows calls that used to report success without doing
 * anything. Every output buffer is filled with a marker first, so a call that
 * returns TRUE / S_OK / ERROR_SUCCESS and writes nothing fails here.
 *
 * The functions are imported (or, for msvcrt, looked up) the way a program
 * would, so a row that falls back to the kernel's constant thunk is caught too.
 */
#include "smoke_common.h"
#include <aclapi.h>

#define MARK 0xA5u
#define ANSWERS_FILE "X:\\ANSWERS.BIN"

/* Not in every mingw header set, or renamed by it. */
typedef struct
{
    UINT MaxCharSize;
    BYTE DefaultChar[2];
    BYTE LeadByte[12];
    WCHAR UnicodeDefaultChar;
    UINT CodePage;
    CHAR CodePageName[260];
} AnswersCpInfoExA;
typedef struct
{
    UINT MaxCharSize;
    BYTE DefaultChar[2];
    BYTE LeadByte[12];
    WCHAR UnicodeDefaultChar;
    UINT CodePage;
    WCHAR CodePageName[260];
} AnswersCpInfoExW;
typedef HRESULT(WINAPI* DwmGetFn)(HWND, DWORD, void*, DWORD);

static void Fill(void* p, unsigned n)
{
    volatile unsigned char* b = (volatile unsigned char*)p;
    for (unsigned i = 0; i < n; ++i)
        b[i] = MARK;
}

static int EqA(const char* a, const char* b)
{
    while (*a != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == *b;
}

/* Length of a string that must end within `cap`, or -1. */
static int LenA(const char* s, int cap)
{
    for (int i = 0; i < cap; ++i)
        if (s[i] == '\0')
            return i;
    return -1;
}

static void Step(const char* name, int ok)
{
    char line[96];
    DWORD len = SmokeAppend(line, 0, sizeof(line), "[answers_smoke] ");
    len = SmokeAppend(line, len, sizeof(line), name);
    SmokeAppend(line, len, sizeof(line), " = ");
    SmokeOut(line);
    SmokeExpect(ok, "PASS\r\n", "FAIL\r\n");
}

static void TestDiskAndCodePage(void)
{
    ULARGE_INTEGER avail, total, free_bytes;
    Fill(&avail, sizeof(avail));
    Fill(&total, sizeof(total));
    Fill(&free_bytes, sizeof(free_bytes));
    const BOOL ok = GetDiskFreeSpaceExA(NULL, &avail, &total, &free_bytes);
    Step("GetDiskFreeSpaceExA fills the sizes", ok && total.QuadPart != 0xA5A5A5A5A5A5A5A5ull &&
                                                    free_bytes.QuadPart <= total.QuadPart &&
                                                    avail.QuadPart <= free_bytes.QuadPart);

    AnswersCpInfoExA a;
    AnswersCpInfoExW w;
    Fill(&a, sizeof(a));
    Fill(&w, sizeof(w));
    Step("GetCPInfoExA fills the structure", GetCPInfoExA(65001u, 0, (LPCPINFOEXA)&a) && a.MaxCharSize == 4u &&
                                                 a.CodePage == 65001u && LenA(a.CodePageName, 260) > 0);
    Step("GetCPInfoExW fills the structure", GetCPInfoExW(CP_ACP, 0, (LPCPINFOEXW)&w) && w.MaxCharSize == 1u &&
                                                 w.CodePage == GetACP() && w.CodePageName[0] == L'1');
    SetLastError(0);
    Step("GetCPInfoExW refuses an unknown page",
         !GetCPInfoExW(12345u, 0, (LPCPINFOEXW)&w) && GetLastError() == ERROR_INVALID_PARAMETER);
}

static void TestClockAndVersion(void)
{
    SYSTEMTIME st;
    GetSystemTime(&st);
    st.wYear = (WORD)(st.wYear + 1);
    SetLastError(0);
    const BOOL set = SetSystemTime(&st);
    const DWORD err = GetLastError();
    SYSTEMTIME now;
    GetSystemTime(&now);
    Step("SetSystemTime sets the clock or fails",
         set ? now.wYear == st.wYear : (err == ERROR_PRIVILEGE_NOT_HELD && now.wYear + 1 >= st.wYear));

    OSVERSIONINFOEXA want;
    for (unsigned i = 0; i < sizeof(want); ++i)
        ((volatile unsigned char*)&want)[i] = 0;
    want.dwOSVersionInfoSize = sizeof(want);
    want.dwMajorVersion = 99u;
    const DWORDLONG ge = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
    SetLastError(0);
    Step("VerifyVersionInfoA refuses version 99",
         !VerifyVersionInfoA(&want, VER_MAJORVERSION, ge) && GetLastError() == ERROR_OLD_WIN_VERSION);
    want.dwMajorVersion = 6u;
    Step("VerifyVersionInfoA accepts version 6", VerifyVersionInfoA(&want, VER_MAJORVERSION, ge) != 0);
}

static void TestAnsiNames(void)
{
    /* The usual 16-byte buffer, with a guard behind it. */
    char name[24];
    Fill(name, sizeof(name));
    DWORD size = 16u;
    const BOOL ok = GetComputerNameA(name, &size);
    const int len = LenA(name, 16);
    Step("GetComputerNameA writes ANSI inside the buffer",
         ok && len > 1 && (DWORD)len == size && (unsigned char)name[16] == MARK && (unsigned char)name[17] == MARK);
    size = 2u;
    SetLastError(0);
    Step("GetComputerNameA reports a short buffer",
         !GetComputerNameA(name, &size) && GetLastError() == ERROR_BUFFER_OVERFLOW && size > 2u);

    /* mingw maps the undecorated name in its headers; ask for it by name. */
    typedef char*(WINAPI * EnvFn)(void);
    const EnvFn env_fn = (EnvFn)(void*)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetEnvironmentStrings");
    const char* env = env_fn != NULL ? env_fn() : NULL;
    Step("GetEnvironmentStrings is the ANSI block", env != NULL && env[0] != '\0' && LenA(env, 512) > 2);

    char dir[16];
    Fill(dir, sizeof(dir));
    const UINT n = GetSystemWindowsDirectoryA(dir, sizeof(dir));
    Step("GetSystemWindowsDirectoryA writes ANSI", n >= 3u && n < sizeof(dir) && LenA(dir, 16) == (int)n);
}

static void TestFlushView(void)
{
    const DWORD share = FILE_SHARE_READ | FILE_SHARE_WRITE;
    HANDLE f = CreateFileA(ANSWERS_FILE, GENERIC_READ | GENERIC_WRITE, share, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD done = 0;
    if (f == INVALID_HANDLE_VALUE || !WriteFile(f, "0123456789", 10, &done, NULL) || done != 10u)
    {
        SmokeFail("[answers_smoke] FlushViewOfFile setup FAIL\r\n");
        return;
    }
    HANDLE m = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 0, NULL);
    char* v = m != NULL ? (char*)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    if (v == NULL)
    {
        SmokeFail("[answers_smoke] FlushViewOfFile mapping FAIL\r\n");
        return;
    }
    v[2] = 'X';
    const BOOL flushed = FlushViewOfFile(v, 0);
    char back[10];
    Fill(back, sizeof(back));
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    done = 0;
    (void)ReadFile(f, back, 10, &done, NULL);
    Step("FlushViewOfFile writes the view to the file",
         flushed && done == 10u && back[1] == '1' && back[2] == 'X' && back[3] == '3');
    v[4] = 'Y';
    UnmapViewOfFile(v);
    CloseHandle(m);
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    (void)ReadFile(f, back, 10, &done, NULL);
    Step("UnmapViewOfFile writes the view to the file", back[4] == 'Y');

    /* Data that reaches the file behind an unchanged view stays, and the
     * mapping gives the file its size. */
    m = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 16, NULL);
    v = m != NULL ? (char*)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    const BOOL wrote = WriteFile(f, "NEW", 3, &done, NULL);
    if (v != NULL)
        v[9] = 'Z';
    const BOOL unmapped = v != NULL && UnmapViewOfFile(v);
    CloseHandle(m);
    char all[16];
    Fill(all, sizeof(all));
    done = 0;
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    (void)ReadFile(f, all, sizeof(all), &done, NULL);
    Step("UnmapViewOfFile leaves the rest of the file alone",
         wrote && unmapped && all[0] == 'N' && all[2] == 'W' && all[3] == '3' && all[4] == 'Y' && all[9] == 'Z');
    Step("CreateFileMappingA extends the file", done == 16u && all[10] == '\0' && all[15] == '\0');
    SetLastError(0);
    Step("FlushViewOfFile refuses an unmapped address",
         !FlushViewOfFile((const void*)(ULONG_PTR)0x1000u, 0) && GetLastError() == ERROR_INVALID_ADDRESS);
    CloseHandle(f);
    DeleteFileA(ANSWERS_FILE);
}

/* The C runtime calls that close a Windows file, by name: both runtimes have them. */
typedef int(__cdecl* CrtOpenOsFn)(long long, int);
typedef int(__cdecl* CrtOpenFn)(const char*, int, ...);
typedef long long(__cdecl* CrtOsHandleFn)(int);
typedef int(__cdecl* CrtCloseFn)(int);
typedef void*(__cdecl* CrtFdopenFn)(int, const char*);
typedef int(__cdecl* CrtFcloseFn)(void*);
typedef LONG(WINAPI* NtCloseFn)(HANDLE);
typedef struct
{
    CrtOpenOsFn open_os;
    CrtOpenFn open;
    CrtOsHandleFn os_handle;
    CrtCloseFn close;
    CrtFdopenFn fdopen;
    CrtFcloseFn fclose;
} CrtFns;

static int LoadCrt(const char* dll, CrtFns* crt)
{
    HMODULE m = LoadLibraryA(dll);
    crt->open_os = (CrtOpenOsFn)(void*)GetProcAddress(m, "_open_osfhandle");
    crt->open = (CrtOpenFn)(void*)GetProcAddress(m, "_open");
    crt->os_handle = (CrtOsHandleFn)(void*)GetProcAddress(m, "_get_osfhandle");
    crt->close = (CrtCloseFn)(void*)GetProcAddress(m, "_close");
    crt->fdopen = (CrtFdopenFn)(void*)GetProcAddress(m, "_fdopen");
    crt->fclose = (CrtFcloseFn)(void*)GetProcAddress(m, "fclose");
    return m != NULL && crt->open_os != NULL && crt->open != NULL && crt->os_handle != NULL && crt->close != NULL &&
           crt->fdopen != NULL && crt->fclose != NULL;
}

typedef enum
{
    CLOSE_KERNEL32,
    CLOSE_NTDLL,
    CLOSE_CRT_FD,     /* CreateFile, _open_osfhandle, _close */
    CLOSE_CRT_STREAM, /* CreateFile, _open_osfhandle, _fdopen, fclose */
    CLOSE_CRT_OWN     /* _open, _get_osfhandle, _close */
} CloseHow;

static BYTE ReadFirst(void)
{
    BYTE b = 0;
    DWORD done = 0;
    HANDLE f =
        CreateFileA(ANSWERS_FILE, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f != INVALID_HANDLE_VALUE)
    {
        (void)ReadFile(f, &b, 1, &done, NULL);
        CloseHandle(f);
    }
    return b;
}

/* Map the file, close it the given way, change its first byte through the view
 * and see whether the byte arrives. */
static int CloseThenStore(CloseHow how, const CrtFns* crt, BYTE value)
{
    HANDLE f = INVALID_HANDLE_VALUE;
    int fd = -1;
    if (how == CLOSE_CRT_OWN)
    {
        fd = crt->open(ANSWERS_FILE, 2 /* _O_RDWR */);
        f = (HANDLE)(ULONG_PTR)crt->os_handle(fd);
    }
    else
    {
        f = CreateFileA(ANSWERS_FILE, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                        OPEN_EXISTING, 0, NULL);
    }
    if (f == INVALID_HANDLE_VALUE || f == NULL)
        return 0;
    const HANDLE m = CreateFileMappingA(f, NULL, PAGE_READWRITE, 0, 0, NULL);

    int closed = 0;
    if (how == CLOSE_KERNEL32)
    {
        closed = CloseHandle(f) != 0;
    }
    else if (how == CLOSE_NTDLL)
    {
        const NtCloseFn nt_close = (NtCloseFn)(void*)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtClose");
        closed = nt_close != NULL && nt_close(f) == 0;
    }
    else
    {
        if (how != CLOSE_CRT_OWN)
            fd = crt->open_os((long long)(ULONG_PTR)f, 2 /* _O_RDWR */);
        closed = how == CLOSE_CRT_STREAM ? crt->fclose(crt->fdopen(fd, "r+b")) == 0 : crt->close(fd) == 0;
    }

    BYTE* const v = m != NULL ? (BYTE*)MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 0) : NULL;
    int ok = closed && v != NULL;
    if (v != NULL)
    {
        v[0] = value;
        ok = UnmapViewOfFile(v) && ok;
    }
    if (m != NULL)
        CloseHandle(m);
    return ok && ReadFirst() == value;
}

static void TestMappingOutlivesTheFileHandle(void)
{
    DWORD done = 0;
    HANDLE f = CreateFileA(ANSWERS_FILE, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    if (f == INVALID_HANDLE_VALUE || !WriteFile(f, "0123456789", 10, &done, NULL))
    {
        SmokeFail("[answers_smoke] mapping close setup FAIL\r\n");
        return;
    }
    CloseHandle(f);

    CrtFns old_crt;
    CrtFns new_crt;
    const int have = LoadCrt("msvcrt.dll", &old_crt) & LoadCrt("ucrtbase.dll", &new_crt);
    Step("both C runtimes open and close files", have);
    if (!have)
        return;
    Step("a view reaches its file after CloseHandle", CloseThenStore(CLOSE_KERNEL32, NULL, 'a'));
    Step("a view reaches its file after NtClose", CloseThenStore(CLOSE_NTDLL, NULL, 'b'));
    Step("a view reaches its file after msvcrt _close", CloseThenStore(CLOSE_CRT_FD, &old_crt, 'c'));
    Step("a view reaches its file after msvcrt fclose", CloseThenStore(CLOSE_CRT_STREAM, &old_crt, 'd'));
    Step("a view reaches its file opened by msvcrt _open", CloseThenStore(CLOSE_CRT_OWN, &old_crt, 'e'));
    Step("a view reaches its file after ucrtbase _close", CloseThenStore(CLOSE_CRT_FD, &new_crt, 'f'));
    Step("a view reaches its file after ucrtbase fclose", CloseThenStore(CLOSE_CRT_STREAM, &new_crt, 'g'));
    Step("a view reaches its file opened by ucrtbase _open", CloseThenStore(CLOSE_CRT_OWN, &new_crt, 'h'));

    /* More rounds than the process has file handles. The kernel sees each one, and
     * the smoke run has a time limit: the host test of kernel32 runs 200. */
    int rounds = 0;
    while (rounds < 20 && CloseThenStore(CLOSE_CRT_FD, &new_crt, (BYTE)(0x80 + rounds)))
        ++rounds;
    Step("20 mappings closed by the C runtime leave nothing behind", rounds == 20);

    /* No program gets this far up in the handle numbers. */
    HANDLE dup = NULL;
    SetLastError(0);
    Step("DuplicateHandle refuses a file handle that is not open",
         !DuplicateHandle(GetCurrentProcess(), (HANDLE)(ULONG_PTR)0x7FFFF100u, GetCurrentProcess(), &dup, 0, FALSE,
                          DUPLICATE_SAME_ACCESS) &&
             GetLastError() == ERROR_INVALID_HANDLE);
    DeleteFileA(ANSWERS_FILE);
}

/* One thread is blocked in ReadFile on a pipe while another asks about the same
 * handle: a program does this when it starts a child that inherits its stdin. */
typedef struct
{
    HANDLE rd;
    HANDLE wr;
    HANDLE dup;
    volatile LONG reading;
    volatile LONG read_done;
    BYTE got;
    DWORD type;
    BOOL duplicated;
    LONG read_done_at_dup;
} BusyPipe;

static DWORD WINAPI BusyReader(void* arg)
{
    BusyPipe* const p = (BusyPipe*)arg;
    DWORD done = 0;
    InterlockedExchange(&p->reading, 1);
    if (!ReadFile(p->rd, &p->got, 1, &done, NULL) || done != 1u)
        p->got = 0;
    InterlockedExchange(&p->read_done, 1);
    return 0;
}

static DWORD WINAPI BusyDuplicator(void* arg)
{
    BusyPipe* const p = (BusyPipe*)arg;
    p->duplicated =
        DuplicateHandle(GetCurrentProcess(), p->rd, GetCurrentProcess(), &p->dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
    p->type = GetFileType(p->rd);
    p->read_done_at_dup = p->read_done;
    return 0;
}

static void TestDuplicateOfABusyPipe(void)
{
    static BusyPipe p;
    if (!CreatePipe(&p.rd, &p.wr, NULL, 0))
    {
        SmokeFail("[answers_smoke] busy pipe setup FAIL\r\n");
        return;
    }
    const HANDLE reader = CreateThread(NULL, 0, BusyReader, &p, 0, NULL);
    for (int i = 0; i < 200 && reader != NULL && p.reading == 0; ++i)
        Sleep(5);
    Sleep(100); /* from the flag into the kernel */
    const HANDLE duplicator = CreateThread(NULL, 0, BusyDuplicator, &p, 0, NULL);
    const BOOL in_time = duplicator != NULL && WaitForSingleObject(duplicator, 1000) == WAIT_OBJECT_0;
    /* The byte lets the reader go, and with it a call that waits for the read. */
    DWORD done = 0;
    const BOOL wrote = WriteFile(p.wr, "r", 1, &done, NULL);
    const BOOL joined = reader != NULL && duplicator != NULL && WaitForSingleObject(reader, 1000) == WAIT_OBJECT_0 &&
                        WaitForSingleObject(duplicator, 1000) == WAIT_OBJECT_0;
    Step("DuplicateHandle does not wait for a blocked reader", in_time && p.duplicated && p.read_done_at_dup == 0);
    if (!joined)
    {
        SmokeFail("[answers_smoke] busy pipe threads FAIL\r\n");
        return;
    }
    Step("GetFileType says that a pipe end is a pipe", p.type == FILE_TYPE_PIPE);
    BYTE b = 0;
    CloseHandle(p.rd);
    const BOOL again = WriteFile(p.wr, "s", 1, &done, NULL) && ReadFile(p.dup, &b, 1, &done, NULL);
    Step("the duplicate reads after the first handle is closed", wrote && p.got == 'r' && again && b == 's');
    CloseHandle(p.dup);
    CloseHandle(p.wr);
    CloseHandle(reader);
    CloseHandle(duplicator);
}

static void TestSecurityInfo(void)
{
    PSID owner = (PSID)(ULONG_PTR)0xA5A5u;
    PSID group = (PSID)(ULONG_PTR)0xA5A5u;
    PACL dacl = (PACL)(ULONG_PTR)0xA5A5u;
    PSECURITY_DESCRIPTOR sd = (PSECURITY_DESCRIPTOR)(ULONG_PTR)0xA5A5u;
    const DWORD rc =
        GetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, &group, &dacl, NULL, &sd);
    const int touched = owner != (PSID)(ULONG_PTR)0xA5A5u && sd != (PSECURITY_DESCRIPTOR)(ULONG_PTR)0xA5A5u;
    Step("GetSecurityInfo answers or clears its outputs",
         touched && (rc == ERROR_SUCCESS ? (owner != NULL && sd != NULL) : (owner == NULL && sd == NULL)));
    Step("SetSecurityInfo does not claim success",
         SetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL) !=
             ERROR_SUCCESS);
}

static void TestDwm(void)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    const DwmGetFn get = dwm != NULL ? (DwmGetFn)(void*)GetProcAddress(dwm, "DwmGetWindowAttribute") : NULL;
    RECT r;
    Fill(&r, sizeof(r));
    const HRESULT hr = get != NULL ? get((HWND)(ULONG_PTR)0x7FFFu, 9u /* EXTENDED_FRAME_BOUNDS */, &r, sizeof(r)) : 0;
    Step("DwmGetWindowAttribute refuses a bad window", get != NULL && hr < 0);

    WNDCLASSA wc = {0};
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "AnswersSmokeCls";
    RegisterClassA(&wc);
    const HWND wnd =
        CreateWindowExA(0, "AnswersSmokeCls", "answers", 0, 40, 60, 200, 120, NULL, NULL, wc.hInstance, NULL);
    RECT want;
    Fill(&want, sizeof(want));
    Fill(&r, sizeof(r));
    const BOOL placed = wnd != NULL && GetWindowRect(wnd, &want) && want.right > want.left && want.bottom > want.top;
    Step("DwmGetWindowAttribute fills the frame bounds", placed && get != NULL && get(wnd, 9u, &r, sizeof(r)) == 0 &&
                                                             r.left == want.left && r.top == want.top &&
                                                             r.right == want.right && r.bottom == want.bottom);
    if (wnd != NULL)
        DestroyWindow(wnd);
}

static void TestModuleName(void)
{
    char exe[260];
    char dll[260];
    Fill(dll, sizeof(dll));
    const DWORD exe_len = GetModuleFileNameA(NULL, exe, sizeof(exe));
    const DWORD n = GetModuleFileNameA(GetModuleHandleA("kernel32.dll"), dll, sizeof(dll));
    const int len = LenA(dll, 260);
    Step("GetModuleFileNameA names the DLL it was asked for",
         exe_len > 0 && n > 12u && len == (int)n && !EqA(exe, dll) &&
             CompareStringA(LOCALE_INVARIANT, NORM_IGNORECASE, dll + n - 12, 12, "kernel32.dll", 12) == CSTR_EQUAL);
    SetLastError(0);
    Step("GetModuleFileNameA refuses a bad module",
         GetModuleFileNameA((HMODULE)(ULONG_PTR)0x12340000u, dll, sizeof(dll)) == 0 &&
             GetLastError() == ERROR_MOD_NOT_FOUND);
}

static void TestMsvcrt(void)
{
    static const char* const kNames[] = {"sprintf", "_snprintf", "swprintf", "_itoa",    "_ltoa",    "_ultoa",
                                         "_itow",   "_atoi64",   "time",     "_strtime", "_strdate", "_get_errno"};
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    for (unsigned i = 0; i < sizeof(kNames) / sizeof(kNames[0]); ++i)
    {
        if (GetProcAddress(crt, kNames[i]) == NULL)
        {
            char line[96];
            DWORD len = SmokeAppend(line, 0, sizeof(line), "[answers_smoke] msvcrt lacks ");
            len = SmokeAppend(line, len, sizeof(line), kNames[i]);
            SmokeAppend(line, len, sizeof(line), " FAIL\r\n");
            SmokeFail(line);
        }
    }
    typedef int(__cdecl * SprintfFn)(char*, const char*, ...);
    const SprintfFn fn = (SprintfFn)(void*)GetProcAddress(crt, "sprintf");
    char buf[32];
    Fill(buf, sizeof(buf));
    Step("msvcrt sprintf formats", fn != NULL && fn(buf, "%d-%s", 42, "ok") == 5 && EqA(buf, "42-ok"));

    typedef int(__cdecl * ControlFpFn)(unsigned int*, unsigned int, unsigned int);
    const ControlFpFn control = (ControlFpFn)(void*)GetProcAddress(crt, "_controlfp_s");
    unsigned int word = 0xABABABABu;
    Step("msvcrt _controlfp_s writes the control word",
         control != NULL && control(&word, 0, 0) == 0 && (word & 0x31Fu) == 0x1Fu);
}

static int IsDirectory(const char* path)
{
    const DWORD attributes = GetFileAttributesA(path);
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

/* Calls that answered TRUE and had acted on another file or directory: the one in
 * front of a wildcard, the root's "name" for "C:name", a cut name. */
static void TestDirectoryNames(void)
{
    char before[MAX_PATH];
    const DWORD n = GetCurrentDirectoryA(sizeof(before), before);
    Step("SetCurrentDirectoryA enters a new directory",
         n > 0 && n < sizeof(before) && CreateDirectoryA("C:\\ANSWDIR", NULL) && SetCurrentDirectoryA("C:\\ANSWDIR"));
    Step("CreateDirectoryA(C:name) goes into the current directory", CreateDirectoryA("C:\\ANSWSUB", NULL) &&
                                                                         CreateDirectoryA("C:ANSWSUB", NULL) &&
                                                                         IsDirectory("C:\\ANSWDIR\\ANSWSUB"));
    SetLastError(0);
    int ok = !RemoveDirectoryA("C:\\ANSWSUB\\*") && GetLastError() == ERROR_INVALID_NAME;
    SetLastError(0);
    ok = ok && !RemoveDirectoryA("ANSWSUB\\a?") && GetLastError() == ERROR_INVALID_NAME;
    Step("RemoveDirectoryA refuses a wildcard",
         ok && IsDirectory("C:\\ANSWSUB") && IsDirectory("C:\\ANSWDIR\\ANSWSUB"));
    Step("RemoveDirectoryA(C:name) leaves the root's directory",
         RemoveDirectoryA("C:ANSWSUB") && IsDirectory("C:\\ANSWSUB") && !IsDirectory("C:\\ANSWDIR\\ANSWSUB"));

    HANDLE file = CreateFileA("C:ANSW.TXT", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    ok = file != INVALID_HANDLE_VALUE && CloseHandle(file) &&
         GetFileAttributesA("C:\\ANSWDIR\\ANSW.TXT") != INVALID_FILE_ATTRIBUTES &&
         GetFileAttributesA("C:\\ANSW.TXT") == INVALID_FILE_ATTRIBUTES;
    Step("CreateFileA and DeleteFileA take C:name alike",
         ok && DeleteFileA("C:ANSW.TXT") && GetFileAttributesA("C:\\ANSWDIR\\ANSW.TXT") == INVALID_FILE_ATTRIBUTES);

    /* Every call takes a name for the file GetFullPathName gives. */
    SetLastError(0);
    ok = !RemoveDirectoryA("\\\\ANSWDIR\\ANSWSUB") && GetLastError() == ERROR_BAD_NETPATH;
    SetLastError(0);
    ok = ok && !DeleteFileA("\\\\?\\ANSWSUB") && GetLastError() == ERROR_FILE_NOT_FOUND;
    Step("a name on another computer is none of ours", ok && IsDirectory("C:\\ANSWSUB"));
    Step("trailing dots and blanks are no part of a name",
         CreateDirectoryA("ANSWDOT. .", NULL) && IsDirectory("C:\\ANSWDIR\\ANSWDOT") &&
             RemoveDirectoryA("/ANSWDIR/ANSWDOT ") && !IsDirectory("C:\\ANSWDIR\\ANSWDOT"));

    typedef void*(__cdecl * FopenFn)(const char*, const char*);
    typedef int(__cdecl * FcloseFn)(void*);
    typedef int(__cdecl * RemoveFn)(const char*);
    const HMODULE crt = GetModuleHandleA("msvcrt.dll");
    const FopenFn open = (FopenFn)(void*)GetProcAddress(crt, "fopen");
    const FcloseFn close = (FcloseFn)(void*)GetProcAddress(crt, "fclose");
    const RemoveFn remove_file = (RemoveFn)(void*)GetProcAddress(crt, "remove");
    void* const stream = open != NULL ? open("ANSWCRT.TXT", "wb") : NULL;
    ok = stream != NULL && close != NULL && close(stream) == 0 &&
         GetFileAttributesA("C:\\ANSWDIR\\ANSWCRT.TXT") != INVALID_FILE_ATTRIBUTES;
    Step("msvcrt opens and removes in the current directory",
         ok && remove_file != NULL && remove_file("ANSWCRT.TXT") == 0 &&
             GetFileAttributesA("C:\\ANSWDIR\\ANSWCRT.TXT") == INVALID_FILE_ATTRIBUTES);

    /* A long name behind ".\" at the root was once cut after 54 characters. */
    static const char kLong[] = ".\\answers-smoke-has-a-name-of-more-than-fifty-four-characters.txt.bak";
    ok = SetCurrentDirectoryA("C:\\");
    file = CreateFileA(kLong, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    ok = ok && file != INVALID_HANDLE_VALUE && CloseHandle(file);
    Step("a long name is the same file for every call", ok && GetFileAttributesA(kLong) != INVALID_FILE_ATTRIBUTES &&
                                                            DeleteFileA(kLong) &&
                                                            GetFileAttributesA(kLong) == INVALID_FILE_ATTRIBUTES);

    Step("the directories are gone afterwards", SetCurrentDirectoryA(before) && RemoveDirectoryA("C:\\ANSWSUB") &&
                                                    RemoveDirectoryA("C:\\ANSWDIR") && !IsDirectory("C:\\ANSWDIR"));
}

void __cdecl mainCRTStartup(void)
{
    SmokeOut("[answers_smoke] starting\r\n");
    TestDiskAndCodePage();
    TestClockAndVersion();
    TestAnsiNames();
    TestFlushView();
    TestMappingOutlivesTheFileHandle();
    TestDuplicateOfABusyPipe();
    TestSecurityInfo();
    TestDwm();
    TestModuleName();
    TestDirectoryNames();
    TestMsvcrt();
    SmokeFinish("ring3-answers-smoke");
}
