/*
 * msiexec.exe - command line front end of msi.dll.
 *
 *   msiexec /i <package.msi>              install for the current user
 *   msiexec /x <package.msi|{product}>    uninstall
 *
 * /q, /qn, /quiet, /passive and /norestart are accepted: there is no UI and
 * nothing restarts. Exit code = the Windows Installer error code. It runs with
 * the caller's capabilities and asks for no more, so a launch that may not
 * write files ends in error 5.
 */
#include <stddef.h>

typedef unsigned int UINT;
typedef unsigned long DWORD;
typedef int BOOL;
typedef void* HANDLE;

#define IMPORT __declspec(dllimport)
IMPORT const char* GetCommandLineA(void);
IMPORT HANDLE GetStdHandle(DWORD which);
IMPORT BOOL WriteFile(HANDLE file, const void* buf, DWORD len, DWORD* done, void* overlapped);
IMPORT __declspec(noreturn) void ExitProcess(UINT code);
IMPORT UINT MsiInstallProductA(const char* path, const char* command_line);
IMPORT UINT MsiConfigureProductA(const char* product, int level, int state);

static void Out(const char* text)
{
    DWORD len = 0, wrote = 0;
    while (text[len])
        ++len;
    (void)WriteFile(GetStdHandle((DWORD)-11), text, len, &wrote, 0);
}

static void OutCode(UINT code)
{
    char digits[12];
    int n = 11;
    digits[n] = 0;
    do
        digits[--n] = (char)('0' + code % 10);
    while ((code /= 10) != 0);
    Out(digits + n);
}

/* Next argument of the command line, quotes removed. 0 at the end. One that
 * does not fit sets `*cut`: a shortened path would name another file. */
static int NextArg(const char** cursor, char* out, int cap, int* cut)
{
    const char* s = *cursor;
    int n = 0, quoted = 0;
    while (*s == ' ' || *s == '\t')
        ++s;
    if (!*s)
        return 0;
    for (; *s && (quoted || (*s != ' ' && *s != '\t')); ++s)
    {
        if (*s == '"')
            quoted = !quoted;
        else if (n + 1 < cap)
            out[n++] = *s;
        else
            *cut = 1;
    }
    out[n] = 0;
    *cursor = s;
    return 1;
}

static int IsSwitch(const char* arg, const char* name)
{
    if (arg[0] != '/' && arg[0] != '-')
        return 0;
    int i = 0;
    for (; name[i]; ++i)
        if ((arg[i + 1] | 0x20) != name[i])
            return 0;
    return arg[i + 1] == 0;
}

void mainCRTStartup(void)
{
    const char* cursor = GetCommandLineA();
    char arg[260], target[260];
    char mode = 0;
    int bad = 0, name_cut = 0;
    (void)NextArg(&cursor, arg, sizeof(arg), &name_cut); /* program name: not used */
    while (NextArg(&cursor, arg, sizeof(arg), &bad))
    {
        if (IsSwitch(arg, "i") || IsSwitch(arg, "package") || IsSwitch(arg, "x") || IsSwitch(arg, "uninstall"))
        {
            const char c = (char)(arg[1] | 0x20);
            mode = (c == 'x' || c == 'u') ? 'x' : 'i';
            if (!NextArg(&cursor, target, sizeof(target), &bad))
                bad = 1;
        }
        else if (!IsSwitch(arg, "q") && !IsSwitch(arg, "qn") && !IsSwitch(arg, "quiet") && !IsSwitch(arg, "passive") &&
                 !IsSwitch(arg, "norestart"))
        {
            bad = 1;
        }
    }
    if (bad || !mode)
    {
        Out("usage: msiexec /i <package.msi> | /x <package.msi|{ProductCode}>  [/qn]\r\n");
        ExitProcess(1639 /* ERROR_INVALID_COMMAND_LINE */);
    }
    UINT rc;
    if (mode == 'i')
        rc = MsiInstallProductA(target, "");
    else if (target[0] == '{')
        rc = MsiConfigureProductA(target, 0, 2 /* INSTALLSTATE_ABSENT */);
    else
        rc = MsiInstallProductA(target, "REMOVE=ALL");
    if (rc == 0)
    {
        Out(mode == 'i' ? "msiexec: installed\r\n" : "msiexec: removed\r\n");
    }
    else
    {
        Out("msiexec: failed, error ");
        OutCode(rc);
        Out("\r\n");
    }
    ExitProcess(rc);
}
