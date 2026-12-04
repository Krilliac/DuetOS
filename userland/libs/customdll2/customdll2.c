/*
 * userland/libs/customdll2/customdll2.c
 *
 * Second freestanding test DLL — exercises the multi-DLL
 * preload path in SpawnPeFile. The
 * full/bare-metal loader policy pre-maps BOTH customdll.dll and
 * customdll2.dll into Win32-imports PE address spaces, and
 * ResolveImports walks the full array on each import lookup.
 *
 * Exports two functions:
 *     CustomDouble(int n) -> int
 *     CustomImportedTick() -> kernel32!GetTickCount()
 *
 * Deliberately disjoint from customdll.dll's export set so a
 * PE that imports CustomDouble HAS to find it in customdll2 —
 * proves the resolver walks past the first DLL on a miss.
 *
 * Built with lld-link /dll /noentry /base:0x10010000 — well
 * below customdll.dll's 0x10000000 load base (3 pages), but
 * still in an unused VA band. Emulator policy leaves this non-essential DLL
 * lazy, so CustomImportedTick gives the strict runtime LoadLibrary profile an
 * import table that must be patched before the module is published.
 */

typedef unsigned long DWORD;
typedef int BOOL;

#define DLL_PROCESS_DETACH 0u
#define DLL_PROCESS_ATTACH 1u

__declspec(dllimport) DWORD GetTickCount(void);
__declspec(dllimport) DWORD GetEnvironmentVariableA(const char* lpName, char* lpBuffer, DWORD nSize);
__declspec(dllimport) BOOL SetEnvironmentVariableA(const char* lpName, const char* lpValue);

static int g_attach_count = 0;
static DWORD g_attach_tick = 0;

BOOL __stdcall DllMain(void* hinstDLL, DWORD fdwReason, void* lpvReserved)
{
    (void)hinstDLL;
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH)
    {
        char fail_flag[8];
        for (int i = 0; i < 8; ++i)
            fail_flag[i] = '\0';
        DWORD n = GetEnvironmentVariableA("DUETOS_CDLL2_FAIL", fail_flag, (DWORD)sizeof(fail_flag));
        if (n > 0 && fail_flag[0] == '1')
            return 0;
        ++g_attach_count;
        g_attach_tick = GetTickCount();
        return 1;
    }
    if (fdwReason == DLL_PROCESS_DETACH)
    {
        (void)SetEnvironmentVariableA("DUETOS_CDLL2_DETACHED", "1");
        return 1;
    }
    return 1;
}

__declspec(dllexport) int CustomDouble(int n)
{
    return n * 2;
}

__declspec(dllexport) DWORD CustomImportedTick(void)
{
    return GetTickCount();
}

__declspec(dllexport) int CustomAttachCount(void)
{
    return g_attach_count;
}

__declspec(dllexport) DWORD CustomAttachTick(void)
{
    return g_attach_tick;
}
