/*
 * sxshost.exe -- run-time loading of what the launch left out, as a program
 * started by the user (user-launch caps, sandbox root).
 *
 * It imports kernel32 alone, so the launch maps none of the DLLs below:
 *   plugin    SXSPLUG.DLL, shipped beside this .exe, imports oleaut32.dll. The
 *             value its export returns proves that oleaut32 was really bound.
 *   builtin   a built-in DLL by name.
 *   contract  a built-in DLL by an API-set name.
 *   unload    LoadLibrary of the plugin while it is being unloaded must not
 *             return its base, which is about to be unmapped. It maps a fresh
 *             copy, and with it a fresh oleaut32, which is unloading as well.
 *   many      SXS_MANY_FILES DLL files, loaded and freed one after the other:
 *             one more than the kernel's file cache has slots, so a file must
 *             give its slot back. build-sxs-fixture.sh sets the number.
 *
 * Staged on the FAT32 volume by tools/qemu/run.sh. Prints one verdict line:
 *     [ring3-sxs-plugin] PASS
 *     [ring3-sxs-plugin] FAIL failures=<n>
 */
#include <windows.h>

static int g_failures;

static void Out(const char* s)
{
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, len, &n, NULL);
}

static void Check(int ok, const char* pass, const char* fail)
{
    if (!ok)
        ++g_failures;
    Out(ok ? pass : fail);
}

static int LoadsWithExport(const char* dll, const char* symbol)
{
    HMODULE module = LoadLibraryA(dll);
    return module != NULL && GetProcAddress(module, symbol) != NULL;
}

/* How many of the files SXSMANY\D000.DLL and up load and unload. */
static int LoadManyInTurn(void)
{
    char path[] = "SXSMANY/D000.DLL";
    int loaded = 0;
    int i;
    for (i = 0; i < SXS_MANY_FILES; ++i)
    {
        HMODULE module;
        path[9] = (char)('0' + i / 100);
        path[10] = (char)('0' + i / 10 % 10);
        path[11] = (char)('0' + i % 10);
        module = LoadLibraryA(path);
        if (module != NULL && FreeLibrary(module))
            ++loaded;
    }
    return loaded;
}

void __cdecl mainCRTStartup(void)
{
    typedef unsigned int (*LengthFn)(void);
    typedef void (*ReloadFn)(HMODULE*);
    HMODULE plugin;
    HMODULE never = (HMODULE)1; /* what a DllMain that never ran leaves */
    HMODULE reloaded = never;
    LengthFn length;
    ReloadFn reload_on_detach;
    char verdict[] = "[ring3-sxs-plugin] FAIL failures=0\r\n";

    Check(GetModuleHandleA("oleaut32.dll") == NULL, "[sxs_plugin] oleaut32 absent at start: PASS\r\n",
          "[sxs_plugin] oleaut32 absent at start: FAIL (the check below proves nothing)\r\n");
    plugin = LoadLibraryA("SXSPLUG.DLL");
    Check(plugin != NULL, "[sxs_plugin] plugin loads: PASS\r\n", "[sxs_plugin] plugin loads: FAIL\r\n");
    length = plugin != NULL ? (LengthFn)(void*)GetProcAddress(plugin, "SxsPlugBstrLength") : NULL;
    Check(length != NULL && length() == 5u, "[sxs_plugin] plugin reaches oleaut32: PASS\r\n",
          "[sxs_plugin] plugin reaches oleaut32: FAIL (import bound to a stub)\r\n");
    Check(LoadsWithExport("powrprof.dll", "SetSuspendState"), "[sxs_plugin] built-in by name: PASS\r\n",
          "[sxs_plugin] built-in by name: FAIL\r\n");
    Check(LoadsWithExport("api-ms-win-shcore-scaling-l1-1-1.dll", "GetDpiForMonitor"),
          "[sxs_plugin] built-in by API-set name: PASS\r\n", "[sxs_plugin] built-in by API-set name: FAIL\r\n");
    reload_on_detach = plugin != NULL ? (ReloadFn)(void*)GetProcAddress(plugin, "SxsPlugReloadOnDetach") : NULL;
    if (reload_on_detach != NULL)
    {
        reload_on_detach(&reloaded);
        FreeLibrary(plugin);
    }
    Check(reloaded != never && reloaded != plugin, "[sxs_plugin] no handle to an unloading DLL: PASS\r\n",
          "[sxs_plugin] no handle to an unloading DLL: FAIL\r\n");
    length = reloaded != never && reloaded != plugin && reloaded != NULL
                 ? (LengthFn)(void*)GetProcAddress(reloaded, "SxsPlugBstrLength")
                 : NULL;
    Check(length != NULL && length() == 5u, "[sxs_plugin] reloaded plugin reaches oleaut32: PASS\r\n",
          "[sxs_plugin] reloaded plugin reaches oleaut32: FAIL\r\n");
    if (reloaded != never && reloaded != plugin && reloaded != NULL)
        FreeLibrary(reloaded); /* or its name would answer for the copies below */
    Check(LoadManyInTurn() == SXS_MANY_FILES, "[sxs_plugin] more DLL files in turn than cache slots: PASS\r\n",
          "[sxs_plugin] more DLL files in turn than cache slots: FAIL (files keep their slot)\r\n");

    if (g_failures == 0)
    {
        Out("[ring3-sxs-plugin] PASS\r\n");
        ExitProcess(0);
    }
    verdict[sizeof("[ring3-sxs-plugin] FAIL failures=") - 1] = (char)('0' + g_failures);
    Out(verdict);
    ExitProcess(1);
}
