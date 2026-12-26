/*
 * sxsplug.dll -- a plugin that depends on a built-in DLL its host never names.
 *
 * SXSHOST.EXE loads it at run time from the FAT32 volume. It imports
 * oleaut32.dll, which a launch leaves out unless something imports it, so the
 * run-time loader has to map oleaut32 before it binds this image. When it does
 * not, the import lands on a no-op stub and SysAllocString returns NULL. So it
 * does when the oleaut32.dll in the same folder (oleaut32_decoy.c) is bound.
 *
 * On request it also loads itself from its own DLL_PROCESS_DETACH.
 */
#include <windows.h>
#include <oleauto.h>

/* 5 when oleaut32 really ran, 0 when its functions are stubs. */
__declspec(dllexport) unsigned int SxsPlugBstrLength(void)
{
    BSTR text = SysAllocString(L"hello");
    unsigned int length = 0;
    if (text == NULL)
        return 0;
    length = SysStringLen(text);
    if (text[0] != L'h' || text[4] != L'o')
        length = 0;
    SysFreeString(text);
    return length;
}

/* Where to store what LoadLibrary of this DLL returns while it is unloading. */
static HMODULE* g_reload_result;

__declspec(dllexport) void SxsPlugReloadOnDetach(HMODULE* result)
{
    g_reload_result = result;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)inst;
    (void)reserved;
    if (reason == DLL_PROCESS_DETACH && g_reload_result != NULL)
        *g_reload_result = LoadLibraryA("SXSPLUG.DLL");
    return TRUE;
}
