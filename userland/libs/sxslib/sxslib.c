/*
 * sxslib.dll — companion DLL for the side-by-side loader fixture.
 *
 * Deliberately trivial and deliberately NOT embedded in the kernel
 * image: this DLL exists only as a file staged next to sxstest.exe on
 * the FAT32 volume. If sxstest.exe can call SxsAnswer(), the kernel
 * found a DLL that ships beside the .exe, read it off the volume,
 * passed it through the security guard, mapped it, and bound the
 * import — which is the whole point of the fixture.
 *
 * No CRT. It imports oleaut32, a built-in DLL that SXSTEST.EXE does not
 * name, while the folder holds another file of that name
 * (userland/libs/sxsplug/oleaut32_decoy.c).
 */
#include <windows.h>
#include <oleauto.h>

__declspec(dllexport) unsigned int SxsAnswer(void)
{
    return 4242u;
}

/* Second export, imported by name from the .exe alongside the first,
 * so the fixture proves EAT lookup rather than a single lucky hit. */
__declspec(dllexport) unsigned int SxsDouble(unsigned int v)
{
    return v * 2u;
}

/* 5 when the built-in oleaut32 was bound, 0 for the file in the folder. */
__declspec(dllexport) unsigned int SxsBstrLength(void)
{
    BSTR text = SysAllocString(L"hello");
    const unsigned int length = text != NULL ? SysStringLen(text) : 0u;
    SysFreeString(text);
    return length;
}

BOOL WINAPI DllMainCRTStartup(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)inst;
    (void)reason;
    (void)reserved;
    return 1;
}
