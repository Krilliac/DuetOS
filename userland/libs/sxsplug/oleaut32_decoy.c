/*
 * oleaut32.dll -- a file with a built-in DLL's name, beside the SXS fixtures.
 *
 * SXSLIB.DLL and SXSPLUG.DLL import oleaut32. An import of a built-in name gets
 * the built-in DLL, whatever the program's folder holds, so nothing may ever
 * call these functions. Bound to them, both fixtures report a failure.
 */
__declspec(dllexport) unsigned short* SysAllocString(const unsigned short* text)
{
    (void)text;
    return (unsigned short*)0;
}

__declspec(dllexport) unsigned int SysStringLen(const unsigned short* text)
{
    (void)text;
    return 0;
}

__declspec(dllexport) void SysFreeString(unsigned short* text)
{
    (void)text;
}

int __stdcall DllMainCRTStartup(void* inst, unsigned long reason, void* reserved)
{
    (void)inst;
    (void)reason;
    (void)reserved;
    return 1;
}
