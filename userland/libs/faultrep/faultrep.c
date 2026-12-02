/*
 * userland/libs/faultrep/faultrep.c — DuetOS Windows Error Reporting stub DLL (faultrep.dll).
 *
 * Satisfies VNGame.exe (ReportFault) and crash-reporting probes without
 * invoking Dr. Watson.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x103D0000).
 */

typedef unsigned int DWORD;
typedef int BOOL;
typedef unsigned short wchar_t16;

/* frrvErrNoDW = 8: Dr. Watson unavailable, caller proceeds normally. */
__declspec(dllexport) DWORD ReportFault(void* pep, DWORD opt)
{
    (void)pep;
    (void)opt;
    return 8u;
}

__declspec(dllexport) BOOL AddERExcludedApplicationA(const char* app_name)
{
    (void)app_name;
    return 1;
}

__declspec(dllexport) BOOL AddERExcludedApplicationW(const wchar_t16* app_name)
{
    (void)app_name;
    return 1;
}
