/*
 * dll_trim_smoke -- run-time loading of the DLLs a launch leaves out.
 *
 * A launch maps only the built-in DLLs a program imports. This program
 * imports kernel32 alone and gets DLL names on its command line. For each it
 * requires: not loaded yet, LoadLibraryA works, and GetProcAddress finds the
 * first name in the module's own export table.
 *
 * Started by kernel/proc/lat_bench.cpp with the names from the kernel's DLL
 * table, so the list cannot go stale.
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include "smoke_common.h"

static const char* FirstExportName(HMODULE module)
{
    const unsigned char* base = (const unsigned char*)module;
    const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)(base + ((const IMAGE_DOS_HEADER*)base)->e_lfanew);
    const DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (rva == 0)
        return NULL;
    const IMAGE_EXPORT_DIRECTORY* exports = (const IMAGE_EXPORT_DIRECTORY*)(base + rva);
    if (exports->NumberOfNames == 0)
        return NULL;
    return (const char*)(base + ((const DWORD*)(base + exports->AddressOfNames))[0]);
}

static void CheckDll(const char* name)
{
    SmokeOut("[dll_trim_smoke] ");
    SmokeOut(name);
    SmokeOut(" absent = ");
    SmokeExpect(GetModuleHandleA(name) == NULL, "PASS\r\n", "FAIL (loaded by the launch)\r\n");
    HMODULE module = LoadLibraryA(name);
    SmokeOut("[dll_trim_smoke] ");
    SmokeOut(name);
    SmokeOut(" load = ");
    SmokeExpect(module != NULL, "PASS\r\n", "FAIL\r\n");
    if (module == NULL)
        return;
    const char* symbol = FirstExportName(module);
    SmokeOut("[dll_trim_smoke] ");
    SmokeOut(name);
    SmokeOut(" export = ");
    SmokeExpect(symbol != NULL && GetProcAddress(module, symbol) != NULL, "PASS\r\n", "FAIL\r\n");
}

void __cdecl mainCRTStartup(void)
{
    const char* at = GetCommandLineA();
    int checked = 0;
    while (*at != '\0' && *at != ' ')
        ++at; /* program name */
    while (*at != '\0')
    {
        char name[64];
        unsigned int n = 0;
        while (*at == ' ')
            ++at;
        while (*at != '\0' && *at != ' ' && n + 1 < sizeof(name))
            name[n++] = *at++;
        name[n] = '\0';
        if (n != 0)
        {
            CheckDll(name);
            ++checked;
        }
    }
    SmokeOut("[dll_trim_smoke] names = ");
    SmokeExpect(checked != 0, "PASS\r\n", "FAIL (empty command line)\r\n");
    SmokeVerdict("ring3-dll-trim-smoke");
    SmokeExit();
}
