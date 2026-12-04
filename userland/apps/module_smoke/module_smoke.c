/*
 * module_smoke — exercise kernel32 module / DLL APIs.
 *
 * Probes the dynamic-loading surface every Win32 app uses to
 * find function pointers at runtime:
 *   GetModuleHandleW (NULL = self, "kernel32.dll" = preloaded DLL)
 *   GetModuleFileNameW (path of EXE)
 *   LoadLibraryW (try to load an already-preloaded DLL again)
 *   FreeLibrary
 *   GetProcAddress (resolve a known export)
 *   DisableThreadLibraryCalls
 *   GetLastError / SetLastError / FormatMessageW
 *
 * Verifies that GetProcAddress returns a function-shaped pointer
 * (non-NULL, in a sensible VA range) for known kernel32 exports.
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>

#ifndef GET_MODULE_HANDLE_EX_FLAG_PIN
#define GET_MODULE_HANDLE_EX_FLAG_PIN 0x00000001u
#endif
#ifndef GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT
#define GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT 0x00000002u
#endif
#ifndef GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS 0x00000004u
#endif
#ifndef ERROR_DLL_INIT_FAILED
#define ERROR_DLL_INIT_FAILED 1114u
#endif

static void Out(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    DWORD len = 0;
    while (s[len] != '\0')
        ++len;
    WriteConsoleA(h, s, len, &n, 0);
}

static void OutHex(unsigned long long v)
{
    static const char hex[] = "0123456789abcdef";
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i)
        buf[2 + i] = hex[(v >> ((15 - i) * 4)) & 0xF];
    buf[18] = '\0';
    Out(buf);
}

void __cdecl mainCRTStartup(void)
{
    Out("[module_smoke] starting\r\n");

    /* GetModuleHandleW(NULL) — should return the EXE base. */
    HMODULE self = GetModuleHandleW(NULL);
    Out("[module_smoke] GetModuleHandleW(NULL)  = ");
    if (self != NULL)
    {
        Out("PASS base=");
        OutHex((unsigned long long)(unsigned long long)self);
        Out("\r\n");
    }
    else
    {
        Out("FAIL\r\n");
    }

    /* GetModuleHandleW(L"kernel32.dll"). */
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    Out("[module_smoke] GetModuleHandleW(k32)   = ");
    if (k32 != NULL)
    {
        Out("PASS base=");
        OutHex((unsigned long long)(unsigned long long)k32);
        Out("\r\n");
    }
    else
    {
        Out("FAIL\r\n");
    }

    /* GetModuleFileNameW(NULL). */
    {
        WCHAR path[260] = {0};
        DWORD n = GetModuleFileNameW(NULL, path, 260);
        Out("[module_smoke] GetModuleFileNameW(0) = ");
        Out(n > 0 ? "PASS\r\n" : "FAIL\r\n");
    }

    /* GetProcAddress on a known kernel32 export. */
    if (k32 != NULL)
    {
        FARPROC fn = GetProcAddress(k32, "ExitProcess");
        Out("[module_smoke] GetProcAddress(ExitProc)= ");
        if (fn != NULL)
        {
            Out("PASS addr=");
            OutHex((unsigned long long)(unsigned long long)fn);
            Out("\r\n");
        }
        else
        {
            Out("FAIL\r\n");
        }

        FARPROC bogus = GetProcAddress(k32, "DefinitelyNotARealFunction");
        Out("[module_smoke] GetProcAddress(bogus)  = ");
        Out(bogus == NULL ? "PASS (NULL, as expected)\r\n" : "FAIL (false positive)\r\n");
    }

    /* LoadLibraryW on a preloaded DLL — should succeed via the
     * loader's already-mapped image (fast path:
     * SYS_DLL_BASE_BY_NAME). */
    {
        HMODULE m = LoadLibraryW(L"kernel32.dll");
        Out("[module_smoke] LoadLibraryW(k32)      = ");
        Out(m != NULL ? "PASS\r\n" : "FAIL\r\n");
        if (m != NULL)
            FreeLibrary(m);
    }

    HMODULE system32 = LoadLibraryW(L"X:\\Windows\\System32\\kernel32.dll");
    if (system32 == NULL || system32 != k32)
    {
        Out("[module_smoke] FAIL System32 kernel32.dll handle\r\n");
        ExitProcess(1);
    }
    FreeLibrary(system32);

    /* LoadLibraryW("customdll2.dll") — exercises the
     * disk-load path via SYS_DLL_LOAD_FROM_PATH. Under emulator,
     * customdll2.dll is deliberately skipped by both the curated
     * preload and the generic /lib fallback (essential=false), so
     * GetModuleHandleW misses and the kernel reaches the
     * /lib/customdll2.dll ramfs lookup + DllLoad. Under bare
     * metal, it is preloaded and the fast path returns the
     * existing base. Either way the call returns a valid handle
     * and GetProcAddress(CustomDouble) yields a function that
     * doubles its argument. CustomImportedTick calls an imported
     * kernel32!GetTickCount from INSIDE customdll2, proving the runtime
     * loader patched the DLL's own IAT before publishing it. */
    {
        /* Detect whether customdll2.dll is preloaded (bare metal) or lazily
         * loaded at runtime (emulator / strict VM contract). Runtime mode
         * exercises the full attach/detach/rollback/reload/pin lifecycle. */
        BOOL was_runtime = (GetModuleHandleW(L"customdll2.dll") == NULL);
        (void)SetEnvironmentVariableA("DUETOS_CDLL2_FAIL", "");
        (void)SetEnvironmentVariableA("DUETOS_CDLL2_DETACHED", "");

        HMODULE m = LoadLibraryW(L"customdll2.dll");
        Out("[module_smoke] LoadLibraryW(cdll2)    = ");
        if (m == NULL)
        {
            Out("FAIL/null-handle\r\n");
            ExitProcess(1);
        }
        else
        {
            HMODULE drive = LoadLibraryW(L"X:\\customdll2.dll");
            if (drive == NULL || drive != m)
            {
                Out("[module_smoke] FAIL drive-qualified customdll2.dll handle\r\n");
                ExitProcess(1);
            }
            if (!FreeLibrary(drive))
            {
                Out("[module_smoke] FAIL FreeLibrary(drive)\r\n");
                ExitProcess(1);
            }

            typedef int(__stdcall * CustomDoubleFn)(int);
            CustomDoubleFn fn = (CustomDoubleFn)(void (*)(void))GetProcAddress(m, "CustomDouble");
            if (fn == NULL)
            {
                Out("FAIL/no-export\r\n");
                ExitProcess(1);
            }
            else
            {
                int v = fn(21);
                Out(v == 42 ? "PASS\r\n" : "FAIL/wrong-result\r\n");
                if (v != 42)
                    ExitProcess(1);
            }

            typedef DWORD(__stdcall * CustomImportedTickFn)(void);
            CustomImportedTickFn tick_fn =
                (CustomImportedTickFn)(void (*)(void))GetProcAddress(m, "CustomImportedTick");
            Out("[module_smoke] runtime DLL IAT        = ");
            if (tick_fn == NULL)
            {
                Out("FAIL/no-export\r\n");
                ExitProcess(1);
            }
            else
            {
                DWORD tick = tick_fn();
                if (tick != 0)
                {
                    Out("PASS tick=");
                    OutHex((unsigned long long)tick);
                    Out("\r\n");
                    /* One WriteConsole call keeps the verdict intact even
                     * when SMP diagnostics interleave with the detail line. */
                    Out("[module_smoke] runtime-dll-iat PASS\r\n");
                }
                else
                {
                    Out("FAIL/zero-tick\r\n");
                    ExitProcess(1);
                }
            }

            /* Validate GetModuleHandleExW(FROM_ADDRESS | UNCHANGED_REFCOUNT) &
             * DisableThreadLibraryCalls across both preloaded & runtime modes. */
            HMODULE by_addr = NULL;
            if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                    (LPCWSTR)(const void*)fn, &by_addr) ||
                by_addr != m)
            {
                Out("[module_smoke] FAIL GetModuleHandleExW(FROM_ADDRESS)\r\n");
                ExitProcess(1);
            }
            if (!DisableThreadLibraryCalls(m))
            {
                Out("[module_smoke] FAIL DisableThreadLibraryCalls(cdll2)\r\n");
                ExitProcess(1);
            }

            if (was_runtime)
            {
                typedef int(__stdcall * CustomAttachCountFn)(void);
                typedef DWORD(__stdcall * CustomAttachTickFn)(void);
                CustomAttachCountFn cnt_fn =
                    (CustomAttachCountFn)(void (*)(void))GetProcAddress(m, "CustomAttachCount");
                CustomAttachTickFn atick_fn = (CustomAttachTickFn)(void (*)(void))GetProcAddress(m, "CustomAttachTick");
                if (cnt_fn == NULL || atick_fn == NULL || cnt_fn() != 1 || atick_fn() == 0)
                {
                    Out("[module_smoke] FAIL DllMain attach-state\r\n");
                    ExitProcess(1);
                }

                /* Final FreeLibrary(m) drops refcount 1 -> 0: must fire
                 * DLL_PROCESS_DETACH and unmap/deregister customdll2.dll. */
                if (!FreeLibrary(m))
                {
                    Out("[module_smoke] FAIL FreeLibrary(m)\r\n");
                    ExitProcess(1);
                }
                char det[8] = {0};
                DWORD det_n = GetEnvironmentVariableA("DUETOS_CDLL2_DETACHED", det, (DWORD)sizeof(det));
                if (det_n == 0 || det[0] != '1')
                {
                    Out("[module_smoke] FAIL DLL_PROCESS_DETACH not fired\r\n");
                    ExitProcess(1);
                }
                if (GetModuleHandleW(L"customdll2.dll") != NULL)
                {
                    Out("[module_smoke] FAIL module still registered after FreeLibrary\r\n");
                    ExitProcess(1);
                }
                HMODULE gone = NULL;
                if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                       (LPCWSTR)(const void*)fn, &gone) ||
                    gone != NULL)
                {
                    Out("[module_smoke] FAIL module range still present after FreeLibrary\r\n");
                    ExitProcess(1);
                }
                if (FreeLibrary(m))
                {
                    Out("[module_smoke] FAIL double FreeLibrary unexpectedly succeeded\r\n");
                    ExitProcess(1);
                }

                /* Case 2: DllMain(DLL_PROCESS_ATTACH) returns FALSE -> LoadLibraryW
                 * must return NULL with ERROR_DLL_INIT_FAILED, must not fire
                 * DLL_PROCESS_DETACH, and must unmap cleanly. */
                (void)SetEnvironmentVariableA("DUETOS_CDLL2_DETACHED", "");
                (void)SetEnvironmentVariableA("DUETOS_CDLL2_FAIL", "1");
                SetLastError(0);
                HMODULE fail_mod = LoadLibraryW(L"customdll2.dll");
                DWORD fail_err = GetLastError();
                (void)SetEnvironmentVariableA("DUETOS_CDLL2_FAIL", "");
                if (fail_mod != NULL || fail_err != ERROR_DLL_INIT_FAILED ||
                    GetModuleHandleW(L"customdll2.dll") != NULL)
                {
                    Out("[module_smoke] FAIL DllMain FALSE rollback\r\n");
                    ExitProcess(1);
                }
                det[0] = '\0';
                if (GetEnvironmentVariableA("DUETOS_CDLL2_DETACHED", det, (DWORD)sizeof(det)) != 0)
                {
                    Out("[module_smoke] FAIL unexpected DETACH on ATTACH=FALSE\r\n");
                    ExitProcess(1);
                }

                /* Case 3: 12-cycle LoadLibrary/FreeLibrary proves zero dll_images/VM
                 * leaks and fresh attach state (CustomAttachCount == 1) on every
                 * reload while pacing NVMe klog-persist drain under x86_64-debug.
                 * (120-cycle > kDllImageCap stress lives in test_runtime_dll_lifecycle.) */
                for (int cycle = 0; cycle < 12; ++cycle)
                {
                    HMODULE lm = LoadLibraryW(L"customdll2.dll");
                    if (lm == NULL)
                    {
                        Out("[module_smoke] FAIL reload loop LoadLibraryW\r\n");
                        ExitProcess(1);
                    }
                    CustomAttachCountFn cfn =
                        (CustomAttachCountFn)(void (*)(void))GetProcAddress(lm, "CustomAttachCount");
                    if (cfn == NULL || cfn() != 1)
                    {
                        Out("[module_smoke] FAIL reload loop fresh attach count\r\n");
                        ExitProcess(1);
                    }
                    if (!FreeLibrary(lm) || GetModuleHandleW(L"customdll2.dll") != NULL)
                    {
                        Out("[module_smoke] FAIL reload loop FreeLibrary\r\n");
                        ExitProcess(1);
                    }
                    if ((cycle & 3) == 3)
                        Sleep(10);
                }

                /* GET_MODULE_HANDLE_EX_FLAG_PIN keeps module resident after FreeLibrary. */
                HMODULE pin_mod = LoadLibraryW(L"customdll2.dll");
                HMODULE pin_out = NULL;
                if (pin_mod == NULL ||
                    !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_PIN, L"customdll2.dll", &pin_out) ||
                    pin_out != pin_mod)
                {
                    Out("[module_smoke] FAIL GetModuleHandleExW(PIN)\r\n");
                    ExitProcess(1);
                }
                if (!FreeLibrary(pin_mod) || GetModuleHandleW(L"customdll2.dll") != pin_mod)
                {
                    Out("[module_smoke] FAIL PIN module prematurely unloaded\r\n");
                    ExitProcess(1);
                }
                Out("[module_smoke] runtime-dll-lifecycle PASS\r\n");
            }
            else
            {
                if (!FreeLibrary(m) || GetModuleHandleW(L"customdll2.dll") != m)
                {
                    Out("[module_smoke] FAIL preloaded customdll2 pin check\r\n");
                    ExitProcess(1);
                }
            }
        }
    }

    /* GetLastError / SetLastError round-trip. */
    {
        SetLastError(0x1234);
        DWORD got = GetLastError();
        Out("[module_smoke] SetLastError + GetLast = ");
        Out(got == 0x1234 ? "PASS\r\n" : "FAIL\r\n");
    }

    /* FormatMessageW for ERROR_SUCCESS / a known code. */
    {
        WCHAR buf[256] = {0};
        DWORD n =
            FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, 0, 0, buf, 256, NULL);
        Out("[module_smoke] FormatMessageW         = ");
        Out(n > 0 ? "PASS\r\n" : "FAIL/empty\r\n");
    }

    LPSTR message = NULL;
    DWORD len =
        FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS,
                       NULL, ERROR_FILE_NOT_FOUND, 0, (LPSTR)&message, 0, NULL);
    int valid = len > 0 && message != NULL && message[len] == '\0';
    if (message != NULL && LocalFree(message) != NULL)
        valid = 0;
    if (!valid)
    {
        Out("[module_smoke] FAIL FormatMessageA allocated buffer\r\n");
        ExitProcess(1);
    }

    Out("[module_smoke] done\r\n");
    Out("[ring3-module-smoke] PASS\r\n");
    ExitProcess(0);
}
