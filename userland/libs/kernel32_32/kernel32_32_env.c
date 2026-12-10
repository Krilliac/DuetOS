/*
 * userland/libs/kernel32_32/kernel32_32_env.c
 *
 * The process-environment surface of the i386 (PE32) kernel32
 * companion: GetEnvironmentVariable{A,W}, SetEnvironmentVariable{A,W},
 * ExpandEnvironmentStrings{A,W}, GetEnvironmentStrings{,A,W} and
 * FreeEnvironmentStrings{A,W}.
 *
 * Before this TU the surface was a facade: GetEnvironmentVariableA
 * reported every variable as absent, SetEnvironmentVariableA returned
 * TRUE and stored nothing, and GetEnvironmentStrings{A,W} handed back
 * a fixed two-entry static block that no Set could ever change. A PE32
 * that set a variable and read it back (module_smoke does exactly
 * that with its DUETOS_CDLL2_* flags) silently saw nothing.
 *
 * Design — why a DLL-local table and not the kernel's proc-env page:
 * the kernel's envBlockW (proc_env.h, kProcEnvEnvBlockWOff = 0x400) is
 * a read-only-in-spirit empty "\0\0" today and has no mutate path;
 * SetEnvironmentVariable is process-local in Win32 anyway. So, exactly
 * like the 64-bit kernel32 (kernel32_env.c), the live environment is a
 * per-process table in this DLL's private data, seeded lazily on first
 * use. It is seeded in two layers:
 *   1. the built-in defaults (kernel32_32_envtable.h, mirroring the
 *      64-bit seed list), then
 *   2. whatever the kernel placed in the proc-env page's envBlockW —
 *      today nothing, but a populated block (a future argv/envp spawn
 *      path) overrides the defaults with no DLL change.
 * The pure table logic lives in kernel32_32_envtable.h so the hosted
 * unit test pins it without a PE32 process.
 *
 * Concurrency: one xchg spinlock guards the table. Block snapshots
 * returned by GetEnvironmentStrings are private heap copies, so they
 * stay valid across later Sets (and may be uppercased in place, which
 * cmd does) — FreeEnvironmentStrings returns them to the heap.
 *
 * ABI mirrors (do not include kernel headers in a userland DLL):
 *   proc-env page VA          kProcEnvVa            = 0x65000000
 *   envBlockW window          kProcEnvEnvBlockWOff  = 0x400 .. 0x500
 *                             (kProcEnvModuleBaseOff = 0x500 follows,
 *                              so the scan is capped at 128 wide units)
 */

#include "kernel32_32_envtable.h"
#include "kernel32_32_internal.h"

#define DUET32_ENV_PROCENV_BLOCK_VA 0x65000400u
#define DUET32_ENV_PROCENV_BLOCK_UNITS 128u

#define ERROR_NOT_ENOUGH_MEMORY_ 8u
#define ERROR_INVALID_PARAMETER_ 87u

/* Defined in kernel32_32.c. */
__declspec(dllexport) HANDLE __stdcall GetProcessHeap(void);
__declspec(dllexport) void* __stdcall HeapAlloc(HANDLE hHeap, DWORD dwFlags, unsigned dwBytes);
__declspec(dllexport) BOOL __stdcall HeapFree(HANDLE hHeap, DWORD dwFlags, void* lpMem);

static Duet32EnvTable g_env;
static int g_env_seeded;
static volatile int g_env_lock;

static void env_lock(void)
{
    while (__atomic_exchange_n(&g_env_lock, 1, __ATOMIC_ACQUIRE) != 0)
        (void)duet_syscall0(3 /* SYS_YIELD */);
}

static void env_unlock(void)
{
    __atomic_store_n(&g_env_lock, 0, __ATOMIC_RELEASE);
}

/* Seed on first use. Caller holds the lock. */
static void env_ensure_seeded(void)
{
    if (g_env_seeded)
        return;
    g_env_seeded = 1;
    Duet32EnvClear(&g_env);
    Duet32EnvSeedDefaults(&g_env);
    (void)Duet32EnvMergeBlockW(&g_env, (const unsigned short*)(unsigned long)DUET32_ENV_PROCENV_BLOCK_VA,
                               DUET32_ENV_PROCENV_BLOCK_UNITS);
}

static DWORD env_get(const void* name, int nwide, void* buf, int bwide, DWORD size)
{
    unsigned err = 0;
    env_lock();
    env_ensure_seeded();
    const DWORD rv = Duet32EnvGet(&g_env, name, nwide, buf, bwide, size, &err);
    env_unlock();
    if (err != 0)
        SetLastError(err);
    else if (rv == 0)
        SetLastError(0); /* empty value: success, distinct from not-found */
    return rv;
}

static BOOL env_set(const void* name, int nwide, const void* val, int vwide)
{
    env_lock();
    env_ensure_seeded();
    const unsigned err = Duet32EnvSet(&g_env, name, nwide, val, vwide);
    env_unlock();
    if (err != 0)
    {
        SetLastError(err);
        return 0;
    }
    return 1;
}

__declspec(dllexport) DWORD __stdcall GetEnvironmentVariableA(const char* lpName, char* lpBuffer, DWORD nSize)
{
    return env_get(lpName, 0, lpBuffer, 0, nSize);
}

__declspec(dllexport) DWORD __stdcall GetEnvironmentVariableW(const wchar_t16* lpName, wchar_t16* lpBuffer, DWORD nSize)
{
    return env_get(lpName, 1, lpBuffer, 1, nSize);
}

/* lpValue == NULL deletes the variable (deleting an absent variable
 * succeeds, matching Win32 and 64-bit kernel32). */
__declspec(dllexport) BOOL __stdcall SetEnvironmentVariableA(const char* lpName, const char* lpValue)
{
    return env_set(lpName, 0, lpValue, 0);
}

__declspec(dllexport) BOOL __stdcall SetEnvironmentVariableW(const wchar_t16* lpName, const wchar_t16* lpValue)
{
    return env_set(lpName, 1, lpValue, 1);
}

static DWORD env_expand(const void* src, int swide, void* dst, int dwide, DWORD size)
{
    env_lock();
    env_ensure_seeded();
    const DWORD rv = Duet32EnvExpand(&g_env, src, swide, dst, dwide, size);
    env_unlock();
    if (rv == 0)
        SetLastError(ERROR_INVALID_PARAMETER_);
    return rv;
}

__declspec(dllexport) DWORD __stdcall ExpandEnvironmentStringsA(const char* lpSrc, char* lpDst, DWORD nSize)
{
    return env_expand(lpSrc, 0, lpDst, 0, nSize);
}

__declspec(dllexport) DWORD __stdcall ExpandEnvironmentStringsW(const wchar_t16* lpSrc, wchar_t16* lpDst, DWORD nSize)
{
    return env_expand(lpSrc, 1, lpDst, 1, nSize);
}

/* Snapshot the table into a fresh process-heap block. The two-pass
 * shape (size, allocate, fill) keeps the lock hold short and lets the
 * allocation happen outside it; a Set that lands between the passes
 * only makes the fill fail the size check, which retries. */
static void* env_snapshot(int wide)
{
    for (int attempt = 0; attempt < 4; ++attempt)
    {
        env_lock();
        env_ensure_seeded();
        const unsigned units = Duet32EnvBuildBlock(&g_env, 0, wide, 0);
        env_unlock();
        void* blk = HeapAlloc(GetProcessHeap(), 0, units * (wide ? 2u : 1u));
        if (blk == (void*)0)
        {
            SetLastError(ERROR_NOT_ENOUGH_MEMORY_);
            return (void*)0;
        }
        env_lock();
        const unsigned need = Duet32EnvBuildBlock(&g_env, blk, wide, units);
        env_unlock();
        if (need <= units)
            return blk;
        (void)HeapFree(GetProcessHeap(), 0, blk);
    }
    SetLastError(ERROR_NOT_ENOUGH_MEMORY_);
    return (void*)0;
}

/* The unsuffixed spelling is the ANSI one, as in kernel32.dll. */
__declspec(dllexport) char* __stdcall GetEnvironmentStrings(void)
{
    return (char*)env_snapshot(0);
}

__declspec(dllexport) char* __stdcall GetEnvironmentStringsA(void)
{
    return (char*)env_snapshot(0);
}

__declspec(dllexport) wchar_t16* __stdcall GetEnvironmentStringsW(void)
{
    return (wchar_t16*)env_snapshot(1);
}

static BOOL env_free_block(void* blk)
{
    if (blk == (void*)0)
    {
        SetLastError(ERROR_INVALID_PARAMETER_);
        return 0;
    }
    (void)HeapFree(GetProcessHeap(), 0, blk);
    return 1;
}

__declspec(dllexport) BOOL __stdcall FreeEnvironmentStringsA(char* penv)
{
    return env_free_block(penv);
}

__declspec(dllexport) BOOL __stdcall FreeEnvironmentStringsW(wchar_t16* penv)
{
    return env_free_block(penv);
}
