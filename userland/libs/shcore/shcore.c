/*
 * userland/libs/shcore/shcore.c — DuetOS shcore.dll (PE64).
 *
 * Implements Windows Shell Scaling / DPI awareness exports used by
 * Unity (AetheriumSanctum), Godot 4 (Material Maker), GLFW, and
 * modern Win32 desktop/game engines.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10530000).
 */

typedef unsigned int UINT;
typedef unsigned int DWORD;
typedef int BOOL;
typedef int HRESULT;
typedef void* HANDLE;
typedef void* HMONITOR;

#define S_OK 0
#define E_INVALIDARG ((HRESULT)0x80070057u)
#define E_ACCESSDENIED ((HRESULT)0x80070005u)

/* DPI awareness is kernel-held per process and shared with user32
 * (SYS_WIN32_DPI_AWARENESS): seeded from the manifest, set at most once. */
#include "../common/duet_dpi.h"

__declspec(dllexport) HRESULT GetDpiForMonitor(HMONITOR hmonitor, int dpiType, UINT* dpiX, UINT* dpiY)
{
    (void)hmonitor;
    (void)dpiType;
    if (!dpiX || !dpiY)
        return E_INVALIDARG;
    *dpiX = 96u;
    *dpiY = 96u;
    return S_OK;
}

__declspec(dllexport) HRESULT SetProcessDpiAwareness(int value)
{
    /* PROCESS_DPI_AWARENESS: 0 unaware, 1 system, 2 per-monitor. Per-monitor
     * V2 is reachable only through SetProcessDpiAwarenessContext or the
     * manifest, as on Windows. */
    if (value < 0 || value > 2)
        return E_INVALIDARG;
    const long long r = duet_dpi_syscall(DUET_DPI_OP_SET, (unsigned long long)value);
    if (r == DUET_DPI_ERR_ALREADY_SET)
        return E_ACCESSDENIED;
    return r < 0 ? E_INVALIDARG : S_OK;
}

__declspec(dllexport) HRESULT GetProcessDpiAwareness(HANDLE hprocess, int* value)
{
    /* GAP: a handle other than the caller's is answered with the caller's
     * awareness (no cross-process DPI query) -- revisit with OpenProcess
     * PROCESS_QUERY_INFORMATION rights. */
    (void)hprocess;
    if (!value)
        return E_INVALIDARG;
    *value = duet_dpi_process_awareness(duet_dpi_syscall(DUET_DPI_OP_GET, 0ull));
    return S_OK;
}

__declspec(dllexport) HRESULT GetScaleFactorForMonitor(HMONITOR hMon, int* pScale)
{
    (void)hMon;
    if (!pScale)
        return E_INVALIDARG;
    *pScale = 100; /* DEVICE_SCALE_FACTOR::SCALE_100_PERCENT */
    return S_OK;
}

__declspec(dllexport) HRESULT RegisterScaleChangeEvent(HANDLE hEvent, unsigned long long* pdwCookie)
{
    (void)hEvent;
    if (pdwCookie)
        *pdwCookie = 1ULL;
    return S_OK;
}

__declspec(dllexport) HRESULT UnregisterScaleChangeEvent(unsigned long long dwCookie)
{
    (void)dwCookie;
    return S_OK;
}
