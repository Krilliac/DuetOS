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

static int g_dpi_awareness = 2; /* PROCESS_PER_MONITOR_DPI_AWARE */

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
    g_dpi_awareness = value;
    return S_OK;
}

__declspec(dllexport) HRESULT GetProcessDpiAwareness(HANDLE hprocess, int* value)
{
    (void)hprocess;
    if (!value)
        return E_INVALIDARG;
    *value = g_dpi_awareness;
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
