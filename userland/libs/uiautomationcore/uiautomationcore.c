/*
 * userland/libs/uiautomationcore/uiautomationcore.c — DuetOS uiautomationcore.dll (PE64).
 *
 * Clean-room no-assistive-client UI Automation provider surface imported
 * by Unity 6 (AetheriumSanctum) and Godot 4 (Material Maker). Reports
 * no active accessibility clients so games skip UIA tree construction.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10550000).
 */

typedef int BOOL;
typedef int HRESULT;
typedef long long LRESULT;
typedef unsigned long long WPARAM;
typedef long long LPARAM;
typedef void* HWND;

#define S_OK 0

static char g_uia_not_supported_sentinel[8];
static char g_uia_mixed_attr_sentinel[8];

__declspec(dllexport) BOOL UiaClientsAreListening(void)
{
    return 0;
}

__declspec(dllexport) HRESULT UiaDisconnectAllProviders(void)
{
    return S_OK;
}

__declspec(dllexport) HRESULT UiaDisconnectProvider(void* pProvider)
{
    (void)pProvider;
    return S_OK;
}

__declspec(dllexport) HRESULT UiaHostProviderFromHwnd(HWND hwnd, void** ppProvider)
{
    (void)hwnd;
    if (ppProvider)
        *ppProvider = (void*)0;
    return S_OK;
}

__declspec(dllexport) LRESULT UiaReturnRawElementProvider(HWND hwnd, WPARAM wParam, LPARAM lParam, void* el)
{
    (void)hwnd;
    (void)wParam;
    (void)lParam;
    (void)el;
    return 0;
}

__declspec(dllexport) HRESULT UiaRaiseAutomationEvent(void* pProvider, int id)
{
    (void)pProvider;
    (void)id;
    return S_OK;
}

__declspec(dllexport) HRESULT UiaRaiseAutomationPropertyChangedEvent(void* pProvider, int id, void* oldValue,
                                                                     void* newValue)
{
    (void)pProvider;
    (void)id;
    (void)oldValue;
    (void)newValue;
    return S_OK;
}

__declspec(dllexport) HRESULT UiaRaiseStructureChangedEvent(void* pProvider, int structureChangeType, int* pRuntimeId,
                                                            int cRuntimeIdLen)
{
    (void)pProvider;
    (void)structureChangeType;
    (void)pRuntimeId;
    (void)cRuntimeIdLen;
    return S_OK;
}

__declspec(dllexport) HRESULT UiaRaiseNotificationEvent(void* pProvider, int notificationKind,
                                                        int notificationProcessing, const unsigned short* displayString,
                                                        const unsigned short* activityId)
{
    (void)pProvider;
    (void)notificationKind;
    (void)notificationProcessing;
    (void)displayString;
    (void)activityId;
    return S_OK;
}

__declspec(dllexport) HRESULT UiaGetReservedNotSupportedValue(void** punkNotSupportedValue)
{
    if (punkNotSupportedValue)
        *punkNotSupportedValue = (void*)g_uia_not_supported_sentinel;
    return S_OK;
}

__declspec(dllexport) HRESULT UiaGetReservedMixedAttributeValue(void** punkMixedAttributeValue)
{
    if (punkMixedAttributeValue)
        *punkMixedAttributeValue = (void*)g_uia_mixed_attr_sentinel;
    return S_OK;
}

__declspec(dllexport) int UiaLookupId(int type, const void* pGuid)
{
    (void)type;
    (void)pGuid;
    return 0;
}
