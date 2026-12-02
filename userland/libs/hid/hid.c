/*
 * userland/libs/hid/hid.c — DuetOS HID userland DLL (hid.dll).
 *
 * Satisfies UnityPlayer.dll / SDL2 / game raw-HID enumeration probes.
 * Exposes the canonical Windows GUID_DEVINTERFACE_HID and clean fail-closed
 * preparsed-data / capability queries.
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10360000).
 */

typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned int DWORD;
typedef unsigned int ULONG;
typedef unsigned short USHORT;
typedef int BOOL;
typedef int NTSTATUS;
typedef void* HANDLE;
typedef void* PHIDP_PREPARSED_DATA;

#ifndef NULL
#define NULL ((void*)0)
#endif

#define HIDP_STATUS_INVALID_PREPARSED_DATA ((NTSTATUS)0xC0110001u)

typedef struct
{
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
} HID_GUID;

static void hid_zero(void* dst, unsigned int n)
{
    volatile BYTE* p = (volatile BYTE*)dst;
    for (unsigned int i = 0; i < n; ++i)
        p[i] = 0;
}

__declspec(dllexport) void HidD_GetHidGuid(void* hid_guid)
{
    if (!hid_guid)
        return;
    /* GUID_DEVINTERFACE_HID = {4D1E55B2-F16F-11CF-88CB-001111000030} */
    HID_GUID* g = (HID_GUID*)hid_guid;
    g->Data1 = 0x4D1E55B2u;
    g->Data2 = 0xF16Fu;
    g->Data3 = 0x11CFu;
    g->Data4[0] = 0x88u;
    g->Data4[1] = 0xCBu;
    g->Data4[2] = 0x00u;
    g->Data4[3] = 0x11u;
    g->Data4[4] = 0x11u;
    g->Data4[5] = 0x00u;
    g->Data4[6] = 0x00u;
    g->Data4[7] = 0x30u;
}

__declspec(dllexport) BOOL HidD_GetAttributes(HANDLE dev, void* attrs)
{
    (void)dev;
    (void)attrs;
    return 0;
}

__declspec(dllexport) BOOL HidD_GetPreparsedData(HANDLE dev, PHIDP_PREPARSED_DATA* ppd)
{
    (void)dev;
    if (ppd)
        *ppd = NULL;
    return 0;
}

__declspec(dllexport) BOOL HidD_FreePreparsedData(PHIDP_PREPARSED_DATA ppd)
{
    (void)ppd;
    return 1;
}

__declspec(dllexport) NTSTATUS HidP_GetCaps(PHIDP_PREPARSED_DATA ppd, void* caps)
{
    (void)ppd;
    if (caps)
        hid_zero(caps, 64);
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) NTSTATUS HidP_GetButtonCaps(int report_type, void* button_caps, USHORT* len,
                                                  PHIDP_PREPARSED_DATA ppd)
{
    (void)report_type;
    (void)button_caps;
    (void)ppd;
    if (len)
        *len = 0;
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) NTSTATUS HidP_GetValueCaps(int report_type, void* value_caps, USHORT* len,
                                                 PHIDP_PREPARSED_DATA ppd)
{
    (void)report_type;
    (void)value_caps;
    (void)ppd;
    if (len)
        *len = 0;
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) NTSTATUS HidP_GetSpecificButtonCaps(int report_type, USHORT usage_page, USHORT link_col,
                                                          USHORT usage, void* caps, USHORT* len,
                                                          PHIDP_PREPARSED_DATA ppd)
{
    (void)report_type;
    (void)usage_page;
    (void)link_col;
    (void)usage;
    (void)caps;
    (void)ppd;
    if (len)
        *len = 0;
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) NTSTATUS HidP_GetSpecificValueCaps(int report_type, USHORT usage_page, USHORT link_col,
                                                         USHORT usage, void* caps, USHORT* len,
                                                         PHIDP_PREPARSED_DATA ppd)
{
    (void)report_type;
    (void)usage_page;
    (void)link_col;
    (void)usage;
    (void)caps;
    (void)ppd;
    if (len)
        *len = 0;
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) NTSTATUS HidP_SetUsages(int report_type, USHORT usage_page, USHORT link_col, USHORT* usage_list,
                                              ULONG* usage_len, PHIDP_PREPARSED_DATA ppd, char* report,
                                              ULONG report_len)
{
    (void)report_type;
    (void)usage_page;
    (void)link_col;
    (void)usage_list;
    (void)usage_len;
    (void)ppd;
    (void)report;
    (void)report_len;
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) NTSTATUS HidP_SetUsageValue(int report_type, USHORT usage_page, USHORT link_col, USHORT usage,
                                                  ULONG value, PHIDP_PREPARSED_DATA ppd, char* report, ULONG report_len)
{
    (void)report_type;
    (void)usage_page;
    (void)link_col;
    (void)usage;
    (void)value;
    (void)ppd;
    (void)report;
    (void)report_len;
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) ULONG HidP_MaxDataListLength(int report_type, PHIDP_PREPARSED_DATA ppd)
{
    (void)report_type;
    (void)ppd;
    return 0;
}

__declspec(dllexport) ULONG HidP_MaxUsageListLength(int report_type, USHORT usage_page, PHIDP_PREPARSED_DATA ppd)
{
    (void)report_type;
    (void)usage_page;
    (void)ppd;
    return 0;
}

__declspec(dllexport) NTSTATUS HidP_GetData(int report_type, void* data_list, ULONG* data_len, PHIDP_PREPARSED_DATA ppd,
                                            char* report, ULONG report_len)
{
    (void)report_type;
    (void)data_list;
    (void)ppd;
    (void)report;
    (void)report_len;
    if (data_len)
        *data_len = 0;
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) NTSTATUS HidP_GetUsages(int report_type, USHORT usage_page, USHORT link_col, USHORT* usage_list,
                                              ULONG* usage_len, PHIDP_PREPARSED_DATA ppd, char* report,
                                              ULONG report_len)
{
    (void)report_type;
    (void)usage_page;
    (void)link_col;
    (void)usage_list;
    (void)ppd;
    (void)report;
    (void)report_len;
    if (usage_len)
        *usage_len = 0;
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) NTSTATUS HidP_GetUsageValue(int report_type, USHORT usage_page, USHORT link_col, USHORT usage,
                                                  ULONG* value, PHIDP_PREPARSED_DATA ppd, char* report,
                                                  ULONG report_len)
{
    (void)report_type;
    (void)usage_page;
    (void)link_col;
    (void)usage;
    (void)ppd;
    (void)report;
    (void)report_len;
    if (value)
        *value = 0;
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) NTSTATUS HidP_GetScaledUsageValue(int report_type, USHORT usage_page, USHORT link_col,
                                                        USHORT usage, int* value, PHIDP_PREPARSED_DATA ppd,
                                                        char* report, ULONG report_len)
{
    (void)report_type;
    (void)usage_page;
    (void)link_col;
    (void)usage;
    (void)ppd;
    (void)report;
    (void)report_len;
    if (value)
        *value = 0;
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) NTSTATUS HidP_GetLinkCollectionNodes(void* nodes, ULONG* len, PHIDP_PREPARSED_DATA ppd)
{
    (void)nodes;
    (void)ppd;
    if (len)
        *len = 0;
    return HIDP_STATUS_INVALID_PREPARSED_DATA;
}

__declspec(dllexport) BOOL HidD_GetProductString(HANDLE dev, void* buf, ULONG buf_len)
{
    (void)dev;
    if (buf && buf_len >= 2)
        *(USHORT*)buf = 0;
    return 0;
}

__declspec(dllexport) BOOL HidD_GetManufacturerString(HANDLE dev, void* buf, ULONG buf_len)
{
    (void)dev;
    if (buf && buf_len >= 2)
        *(USHORT*)buf = 0;
    return 0;
}

__declspec(dllexport) BOOL HidD_GetSerialNumberString(HANDLE dev, void* buf, ULONG buf_len)
{
    (void)dev;
    if (buf && buf_len >= 2)
        *(USHORT*)buf = 0;
    return 0;
}

__declspec(dllexport) BOOL HidD_GetFeature(HANDLE dev, void* report, ULONG len)
{
    (void)dev;
    (void)report;
    (void)len;
    return 0;
}

__declspec(dllexport) BOOL HidD_SetFeature(HANDLE dev, void* report, ULONG len)
{
    (void)dev;
    (void)report;
    (void)len;
    return 0;
}

__declspec(dllexport) BOOL HidD_GetInputReport(HANDLE dev, void* report, ULONG len)
{
    (void)dev;
    (void)report;
    (void)len;
    return 0;
}

__declspec(dllexport) BOOL HidD_SetOutputReport(HANDLE dev, void* report, ULONG len)
{
    (void)dev;
    (void)report;
    (void)len;
    return 0;
}

__declspec(dllexport) BOOL HidD_FlushQueue(HANDLE dev)
{
    (void)dev;
    return 1;
}
