/*
 * userland/libs/dinput8/dinput8_gamepad.h
 *
 * Freestanding DirectInput 8 gamepad/joystick ABI, enumeration,
 * capabilities, and state-mapping helpers backed by DuetOS's
 * SYS_GAMEPAD_STATE (230) wire snapshot (DuetGamepadWire).
 *
 * No kernel headers, no libc — safe for both the freestanding Windows
 * PE dinput8.dll build and hosted C++23 unit/ABI tests.
 */

#ifndef DUETOS_DINPUT8_GAMEPAD_H
#define DUETOS_DINPUT8_GAMEPAD_H

#include "../xinput1_4/xinput_wire.h"
#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
#define DUET_DI_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define DUET_DI_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

/* DirectInput 8 device classes and types (dinput.h). */
#define DUET_DI8DEVCLASS_ALL 0u
#define DUET_DI8DEVCLASS_DEVICE 1u
#define DUET_DI8DEVCLASS_POINTER 2u
#define DUET_DI8DEVCLASS_KEYBOARD 3u
#define DUET_DI8DEVCLASS_GAMECTRL 4u

#define DUET_DI8DEVTYPE_DEVICE 0x11u
#define DUET_DI8DEVTYPE_MOUSE 0x12u
#define DUET_DI8DEVTYPE_KEYBOARD 0x13u
#define DUET_DI8DEVTYPE_JOYSTICK 0x14u
#define DUET_DI8DEVTYPE_GAMEPAD 0x15u
#define DUET_DI8DEVTYPE_1STPERSON 0x18u
#define DUET_DI8DEVTYPEGAMEPAD_STANDARD 0x02u

/* EnumDevices flags. */
#define DUET_DIEDFL_ALLDEVICES 0x00000000u
#define DUET_DIEDFL_ATTACHEDONLY 0x00000001u
#define DUET_DIEDFL_FORCEFEEDBACK 0x00000100u

/* EnumDevices callback return values. */
#define DUET_DIENUM_STOP 0
#define DUET_DIENUM_CONTINUE 1

/* DIDEVCAPS flags. */
#define DUET_DIDC_ATTACHED 0x00000001u
#define DUET_DIDC_FORCEFEEDBACK 0x00000100u

/* The kernel advertises XINPUT_CAPS_FFB_SUPPORTED in the wire's cap_flags
 * exactly when a rumble transport is bound to the slot. */
#define DUET_XINPUT_CAPS_FFB_SUPPORTED 0x0001u
#define DUET_DI8_FF_TICK_US 10000u /* kernel tick = 100 Hz */

/* DirectInput HRESULTs. */
#define DUET_DI_OK 0x00000000UL
#define DUET_DIERR_INPUTLOST 0x8007001EUL
#define DUET_DIERR_UNPLUGGED 0x80040209UL
#define DUET_DIERR_INVALIDARG 0x80070057UL
#define DUET_DIERR_UNSUPPORTED 0x80004001UL
#define DUET_DIERR_ACQUIRED 0x800700AAUL       /* HRESULT_FROM_WIN32(ERROR_BUSY) */
#define DUET_DIERR_NOTACQUIRED 0x8007000CUL    /* HRESULT_FROM_WIN32(ERROR_INVALID_ACCESS) */
#define DUET_DIERR_OBJECTNOTFOUND 0x80070002UL /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
#define DUET_DI_POLLEDDEVICE 0x00000002UL

/* Property constants for DIPROP_RANGE / DIPROPRANGE. */
#define DUET_DIPROP_RANGE 4u
#define DUET_DIPROP_DEFAULT_MIN 0
#define DUET_DIPROP_DEFAULT_MAX 65535

#define DUET_MAX_PATH 260u
#define DUET_DIDEVCAPS_DX3_SIZE 24u
#define DUET_DIDEVCAPS_SIZE 44u

typedef struct DuetDiGuid
{
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t Data4[8];
} DuetDiGuid;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiGuid) == 16, "GUID must be 16 bytes");

typedef struct DuetDiDevCaps
{
    uint32_t dwSize;
    uint32_t dwFlags;
    uint32_t dwDevType;
    uint32_t dwAxes;
    uint32_t dwButtons;
    uint32_t dwPOVs;
    uint32_t dwFFSamplePeriod;
    uint32_t dwFFMinTimeResolution;
    uint32_t dwFirmwareRevision;
    uint32_t dwHardwareRevision;
    uint32_t dwFFDriverVersion;
} DuetDiDevCaps;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiDevCaps) == 44, "DIDEVCAPS must be 44 bytes");

typedef struct DuetDiJoyState
{
    int32_t lX;
    int32_t lY;
    int32_t lZ;
    int32_t lRx;
    int32_t lRy;
    int32_t lRz;
    int32_t rglSlider[2];
    uint32_t rgdwPOV[4];
    uint8_t rgbButtons[32];
} DuetDiJoyState;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiJoyState) == 80, "DIJOYSTATE must be 80 bytes");

typedef struct DuetDiJoyState2
{
    int32_t lX;
    int32_t lY;
    int32_t lZ;
    int32_t lRx;
    int32_t lRy;
    int32_t lRz;
    int32_t rglSlider[2];
    uint32_t rgdwPOV[4];
    uint8_t rgbButtons[128];
    int32_t lVX;
    int32_t lVY;
    int32_t lVZ;
    int32_t lVRx;
    int32_t lVRy;
    int32_t lVRz;
    int32_t rglVSlider[2];
    int32_t lAX;
    int32_t lAY;
    int32_t lAZ;
    int32_t lARx;
    int32_t lARy;
    int32_t lARz;
    int32_t rglASlider[2];
    int32_t lFX;
    int32_t lFY;
    int32_t lFZ;
    int32_t lFRx;
    int32_t lFRy;
    int32_t lFRz;
    int32_t rglFSlider[2];
} DuetDiJoyState2;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiJoyState2) == 272, "DIJOYSTATE2 must be 272 bytes");

typedef struct DuetDiDeviceInstanceA
{
    uint32_t dwSize;
    DuetDiGuid guidInstance;
    DuetDiGuid guidProduct;
    uint32_t dwDevType;
    char tszInstanceName[DUET_MAX_PATH];
    char tszProductName[DUET_MAX_PATH];
    DuetDiGuid guidFFDriver;
    uint16_t wUsagePage;
    uint16_t wUsage;
} DuetDiDeviceInstanceA;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiDeviceInstanceA) == 580, "DIDEVICEINSTANCEA must be 580 bytes");

typedef struct DuetDiDeviceInstanceW
{
    uint32_t dwSize;
    DuetDiGuid guidInstance;
    DuetDiGuid guidProduct;
    uint32_t dwDevType;
    uint16_t tszInstanceName[DUET_MAX_PATH];
    uint16_t tszProductName[DUET_MAX_PATH];
    DuetDiGuid guidFFDriver;
    uint16_t wUsagePage;
    uint16_t wUsage;
} DuetDiDeviceInstanceW;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiDeviceInstanceW) == 1100, "DIDEVICEINSTANCEW must be 1100 bytes");

typedef struct DuetDiPropHeader
{
    uint32_t dwSize;
    uint32_t dwHeaderSize;
    uint32_t dwObj;
    uint32_t dwHow;
} DuetDiPropHeader;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiPropHeader) == 16, "DIPROPHEADER must be 16 bytes");

typedef struct DuetDiPropRange
{
    DuetDiPropHeader diph;
    int32_t lMin;
    int32_t lMax;
} DuetDiPropRange;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiPropRange) == 24, "DIPROPRANGE must be 24 bytes");

/* Callback signatures matching LPDIENUMDEVICESCALLBACK{A,W} and a
 * caller-supplied slot reader for freestanding / hosted test parity. */
typedef int (*DuetDiEnumCallback)(const void* inst, void* ctx);
typedef int (*DuetDiSlotReader)(uint32_t slot, DuetGamepadWire* out, void* reader_ctx);

static inline void duet_di8_zero_(void* p, uint32_t n)
{
    uint8_t* d = (uint8_t*)p;
    for (uint32_t i = 0; i < n; ++i)
        d[i] = 0;
}

static inline int duet_di8_guid_eq(const DuetDiGuid* a, const DuetDiGuid* b)
{
    if (!a || !b)
        return 0;
    const uint8_t* x = (const uint8_t*)a;
    const uint8_t* y = (const uint8_t*)b;
    for (uint32_t i = 0; i < 16; ++i)
    {
        if (x[i] != y[i])
            return 0;
    }
    return 1;
}

static inline void duet_di8_copy_str_a_(char* dst, uint32_t cap, const char* src)
{
    uint32_t i = 0;
    if (cap == 0)
        return;
    while (src && src[i] != '\0' && i + 1 < cap)
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

static inline void duet_di8_copy_str_w_(uint16_t* dst, uint32_t cap, const char* src)
{
    uint32_t i = 0;
    if (cap == 0)
        return;
    while (src && src[i] != '\0' && i + 1 < cap)
    {
        dst[i] = (uint8_t)src[i];
        ++i;
    }
    dst[i] = 0;
}

static inline DuetDiGuid duet_di8_sys_mouse_guid(void)
{
    DuetDiGuid g = {0x6f1d2b60u, 0xd5a0u, 0x11cfu, {0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00}};
    return g;
}

static inline DuetDiGuid duet_di8_sys_keyboard_guid(void)
{
    DuetDiGuid g = {0x6f1d2b61u, 0xd5a0u, 0x11cfu, {0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00}};
    return g;
}

/* GUID_Joystick = {6f1d2b70-d5a0-11cf-bfc7-444553540000}. */
static inline DuetDiGuid duet_di8_sys_joystick_guid(void)
{
    DuetDiGuid g = {0x6f1d2b70u, 0xd5a0u, 0x11cfu, {0xbf, 0xc7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00}};
    return g;
}

/* Deterministic instance GUID for DuetOS HID gamepad slot [0..3]. */
static inline DuetDiGuid duet_di8_slot_guid(uint32_t slot)
{
    uint8_t tag = (uint8_t)(0x30u + (slot & 0x3u));
    DuetDiGuid g = {0x44554554u, 0x4750u, (uint16_t)(slot & 0x3u), {0x44, 0x49, 0x38, 0x47, 0x50, tag, 0x00, 0x01}};
    return g;
}

static inline DuetDiGuid duet_di8_gamepad_product_guid(void)
{
    DuetDiGuid g = {0x44554554u, 0x4750u, 0x5052u, {0x44, 0x49, 0x38, 0x48, 0x49, 0x44, 0x00, 0x01}};
    return g;
}

static inline int duet_di8_slot_from_guid(const DuetDiGuid* g, uint32_t* out_slot)
{
    if (!g)
        return 0;
    for (uint32_t s = 0; s < DUET_XINPUT_MAX_SLOTS; ++s)
    {
        DuetDiGuid sg = duet_di8_slot_guid(s);
        if (duet_di8_guid_eq(g, &sg))
        {
            if (out_slot)
                *out_slot = s;
            return 1;
        }
    }
    return 0;
}

static inline int duet_di8_is_gamepad_guid(const DuetDiGuid* g)
{
    if (!g)
        return 0;
    DuetDiGuid joy = duet_di8_sys_joystick_guid();
    if (duet_di8_guid_eq(g, &joy))
        return 1;
    return duet_di8_slot_from_guid(g, (uint32_t*)0);
}

static inline int duet_di8_devtype_matches_gamepad(uint32_t dev_type, uint32_t flags)
{
    uint32_t primary = dev_type & 0xFFu;
    if ((flags & DUET_DIEDFL_FORCEFEEDBACK) != 0)
        return 0;
    return primary == DUET_DI8DEVCLASS_ALL || primary == DUET_DI8DEVCLASS_GAMECTRL ||
           primary == DUET_DI8DEVTYPE_JOYSTICK || primary == DUET_DI8DEVTYPE_GAMEPAD ||
           primary == DUET_DI8DEVTYPE_1STPERSON;
}

static inline int duet_di8_devtype_matches_keyboard(uint32_t dev_type, uint32_t flags)
{
    uint32_t primary = dev_type & 0xFFu;
    if ((flags & DUET_DIEDFL_FORCEFEEDBACK) != 0)
        return 0;
    return primary == DUET_DI8DEVCLASS_ALL || primary == DUET_DI8DEVCLASS_KEYBOARD ||
           primary == DUET_DI8DEVTYPE_KEYBOARD;
}

static inline int duet_di8_devtype_matches_mouse(uint32_t dev_type, uint32_t flags)
{
    uint32_t primary = dev_type & 0xFFu;
    if ((flags & DUET_DIEDFL_FORCEFEEDBACK) != 0)
        return 0;
    return primary == DUET_DI8DEVCLASS_ALL || primary == DUET_DI8DEVCLASS_POINTER || primary == DUET_DI8DEVTYPE_MOUSE;
}

static inline void duet_di8_fill_gamepad_instance_a(uint32_t slot, DuetDiDeviceInstanceA* out)
{
    char name[32];
    const char prefix[] = "DuetOS Gamepad ";
    uint32_t i = 0;
    duet_di8_zero_(out, (uint32_t)sizeof(*out));
    out->dwSize = (uint32_t)sizeof(*out);
    out->guidInstance = duet_di8_slot_guid(slot);
    out->guidProduct = duet_di8_gamepad_product_guid();
    out->dwDevType = DUET_DI8DEVTYPE_GAMEPAD | (DUET_DI8DEVTYPEGAMEPAD_STANDARD << 8);
    while (prefix[i] != '\0')
    {
        name[i] = prefix[i];
        ++i;
    }
    name[i++] = (char)('1' + (slot & 0x3u));
    name[i] = '\0';
    duet_di8_copy_str_a_(out->tszInstanceName, DUET_MAX_PATH, name);
    duet_di8_copy_str_a_(out->tszProductName, DUET_MAX_PATH, "DuetOS HID Gamepad");
    out->wUsagePage = 0x01u; /* Generic Desktop */
    out->wUsage = 0x05u;     /* Game Pad */
}

static inline void duet_di8_fill_gamepad_instance_w(uint32_t slot, DuetDiDeviceInstanceW* out)
{
    char name[32];
    const char prefix[] = "DuetOS Gamepad ";
    uint32_t i = 0;
    duet_di8_zero_(out, (uint32_t)sizeof(*out));
    out->dwSize = (uint32_t)sizeof(*out);
    out->guidInstance = duet_di8_slot_guid(slot);
    out->guidProduct = duet_di8_gamepad_product_guid();
    out->dwDevType = DUET_DI8DEVTYPE_GAMEPAD | (DUET_DI8DEVTYPEGAMEPAD_STANDARD << 8);
    while (prefix[i] != '\0')
    {
        name[i] = prefix[i];
        ++i;
    }
    name[i++] = (char)('1' + (slot & 0x3u));
    name[i] = '\0';
    duet_di8_copy_str_w_(out->tszInstanceName, DUET_MAX_PATH, name);
    duet_di8_copy_str_w_(out->tszProductName, DUET_MAX_PATH, "DuetOS HID Gamepad");
    out->wUsagePage = 0x01u;
    out->wUsage = 0x05u;
}

static inline void duet_di8_fill_sys_instance_a(int is_mouse, DuetDiDeviceInstanceA* out)
{
    duet_di8_zero_(out, (uint32_t)sizeof(*out));
    out->dwSize = (uint32_t)sizeof(*out);
    out->guidInstance = is_mouse ? duet_di8_sys_mouse_guid() : duet_di8_sys_keyboard_guid();
    out->guidProduct = out->guidInstance;
    out->dwDevType = is_mouse ? DUET_DI8DEVTYPE_MOUSE : DUET_DI8DEVTYPE_KEYBOARD;
    duet_di8_copy_str_a_(out->tszInstanceName, DUET_MAX_PATH, is_mouse ? "Mouse" : "Keyboard");
    duet_di8_copy_str_a_(out->tszProductName, DUET_MAX_PATH, is_mouse ? "DuetOS Mouse" : "DuetOS Keyboard");
    out->wUsagePage = 0x01u;
    out->wUsage = is_mouse ? 0x02u : 0x06u;
}

static inline void duet_di8_fill_sys_instance_w(int is_mouse, DuetDiDeviceInstanceW* out)
{
    duet_di8_zero_(out, (uint32_t)sizeof(*out));
    out->dwSize = (uint32_t)sizeof(*out);
    out->guidInstance = is_mouse ? duet_di8_sys_mouse_guid() : duet_di8_sys_keyboard_guid();
    out->guidProduct = out->guidInstance;
    out->dwDevType = is_mouse ? DUET_DI8DEVTYPE_MOUSE : DUET_DI8DEVTYPE_KEYBOARD;
    duet_di8_copy_str_w_(out->tszInstanceName, DUET_MAX_PATH, is_mouse ? "Mouse" : "Keyboard");
    duet_di8_copy_str_w_(out->tszProductName, DUET_MAX_PATH, is_mouse ? "DuetOS Mouse" : "DuetOS Keyboard");
    out->wUsagePage = 0x01u;
    out->wUsage = is_mouse ? 0x02u : 0x06u;
}

static inline uint32_t duet_di8_fill_gamepad_caps(const DuetGamepadWire* wire, uint32_t cap_size, void* caps_out)
{
    DuetDiDevCaps full;
    const uint8_t* src;
    uint8_t* dst;
    uint32_t copy_bytes;
    if (!caps_out || (cap_size != DUET_DIDEVCAPS_DX3_SIZE && cap_size < DUET_DIDEVCAPS_SIZE))
        return DUET_DIERR_INVALIDARG;
    duet_di8_zero_(&full, (uint32_t)sizeof(full));
    full.dwSize = cap_size;
    full.dwFlags = (wire && wire->connected != 0) ? DUET_DIDC_ATTACHED : 0u;
    if (wire && wire->connected != 0 && (wire->cap_flags & DUET_XINPUT_CAPS_FFB_SUPPORTED) != 0)
    {
        full.dwFlags |= DUET_DIDC_FORCEFEEDBACK;
        full.dwFFSamplePeriod = DUET_DI8_FF_TICK_US;
        full.dwFFMinTimeResolution = DUET_DI8_FF_TICK_US;
    }
    full.dwDevType = DUET_DI8DEVTYPE_GAMEPAD | (DUET_DI8DEVTYPEGAMEPAD_STANDARD << 8);
    full.dwAxes = 6u;     /* LX, LY, Z(LT), RX, RY, Rz(RT) */
    full.dwButtons = 10u; /* A, B, X, Y, LB, RB, Back, Start, LS, RS */
    full.dwPOVs = 1u;     /* D-pad */
    copy_bytes = cap_size < (uint32_t)sizeof(full) ? cap_size : (uint32_t)sizeof(full);
    src = (const uint8_t*)&full;
    dst = (uint8_t*)caps_out;
    for (uint32_t i = 0; i < copy_bytes; ++i)
        dst[i] = src[i];
    return DUET_DI_OK;
}

static inline uint32_t duet_di8_dpad_to_pov(uint16_t buttons)
{
    int up = (buttons & 0x0001u) != 0;
    int down = (buttons & 0x0002u) != 0;
    int left = (buttons & 0x0004u) != 0;
    int right = (buttons & 0x0008u) != 0;
    if (up && down)
    {
        up = 0;
        down = 0;
    }
    if (left && right)
    {
        left = 0;
        right = 0;
    }
    if (up)
    {
        if (right)
            return 4500u;
        if (left)
            return 31500u;
        return 0u;
    }
    if (down)
    {
        if (right)
            return 13500u;
        if (left)
            return 22500u;
        return 18000u;
    }
    if (right)
        return 9000u;
    if (left)
        return 27000u;
    return 0xFFFFFFFFu;
}

static inline int32_t duet_di8_scale_signed_axis(int16_t raw, int32_t range_min, int32_t range_max)
{
    int64_t span;
    int64_t shifted;
    if (range_max <= range_min)
        return range_min;
    if (range_min == -32768 && range_max == 32767)
        return (int32_t)raw;
    span = (int64_t)range_max - (int64_t)range_min;
    shifted = (int64_t)raw + 32768;
    return (int32_t)((int64_t)range_min + (shifted * span + 32767) / 65535);
}

static inline int32_t duet_di8_scale_trigger(uint8_t raw, int32_t range_min, int32_t range_max)
{
    int64_t span;
    if (range_max <= range_min)
        return range_min;
    span = (int64_t)range_max - (int64_t)range_min;
    return (int32_t)((int64_t)range_min + ((int64_t)raw * span) / 255);
}

static inline int16_t duet_di8_invert_i16_(int16_t v)
{
    if (v == (int16_t)-32768)
        return (int16_t)32767;
    return (int16_t)(-v);
}

static inline uint32_t duet_di8_wire_to_joystate(const DuetGamepadWire* wire, int32_t range_min, int32_t range_max,
                                                 uint32_t buf_size, void* data_out)
{
    static const uint16_t kBtnMasks[10] = {
        0x1000u, /* 0: A */
        0x2000u, /* 1: B */
        0x4000u, /* 2: X */
        0x8000u, /* 3: Y */
        0x0100u, /* 4: Left Shoulder */
        0x0200u, /* 5: Right Shoulder */
        0x0020u, /* 6: Back */
        0x0010u, /* 7: Start */
        0x0040u, /* 8: Left Thumb */
        0x0080u, /* 9: Right Thumb */
    };
    DuetDiJoyState js;
    const uint8_t* src;
    uint8_t* dst;
    uint32_t copy_bytes;

    if (!data_out || buf_size < (uint32_t)sizeof(DuetDiJoyState))
        return DUET_DIERR_INVALIDARG;
    duet_di8_zero_(data_out, buf_size);
    if (!wire || wire->connected == 0)
        return DUET_DIERR_INPUTLOST;

    duet_di8_zero_(&js, (uint32_t)sizeof(js));
    js.lX = duet_di8_scale_signed_axis(wire->thumb_lx, range_min, range_max);
    /* DirectInput Y axes are positive-down while XInput thumb_ly/ry are positive-up. */
    js.lY = duet_di8_scale_signed_axis(duet_di8_invert_i16_(wire->thumb_ly), range_min, range_max);
    js.lZ = duet_di8_scale_trigger(wire->left_trigger, range_min, range_max);
    js.lRx = duet_di8_scale_signed_axis(wire->thumb_rx, range_min, range_max);
    js.lRy = duet_di8_scale_signed_axis(duet_di8_invert_i16_(wire->thumb_ry), range_min, range_max);
    js.lRz = duet_di8_scale_trigger(wire->right_trigger, range_min, range_max);
    js.rglSlider[0] = duet_di8_scale_trigger(wire->left_trigger, range_min, range_max);
    js.rglSlider[1] = duet_di8_scale_trigger(wire->right_trigger, range_min, range_max);
    js.rgdwPOV[0] = duet_di8_dpad_to_pov(wire->buttons);
    js.rgdwPOV[1] = 0xFFFFFFFFu;
    js.rgdwPOV[2] = 0xFFFFFFFFu;
    js.rgdwPOV[3] = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < 10u; ++i)
        js.rgbButtons[i] = (wire->buttons & kBtnMasks[i]) != 0 ? 0x80u : 0x00u;

    /* First 80 bytes of DIJOYSTATE2 match DIJOYSTATE identically (buttons[0..31]). */
    copy_bytes = (uint32_t)sizeof(js);
    src = (const uint8_t*)&js;
    dst = (uint8_t*)data_out;
    for (uint32_t i = 0; i < copy_bytes; ++i)
        dst[i] = src[i];
    return DUET_DI_OK;
}

/* ------------------------------------------------------------------ *
 * Force feedback (IDirectInputEffect engine)                          *
 *                                                                     *
 * Pure bookkeeping + mixing so the freestanding DLL and the hosted    *
 * tests share one implementation. A gamepad has two inertial motors   *
 * (SYS_GAMEPAD_RUMBLE: left = strong / low frequency, right = weak /  *
 * high frequency), so DirectInput effects are reduced to a per-effect *
 * strength 0..10000 and routed to a motor:                            *
 *   constant, ramp          -> BOTH motors (steady / slow envelope)   *
 *   sine, square, triangle, -> left motor when the period is >= 40 ms *
 *   sawtooth up / down         (low frequency), right motor below     *
 * Motors cannot follow sub-frame waveforms, so a periodic effect      *
 * drives its motor at its steady dwMagnitude; direction, offset,      *
 * phase and envelope are accepted and ignored. Effect strengths are   *
 * scaled by DIEFFECT.dwGain, summed per motor with saturation at      *
 * 10000 and quantised to 8 bits (the depth the report carries) before *
 * widening to the 0..65535 XInput range.                              *
 * ------------------------------------------------------------------ */

#define DUET_DIERR_DEVICENOTREG 0x80040154UL
#define DUET_DIERR_DEVICEFULL 0x80040201UL
#define DUET_DIERR_NOAGGREGATION 0x80040110UL

#define DUET_DI_INFINITE 0xFFFFFFFFu
#define DUET_DI_FFNOMINALMAX 10000u
#define DUET_DI8_FF_MAX_EFFECTS 16u
#define DUET_DI8_FF_PERIOD_LOW_US 40000u

/* DIEP_* — DIEFFECT parameter selectors. */
#define DUET_DIEP_DURATION 0x00000001u
#define DUET_DIEP_SAMPLEPERIOD 0x00000002u
#define DUET_DIEP_GAIN 0x00000004u
#define DUET_DIEP_TRIGGERBUTTON 0x00000008u
#define DUET_DIEP_TRIGGERREPEATINTERVAL 0x00000010u
#define DUET_DIEP_AXES 0x00000020u
#define DUET_DIEP_DIRECTION 0x00000040u
#define DUET_DIEP_ENVELOPE 0x00000080u
#define DUET_DIEP_TYPESPECIFICPARAMS 0x00000100u
#define DUET_DIEP_STARTDELAY 0x00000200u
#define DUET_DIEP_ALLPARAMS 0x000003FFu
#define DUET_DIEP_START 0x20000000u
#define DUET_DIEP_NORESTART 0x40000000u
#define DUET_DIEP_NODOWNLOAD 0x80000000u

/* IDirectInputEffect::Start flags / GetEffectStatus bits. */
#define DUET_DIES_SOLO 0x00000001u
#define DUET_DIES_NODOWNLOAD 0x80000000u
#define DUET_DIEGES_PLAYING 0x00000001u
#define DUET_DIEGES_EMULATED 0x00000002u

/* DISFFC_* — SendForceFeedbackCommand. */
#define DUET_DISFFC_RESET 0x00000001u
#define DUET_DISFFC_STOPALL 0x00000002u
#define DUET_DISFFC_PAUSE 0x00000004u
#define DUET_DISFFC_CONTINUE 0x00000008u
#define DUET_DISFFC_SETACTUATORSON 0x00000010u
#define DUET_DISFFC_SETACTUATORSOFF 0x00000020u

/* DIGFFS_* — GetForceFeedbackState. */
#define DUET_DIGFFS_EMPTY 0x00000001u
#define DUET_DIGFFS_STOPPED 0x00000002u
#define DUET_DIGFFS_PAUSED 0x00000004u
#define DUET_DIGFFS_ACTUATORSON 0x00000010u
#define DUET_DIGFFS_ACTUATORSOFF 0x00000020u
#define DUET_DIGFFS_POWERON 0x00000040u
#define DUET_DIGFFS_SAFETYSWITCHOFF 0x00000200u
#define DUET_DIGFFS_USERFFSWITCHON 0x00000400u

/* DIEFT_* — DIEFFECTINFO.dwEffType. */
#define DUET_DIEFT_ALL 0x00000000u
#define DUET_DIEFT_CONSTANTFORCE 0x00000001u
#define DUET_DIEFT_RAMPFORCE 0x00000002u
#define DUET_DIEFT_PERIODIC 0x00000003u
#define DUET_DIEFT_STARTDELAY 0x00008000u

/* DIEFFECT (x64 layout; pointers are native width). DX5 callers stop
 * before dwStartDelay, so only dwSize >= the DX5 size is required. */
typedef struct DuetDiEffectDesc
{
    uint32_t dwSize;
    uint32_t dwFlags;
    uint32_t dwDuration; /* microseconds, DUET_DI_INFINITE = until stopped */
    uint32_t dwSamplePeriod;
    uint32_t dwGain; /* 0..10000 */
    uint32_t dwTriggerButton;
    uint32_t dwTriggerRepeatInterval;
    uint32_t cAxes;
    uint32_t* rgdwAxes;
    int32_t* rglDirection;
    void* lpEnvelope;
    uint32_t cbTypeSpecificParams;
    void* lpvTypeSpecificParams;
    uint32_t dwStartDelay; /* microseconds (DX6+) */
} DuetDiEffectDesc;
#define DUET_DIEFFECT_DX5_SIZE ((uint32_t)offsetof(DuetDiEffectDesc, dwStartDelay))
#define DUET_DIEFFECT_SIZE ((uint32_t)sizeof(DuetDiEffectDesc))

typedef struct DuetDiConstantForce
{
    int32_t lMagnitude; /* -10000..10000 */
} DuetDiConstantForce;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiConstantForce) == 4, "DICONSTANTFORCE must be 4 bytes");

typedef struct DuetDiRampForce
{
    int32_t lStart;
    int32_t lEnd;
} DuetDiRampForce;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiRampForce) == 8, "DIRAMPFORCE must be 8 bytes");

typedef struct DuetDiPeriodic
{
    uint32_t dwMagnitude; /* 0..10000 */
    int32_t lOffset;
    uint32_t dwPhase;  /* hundredths of a degree */
    uint32_t dwPeriod; /* microseconds */
} DuetDiPeriodic;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiPeriodic) == 16, "DIPERIODIC must be 16 bytes");

typedef struct DuetDiEffectInfoA
{
    uint32_t dwSize;
    DuetDiGuid guid;
    uint32_t dwEffType;
    uint32_t dwStaticParams;
    uint32_t dwDynamicParams;
    char tszName[DUET_MAX_PATH];
} DuetDiEffectInfoA;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiEffectInfoA) == 292, "DIEFFECTINFOA must be 292 bytes");

typedef struct DuetDiEffectInfoW
{
    uint32_t dwSize;
    DuetDiGuid guid;
    uint32_t dwEffType;
    uint32_t dwStaticParams;
    uint32_t dwDynamicParams;
    uint16_t tszName[DUET_MAX_PATH];
} DuetDiEffectInfoW;
DUET_DI_STATIC_ASSERT(sizeof(DuetDiEffectInfoW) == 552, "DIEFFECTINFOW must be 552 bytes");

/* Effect kinds the engine implements (the seven stock GUID_* effects
 * that map onto rumble motors). Plain unsigned constants rather than an
 * enum so comparisons against uint32_t kinds stay sign-clean in C++. */
#define kDuetDiFfNone 0u
#define kDuetDiFfConstant 1u
#define kDuetDiFfRamp 2u
#define kDuetDiFfSine 3u
#define kDuetDiFfSquare 4u
#define kDuetDiFfTriangle 5u
#define kDuetDiFfSawUp 6u
#define kDuetDiFfSawDown 7u
#define DUET_DI8_FF_KIND_COUNT 7u

/* GUID_ConstantForce.. = {13541C20..26-8E33-11D0-9AD0-00A0C9A06E35}:
 * constant 20, ramp 21, square 22, sine 23, triangle 24, sawtooth up 25,
 * sawtooth down 26. */
static inline DuetDiGuid duet_di8_ff_guid(uint32_t kind)
{
    static const uint8_t kOffset[8] = {0x00, 0x20, 0x21, 0x23, 0x22, 0x24, 0x25, 0x26};
    DuetDiGuid g = {0x13541C00u, 0x8E33u, 0x11D0u, {0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35}};
    g.Data1 += (kind < 8u) ? (uint32_t)kOffset[kind] : 0u;
    return g;
}

/* IID_IDirectInputEffect = {E7E1F7C0-88D2-11D0-9AD0-00A0C9A06E35}. */
static inline DuetDiGuid duet_di8_iid_effect(void)
{
    DuetDiGuid g = {0xE7E1F7C0u, 0x88D2u, 0x11D0u, {0x9A, 0xD0, 0x00, 0xA0, 0xC9, 0xA0, 0x6E, 0x35}};
    return g;
}

/* Returns the DuetDiFfKind for a GUID_* effect, or kDuetDiFfNone. */
static inline uint32_t duet_di8_ff_kind_from_guid(const DuetDiGuid* g)
{
    if (!g)
        return (uint32_t)kDuetDiFfNone;
    for (uint32_t k = 1u; k <= DUET_DI8_FF_KIND_COUNT; ++k)
    {
        const DuetDiGuid cand = duet_di8_ff_guid(k);
        if (duet_di8_guid_eq(g, &cand))
            return k;
    }
    return (uint32_t)kDuetDiFfNone;
}

static inline const char* duet_di8_ff_name(uint32_t kind)
{
    switch (kind)
    {
    case kDuetDiFfConstant:
        return "Constant Force";
    case kDuetDiFfRamp:
        return "Ramp Force";
    case kDuetDiFfSine:
        return "Sine Wave";
    case kDuetDiFfSquare:
        return "Square Wave";
    case kDuetDiFfTriangle:
        return "Triangle Wave";
    case kDuetDiFfSawUp:
        return "Sawtooth Up";
    case kDuetDiFfSawDown:
        return "Sawtooth Down";
    default:
        return "";
    }
}

/* DIEFT_* class for a kind (low byte), plus the optional-feature bits. */
static inline uint32_t duet_di8_ff_eff_type(uint32_t kind)
{
    uint32_t base = 0u;
    if (kind == kDuetDiFfConstant)
        base = DUET_DIEFT_CONSTANTFORCE;
    else if (kind == kDuetDiFfRamp)
        base = DUET_DIEFT_RAMPFORCE;
    else if (kind >= kDuetDiFfSine && kind <= kDuetDiFfSawDown)
        base = DUET_DIEFT_PERIODIC;
    return base | DUET_DIEFT_STARTDELAY;
}

/* DIEP_* parameters an effect of any kind accepts (static == dynamic). */
#define DUET_DI8_FF_PARAM_MASK                                                                                         \
    (DUET_DIEP_DURATION | DUET_DIEP_GAIN | DUET_DIEP_STARTDELAY | DUET_DIEP_TYPESPECIFICPARAMS)

/* EnumEffects filter: DIEFT_ALL matches everything, otherwise the low
 * byte (the effect class) must match. */
static inline int duet_di8_ff_type_matches(uint32_t kind, uint32_t filter)
{
    if (filter == DUET_DIEFT_ALL)
        return 1;
    return (duet_di8_ff_eff_type(kind) & 0xFFu) == (filter & 0xFFu);
}

static inline void duet_di8_ff_fill_info_a(uint32_t kind, DuetDiEffectInfoA* out)
{
    duet_di8_zero_(out, (uint32_t)sizeof(*out));
    out->dwSize = (uint32_t)sizeof(*out);
    out->guid = duet_di8_ff_guid(kind);
    out->dwEffType = duet_di8_ff_eff_type(kind);
    out->dwStaticParams = DUET_DI8_FF_PARAM_MASK;
    out->dwDynamicParams = DUET_DI8_FF_PARAM_MASK;
    duet_di8_copy_str_a_(out->tszName, DUET_MAX_PATH, duet_di8_ff_name(kind));
}

static inline void duet_di8_ff_fill_info_w(uint32_t kind, DuetDiEffectInfoW* out)
{
    duet_di8_zero_(out, (uint32_t)sizeof(*out));
    out->dwSize = (uint32_t)sizeof(*out);
    out->guid = duet_di8_ff_guid(kind);
    out->dwEffType = duet_di8_ff_eff_type(kind);
    out->dwStaticParams = DUET_DI8_FF_PARAM_MASK;
    out->dwDynamicParams = DUET_DI8_FF_PARAM_MASK;
    duet_di8_copy_str_w_(out->tszName, DUET_MAX_PATH, duet_di8_ff_name(kind));
}

/* Calls cb for every implemented effect matching `filter`. Returns
 * DUET_DI_OK; stops early when cb returns DUET_DIENUM_STOP. */
static inline uint32_t duet_di8_ff_enum_effects(uint32_t filter, DuetDiEnumCallback cb, void* cb_ctx, int is_unicode)
{
    if (!cb)
        return DUET_DIERR_INVALIDARG;
    for (uint32_t k = 1u; k <= DUET_DI8_FF_KIND_COUNT; ++k)
    {
        if (!duet_di8_ff_type_matches(k, filter))
            continue;
        int verdict;
        if (is_unicode)
        {
            DuetDiEffectInfoW info;
            duet_di8_ff_fill_info_w(k, &info);
            verdict = cb(&info, cb_ctx);
        }
        else
        {
            DuetDiEffectInfoA info;
            duet_di8_ff_fill_info_a(k, &info);
            verdict = cb(&info, cb_ctx);
        }
        if (verdict == DUET_DIENUM_STOP)
            break;
    }
    return DUET_DI_OK;
}

/* One effect slot in a device's bounded pool. */
typedef struct DuetDiFfEffect
{
    uint32_t in_use;
    uint32_t kind;
    uint32_t downloaded;
    uint32_t started;
    uint32_t gain; /* 0..10000 */
    uint32_t duration_us;
    uint32_t start_delay_us;
    uint32_t period_us;
    uint32_t iterations;
    int32_t magnitude;     /* constant: signed; periodic: 0..10000; ramp: start */
    int32_t magnitude_end; /* ramp end */
    uint64_t start_ms;
} DuetDiFfEffect;

/* Per-device force-feedback state. All-zero is valid: actuators on, not
 * paused, no effects, motors known-off. */
typedef struct DuetDiFfDevice
{
    uint32_t actuators_off;
    uint32_t paused;
    uint32_t live_effects;
    uint32_t sent_left; /* last motor values the device accepted (0..65535) */
    uint32_t sent_right;
    uint64_t pause_ms;
    DuetDiFfEffect fx[DUET_DI8_FF_MAX_EFFECTS];
} DuetDiFfDevice;

/* Rumble transport: returns 0 on success. The DLL's is SYS_GAMEPAD_RUMBLE. */
typedef int (*DuetDiRumbleFn)(uint32_t slot, uint32_t left, uint32_t right, void* ctx);

/* Claims a pool slot for a new effect of `kind`. Returns its index, or
 * -1 when all DUET_DI8_FF_MAX_EFFECTS slots are in use. */
static inline int duet_di8_ff_alloc(DuetDiFfDevice* d, uint32_t kind)
{
    if (!d || kind == (uint32_t)kDuetDiFfNone || kind > DUET_DI8_FF_KIND_COUNT)
        return -1;
    for (uint32_t i = 0; i < DUET_DI8_FF_MAX_EFFECTS; ++i)
    {
        if (d->fx[i].in_use == 0u)
        {
            duet_di8_zero_(&d->fx[i], (uint32_t)sizeof(d->fx[i]));
            d->fx[i].in_use = 1u;
            d->fx[i].kind = kind;
            d->fx[i].gain = DUET_DI_FFNOMINALMAX;
            d->fx[i].duration_us = DUET_DI_INFINITE;
            d->fx[i].iterations = 1u;
            ++d->live_effects;
            return (int)i;
        }
    }
    return -1;
}

/* Returns a pool slot (stopping the effect first). Idempotent. */
static inline void duet_di8_ff_free(DuetDiFfDevice* d, int idx)
{
    if (!d || idx < 0 || (uint32_t)idx >= DUET_DI8_FF_MAX_EFFECTS || d->fx[idx].in_use == 0u)
        return;
    duet_di8_zero_(&d->fx[idx], (uint32_t)sizeof(d->fx[idx]));
    if (d->live_effects > 0u)
        --d->live_effects;
}

static inline uint32_t duet_di8_abs_i32_(int32_t v)
{
    return (v < 0) ? (uint32_t)(-(int64_t)v) : (uint32_t)v;
}

/* Validates `d` and merges the DIEP_*-selected fields into `e`. `e` is
 * left untouched on failure. Magnitude and gain limits follow dinput.h:
 * constant / ramp magnitudes -10000..10000, periodic 0..10000, gain
 * 0..10000, periodic period non-zero. */
static inline uint32_t duet_di8_ff_apply_params(DuetDiFfEffect* e, const DuetDiEffectDesc* d, uint32_t flags)
{
    DuetDiFfEffect t;
    if (!e || !d || e->in_use == 0u)
        return DUET_DIERR_INVALIDARG;
    if (d->dwSize < DUET_DIEFFECT_DX5_SIZE)
        return DUET_DIERR_INVALIDARG;
    t = *e;
    if ((flags & DUET_DIEP_DURATION) != 0u)
        t.duration_us = d->dwDuration;
    if ((flags & DUET_DIEP_GAIN) != 0u)
    {
        if (d->dwGain > DUET_DI_FFNOMINALMAX)
            return DUET_DIERR_INVALIDARG;
        t.gain = d->dwGain;
    }
    if ((flags & DUET_DIEP_STARTDELAY) != 0u && d->dwSize >= DUET_DIEFFECT_SIZE)
        t.start_delay_us = d->dwStartDelay;
    if ((flags & DUET_DIEP_TYPESPECIFICPARAMS) != 0u)
    {
        if (!d->lpvTypeSpecificParams)
            return DUET_DIERR_INVALIDARG;
        if (t.kind == (uint32_t)kDuetDiFfConstant)
        {
            const DuetDiConstantForce* cf = (const DuetDiConstantForce*)d->lpvTypeSpecificParams;
            if (d->cbTypeSpecificParams < (uint32_t)sizeof(*cf) ||
                duet_di8_abs_i32_(cf->lMagnitude) > DUET_DI_FFNOMINALMAX)
                return DUET_DIERR_INVALIDARG;
            t.magnitude = cf->lMagnitude;
            t.magnitude_end = cf->lMagnitude;
        }
        else if (t.kind == (uint32_t)kDuetDiFfRamp)
        {
            const DuetDiRampForce* rf = (const DuetDiRampForce*)d->lpvTypeSpecificParams;
            if (d->cbTypeSpecificParams < (uint32_t)sizeof(*rf) ||
                duet_di8_abs_i32_(rf->lStart) > DUET_DI_FFNOMINALMAX ||
                duet_di8_abs_i32_(rf->lEnd) > DUET_DI_FFNOMINALMAX)
                return DUET_DIERR_INVALIDARG;
            t.magnitude = rf->lStart;
            t.magnitude_end = rf->lEnd;
        }
        else
        {
            const DuetDiPeriodic* pf = (const DuetDiPeriodic*)d->lpvTypeSpecificParams;
            if (d->cbTypeSpecificParams < (uint32_t)sizeof(*pf) || pf->dwMagnitude > DUET_DI_FFNOMINALMAX ||
                pf->dwPeriod == 0u)
                return DUET_DIERR_INVALIDARG;
            t.magnitude = (int32_t)pf->dwMagnitude;
            t.magnitude_end = (int32_t)pf->dwMagnitude;
            t.period_us = pf->dwPeriod;
        }
    }
    *e = t;
    return DUET_DI_OK;
}

/* Fills the DIEFFECT fields GetParameters reports. The type-specific
 * block is written only when the caller's buffer is large enough; the
 * required size is always stored back in cbTypeSpecificParams. */
static inline uint32_t duet_di8_ff_get_params(const DuetDiFfEffect* e, DuetDiEffectDesc* d, uint32_t flags)
{
    uint32_t need = 0u;
    if (!e || !d || e->in_use == 0u)
        return DUET_DIERR_INVALIDARG;
    if (d->dwSize < DUET_DIEFFECT_DX5_SIZE)
        return DUET_DIERR_INVALIDARG;
    if ((flags & DUET_DIEP_DURATION) != 0u)
        d->dwDuration = e->duration_us;
    if ((flags & DUET_DIEP_GAIN) != 0u)
        d->dwGain = e->gain;
    if ((flags & DUET_DIEP_STARTDELAY) != 0u && d->dwSize >= DUET_DIEFFECT_SIZE)
        d->dwStartDelay = e->start_delay_us;
    if ((flags & DUET_DIEP_TYPESPECIFICPARAMS) != 0u)
    {
        if (e->kind == (uint32_t)kDuetDiFfConstant)
            need = (uint32_t)sizeof(DuetDiConstantForce);
        else if (e->kind == (uint32_t)kDuetDiFfRamp)
            need = (uint32_t)sizeof(DuetDiRampForce);
        else
            need = (uint32_t)sizeof(DuetDiPeriodic);
        if (!d->lpvTypeSpecificParams || d->cbTypeSpecificParams < need)
        {
            d->cbTypeSpecificParams = need;
            return DUET_DIERR_INVALIDARG;
        }
        d->cbTypeSpecificParams = need;
        if (e->kind == (uint32_t)kDuetDiFfConstant)
        {
            ((DuetDiConstantForce*)d->lpvTypeSpecificParams)->lMagnitude = e->magnitude;
        }
        else if (e->kind == (uint32_t)kDuetDiFfRamp)
        {
            ((DuetDiRampForce*)d->lpvTypeSpecificParams)->lStart = e->magnitude;
            ((DuetDiRampForce*)d->lpvTypeSpecificParams)->lEnd = e->magnitude_end;
        }
        else
        {
            DuetDiPeriodic* pf = (DuetDiPeriodic*)d->lpvTypeSpecificParams;
            pf->dwMagnitude = (uint32_t)e->magnitude;
            pf->lOffset = 0;
            pf->dwPhase = 0u;
            pf->dwPeriod = e->period_us;
        }
    }
    return DUET_DI_OK;
}

/* Starts effect `idx` (restarting it if already playing). With DIES_SOLO
 * every other effect is stopped first. Unless DIES_NODOWNLOAD the effect
 * is downloaded as part of the start. */
static inline uint32_t duet_di8_ff_start(DuetDiFfDevice* d, int idx, uint32_t iterations, uint32_t flags,
                                         uint64_t now_ms)
{
    if (!d || idx < 0 || (uint32_t)idx >= DUET_DI8_FF_MAX_EFFECTS || d->fx[idx].in_use == 0u)
        return DUET_DIERR_INVALIDARG;
    if ((flags & DUET_DIES_NODOWNLOAD) != 0u && d->fx[idx].downloaded == 0u)
        return DUET_DIERR_INVALIDARG;
    if ((flags & DUET_DIES_SOLO) != 0u)
    {
        for (uint32_t i = 0; i < DUET_DI8_FF_MAX_EFFECTS; ++i)
        {
            if ((int)i != idx)
                d->fx[i].started = 0u;
        }
    }
    d->fx[idx].downloaded = 1u;
    d->fx[idx].started = 1u;
    d->fx[idx].iterations = (iterations == 0u) ? 1u : iterations;
    d->fx[idx].start_ms = now_ms;
    return DUET_DI_OK;
}

/* IDirectInputDevice8::CreateEffect core: validates the GUID, claims a pool
 * slot, and applies optional initial parameters (`eff` may be NULL per
 * DirectInput8, leaving default parameters ready for SetParameters). */
static inline uint32_t duet_di8_ff_create(DuetDiFfDevice* d, const DuetDiGuid* guid, const DuetDiEffectDesc* eff,
                                          int* out_idx)
{
    uint32_t kind;
    int idx;
    uint32_t hr;
    if (!d || !guid || !out_idx)
        return DUET_DIERR_INVALIDARG;
    *out_idx = -1;
    kind = duet_di8_ff_kind_from_guid(guid);
    if (kind == kDuetDiFfNone)
        return DUET_DIERR_DEVICENOTREG;
    idx = duet_di8_ff_alloc(d, kind);
    if (idx < 0)
        return DUET_DIERR_DEVICEFULL;
    if (eff)
    {
        hr = duet_di8_ff_apply_params(&d->fx[idx], eff, DUET_DIEP_ALLPARAMS);
        if (hr != DUET_DI_OK)
        {
            duet_di8_ff_free(d, idx);
            return hr;
        }
    }
    *out_idx = idx;
    return DUET_DI_OK;
}

/* IDirectInputEffect::SetParameters core: merges selected parameters, downloads
 * unless DIEP_NODOWNLOAD is set, and starts if DIEP_START is set (honoring
 * DIEP_NODOWNLOAD by forwarding DIES_NODOWNLOAD so an undownloaded effect is
 * never implicitly downloaded). */
static inline uint32_t duet_di8_ff_set_params(DuetDiFfDevice* d, int idx, const DuetDiEffectDesc* eff, uint32_t flags,
                                              uint64_t now_ms)
{
    uint32_t hr;
    if (!d || idx < 0 || (uint32_t)idx >= DUET_DI8_FF_MAX_EFFECTS || !eff)
        return DUET_DIERR_INVALIDARG;
    hr = duet_di8_ff_apply_params(&d->fx[idx], eff, flags & DUET_DIEP_ALLPARAMS);
    if (hr != DUET_DI_OK)
        return hr;
    if ((flags & DUET_DIEP_NODOWNLOAD) == 0u)
        d->fx[idx].downloaded = 1u;
    if ((flags & DUET_DIEP_START) != 0u)
    {
        if ((flags & DUET_DIEP_NORESTART) == 0u || d->fx[idx].started == 0u)
        {
            const uint32_t start_flags = (flags & DUET_DIEP_NODOWNLOAD) != 0u ? DUET_DIES_NODOWNLOAD : 0u;
            hr = duet_di8_ff_start(d, idx, 1u, start_flags, now_ms);
            if (hr != DUET_DI_OK)
                return hr;
        }
    }
    return DUET_DI_OK;
}

static inline void duet_di8_ff_stop(DuetDiFfDevice* d, int idx)
{
    if (!d || idx < 0 || (uint32_t)idx >= DUET_DI8_FF_MAX_EFFECTS || d->fx[idx].in_use == 0u)
        return;
    d->fx[idx].started = 0u;
}

/* Unloads an effect from the device: stopped and no longer counted as
 * downloaded. The pool slot (and its COM object) stays valid. */
static inline void duet_di8_ff_unload(DuetDiFfDevice* d, int idx)
{
    if (!d || idx < 0 || (uint32_t)idx >= DUET_DI8_FF_MAX_EFFECTS || d->fx[idx].in_use == 0u)
        return;
    d->fx[idx].started = 0u;
    d->fx[idx].downloaded = 0u;
}

/* Total play time of an effect in microseconds, or 0 with *infinite = 1. */
static inline uint64_t duet_di8_ff_total_us_(const DuetDiFfEffect* e, int* infinite)
{
    *infinite = (e->duration_us == DUET_DI_INFINITE || e->iterations == DUET_DI_INFINITE) ? 1 : 0;
    return *infinite ? (uint64_t)0 : (uint64_t)e->duration_us * (uint64_t)e->iterations;
}

/* Stops every effect whose duration x iterations has elapsed. Time
 * spent paused is excluded by duet_di8_ff_command(CONTINUE). */
static inline void duet_di8_ff_expire(DuetDiFfDevice* d, uint64_t now_ms)
{
    if (!d || d->paused != 0u)
        return;
    for (uint32_t i = 0; i < DUET_DI8_FF_MAX_EFFECTS; ++i)
    {
        DuetDiFfEffect* e = &d->fx[i];
        int infinite = 0;
        uint64_t total_us;
        uint64_t elapsed_us;
        if (e->in_use == 0u || e->started == 0u)
            continue;
        total_us = duet_di8_ff_total_us_(e, &infinite);
        if (infinite)
            continue;
        elapsed_us = (now_ms > e->start_ms ? now_ms - e->start_ms : (uint64_t)0) * (uint64_t)1000;
        if (elapsed_us >= (uint64_t)e->start_delay_us + total_us)
            e->started = 0u;
    }
}

/* Strength of one effect at `now_ms` on each motor, 0..10000, after the
 * effect's own gain. */
static inline void duet_di8_ff_effect_strengths(const DuetDiFfEffect* e, uint64_t now_ms, uint32_t* out_left,
                                                uint32_t* out_right)
{
    uint64_t elapsed_us;
    uint64_t t_us;
    uint64_t total_us;
    int infinite = 0;
    uint32_t base;
    uint32_t s;
    *out_left = 0u;
    *out_right = 0u;
    if (e->in_use == 0u || e->downloaded == 0u || e->started == 0u)
        return;
    elapsed_us = (now_ms > e->start_ms ? now_ms - e->start_ms : (uint64_t)0) * (uint64_t)1000;
    if (elapsed_us < (uint64_t)e->start_delay_us)
        return;
    t_us = elapsed_us - (uint64_t)e->start_delay_us;
    total_us = duet_di8_ff_total_us_(e, &infinite);
    if (!infinite && t_us >= total_us)
        return;

    if (e->kind == (uint32_t)kDuetDiFfConstant)
    {
        base = duet_di8_abs_i32_(e->magnitude);
    }
    else if (e->kind == (uint32_t)kDuetDiFfRamp)
    {
        if (infinite || e->duration_us == 0u)
        {
            base = duet_di8_abs_i32_(e->magnitude);
        }
        else
        {
            const int64_t pos = (int64_t)(t_us % (uint64_t)e->duration_us);
            const int64_t span = (int64_t)e->magnitude_end - (int64_t)e->magnitude;
            const int64_t v = (int64_t)e->magnitude + span * pos / (int64_t)e->duration_us;
            base = (uint32_t)(v < 0 ? -v : v);
        }
    }
    else
    {
        base = (uint32_t)e->magnitude;
    }
    if (base > DUET_DI_FFNOMINALMAX)
        base = DUET_DI_FFNOMINALMAX;
    s = (uint32_t)((uint64_t)base * (uint64_t)e->gain / (uint64_t)DUET_DI_FFNOMINALMAX);

    if (e->kind == (uint32_t)kDuetDiFfConstant || e->kind == (uint32_t)kDuetDiFfRamp)
    {
        *out_left = s;
        *out_right = s;
    }
    else if (e->period_us == 0u || e->period_us >= DUET_DI8_FF_PERIOD_LOW_US)
    {
        *out_left = s;
    }
    else
    {
        *out_right = s;
    }
}

/* 0..10000 strength -> 0..65535 motor speed, quantised to 8 bits. */
static inline uint32_t duet_di8_ff_strength_to_motor(uint32_t strength)
{
    uint32_t s = strength > DUET_DI_FFNOMINALMAX ? DUET_DI_FFNOMINALMAX : strength;
    const uint32_t m8 = (s * 255u + DUET_DI_FFNOMINALMAX / 2u) / DUET_DI_FFNOMINALMAX;
    return m8 * 257u;
}

/* Mixes every playing effect into the (left, right) motor speeds the
 * device should hold at `now_ms`. Paused or actuators-off -> (0, 0). */
static inline void duet_di8_ff_mix(const DuetDiFfDevice* d, uint64_t now_ms, uint32_t* out_left, uint32_t* out_right)
{
    uint32_t sum_l = 0u;
    uint32_t sum_r = 0u;
    *out_left = 0u;
    *out_right = 0u;
    if (!d || d->paused != 0u || d->actuators_off != 0u)
        return;
    for (uint32_t i = 0; i < DUET_DI8_FF_MAX_EFFECTS; ++i)
    {
        uint32_t l = 0u;
        uint32_t r = 0u;
        duet_di8_ff_effect_strengths(&d->fx[i], now_ms, &l, &r);
        sum_l += l;
        sum_r += r;
    }
    *out_left = duet_di8_ff_strength_to_motor(sum_l);
    *out_right = duet_di8_ff_strength_to_motor(sum_r);
}

/* IDirectInputDevice8::SendForceFeedbackCommand. Exactly one DISFFC_*
 * bit must be set. */
static inline uint32_t duet_di8_ff_command(DuetDiFfDevice* d, uint32_t cmd, uint64_t now_ms)
{
    if (!d)
        return DUET_DIERR_INVALIDARG;
    switch (cmd)
    {
    case DUET_DISFFC_RESET:
        for (uint32_t i = 0; i < DUET_DI8_FF_MAX_EFFECTS; ++i)
        {
            d->fx[i].started = 0u;
            d->fx[i].downloaded = 0u;
        }
        d->paused = 0u;
        d->actuators_off = 0u;
        return DUET_DI_OK;
    case DUET_DISFFC_STOPALL:
        for (uint32_t i = 0; i < DUET_DI8_FF_MAX_EFFECTS; ++i)
            d->fx[i].started = 0u;
        return DUET_DI_OK;
    case DUET_DISFFC_PAUSE:
        if (d->paused == 0u)
        {
            d->paused = 1u;
            d->pause_ms = now_ms;
        }
        return DUET_DI_OK;
    case DUET_DISFFC_CONTINUE:
        if (d->paused != 0u)
        {
            /* Slide every started effect's clock forward by the time
             * spent paused so durations count playing time only. */
            const uint64_t gap = now_ms > d->pause_ms ? now_ms - d->pause_ms : (uint64_t)0;
            for (uint32_t i = 0; i < DUET_DI8_FF_MAX_EFFECTS; ++i)
            {
                if (d->fx[i].started != 0u)
                    d->fx[i].start_ms += gap;
            }
            d->paused = 0u;
        }
        return DUET_DI_OK;
    case DUET_DISFFC_SETACTUATORSON:
        d->actuators_off = 0u;
        return DUET_DI_OK;
    case DUET_DISFFC_SETACTUATORSOFF:
        d->actuators_off = 1u;
        return DUET_DI_OK;
    default:
        return DUET_DIERR_INVALIDARG;
    }
}

/* IDirectInputDevice8::GetForceFeedbackState bits. */
static inline uint32_t duet_di8_ff_state(DuetDiFfDevice* d, uint64_t now_ms)
{
    uint32_t st = DUET_DIGFFS_POWERON | DUET_DIGFFS_SAFETYSWITCHOFF | DUET_DIGFFS_USERFFSWITCHON;
    uint32_t downloaded = 0u;
    uint32_t playing = 0u;
    if (!d)
        return 0u;
    duet_di8_ff_expire(d, now_ms);
    for (uint32_t i = 0; i < DUET_DI8_FF_MAX_EFFECTS; ++i)
    {
        if (d->fx[i].in_use != 0u && d->fx[i].downloaded != 0u)
            ++downloaded;
        if (d->fx[i].in_use != 0u && d->fx[i].started != 0u)
            ++playing;
    }
    if (downloaded == 0u)
        st |= DUET_DIGFFS_EMPTY;
    if (playing == 0u)
        st |= DUET_DIGFFS_STOPPED;
    if (d->paused != 0u)
        st |= DUET_DIGFFS_PAUSED;
    st |= (d->actuators_off != 0u) ? DUET_DIGFFS_ACTUATORSOFF : DUET_DIGFFS_ACTUATORSON;
    return st;
}

/* IDirectInputEffect::GetEffectStatus. */
static inline uint32_t duet_di8_ff_effect_status(DuetDiFfDevice* d, int idx, uint64_t now_ms)
{
    if (!d || idx < 0 || (uint32_t)idx >= DUET_DI8_FF_MAX_EFFECTS || d->fx[idx].in_use == 0u)
        return 0u;
    duet_di8_ff_expire(d, now_ms);
    return d->fx[idx].started != 0u ? DUET_DIEGES_PLAYING : 0u;
}

/* Recomputes the motor mix and, when it differs from what the device
 * last accepted, pushes it through `fn`. Returns DUET_DI_OK, or
 * DUET_DIERR_INPUTLOST when the transport refused (pad unplugged). The
 * sent values only advance on success so a failed push is retried. */
static inline uint32_t duet_di8_ff_sync(DuetDiFfDevice* d, uint64_t now_ms, uint32_t slot, DuetDiRumbleFn fn, void* ctx)
{
    uint32_t left = 0u;
    uint32_t right = 0u;
    if (!d)
        return DUET_DIERR_INVALIDARG;
    duet_di8_ff_expire(d, now_ms);
    duet_di8_ff_mix(d, now_ms, &left, &right);
    if (left == d->sent_left && right == d->sent_right)
        return DUET_DI_OK;
    if (!fn)
        return DUET_DIERR_UNSUPPORTED;
    if (fn(slot, left, right, ctx) != 0)
        return DUET_DIERR_INPUTLOST;
    d->sent_left = left;
    d->sent_right = right;
    return DUET_DI_OK;
}

static inline uint32_t duet_di8_enum_devices_with_reader(uint32_t dev_type, DuetDiEnumCallback cb, void* cb_ctx,
                                                         uint32_t flags, int is_unicode, DuetDiSlotReader reader,
                                                         void* reader_ctx)
{
    if (!cb)
        return DUET_DIERR_INVALIDARG;

    /* DIEDFL_FORCEFEEDBACK narrows the gamepad pass to pads whose kernel
     * wire advertises a rumble transport; keyboards and mice have none. */
    if (duet_di8_devtype_matches_gamepad(dev_type, flags & ~DUET_DIEDFL_FORCEFEEDBACK) && reader)
    {
        for (uint32_t slot = 0; slot < DUET_XINPUT_MAX_SLOTS; ++slot)
        {
            DuetGamepadWire wire;
            duet_di8_zero_(&wire, (uint32_t)sizeof(wire));
            if (!reader(slot, &wire, reader_ctx) || wire.connected == 0)
                continue;
            if ((flags & DUET_DIEDFL_FORCEFEEDBACK) != 0 && (wire.cap_flags & DUET_XINPUT_CAPS_FFB_SUPPORTED) == 0)
                continue;
            if (is_unicode)
            {
                DuetDiDeviceInstanceW inst;
                duet_di8_fill_gamepad_instance_w(slot, &inst);
                if (cb(&inst, cb_ctx) == DUET_DIENUM_STOP)
                    return DUET_DI_OK;
            }
            else
            {
                DuetDiDeviceInstanceA inst;
                duet_di8_fill_gamepad_instance_a(slot, &inst);
                if (cb(&inst, cb_ctx) == DUET_DIENUM_STOP)
                    return DUET_DI_OK;
            }
        }
    }

    if (duet_di8_devtype_matches_keyboard(dev_type, flags))
    {
        if (is_unicode)
        {
            DuetDiDeviceInstanceW inst;
            duet_di8_fill_sys_instance_w(0, &inst);
            if (cb(&inst, cb_ctx) == DUET_DIENUM_STOP)
                return DUET_DI_OK;
        }
        else
        {
            DuetDiDeviceInstanceA inst;
            duet_di8_fill_sys_instance_a(0, &inst);
            if (cb(&inst, cb_ctx) == DUET_DIENUM_STOP)
                return DUET_DI_OK;
        }
    }

    if (duet_di8_devtype_matches_mouse(dev_type, flags))
    {
        if (is_unicode)
        {
            DuetDiDeviceInstanceW inst;
            duet_di8_fill_sys_instance_w(1, &inst);
            if (cb(&inst, cb_ctx) == DUET_DIENUM_STOP)
                return DUET_DI_OK;
        }
        else
        {
            DuetDiDeviceInstanceA inst;
            duet_di8_fill_sys_instance_a(1, &inst);
            if (cb(&inst, cb_ctx) == DUET_DIENUM_STOP)
                return DUET_DI_OK;
        }
    }

    return DUET_DI_OK;
}

#endif /* DUETOS_DINPUT8_GAMEPAD_H */
