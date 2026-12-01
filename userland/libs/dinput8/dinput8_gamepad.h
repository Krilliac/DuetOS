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

/* DirectInput HRESULTs. */
#define DUET_DI_OK 0x00000000UL
#define DUET_DIERR_INPUTLOST 0x8007001EUL
#define DUET_DIERR_UNPLUGGED 0x80040209UL
#define DUET_DIERR_INVALIDARG 0x80070057UL
#define DUET_DIERR_UNSUPPORTED 0x80004001UL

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

static inline uint32_t duet_di8_enum_devices_with_reader(uint32_t dev_type, DuetDiEnumCallback cb, void* cb_ctx,
                                                         uint32_t flags, int is_unicode, DuetDiSlotReader reader,
                                                         void* reader_ctx)
{
    if (!cb)
        return DUET_DIERR_INVALIDARG;

    if (duet_di8_devtype_matches_gamepad(dev_type, flags) && reader)
    {
        for (uint32_t slot = 0; slot < DUET_XINPUT_MAX_SLOTS; ++slot)
        {
            DuetGamepadWire wire;
            duet_di8_zero_(&wire, (uint32_t)sizeof(wire));
            if (!reader(slot, &wire, reader_ctx) || wire.connected == 0)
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
