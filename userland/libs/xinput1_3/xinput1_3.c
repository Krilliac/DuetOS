/*
 * userland/libs/xinput1_3/xinput1_3.c — DuetOS XInput 1.3 (xinput1_3.dll).
 *
 * Mirrors xinput1_4.c over SYS_GAMEPAD_STATE (230) with canonical Windows
 * XInput 1.3 ordinals (@2..@8 and undocumented @100..@103) so Unreal Engine 3
 * (VNGame.exe importing @2/@3) and legacy DirectX games bind cleanly. Vibration
 * (XInputSetState / XInputEnable) runs over SYS_GAMEPAD_RUMBLE (234).
 *
 * Build: tools/build/build-stub-dll.sh (base 0x103A0000).
 */

#include "../common/duet_xinput.h"
#include "../dx_shared.h"

#define ERROR_SUCCESS_ 0u
#define ERROR_DEVICE_NOT_CONNECTED_ 1167u

static DuetXInputContext g_xinput;

static inline long long xi_gamepad_wire(DWORD user_index, DuetGamepadWire* wire)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)230) /* SYS_GAMEPAD_STATE */, "D"((long long)user_index),
                       "S"((long long)(unsigned long long)wire), "d"((long long)sizeof(DuetGamepadWire))
                     : "memory");
    return rv;
}

static inline long long xi_gamepad_wire_v2(DWORD user_index, DuetGamepadWireV2* wire)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)230) /* SYS_GAMEPAD_STATE */, "D"((long long)user_index),
                       "S"((long long)(unsigned long long)wire), "d"((long long)sizeof(DuetGamepadWireV2))
                     : "memory");
    return rv;
}

static int xi_query(DWORD user_index, DuetGamepadWire* wire)
{
    dx_memzero(wire, sizeof(*wire));
    if (user_index >= DUET_XINPUT_MAX_SLOTS)
        return 0;
    if (xi_gamepad_wire(user_index, wire) != 0)
        return 0;
    return wire->connected != 0;
}

/* SYS_PERF_COUNTER = 13: 10 ms ticks since boot, the clock behind GetTickCount. */
static inline uint32_t xi_now_ms(void)
{
    long long ticks;
    __asm__ volatile("int $0x80" : "=a"(ticks) : "a"((long long)13) /* SYS_PERF_COUNTER */ : "memory");
    return (uint32_t)((unsigned long long)ticks * 10u);
}

static int xi_query_cb(uint32_t user_index, DuetGamepadWire* wire, void* fn_ctx)
{
    (void)fn_ctx;
    return xi_query((DWORD)user_index, wire);
}

/* SYS_GAMEPAD_RUMBLE = 234 — rdi = slot, rsi = left motor, rdx = right
 * motor (0..65535 each). Returns 0 on success, -1 on failure. */
static inline long long xi_gamepad_rumble(DWORD user_index, DWORD left, DWORD right)
{
    long long rv;
    __asm__ volatile("int $0x80"
                     : "=a"(rv)
                     : "a"((long long)234) /* SYS_GAMEPAD_RUMBLE */, "D"((long long)user_index), "S"((long long)left),
                       "d"((long long)right)
                     : "memory");
    return rv;
}

static int xi_rumble_cb(uint32_t slot, uint32_t left, uint32_t right, void* fn_ctx)
{
    (void)fn_ctx;
    return xi_gamepad_rumble((DWORD)slot, (DWORD)left, (DWORD)right) == 0 ? 0 : 1;
}

__declspec(dllexport) DWORD XInputGetState(DWORD user_index, void* state)
{
    dx_gfx_trace(6);
    DuetGamepadWire wire;
    xi_query(user_index, &wire);
    return (DWORD)duet_xinput_get_state(&g_xinput, &wire, (DuetXInputState*)state);
}

__declspec(dllexport) DWORD XInputSetState(DWORD user_index, void* vibration)
{
    return (DWORD)duet_xinput_set_state(&g_xinput, (uint32_t)user_index, (const DuetXInputVibration*)vibration,
                                        xi_query_cb, xi_rumble_cb, NULL);
}

__declspec(dllexport) DWORD XInputGetCapabilities(DWORD user_index, DWORD flags, void* caps)
{
    (void)flags;
    DuetGamepadWire wire;
    xi_query(user_index, &wire);
    return duet_xinput_wire_to_capabilities(&wire, (DuetXInputCapabilities*)caps);
}

__declspec(dllexport) void XInputEnable(BOOL enable)
{
    duet_xinput_enable_ex(&g_xinput, enable != 0 ? 1 : 0, xi_query_cb, xi_rumble_cb, NULL);
}

__declspec(dllexport) DWORD XInputGetDSoundAudioDeviceGuids(DWORD user_index, void* render_guid, void* capture_guid)
{
    if (render_guid)
        dx_memzero(render_guid, 16);
    if (capture_guid)
        dx_memzero(capture_guid, 16);
    DuetGamepadWire wire;
    if (!xi_query(user_index, &wire))
        return ERROR_DEVICE_NOT_CONNECTED_;
    return ERROR_SUCCESS_;
}

__declspec(dllexport) DWORD XInputGetBatteryInformation(DWORD user_index, BYTE dev_type, void* battery)
{
    (void)dev_type;
    DuetXInputBatteryInformation* out = (DuetXInputBatteryInformation*)battery;
    if (out)
        dx_memzero(out, sizeof(*out));
    if (user_index >= DUET_XINPUT_MAX_SLOTS)
        return ERROR_DEVICE_NOT_CONNECTED_;

    DuetGamepadWireV2 wire2;
    dx_memzero(&wire2, sizeof(wire2));
    if (xi_gamepad_wire_v2(user_index, &wire2) == 0)
        return (DWORD)duet_xinput_wire_to_battery(&wire2, out);

    DuetGamepadWire wire1;
    if (!xi_query(user_index, &wire1))
        return ERROR_DEVICE_NOT_CONNECTED_;
    return (DWORD)duet_xinput_wire_v1_to_battery(&wire1, out);
}

__declspec(dllexport) DWORD XInputGetKeystroke(DWORD user_index, DWORD reserved, void* keystroke)
{
    return (DWORD)duet_xinput_get_keystroke(&g_xinput, (uint32_t)user_index, (uint32_t)reserved,
                                            (DuetXInputKeystroke*)keystroke, xi_query_cb, NULL, xi_now_ms());
}

/* Undocumented XInput 1.3 ordinals 100..103. */
__declspec(dllexport) DWORD XInputGetStateEx(DWORD user_index, void* state)
{
    return XInputGetState(user_index, state);
}

__declspec(dllexport) DWORD XInputWaitForGuideButton(DWORD user_index, DWORD flag, void* unkn)
{
    (void)user_index;
    (void)flag;
    (void)unkn;
    return ERROR_DEVICE_NOT_CONNECTED_;
}

__declspec(dllexport) DWORD XInputCancelGuideButtonWait(DWORD user_index)
{
    (void)user_index;
    return ERROR_SUCCESS_;
}

__declspec(dllexport) DWORD XInputPowerOffController(DWORD user_index)
{
    (void)user_index;
    return ERROR_SUCCESS_;
}
