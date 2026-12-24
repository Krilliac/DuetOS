/*
 * userland/libs/xinput1_4/xinput1_4.c — DuetOS XInput 1.4.
 *
 * XInput is a flat C API (no COM). Apps poll up to 4 controller slots
 * via XInputGetState; an unconnected slot returns
 * ERROR_DEVICE_NOT_CONNECTED.
 *
 * State and capabilities are real: each call issues SYS_GAMEPAD_STATE
 * (230) with a slot index and receives a kernel snapshot of the HID
 * gamepad driver's slot (kernel/drivers/input/hid_gamepad.h) as a
 * DuetGamepadWire (xinput_wire.h). The DLL never hands the kernel raw
 * report data — the kernel is the only writer of gamepad state.
 *
 * Vibration is real too: XInputSetState issues SYS_GAMEPAD_RUMBLE (234)
 * with the slot and the two XINPUT_VIBRATION motor speeds; the kernel
 * encodes the output report and writes it to the pad (xHCI Interrupt-OUT
 * or HID SET_REPORT). XInputEnable(FALSE) mutes state AND silences any
 * active rumble; XInputEnable(TRUE) restores it.
 *
 * Exports:
 *   XInputGetState, XInputSetState, XInputGetCapabilities,
 *   XInputGetBatteryInformation, XInputGetKeystroke, XInputEnable
 *
 * Build: tools/build/build-stub-dll.sh (base 0x10280000).
 */

#include "../common/duet_xinput.h"
#include "../dx_shared.h"

#define ERROR_SUCCESS_ 0u
#define ERROR_DEVICE_NOT_CONNECTED_ 1167u

/* Process-wide XInput state: mute latch (0 = enabled by default in BSS)
 * plus per-slot previous digital state and bounded VK_PAD_* keystroke rings. */
static DuetXInputContext g_xinput;

/* SYS_GAMEPAD_STATE = 230 — rdi = slot, rsi = wire ptr, rdx = wire
 * size. Returns 0 on success, -1 on bad slot / size / missing
 * kCapInput. */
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

/* SYS_GAMEPAD_STATE = 230 — v2 (48-byte) query including battery info. */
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

/* Fetch the wire snapshot for a slot. Returns 1 when the syscall
 * succeeded AND the slot is connected; 0 otherwise (wire zeroed on
 * syscall failure so callers can still read connected == 0). */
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

/* SYS_GAMEPAD_RUMBLE = 234 — rdi = slot, rsi = left motor (0..65535),
 * rdx = right motor (0..65535). Returns 0 on success, -1 on bad slot /
 * disconnected slot / missing kCapInput / transport failure. */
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

__declspec(dllexport) DWORD XInputGetCapabilities(DWORD user_index, DWORD flags, void* caps)
{
    (void)flags; /* XINPUT_FLAG_GAMEPAD filter — every DuetOS slot is a gamepad */
    DuetGamepadWire wire;
    xi_query(user_index, &wire);
    return duet_xinput_wire_to_capabilities(&wire, (DuetXInputCapabilities*)caps);
}

/* XINPUT_VIBRATION = { WORD wLeftMotorSpeed; WORD wRightMotorSpeed; }.
 * NULL / out-of-range index -> ERROR_BAD_ARGUMENTS, unconnected pad ->
 * ERROR_DEVICE_NOT_CONNECTED, otherwise the motors are driven through
 * SYS_GAMEPAD_RUMBLE (muted to (0, 0) while XInputEnable(FALSE)). */
__declspec(dllexport) DWORD XInputSetState(DWORD user_index, void* vibration)
{
    return (DWORD)duet_xinput_set_state(&g_xinput, (uint32_t)user_index, (const DuetXInputVibration*)vibration,
                                        xi_query_cb, xi_rumble_cb, NULL);
}

/* XINPUT_BATTERY_INFORMATION = { BYTE BatteryType; BYTE BatteryLevel; }
 * Queries SYS_GAMEPAD_STATE v2 (48 bytes) for live HID battery type & level,
 * falling back cleanly to legacy v1 (44 bytes) if needed. */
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

/* XINPUT_KEYSTROKE = 8 bytes. Edge-detects buttons, triggers, and
 * 8-way thumbsticks into a bounded per-slot VK_PAD_* ring buffer;
 * supports XUSER_INDEX_ANY (0xFF). */
__declspec(dllexport) DWORD XInputGetKeystroke(DWORD user_index, DWORD reserved, void* keystroke)
{
    return (DWORD)duet_xinput_get_keystroke(&g_xinput, (uint32_t)user_index, (uint32_t)reserved,
                                            (DuetXInputKeystroke*)keystroke, xi_query_cb, NULL, xi_now_ms());
}

/* XInputEnable returns void; toggles XInput's mute latch so unfocused
 * apps receive neutral (zeroed) Gamepad data while connection status
 * and dwPacketNumber remain intact. Also silences active rumble on
 * mute and restores the last requested vibration on unmute. */
__declspec(dllexport) void XInputEnable(BOOL enable)
{
    duet_xinput_enable_ex(&g_xinput, enable != 0 ? 1 : 0, xi_query_cb, xi_rumble_cb, NULL);
}
