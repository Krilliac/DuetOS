/*
 * xinput_smoke — exercise xinput1_4.dll's flat C API.
 *
 * The DLL queries the kernel's HID gamepad slot table over
 * SYS_GAMEPAD_STATE, so under QEMU (no pad attached) every slot
 * legitimately answers ERROR_DEVICE_NOT_CONNECTED — that is the real
 * query result, not a hardcoded stub. Attaching a USB gamepad flips
 * the answer, which is exactly what this fixture is pinning: the
 * codes below prove the syscall round-trip works and reports the
 * true connection state.
 */
#include <windows.h>

#define ERROR_SUCCESS_ 0u
#define ERROR_BAD_ARGUMENTS_ 160u
#define ERROR_NOT_CONNECTED_ 1167u /* ERROR_DEVICE_NOT_CONNECTED */
#define ERROR_EMPTY_ 4306u         /* ERROR_EMPTY */
#define XUSER_INDEX_ANY_ 0xFFu

extern DWORD XInputGetState(DWORD idx, void* state);
extern DWORD XInputSetState(DWORD idx, void* vibration);
extern DWORD XInputGetCapabilities(DWORD idx, DWORD flags, void* caps);
extern DWORD XInputGetBatteryInformation(DWORD idx, BYTE type, void* battery);
extern DWORD XInputGetKeystroke(DWORD idx, DWORD reserved, void* keystroke);
extern void XInputEnable(BOOL enable);

static void Out(const char* s)
{
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0, len = 0;
    while (s[len])
        ++len;
    WriteConsoleA(h, s, len, &n, 0);
}

void __cdecl mainCRTStartup(void)
{
    Out("[xinput_smoke] starting\r\n");
    int fail = 0;

    /* Slot 0 decides what every call below must answer. With no pad
     * attached (the QEMU case) every entry point reports
     * ERROR_DEVICE_NOT_CONNECTED; with one attached they report their
     * real results instead. Checking against a fixed 1167 would pass
     * under emulation and fail the moment someone plugs a controller
     * into real hardware -- the one case actually worth proving. */
    BYTE state[16] = {0};
    DWORD r = XInputGetState(0, state);
    const int connected = (r == ERROR_SUCCESS_);
    const int ok_state = (connected || r == ERROR_NOT_CONNECTED_);
    if (!ok_state)
        fail = 1;
    Out("[xinput_smoke] XInputGetState(0)         = ");
    Out(ok_state ? "PASS\r\n" : "FAIL\r\n");

    /* Vibration is real: XInputSetState drives the motors through
     * SYS_GAMEPAD_RUMBLE (234). A connected pad answers success; an
     * unconnected slot answers ERROR_DEVICE_NOT_CONNECTED. */
    BYTE vib[4] = {0};
    r = XInputSetState(0, vib);
    const int ok_vib = (r == (connected ? ERROR_SUCCESS_ : ERROR_NOT_CONNECTED_));
    if (!ok_vib)
        fail = 1;
    Out("[xinput_smoke] XInputSetState(0)         = ");
    Out(ok_vib ? "PASS\r\n" : "FAIL\r\n");

    /* XInputSetState argument + connection contract: NULL vibration is
     * ERROR_BAD_ARGUMENTS; an out-of-range user index (>= 4) or unconnected
     * slot is ERROR_DEVICE_NOT_CONNECTED (matching Windows XInput 1.3/1.4);
     * a connected pad takes a real rumble command (and the stop command) and
     * answers success. */
    int ok_set_args = 1;
    if (XInputSetState(0, (void*)0) != ERROR_BAD_ARGUMENTS_)
        ok_set_args = 0;
    if (XInputSetState(4, vib) != ERROR_NOT_CONNECTED_)
        ok_set_args = 0;
    for (DWORD i = 0; i < 4; ++i)
    {
        BYTE s[16] = {0};
        if (XInputGetState(i, s) == ERROR_NOT_CONNECTED_ && XInputSetState(i, vib) != ERROR_NOT_CONNECTED_)
            ok_set_args = 0;
    }
    if (connected)
    {
        WORD rumble[2] = {0x4000, 0x4000};
        if (XInputSetState(0, rumble) != ERROR_SUCCESS_)
            ok_set_args = 0;
        /* Muted: the request is accepted but the motors are held at zero. */
        XInputEnable(FALSE);
        if (XInputSetState(0, rumble) != ERROR_SUCCESS_)
            ok_set_args = 0;
        XInputEnable(TRUE);
        rumble[0] = 0;
        rumble[1] = 0;
        if (XInputSetState(0, rumble) != ERROR_SUCCESS_)
            ok_set_args = 0;
    }
    if (!ok_set_args)
        fail = 1;
    Out("[xinput_smoke] XInputSetState arg/rumble = ");
    Out(ok_set_args ? "PASS\r\n" : "FAIL\r\n");

    BYTE caps[20] = {0};
    r = XInputGetCapabilities(0, 0, caps);
    const int ok_caps = (r == (connected ? ERROR_SUCCESS_ : ERROR_NOT_CONNECTED_));
    if (!ok_caps)
        fail = 1;
    Out("[xinput_smoke] XInputGetCapabilities(0)  = ");
    Out(ok_caps ? "PASS\r\n" : "FAIL\r\n");

    BYTE battery[2] = {0};
    r = XInputGetBatteryInformation(0, 0, battery);
    const int ok_batt = (r == (connected ? ERROR_SUCCESS_ : ERROR_NOT_CONNECTED_));
    if (!ok_batt)
        fail = 1;
    Out("[xinput_smoke] XInputGetBatteryInformation = ");
    Out(ok_batt ? "PASS\r\n" : "FAIL\r\n");

    /* Real keystroke queue: idle connected pad answers ERROR_EMPTY (or
     * ERROR_SUCCESS if a button is already held on real HW); disconnected
     * pad answers ERROR_DEVICE_NOT_CONNECTED. */
    BYTE keystroke[8] = {0};
    r = XInputGetKeystroke(0, 0, keystroke);
    const int ok_ks0 = connected ? (r == ERROR_EMPTY_ || r == ERROR_SUCCESS_) : (r == ERROR_NOT_CONNECTED_);
    if (!ok_ks0)
        fail = 1;
    Out("[xinput_smoke] XInputGetKeystroke(0)     = ");
    Out(ok_ks0 ? "PASS\r\n" : "FAIL\r\n");

    /* XInputEnable(FALSE) mutes Gamepad data while keeping connection status
     * and dwPacketNumber intact; XInputEnable(TRUE) restores live reads. */
    XInputEnable(FALSE);
    for (int i = 0; i < 16; ++i)
        state[i] = 0xAA;
    r = XInputGetState(0, state);
    int ok_mute = (r == (connected ? ERROR_SUCCESS_ : ERROR_NOT_CONNECTED_));
    if (ok_mute && connected)
    {
        /* Bytes 4..15 are XINPUT_GAMEPAD and must be zeroed while muted. */
        for (int i = 4; i < 16; ++i)
        {
            if (state[i] != 0)
                ok_mute = 0;
        }
    }
    if (!ok_mute)
        fail = 1;
    Out("[xinput_smoke] XInputEnable(FALSE) mute  = ");
    Out(ok_mute ? "PASS\r\n" : "FAIL\r\n");

    XInputEnable(TRUE);
    r = XInputGetState(0, state);
    const int ok_unmute = (r == (connected ? ERROR_SUCCESS_ : ERROR_NOT_CONNECTED_));
    if (!ok_unmute)
        fail = 1;
    Out("[xinput_smoke] XInputEnable(TRUE)        = ");
    Out(ok_unmute ? "PASS\r\n" : "FAIL\r\n");

    /* Every slot must answer one of the two legal codes. A bad slot
     * index or an unmapped wire struct shows up as neither. */
    int bad_slot = 0;
    int any_connected = 0;
    for (DWORD i = 0; i < 4; ++i)
    {
        r = XInputGetState(i, state);
        if (r == ERROR_SUCCESS_)
            any_connected = 1;
        else if (r != ERROR_NOT_CONNECTED_)
            bad_slot = 1;
    }
    if (bad_slot)
        fail = 1;
    Out("[xinput_smoke] All 4 slots answer legally = ");
    Out(bad_slot ? "FAIL\r\n" : "PASS\r\n");

    /* XUSER_INDEX_ANY (0xFF) aggregates across all 4 slots, while out-of-range
     * indices and NULL output pointers fail with ERROR_BAD_ARGUMENTS. */
    r = XInputGetKeystroke(XUSER_INDEX_ANY_, 0, keystroke);
    const int ok_ks_any = any_connected ? (r == ERROR_EMPTY_ || r == ERROR_SUCCESS_) : (r == ERROR_NOT_CONNECTED_);
    const int ok_ks_bad_idx = (XInputGetKeystroke(4, 0, keystroke) == ERROR_BAD_ARGUMENTS_);
    const int ok_ks_null = (XInputGetKeystroke(0, 0, (void*)0) == ERROR_BAD_ARGUMENTS_);
    if (!ok_ks_any || !ok_ks_bad_idx || !ok_ks_null)
        fail = 1;
    Out("[xinput_smoke] XInputGetKeystroke ANY/arg = ");
    Out((ok_ks_any && ok_ks_bad_idx && ok_ks_null) ? "PASS\r\n" : "FAIL\r\n");

    Out("[xinput_smoke] done\r\n");
    Out(fail ? "[ring3-xinput-smoke] FAIL\r\n" : "[ring3-xinput-smoke] PASS\r\n");
    ExitProcess(fail ? 1u : 0u);
}
