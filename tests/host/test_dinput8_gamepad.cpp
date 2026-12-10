// Hosted ABI and unit test for userland/libs/dinput8/dinput8_gamepad.h.
// Verifies DirectInput8 gamepad enumeration, capabilities, axis scaling,
// D-pad POV mapping, button mapping, and disconnection semantics against
// synthetic SYS_GAMEPAD_STATE (230) kernel snapshots.

#include "host_test_helper.h"

#include "subsystems/win32/input_syscall.h"

extern "C"
{
#include "../../userland/libs/dinput8/dinput8_gamepad.h"
}

#include <array>
#include <cstring>

namespace
{

struct SyntheticSlots
{
    std::array<DuetGamepadWire, DUET_XINPUT_MAX_SLOTS> wires{};
    int fail_reads = 0;
};

int SyntheticSlotReader(uint32_t slot, DuetGamepadWire* out, void* ctx)
{
    const auto* state = static_cast<const SyntheticSlots*>(ctx);
    if (!state || state->fail_reads || slot >= DUET_XINPUT_MAX_SLOTS)
        return 0;
    *out = state->wires[slot];
    return 1;
}

struct EnumRecord
{
    int count = 0;
    int stop_after = 0;
    std::array<DuetDiGuid, 8> guids{};
    std::array<uint32_t, 8> dev_types{};
    std::array<char, 64> first_name_a{};
    std::array<uint16_t, 64> first_name_w{};
};

int CollectEnumW(const void* raw, void* ctx)
{
    const auto* inst = static_cast<const DuetDiDeviceInstanceW*>(raw);
    auto* rec = static_cast<EnumRecord*>(ctx);
    EXPECT_EQ(inst->dwSize, static_cast<uint32_t>(sizeof(DuetDiDeviceInstanceW)));
    if (rec->count == 0)
    {
        for (size_t i = 0; i < 64 && inst->tszInstanceName[i] != 0; ++i)
            rec->first_name_w[i] = inst->tszInstanceName[i];
    }
    if (rec->count < 8)
    {
        rec->guids[static_cast<size_t>(rec->count)] = inst->guidInstance;
        rec->dev_types[static_cast<size_t>(rec->count)] = inst->dwDevType;
    }
    ++rec->count;
    if (rec->stop_after > 0 && rec->count >= rec->stop_after)
        return DUET_DIENUM_STOP;
    return DUET_DIENUM_CONTINUE;
}

int CollectEnumA(const void* raw, void* ctx)
{
    const auto* inst = static_cast<const DuetDiDeviceInstanceA*>(raw);
    auto* rec = static_cast<EnumRecord*>(ctx);
    EXPECT_EQ(inst->dwSize, static_cast<uint32_t>(sizeof(DuetDiDeviceInstanceA)));
    if (rec->count == 0)
    {
        for (size_t i = 0; i < 63 && inst->tszInstanceName[i] != '\0'; ++i)
            rec->first_name_a[i] = inst->tszInstanceName[i];
    }
    if (rec->count < 8)
    {
        rec->guids[static_cast<size_t>(rec->count)] = inst->guidInstance;
        rec->dev_types[static_cast<size_t>(rec->count)] = inst->dwDevType;
    }
    ++rec->count;
    return DUET_DIENUM_CONTINUE;
}

} // namespace

int main()
{
    // 1. Struct layout parity with kernel GamepadStateWire and DirectInput8 ABI.
    EXPECT_EQ(sizeof(duetos::subsystems::win32::GamepadStateWire), sizeof(DuetGamepadWire));
    EXPECT_EQ(sizeof(DuetDiDevCaps), 44u);
    EXPECT_EQ(sizeof(DuetDiJoyState), 80u);
    EXPECT_EQ(sizeof(DuetDiJoyState2), 272u);
    EXPECT_EQ(sizeof(DuetDiDeviceInstanceA), 580u);
    EXPECT_EQ(sizeof(DuetDiDeviceInstanceW), 1100u);

    // 2. Slot GUID round-trips.
    for (uint32_t s = 0; s < DUET_XINPUT_MAX_SLOTS; ++s)
    {
        const DuetDiGuid g = duet_di8_slot_guid(s);
        uint32_t decoded = 99u;
        EXPECT_EQ(duet_di8_slot_from_guid(&g, &decoded), 1);
        EXPECT_EQ(decoded, s);
        EXPECT_EQ(duet_di8_is_gamepad_guid(&g), 1);
    }
    const DuetDiGuid joy = duet_di8_sys_joystick_guid();
    const DuetDiGuid kbd = duet_di8_sys_keyboard_guid();
    EXPECT_EQ(duet_di8_is_gamepad_guid(&joy), 1);
    EXPECT_EQ(duet_di8_is_gamepad_guid(&kbd), 0);

    // 3. Enumeration against synthetic 4-slot table (slots 0 and 2 connected).
    SyntheticSlots slots{};
    slots.wires[0].connected = 1;
    slots.wires[0].connected_mask = 0x5u;
    slots.wires[2].connected = 1;
    slots.wires[2].connected_mask = 0x5u;

    {
        EnumRecord rec{};
        const uint32_t hr = duet_di8_enum_devices_with_reader(DUET_DI8DEVCLASS_GAMECTRL, CollectEnumW, &rec,
                                                              DUET_DIEDFL_ATTACHEDONLY, 1, SyntheticSlotReader, &slots);
        EXPECT_EQ(hr, DUET_DI_OK);
        EXPECT_EQ(rec.count, 2);
        const DuetDiGuid g0 = duet_di8_slot_guid(0);
        const DuetDiGuid g2 = duet_di8_slot_guid(2);
        EXPECT_EQ(duet_di8_guid_eq(&rec.guids[0], &g0), 1);
        EXPECT_EQ(duet_di8_guid_eq(&rec.guids[1], &g2), 1);
        EXPECT_EQ(rec.first_name_w[0], static_cast<uint16_t>('D'));
    }

    {
        EnumRecord rec{};
        const uint32_t hr = duet_di8_enum_devices_with_reader(DUET_DI8DEVCLASS_GAMECTRL, CollectEnumA, &rec,
                                                              DUET_DIEDFL_ALLDEVICES, 0, SyntheticSlotReader, &slots);
        EXPECT_EQ(hr, DUET_DI_OK);
        EXPECT_EQ(rec.count, 2);
        EXPECT_STREQ(rec.first_name_a.data(), "DuetOS Gamepad 1");
    }

    // DIENUM_STOP terminates after the first device.
    {
        EnumRecord rec{};
        rec.stop_after = 1;
        const uint32_t hr = duet_di8_enum_devices_with_reader(DUET_DI8DEVCLASS_ALL, CollectEnumW, &rec,
                                                              DUET_DIEDFL_ALLDEVICES, 1, SyntheticSlotReader, &slots);
        EXPECT_EQ(hr, DUET_DI_OK);
        EXPECT_EQ(rec.count, 1);
    }

    // DI8DEVCLASS_ALL enumerates 2 connected gamepads + keyboard + mouse = 4.
    {
        EnumRecord rec{};
        const uint32_t hr = duet_di8_enum_devices_with_reader(DUET_DI8DEVCLASS_ALL, CollectEnumW, &rec,
                                                              DUET_DIEDFL_ALLDEVICES, 1, SyntheticSlotReader, &slots);
        EXPECT_EQ(hr, DUET_DI_OK);
        EXPECT_EQ(rec.count, 4);
    }

    // DIEDFL_FORCEFEEDBACK filters by each slot's advertised FFB capability
    // flag (returns 0 devices here because the synthetic slots have cap_flags=0).
    {
        EnumRecord rec{};
        const uint32_t hr = duet_di8_enum_devices_with_reader(
            DUET_DI8DEVCLASS_GAMECTRL, CollectEnumW, &rec, DUET_DIEDFL_FORCEFEEDBACK, 1, SyntheticSlotReader, &slots);
        EXPECT_EQ(hr, DUET_DI_OK);
        EXPECT_EQ(rec.count, 0);
    }

    // 4. Capabilities mapping (full 44B and DX3 24B, connected vs disconnected).
    {
        DuetDiDevCaps caps{};
        caps.dwSize = sizeof(caps);
        EXPECT_EQ(duet_di8_fill_gamepad_caps(&slots.wires[0], sizeof(caps), &caps), DUET_DI_OK);
        EXPECT_EQ(caps.dwFlags, DUET_DIDC_ATTACHED);
        EXPECT_EQ(caps.dwAxes, 6u);
        EXPECT_EQ(caps.dwButtons, 10u);
        EXPECT_EQ(caps.dwPOVs, 1u);

        EXPECT_EQ(duet_di8_fill_gamepad_caps(&slots.wires[1], sizeof(caps), &caps), DUET_DI_OK);
        EXPECT_EQ(caps.dwFlags, 0u);

        uint8_t dx3[DUET_DIDEVCAPS_DX3_SIZE]{};
        EXPECT_EQ(duet_di8_fill_gamepad_caps(&slots.wires[0], DUET_DIDEVCAPS_DX3_SIZE, dx3), DUET_DI_OK);
    }

    // 5. Disconnected slot returns DIERR_INPUTLOST and zeroes output buffer.
    {
        DuetDiJoyState js{};
        js.lX = 9999;
        js.rgbButtons[0] = 0x80;
        EXPECT_EQ(duet_di8_wire_to_joystate(&slots.wires[1], 0, 65535, sizeof(js), &js), DUET_DIERR_INPUTLOST);
        EXPECT_EQ(js.lX, 0);
        EXPECT_EQ(js.rgbButtons[0], 0u);
    }

    // 6. Connected state mapping in default [0, 65535] and custom [-32768, 32767] ranges.
    {
        duetos::subsystems::win32::GamepadStateWire kw{};
        kw.connected = 1;
        kw.connected_mask = 0x1u;
        kw.packet_number = 7u;
        kw.buttons = 0x0001u | 0x0008u | 0x1000u | 0x8000u | 0x0100u | 0x0010u | 0x0080u;
        kw.left_trigger = 255u;
        kw.right_trigger = 0u;
        kw.thumb_lx = -32768;
        kw.thumb_ly = 32767;
        kw.thumb_rx = 0;
        kw.thumb_ry = -32768;

        DuetGamepadWire uw{};
        std::memcpy(&uw, &kw, sizeof(uw));

        DuetDiJoyState js{};
        EXPECT_EQ(duet_di8_wire_to_joystate(&uw, 0, 65535, sizeof(js), &js), DUET_DI_OK);
        EXPECT_EQ(js.lX, 0);
        EXPECT_EQ(js.lY, 1); // -32767 + 32768
        EXPECT_EQ(js.lZ, 65535);
        EXPECT_EQ(js.lRx, 32768);
        EXPECT_EQ(js.lRy, 65535); // -(-32768) clamped to +32767 -> 65535
        EXPECT_EQ(js.lRz, 0);
        EXPECT_EQ(js.rgdwPOV[0], 4500u); // Up-Right
        EXPECT_EQ(js.rgdwPOV[1], 0xFFFFFFFFu);
        EXPECT_EQ(js.rgbButtons[0], 0x80u); // A
        EXPECT_EQ(js.rgbButtons[1], 0x00u); // B
        EXPECT_EQ(js.rgbButtons[3], 0x80u); // Y
        EXPECT_EQ(js.rgbButtons[4], 0x80u); // LB
        EXPECT_EQ(js.rgbButtons[7], 0x80u); // Start
        EXPECT_EQ(js.rgbButtons[9], 0x80u); // RS

        DuetDiJoyState2 js2{};
        EXPECT_EQ(duet_di8_wire_to_joystate(&uw, -32768, 32767, sizeof(js2), &js2), DUET_DI_OK);
        EXPECT_EQ(js2.lX, -32768);
        EXPECT_EQ(js2.lY, -32767);
        EXPECT_EQ(js2.lRx, 0);
        EXPECT_EQ(js2.lRy, 32767);
        EXPECT_EQ(js2.lZ, 32767);
        EXPECT_EQ(js2.lRz, -32768);
        EXPECT_EQ(js2.lVX, 0);
    }

    // 7. Conflicting opposing D-pad bits return centered POV (0xFFFFFFFF).
    EXPECT_EQ(duet_di8_dpad_to_pov(0x0001u | 0x0002u), 0xFFFFFFFFu);
    EXPECT_EQ(duet_di8_dpad_to_pov(0x0004u | 0x0008u), 0xFFFFFFFFu);
    EXPECT_EQ(duet_di8_dpad_to_pov(0x0002u | 0x0004u), 22500u); // Down-Left

    return duetos_host_test::finish_main("dinput8_gamepad");
}
