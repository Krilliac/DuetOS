// Hosted ASan+UBSan regression test for Pentest Audit #7 driver hardening
// (C1 pcspk bounds/HPET ticks, C2 HDA quiesce proof, H2 VirtIO cap/notify bounds,
//  L1 hid_gamepad i64 axis/trigger scaling).

#include "host_test_helper.h"

#include "drivers/audio/hda.h"
#include "drivers/audio/pcspk.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/usb/hid_descriptor.h"
#include "drivers/virtio/virtio_pci.h"

#include <array>
#include <cstdint>

namespace duetos::drivers::usb::hid
{

bool HidParseDescriptor(const u8*, u32, HidReportSummary*)
{
    return false;
}

} // namespace duetos::drivers::usb::hid

namespace
{

void TestPcSpeakerBoundsAndHpetMath()
{
    using namespace duetos::drivers::audio;

    EXPECT_FALSE(PcSpeakerFreqInRange(0));
    EXPECT_FALSE(PcSpeakerFreqInRange(19));
    EXPECT_TRUE(PcSpeakerFreqInRange(20));
    EXPECT_TRUE(PcSpeakerFreqInRange(440));
    EXPECT_TRUE(PcSpeakerFreqInRange(20000));
    EXPECT_FALSE(PcSpeakerFreqInRange(20001));

    EXPECT_EQ(PcSpeakerClampDurationMs(0), 0u);
    EXPECT_EQ(PcSpeakerClampDurationMs(250), 250u);
    EXPECT_EQ(PcSpeakerClampDurationMs(kPcSpeakerMaxDurationMs), kPcSpeakerMaxDurationMs);
    EXPECT_EQ(PcSpeakerClampDurationMs(18'446'745u), kPcSpeakerMaxDurationMs);
    EXPECT_EQ(PcSpeakerClampDurationMs(0xFFFFFFFFu), kPcSpeakerMaxDurationMs);

    EXPECT_EQ(PcSpeakerComputeHpetTicks(100, 0), 0ULL);
    EXPECT_EQ(PcSpeakerComputeHpetTicks(0, 10'000'000ULL), 0ULL);
    EXPECT_EQ(PcSpeakerComputeHpetTicks(100, 10'000'000ULL), 10'000'000ULL);
    // Clamped 5000 ms @ 10 ns period -> 500,000,000 ticks, no u64 wrap.
    EXPECT_EQ(PcSpeakerComputeHpetTicks(0xFFFFFFFFu, 10'000'000ULL), 500'000'000ULL);
}

void TestHdaTeardownContract()
{
    using duetos::drivers::audio::hda::HdaTeardownQuiesced;

    EXPECT_FALSE(HdaTeardownQuiesced(false, true, true));
    EXPECT_FALSE(HdaTeardownQuiesced(true, false, true));
    EXPECT_FALSE(HdaTeardownQuiesced(true, true, false));
    EXPECT_TRUE(HdaTeardownQuiesced(true, true, true));
}

void TestVirtioCapAndNotifyBounds()
{
    using namespace duetos::drivers::virtio;

    // Zero-length cap, zero BAR, overflow wraparound, and past-end caps fail.
    EXPECT_FALSE(VirtioCapRangeValid(0, 0, 16));
    EXPECT_FALSE(VirtioCapRangeValid(4096, 0, 0));
    EXPECT_FALSE(VirtioCapRangeValid(4096, 4096, 4));
    EXPECT_FALSE(VirtioCapRangeValid(4096, 0xFFFFF000u, 0x2000u));
    EXPECT_FALSE(VirtioCapRangeValid(4096, 4080, 32));
    EXPECT_TRUE(VirtioCapRangeValid(4096, 4080, 16));

    // Notify offset * multiplier + sizeof(u16) must stay inside notify_length.
    EXPECT_TRUE(VirtioNotifyOffsetValid(0, 4, 2));
    EXPECT_TRUE(VirtioNotifyOffsetValid(1, 4, 6));
    EXPECT_FALSE(VirtioNotifyOffsetValid(1, 4, 5));
    EXPECT_FALSE(VirtioNotifyOffsetValid(0xFFFFu, 4, 64));
    EXPECT_FALSE(VirtioNotifyOffsetValid(0, 4, 1));
    // Synthetic test layouts with unprobed notify_length == 0 remain permissive.
    EXPECT_TRUE(VirtioNotifyOffsetValid(3, 4, 0));
}

void TestHidGamepadExtremeRangeNoUbsan()
{
    using namespace duetos::drivers::input;

    HidGamepadLayout lay{};
    lay.valid = true;
    lay.x.present = true;
    lay.x.bit_offset = 0;
    lay.x.bit_size = 32;
    lay.x.is_signed = true;
    lay.x.logical_min = INT32_MIN;
    lay.x.logical_max = INT32_MAX;

    lay.rx.present = true;
    lay.rx.bit_offset = 32;
    lay.rx.bit_size = 8;
    lay.rx.is_signed = false;
    lay.rx.logical_min = 0;
    lay.rx.logical_max = 255;

    lay.z.present = true;
    lay.z.bit_offset = 40;
    lay.z.bit_size = 32;
    lay.z.is_signed = true;
    lay.z.logical_min = INT32_MIN;
    lay.z.logical_max = INT32_MAX;

    const duetos::u32 slot = GamepadConnect(&lay);
    EXPECT_TRUE(slot < kGamepadMaxSlots);

    // Report: X = INT32_MAX (0x7FFFFFFF), Rx = 128, Z = INT32_MAX (0x7FFFFFFF).
    const std::array<duetos::u8, 9> report_max = {0xFF, 0xFF, 0xFF, 0x7F, 0x80, 0xFF, 0xFF, 0xFF, 0x7F};
    GamepadInjectReport(slot, report_max.data(), static_cast<duetos::u32>(report_max.size()));

    GamepadSlotState state{};
    EXPECT_TRUE(GamepadGetState(slot, &state));
    EXPECT_EQ(state.pad.thumb_lx, static_cast<duetos::i16>(32767));
    EXPECT_EQ(state.pad.left_trigger, static_cast<duetos::u8>(255));

    // Report: X = INT32_MIN (0x80000000), Rx = 128, Z = INT32_MIN (0x80000000).
    // Note: mid = INT32_MIN + (2^32 - 1)/2 = -1, so INT32_MIN scales symmetrically to -32767.
    const std::array<duetos::u8, 9> report_min = {0x00, 0x00, 0x00, 0x80, 0x80, 0x00, 0x00, 0x00, 0x80};
    GamepadInjectReport(slot, report_min.data(), static_cast<duetos::u32>(report_min.size()));
    EXPECT_TRUE(GamepadGetState(slot, &state));
    EXPECT_EQ(state.pad.thumb_lx, static_cast<duetos::i16>(-32767));
    EXPECT_EQ(state.pad.left_trigger, static_cast<duetos::u8>(0));

    GamepadDisconnect(slot);
}

} // namespace

int main()
{
    TestPcSpeakerBoundsAndHpetMath();
    TestHdaTeardownContract();
    TestVirtioCapAndNotifyBounds();
    TestHidGamepadExtremeRangeNoUbsan();

    return duetos_host_test::finish_main("test_driver_dma_bounds");
}
