// Hosted unit tests for Wave 19 (Live Hot-Unplug Detach + Re-Attach Recovery,
// USB Audio Class 1.0/2.0, & Real Gamepad Battery Plumbing):
//   1. Block layer slot-reclaim, generation-safe `alive` gating, detach, and
//      re-attach recovery (`drivers/storage/block.h`).
//   2. AHCI, NVMe, and xHCI live hot-unplug detach -> re-attach transition
//      predicates (`drivers/storage/ahci.h`, `nvme.h`, `drivers/usb/xhci.h`).
//   3. USB Audio Class 1.0 / 2.0 descriptor parsing (Audio Control Header,
//      Input/Output Terminals, Feature Unit Mute/Volume, Clock Source, Audio
//      Streaming Type-I discrete/continuous rates, 16/24-bit, mono/stereo,
//      Isochronous IN/OUT endpoints), `UsbClassParseConfigDescriptor` UAC
//      augmentation, bounded ring transport + overrun/underrun/volume/mute,
//      and `audio_backend.h` HDA/UsbAudio routing fallback.
//   4. Real Gamepad Battery plumbing: HID Generic Device Controls (0x06) /
//      Battery Strength (0x20) descriptor extraction, wired vs wireless
//      defaults, dynamic report battery level decoding, `GamepadUpdateBattery`
//      / `GamepadGetBattery`, `GamepadStateWire` (44 B) + `GamepadStateWireV2`
//      (48 B) ABI pin against `DuetGamepadWire` / `DuetGamepadWireV2`, and
//      `duet_xinput_wire_to_battery` / `duet_xinput_wire_v1_to_battery`.

#include "host_test_helper.h"

#include "drivers/input/hid_gamepad.h"
#include "drivers/storage/ahci.h"
#include "drivers/storage/block.h"
#include "drivers/storage/nvme.h"
#include "drivers/storage/owned_write_registry.h"
#include "drivers/usb/hid_descriptor.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/usb/usb_class_desc.h"
#include "drivers/usb/xhci.h"
#include "subsystems/audio/audio_backend.h"
#include "subsystems/win32/input_syscall.h"

extern "C"
{
#include "xinput_wire.h"
}

#include <cstddef>
#include <cstring>

// Minimal host stub for Rust-backed HidParseDescriptor (mirrors test_hid_gamepad.cpp)
// so linking kernel/drivers/input/hid_gamepad.cpp needs no Rust staticlib.
namespace duetos::drivers::usb::hid
{

bool HidParseDescriptor(const u8* buf, u32 len, HidReportSummary* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    if (buf == nullptr)
        return false;

    u16 page = 0u;
    u32 pos = 0u;
    while (pos < len)
    {
        const u8 prefix = buf[pos];
        u32 data_size = prefix & 0x03u;
        if (data_size == 3u)
            data_size = 4u;
        if (pos + 1u + data_size > len)
            break;
        u32 value = 0u;
        for (u32 i = 0u; i < data_size; ++i)
            value |= static_cast<u32>(buf[pos + 1u + i]) << (8u * i);
        const u8 item_type = (prefix >> 2u) & 0x03u;
        const u8 item_tag = (prefix >> 4u) & 0x0Fu;
        if (item_type == 1u && item_tag == 0u)
            page = static_cast<u16>(value);
        else if (item_type == 2u && item_tag == 0u && out->top_usage == 0u && page == kUsagePageGeneric)
        {
            out->top_usage_page = page;
            out->top_usage = static_cast<u16>(value);
        }
        pos += 1u + data_size;
    }

    out->parse_ok = true;
    switch (out->top_usage)
    {
    case kUsageGenericGamepad:
        out->primary_kind = DeviceKind::Gamepad;
        break;
    case kUsageGenericJoystick:
        out->primary_kind = DeviceKind::Joystick;
        break;
    default:
        out->primary_kind = DeviceKind::Other;
        break;
    }
    return true;
}

} // namespace duetos::drivers::usb::hid

using namespace duetos;
using namespace duetos::drivers::storage;
using namespace duetos::drivers::usb;
using namespace duetos::drivers::usb::xhci;
using namespace duetos::drivers::input;
using namespace duetos::subsystems::audio;
using duetos::subsystems::win32::GamepadStateWire;
using duetos::subsystems::win32::GamepadStateWireV2;

namespace
{

i32 DummyBlockRead(void*, u64, u32, void*)
{
    return 0;
}

constexpr BlockOps kDummyBlockOps{
    .read = &DummyBlockRead,
    .write = nullptr,
    .flush = nullptr,
    .discard = nullptr,
};

void TestBlockSlotDetachReattachAndReclaim()
{
    BlockSlotTable tbl{};
    tbl.Reset();

    // Invalid descriptors rejected cleanly.
    BlockDesc bad{};
    EXPECT_EQ(tbl.Register(bad), kBlockHandleInvalid);
    bad.ops = &kDummyBlockOps;
    bad.sector_size = 0u;
    bad.sector_count = 64u;
    EXPECT_EQ(tbl.Register(bad), kBlockHandleInvalid);
    bad.sector_size = 512u;
    bad.sector_count = 0u;
    EXPECT_EQ(tbl.Register(bad), kBlockHandleInvalid);

    BlockDesc good{"sata0", &kDummyBlockOps, nullptr, 512u, 2048u};
    const u32 h0 = tbl.Register(good);
    const u32 h1 = tbl.Register(good);
    EXPECT_EQ(h0, 0u);
    EXPECT_EQ(h1, 1u);
    EXPECT_EQ(tbl.high_water, 2u);
    EXPECT_EQ(tbl.AliveCount(), 2u);
    EXPECT_TRUE(tbl.IsAlive(h0));
    EXPECT_EQ(tbl.Generation(h0), 1u);

    // Detach h0 -> dead, generation bumped, double-detach returns false.
    EXPECT_TRUE(tbl.Unregister(h0));
    EXPECT_FALSE(tbl.IsAlive(h0));
    EXPECT_EQ(tbl.Generation(h0), 2u);
    EXPECT_EQ(tbl.AliveCount(), 1u);
    EXPECT_FALSE(tbl.Unregister(h0));
    EXPECT_FALSE(tbl.Unregister(kBlockHandleInvalid));

    // Reattach h0 -> reclaims exact slot index 0, bumps generation to 3.
    BlockDesc updated{"sata0", &kDummyBlockOps, nullptr, 512u, 4096u};
    const u32 h0_re = tbl.Reattach(h0, updated);
    EXPECT_EQ(h0_re, h0);
    EXPECT_TRUE(tbl.IsAlive(h0_re));
    EXPECT_EQ(tbl.Generation(h0_re), 3u);
    EXPECT_EQ(tbl.entries[h0_re].desc.sector_count, 4096u);
    EXPECT_EQ(tbl.AliveCount(), 2u);

    // Fill all kBlockMaxDevices (64) slots.
    for (u32 i = 2u; i < kBlockMaxDevices; ++i)
    {
        const u32 h = tbl.Register(good);
        EXPECT_EQ(h, i);
    }
    EXPECT_EQ(tbl.AliveCount(), kBlockMaxDevices);
    EXPECT_EQ(tbl.Register(good), kBlockHandleInvalid); // full

    // Unregister slot 17 and verify 200 cycles of Register/Unregister reclaim cleanly.
    const u32 victim = 17u;
    EXPECT_TRUE(tbl.Unregister(victim));
    u32 prev_gen = tbl.Generation(victim);
    for (u32 iter = 0u; iter < 200u; ++iter)
    {
        const u32 reclaimed = tbl.Register(good);
        EXPECT_EQ(reclaimed, victim);
        EXPECT_TRUE(tbl.IsAlive(victim));
        EXPECT_TRUE(tbl.Generation(victim) > prev_gen);
        prev_gen = tbl.Generation(victim);
        EXPECT_TRUE(tbl.Unregister(victim));
        EXPECT_TRUE(tbl.Generation(victim) > prev_gen);
        prev_gen = tbl.Generation(victim);
    }
}

void TestAhciNvmeXhciHotplugPredicates()
{
    // AHCI
    EXPECT_TRUE(AhciSstsLinkUp(0x00000133u));
    EXPECT_FALSE(AhciSstsLinkUp(0x00000000u));
    EXPECT_FALSE(AhciSstsLinkUp(0x00000131u));
    EXPECT_FALSE(AhciSstsLinkUp(0xFFFFFFFFu));
    EXPECT_TRUE(AhciSigIsSata(0x00000101u));
    EXPECT_FALSE(AhciSigIsSata(0xEB140101u));

    EXPECT_EQ(static_cast<u8>(AhciEvaluateHotplugTransition(true, 0x00000133u, 0x00000101u)),
              static_cast<u8>(AhciHotplugAction::None));
    EXPECT_EQ(static_cast<u8>(AhciEvaluateHotplugTransition(true, 0x00000000u, 0x00000101u)),
              static_cast<u8>(AhciHotplugAction::Detach));
    EXPECT_EQ(static_cast<u8>(AhciEvaluateHotplugTransition(true, 0xFFFFFFFFu, 0xFFFFFFFFu)),
              static_cast<u8>(AhciHotplugAction::Detach));
    EXPECT_EQ(static_cast<u8>(AhciEvaluateHotplugTransition(false, 0x00000133u, 0x00000101u)),
              static_cast<u8>(AhciHotplugAction::Reattach));
    EXPECT_EQ(static_cast<u8>(AhciEvaluateHotplugTransition(false, 0x00000133u, 0xEB140101u)),
              static_cast<u8>(AhciHotplugAction::None));
    // Reset done, signature not received yet: only a started port receives it.
    EXPECT_EQ(static_cast<u8>(AhciEvaluateHotplugTransition(false, 0x00000133u, 0xFFFFFFFFu)),
              static_cast<u8>(AhciHotplugAction::Reattach));
    EXPECT_EQ(static_cast<u8>(AhciEvaluateHotplugTransition(false, 0x00000000u, 0x00000101u)),
              static_cast<u8>(AhciHotplugAction::None));

    // NVMe
    EXPECT_FALSE(NvmeCstsIsGone(kNvmeCstsReady));
    EXPECT_TRUE(NvmeCstsIsGone(kNvmeMmioGone));
    EXPECT_TRUE(NvmeCstsIsGone(kNvmeCstsReady | kNvmeCstsCfs));

    EXPECT_EQ(static_cast<u8>(NvmeEvaluateHotplugTransition(true, false, kNvmeCstsReady)),
              static_cast<u8>(NvmeHotplugAction::None));
    EXPECT_EQ(static_cast<u8>(NvmeEvaluateHotplugTransition(true, false, kNvmeMmioGone)),
              static_cast<u8>(NvmeHotplugAction::Detach));
    EXPECT_EQ(static_cast<u8>(NvmeEvaluateHotplugTransition(true, false, kNvmeCstsReady | kNvmeCstsCfs)),
              static_cast<u8>(NvmeHotplugAction::Detach));
    EXPECT_EQ(static_cast<u8>(NvmeEvaluateHotplugTransition(false, true, kNvmeCstsReady)),
              static_cast<u8>(NvmeHotplugAction::Reattach));
    EXPECT_EQ(static_cast<u8>(NvmeEvaluateHotplugTransition(false, false, kNvmeCstsReady)),
              static_cast<u8>(NvmeHotplugAction::None));
    EXPECT_EQ(static_cast<u8>(NvmeEvaluateHotplugTransition(false, true, kNvmeMmioGone)),
              static_cast<u8>(NvmeHotplugAction::None));

    // xHCI
    EXPECT_EQ(static_cast<u8>(XhciEvaluatePortHotplug(true, kXhciPortScCcs | kXhciPortScPed)),
              static_cast<u8>(XhciHotplugAction::None));
    EXPECT_EQ(static_cast<u8>(XhciEvaluatePortHotplug(true, kXhciPortScCsc)),
              static_cast<u8>(XhciHotplugAction::Detach));
    EXPECT_EQ(static_cast<u8>(XhciEvaluatePortHotplug(true, kXhciPortScCcs | kXhciPortScCsc)),
              static_cast<u8>(XhciHotplugAction::DetachThenReattach));
    EXPECT_EQ(static_cast<u8>(XhciEvaluatePortHotplug(false, kXhciPortScCcs | kXhciPortScCsc)),
              static_cast<u8>(XhciHotplugAction::Reattach));
    EXPECT_EQ(static_cast<u8>(XhciEvaluatePortHotplug(false, 0u)), static_cast<u8>(XhciHotplugAction::None));
    EXPECT_EQ(static_cast<u8>(XhciEvaluatePortHotplug(true, kXhciMmioGone)),
              static_cast<u8>(XhciHotplugAction::Detach));
    EXPECT_EQ(static_cast<u8>(XhciEvaluatePortHotplug(false, kXhciMmioGone)), static_cast<u8>(XhciHotplugAction::None));
}

void TestUsbAudioUac1AndUac2Parsing()
{
    // UAC 1.0 full-duplex headset:
    //   AC (iface 0): Header + IT(USB Streaming 2ch) + FU(Mute+Vol) + OT(Headphones) + IT(Mic 1ch) + OT(USB Streaming)
    //   AS Playback (iface 1, alt 1): 16-bit stereo, discrete 44.1k / 48k, Iso OUT 0x02
    //   AS Capture  (iface 2, alt 1): 24-bit mono, continuous 8k..48k, Iso IN 0x83
    // Lengths:
    //   Config(9) + AC_IF(9) + AC_HDR(10) + IT1(12) + FU(10) + OT3(9) + IT4(12) + OT5(9) = 80
    //   AS1_0(9) + AS1_1(9) + AS1_GEN(7) + AS1_FMT(14) + EP_OUT(7) = 46 -> 126
    //   AS2_0(9) + AS2_1(9) + AS2_GEN(7) + AS2_FMT(14) + EP_IN(7)  = 46 -> 172 (0x00AC)
    static constexpr u8 kUac1Duplex[] = {
        0x09,
        0x02,
        0xAC,
        0x00,
        0x03,
        0x01,
        0x00,
        0x80,
        0x32,
        // AC Interface 0
        0x09,
        0x04,
        0x00,
        0x00,
        0x00,
        0x01,
        0x01,
        0x00,
        0x00,
        // AC Header (UAC1, 2 streaming interfaces: 1, 2)
        0x0A,
        0x24,
        0x01,
        0x00,
        0x01,
        0x3E,
        0x00,
        0x02,
        0x01,
        0x02,
        // IT 1: USB Streaming, 2ch
        0x0C,
        0x24,
        0x02,
        0x01,
        0x01,
        0x01,
        0x00,
        0x02,
        0x03,
        0x00,
        0x00,
        0x00,
        // FU 2: src=1, bControlSize=1, master=Mute|Volume(0x03)
        0x0A,
        0x24,
        0x06,
        0x02,
        0x01,
        0x01,
        0x03,
        0x00,
        0x00,
        0x00,
        // OT 3: Headphones 0x0302, src=2
        0x09,
        0x24,
        0x03,
        0x03,
        0x02,
        0x03,
        0x00,
        0x02,
        0x00,
        // IT 4: Microphone 0x0201, 1ch
        0x0C,
        0x24,
        0x02,
        0x04,
        0x01,
        0x02,
        0x00,
        0x01,
        0x01,
        0x00,
        0x00,
        0x00,
        // OT 5: USB Streaming 0x0101, src=4
        0x09,
        0x24,
        0x03,
        0x05,
        0x01,
        0x01,
        0x00,
        0x04,
        0x00,
        // AS 1 alt 0 (zero-bandwidth)
        0x09,
        0x04,
        0x01,
        0x00,
        0x00,
        0x01,
        0x02,
        0x00,
        0x00,
        // AS 1 alt 1 (playback)
        0x09,
        0x04,
        0x01,
        0x01,
        0x01,
        0x01,
        0x02,
        0x00,
        0x00,
        // AS_GENERAL: link=1, PCM=0x0001
        0x07,
        0x24,
        0x01,
        0x01,
        0x01,
        0x01,
        0x00,
        // FORMAT_TYPE I: 2ch, 2B subslot, 16-bit, 2 discrete rates (44100, 48000)
        0x0E,
        0x24,
        0x02,
        0x01,
        0x02,
        0x02,
        0x10,
        0x02,
        0x44,
        0xAC,
        0x00,
        0x80,
        0xBB,
        0x00,
        // Iso OUT EP 0x02, mps=192
        0x07,
        0x05,
        0x02,
        0x01,
        0xC0,
        0x00,
        0x01,
        // AS 2 alt 0 (zero-bandwidth)
        0x09,
        0x04,
        0x02,
        0x00,
        0x00,
        0x01,
        0x02,
        0x00,
        0x00,
        // AS 2 alt 1 (capture)
        0x09,
        0x04,
        0x02,
        0x01,
        0x01,
        0x01,
        0x02,
        0x00,
        0x00,
        // AS_GENERAL: link=5, PCM=0x0001
        0x07,
        0x24,
        0x01,
        0x05,
        0x01,
        0x01,
        0x00,
        // FORMAT_TYPE I: 1ch, 3B subslot, 24-bit, continuous 8000..48000 Hz
        0x0E,
        0x24,
        0x02,
        0x01,
        0x01,
        0x03,
        0x18,
        0x00,
        0x40,
        0x1F,
        0x00,
        0x80,
        0xBB,
        0x00,
        // Iso IN EP 0x83, mps=144
        0x07,
        0x05,
        0x83,
        0x01,
        0x90,
        0x00,
        0x01,
    };

    UsbAudioDescriptorInfo info{};
    EXPECT_TRUE(UsbAudioParseConfigDescriptor(kUac1Duplex, sizeof(kUac1Duplex), &info));
    EXPECT_EQ(static_cast<u8>(info.version), static_cast<u8>(UsbAudioVersion::Uac1));
    EXPECT_EQ(info.bcd_adc, 0x0100u);
    EXPECT_EQ(info.terminal_count, 4u);
    EXPECT_TRUE(info.feature_unit.present);
    EXPECT_EQ(info.feature_unit.unit_id, 2u);
    EXPECT_TRUE(info.feature_unit.has_mute);
    EXPECT_TRUE(info.feature_unit.has_volume);

    EXPECT_TRUE(info.playback.valid);
    EXPECT_FALSE(info.playback.is_capture);
    EXPECT_EQ(info.playback.ep_addr, 0x02u);
    EXPECT_EQ(info.playback.channels, 2u);
    EXPECT_EQ(info.playback.bit_resolution, 16u);
    EXPECT_TRUE(UsbAudioFormatSupportsRate(info.playback, 44100u));
    EXPECT_TRUE(UsbAudioFormatSupportsRate(info.playback, 48000u));
    EXPECT_FALSE(UsbAudioFormatSupportsRate(info.playback, 96000u));
    EXPECT_EQ(UsbAudioSelectBestRate(info.playback, 48000u), 48000u);
    EXPECT_EQ(UsbAudioSelectBestRate(info.playback, 44100u), 44100u);

    EXPECT_TRUE(info.capture.valid);
    EXPECT_TRUE(info.capture.is_capture);
    EXPECT_EQ(info.capture.ep_addr, 0x83u);
    EXPECT_EQ(info.capture.channels, 1u);
    EXPECT_EQ(info.capture.bit_resolution, 24u);
    EXPECT_TRUE(info.capture.continuous_rates);
    EXPECT_EQ(info.capture.min_sample_rate_hz, 8000u);
    EXPECT_EQ(info.capture.max_sample_rate_hz, 48000u);
    EXPECT_TRUE(UsbAudioFormatSupportsRate(info.capture, 16000u));
    EXPECT_TRUE(UsbAudioFormatSupportsRate(info.capture, 44100u));
    EXPECT_FALSE(UsbAudioFormatSupportsRate(info.capture, 96000u));

    // Verify UsbClassParseConfigDescriptor sets audio flags and Iso IN/OUT endpoints.
    UsbClassConfigSummary cls_sum{};
    EXPECT_TRUE(UsbClassParseConfigDescriptor(kUac1Duplex, sizeof(kUac1Duplex), &cls_sum));
    EXPECT_TRUE((cls_sum.flags & kUsbClassFlagAudioControl) != 0u);
    EXPECT_TRUE((cls_sum.flags & kUsbClassFlagAudioStreaming) != 0u);
    EXPECT_TRUE((cls_sum.flags & kUsbClassFlagAudioUac2) == 0u);
    EXPECT_EQ(cls_sum.audio_streaming.iso_out, 0x02u);
    EXPECT_EQ(cls_sum.audio_streaming.iso_in, 0x83u);

    // UAC 2.0 stereo DAC (bcdADC = 0x0200, protocol = 0x20, 24-bit stereo):
    //   Config(9) + AC_IF(9) + AC_HDR(9) + CLK(8) + IT(17) + FU(18) + OT(12) = 82
    //   AS_IF0(9) + AS_IF1(9) + AS_GEN(16) + AS_FMT(6) + EP_OUT(7) = 47 -> total 129 (0x0081)
    static constexpr u8 kUac2Dac[] = {
        0x09,
        0x02,
        0x81,
        0x00,
        0x02,
        0x01,
        0x00,
        0x80,
        0x32,
        // AC Interface 0 (protocol = 0x20 -> UAC 2.0)
        0x09,
        0x04,
        0x00,
        0x00,
        0x00,
        0x01,
        0x01,
        0x20,
        0x00,
        // AC Header (UAC2, bcdADC=0x0200, category=Desktop Speaker 0x01, wTotalLength=64)
        0x09,
        0x24,
        0x01,
        0x00,
        0x02,
        0x01,
        0x40,
        0x00,
        0x00,
        // Clock Source (ID=10)
        0x08,
        0x24,
        0x0A,
        0x0A,
        0x01,
        0x03,
        0x00,
        0x00,
        // Input Terminal UAC2 (17 bytes, ID=1, USB Streaming 0x0101, clk=10, 2ch)
        0x11,
        0x24,
        0x02,
        0x01,
        0x01,
        0x01,
        0x00,
        0x0A,
        0x02,
        0x03,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        // Feature Unit UAC2 (18 bytes, ID=2, src=1, bmaControls[0]=0x0000000F (Mute+Vol RW), ch1/ch2=0)
        0x12,
        0x24,
        0x06,
        0x02,
        0x01,
        0x0F,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        // Output Terminal UAC2 (12 bytes, ID=3, Speaker 0x0301, src=2, clk=10)
        0x0C,
        0x24,
        0x03,
        0x03,
        0x01,
        0x03,
        0x00,
        0x02,
        0x0A,
        0x00,
        0x00,
        0x00,
        // AS Interface 1 alt 0 (protocol = 0x20)
        0x09,
        0x04,
        0x01,
        0x00,
        0x00,
        0x01,
        0x02,
        0x20,
        0x00,
        // AS Interface 1 alt 1 (protocol = 0x20)
        0x09,
        0x04,
        0x01,
        0x01,
        0x01,
        0x01,
        0x02,
        0x20,
        0x00,
        // AS_GENERAL UAC2 (16 bytes, link=1, fmt_type=1, bmFormats=PCM(1), 2ch)
        0x10,
        0x24,
        0x01,
        0x01,
        0x00,
        0x01,
        0x01,
        0x00,
        0x00,
        0x00,
        0x02,
        0x03,
        0x00,
        0x00,
        0x00,
        0x00,
        // FORMAT_TYPE I UAC2 (6 bytes, subslot=4, bitres=24)
        0x06,
        0x24,
        0x02,
        0x01,
        0x04,
        0x18,
        // Iso OUT EP 0x04, mps=384
        0x07,
        0x05,
        0x04,
        0x01,
        0x80,
        0x01,
        0x01,
    };

    UsbAudioDescriptorInfo info2{};
    EXPECT_TRUE(UsbAudioParseConfigDescriptor(kUac2Dac, sizeof(kUac2Dac), &info2));
    EXPECT_EQ(static_cast<u8>(info2.version), static_cast<u8>(UsbAudioVersion::Uac2));
    EXPECT_EQ(info2.bcd_adc, 0x0200u);
    EXPECT_EQ(info2.clock_source_id, 10u);
    EXPECT_TRUE(info2.feature_unit.present);
    EXPECT_TRUE(info2.feature_unit.has_mute);
    EXPECT_TRUE(info2.feature_unit.has_volume);
    EXPECT_TRUE(info2.playback.valid);
    EXPECT_EQ(info2.playback.ep_addr, 0x04u);
    EXPECT_EQ(info2.playback.channels, 2u);
    EXPECT_EQ(info2.playback.bit_resolution, 24u);
    EXPECT_EQ(info2.playback.subslot_bytes, 4u);
    EXPECT_TRUE(UsbAudioFormatSupportsRate(info2.playback, 48000u));
    EXPECT_TRUE(UsbAudioFormatSupportsRate(info2.playback, 44100u));

    UsbClassConfigSummary cls_sum2{};
    EXPECT_TRUE(UsbClassParseConfigDescriptor(kUac2Dac, sizeof(kUac2Dac), &cls_sum2));
    EXPECT_TRUE((cls_sum2.flags & kUsbClassFlagAudioUac2) != 0u);
    EXPECT_EQ(cls_sum2.audio_streaming.iso_out, 0x04u);

    // Malformed / truncated descriptors rejected cleanly.
    EXPECT_FALSE(UsbAudioParseConfigDescriptor(nullptr, 64u, &info));
    EXPECT_FALSE(UsbAudioParseConfigDescriptor(kUac1Duplex, 4u, &info));
    EXPECT_FALSE(UsbAudioParseConfigDescriptor(kUac1Duplex, 50u, &info)); // truncated wTotalLength
    static constexpr u8 kBadZeroLen[] = {0x09, 0x02, 0x0B, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, 0x00, 0x04};
    EXPECT_FALSE(UsbAudioParseConfigDescriptor(kBadZeroLen, sizeof(kBadZeroLen), &info));
}

void TestUsbAudioRingTransportAndBackendRouting()
{
    // Run the built-in self-test first.
    UsbAudioSelfTest();

    // Exercise wrap-around and bounded overrun on a dedicated device instance.
    static constexpr u8 kMiniUac1[] = {
        0x09, 0x02, 0x68, 0x00, 0x02, 0x01, 0x00, 0x80, 0x32, 0x09, 0x04, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x09, 0x24, 0x01, 0x00, 0x01, 0x28, 0x00, 0x01, 0x01, 0x0C, 0x24, 0x02, 0x01, 0x01, 0x01, 0x00, 0x02, 0x03,
        0x00, 0x00, 0x00, 0x0A, 0x24, 0x06, 0x02, 0x01, 0x01, 0x03, 0x00, 0x00, 0x00, 0x09, 0x24, 0x03, 0x03, 0x01,
        0x03, 0x00, 0x02, 0x00, 0x09, 0x04, 0x01, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x09, 0x04, 0x01, 0x01, 0x01,
        0x01, 0x02, 0x00, 0x00, 0x07, 0x24, 0x01, 0x01, 0x01, 0x01, 0x00, 0x0E, 0x24, 0x02, 0x01, 0x02, 0x02, 0x10,
        0x02, 0x44, 0xAC, 0x00, 0x80, 0xBB, 0x00, 0x07, 0x05, 0x01, 0x01, 0xC0, 0x00, 0x01,
    };

    EXPECT_EQ(UsbAudioDeviceCount(), 0u);
    EXPECT_FALSE(UsbAudioHasActiveOutput());
    EXPECT_TRUE(UsbAudioAttachFromConfig(5u, kMiniUac1, sizeof(kMiniUac1)));
    EXPECT_EQ(UsbAudioDeviceCount(), 1u);
    // Registered without an online isoch drain is NOT an active output.
    EXPECT_FALSE(UsbAudioHasActiveOutput());
    EXPECT_TRUE(UsbAudioSetIsochDrainOnline(5u, true));
    EXPECT_TRUE(UsbAudioHasActiveOutput());

    UsbAudioDevice* dev = UsbAudioPrimaryDevice();
    EXPECT_TRUE(dev != nullptr);

    // Pop on empty ring bumps underrun counter.
    i16 out[64 * 2] = {};
    EXPECT_EQ(UsbAudioPopPcmS16Stereo(dev, out, 4u), 0u);
    EXPECT_EQ(dev->underrun_count, 1u);

    // Push more than kUsbAudioRingFrames (+ 10) -> bounded at the ring size, overrun == 10,
    // newest frames retained.
    i16 chunk[64 * 2] = {};
    for (u32 batch = 0u; batch < kUsbAudioRingFrames / 64u; ++batch)
    {
        for (u32 f = 0u; f < 64u; ++f)
        {
            const i16 val = static_cast<i16>(batch * 64u + f);
            chunk[f * 2u + 0u] = val;
            chunk[f * 2u + 1u] = static_cast<i16>(-val);
        }
        EXPECT_EQ(UsbAudioPushPcmS16Stereo(dev, chunk, 64u), 64u);
    }
    EXPECT_EQ(UsbAudioAvailableFrames(dev), kUsbAudioRingFrames);
    EXPECT_EQ(dev->overrun_count, 0u);

    for (u32 f = 0u; f < 10u; ++f)
    {
        chunk[f * 2u + 0u] = static_cast<i16>(2000 + f);
        chunk[f * 2u + 1u] = static_cast<i16>(-2000 - static_cast<i16>(f));
    }
    EXPECT_EQ(UsbAudioPushPcmS16Stereo(dev, chunk, 10u), 10u);
    EXPECT_EQ(UsbAudioAvailableFrames(dev), kUsbAudioRingFrames);
    EXPECT_EQ(dev->overrun_count, 10u);

    // First popped frame must now be frame 10 (frames 0..9 were dropped).
    EXPECT_EQ(UsbAudioPopPcmS16Stereo(dev, out, 1u), 1u);
    EXPECT_EQ(out[0], 10);
    EXPECT_EQ(out[1], -10);

    // Detach slot 5 cleans up registry.
    EXPECT_TRUE(UsbAudioDetachSlot(5u));
    EXPECT_FALSE(UsbAudioDetachSlot(5u));
    EXPECT_EQ(UsbAudioDeviceCount(), 0u);
    EXPECT_FALSE(UsbAudioHasActiveOutput());

    // AudioOutputBackend routing resolution & hot-unplug fallback.
    EXPECT_EQ(static_cast<u8>(AudioResolveEffectiveBackend(AudioOutputBackend::Hda, true, true)),
              static_cast<u8>(AudioOutputBackend::Hda));
    EXPECT_EQ(static_cast<u8>(AudioResolveEffectiveBackend(AudioOutputBackend::UsbAudio, true, true)),
              static_cast<u8>(AudioOutputBackend::UsbAudio));
    EXPECT_EQ(static_cast<u8>(AudioResolveEffectiveBackend(AudioOutputBackend::UsbAudio, true, false)),
              static_cast<u8>(AudioOutputBackend::Hda));
    EXPECT_EQ(static_cast<u8>(AudioResolveEffectiveBackend(AudioOutputBackend::Hda, false, true)),
              static_cast<u8>(AudioOutputBackend::UsbAudio));
}

void TestGamepadBatteryAndWireV2Abi()
{
    // Run the kernel gamepad driver's own self-test (includes Test 7 battery).
    GamepadSelfTest();

    // Pin GamepadStateWire (44 B) & GamepadStateWireV2 (48 B) ABI against userland twins.
    EXPECT_EQ(sizeof(GamepadStateWire), static_cast<size_t>(DUET_XINPUT_WIRE_SIZE));
    EXPECT_EQ(sizeof(GamepadStateWire), sizeof(DuetGamepadWire));
    EXPECT_EQ(sizeof(GamepadStateWireV2), static_cast<size_t>(DUET_XINPUT_WIRE_V2_SIZE));
    EXPECT_EQ(sizeof(GamepadStateWireV2), sizeof(DuetGamepadWireV2));
    EXPECT_EQ(offsetof(GamepadStateWireV2, v1), offsetof(DuetGamepadWireV2, v1));
    EXPECT_EQ(offsetof(GamepadStateWireV2, battery_type), offsetof(DuetGamepadWireV2, battery_type));
    EXPECT_EQ(offsetof(GamepadStateWireV2, battery_level), offsetof(DuetGamepadWireV2, battery_level));
    EXPECT_EQ(offsetof(GamepadStateWireV2, reserved2), offsetof(DuetGamepadWireV2, reserved2));

    // Verify wired USB gamepad defaults to Wired/Full.
    HidGamepadLayout wired_lay{};
    wired_lay.valid = true;
    wired_lay.button_offset_bits = 0u;
    wired_lay.button_count = 8u;
    const u32 wired_slot = GamepadConnect(&wired_lay);
    EXPECT_TRUE(wired_slot < kGamepadMaxSlots);
    GamepadBatteryInfo bi{};
    EXPECT_TRUE(GamepadGetBattery(wired_slot, &bi));
    EXPECT_EQ(static_cast<u8>(bi.type), static_cast<u8>(GamepadBatteryType::Wired));
    EXPECT_EQ(static_cast<u8>(bi.level), static_cast<u8>(GamepadBatteryLevel::Full));
    EXPECT_EQ(bi.percent, 100u);
    GamepadDisconnect(wired_slot);

    // Wireless gamepad with 0..255 Battery Strength scaling.
    static constexpr u8 kWirelessDesc255[] = {
        0x05, 0x01,       // Usage Page (Generic Desktop)
        0x09, 0x05,       // Usage (Gamepad)
        0xA1, 0x01,       // Collection (Application)
        0x05, 0x09,       //   Usage Page (Button)
        0x19, 0x01,       //   Usage Minimum (1)
        0x29, 0x08,       //   Usage Maximum (8)
        0x15, 0x00,       //   Logical Minimum (0)
        0x25, 0x01,       //   Logical Maximum (1)
        0x95, 0x08,       //   Report Count (8)
        0x75, 0x01,       //   Report Size (1)
        0x81, 0x02,       //   Input (Data,Var,Abs)
        0x05, 0x06,       //   Usage Page (Generic Device Controls)
        0x09, 0x20,       //   Usage (Battery Strength)
        0x15, 0x00,       //   Logical Minimum (0)
        0x26, 0xFF, 0x00, //   Logical Maximum (255)
        0x75, 0x08,       //   Report Size (8)
        0x95, 0x01,       //   Report Count (1)
        0x81, 0x02,       //   Input (Data,Var,Abs)
        0xC0,             // End Collection
    };
    HidGamepadLayout wlay{};
    EXPECT_TRUE(GamepadExtractLayout(kWirelessDesc255, sizeof(kWirelessDesc255), &wlay));
    EXPECT_TRUE(wlay.battery.present);
    EXPECT_EQ(wlay.battery.bit_offset, 8u);
    EXPECT_EQ(wlay.battery.logical_max, 255);

    const u32 ws = GamepadConnect(&wlay);
    EXPECT_TRUE(ws < kGamepadMaxSlots);
    const u8 rep_mid[2] = {0x01u, 128u}; // 128/255 ~= 50% -> Medium
    GamepadInjectReport(ws, rep_mid, sizeof(rep_mid));
    EXPECT_TRUE(GamepadGetBattery(ws, &bi));
    EXPECT_EQ(static_cast<u8>(bi.type), static_cast<u8>(GamepadBatteryType::Nimh));
    EXPECT_EQ(static_cast<u8>(bi.level), static_cast<u8>(GamepadBatteryLevel::Medium));
    EXPECT_EQ(bi.percent, 50u);

    // Kernel -> userland v2 wire round-trip.
    GamepadStateWireV2 kw2{};
    kw2.v1.connected = 1u;
    kw2.v1.reserved = 0u;
    kw2.battery_type = static_cast<u8>(bi.type);
    kw2.battery_level = static_cast<u8>(bi.level);
    kw2.reserved2 = 0u;

    DuetGamepadWireV2 uw2{};
    std::memcpy(&uw2, &kw2, sizeof(uw2));
    DuetXInputBatteryInformation xbatt{};
    EXPECT_EQ(duet_xinput_wire_to_battery(&uw2, &xbatt), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(xbatt.BatteryType, static_cast<u8>(DUET_BATTERY_TYPE_NIMH));
    EXPECT_EQ(xbatt.BatteryLevel, static_cast<u8>(DUET_BATTERY_LEVEL_MEDIUM));
    EXPECT_EQ(uw2.v1.reserved, 0u);
    EXPECT_EQ(uw2.reserved2, 0u);

    // Disconnected v2 wire -> Disconnected / Empty + ERROR_DEVICE_NOT_CONNECTED.
    DuetGamepadWireV2 disc2{};
    EXPECT_EQ(duet_xinput_wire_to_battery(&disc2, &xbatt), DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED);
    EXPECT_EQ(xbatt.BatteryType, static_cast<u8>(DUET_BATTERY_TYPE_DISCONNECTED));
    EXPECT_EQ(xbatt.BatteryLevel, static_cast<u8>(DUET_BATTERY_LEVEL_EMPTY));

    // Legacy v1 fallback helper.
    DuetGamepadWire uw1{};
    uw1.connected = 1u;
    EXPECT_EQ(duet_xinput_wire_v1_to_battery(&uw1, &xbatt), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(xbatt.BatteryType, static_cast<u8>(DUET_BATTERY_TYPE_WIRED));
    EXPECT_EQ(xbatt.BatteryLevel, static_cast<u8>(DUET_BATTERY_LEVEL_FULL));

    GamepadDisconnect(ws);
    EXPECT_FALSE(GamepadGetBattery(ws, &bi));
    EXPECT_EQ(static_cast<u8>(bi.type), static_cast<u8>(GamepadBatteryType::Disconnected));
    EXPECT_EQ(static_cast<u8>(bi.level), static_cast<u8>(GamepadBatteryLevel::Empty));
}

void TestWave19Cycle1ReviewRegressions()
{
    using namespace duetos::drivers::storage;
    using namespace duetos::drivers::usb;
    using namespace duetos::drivers::input;

    // BLOCKING #1: Mid-I/O NVMe unplug clears `online` and sets `pending_detach`
    // before `NvmeHandleDetach` runs. Hotplug transition must still emit Detach
    // so `NvmeHotplugPoll` completes block-handle teardown and unblocks Reattach.
    EXPECT_EQ(static_cast<u8>(NvmeEvaluateHotplugTransition(false, false, kNvmeMmioGone, true)),
              static_cast<u8>(NvmeHotplugAction::Detach));
    EXPECT_EQ(static_cast<u8>(NvmeEvaluateHotplugTransition(false, false, kNvmeCstsReady, true)),
              static_cast<u8>(NvmeHotplugAction::Detach));
    EXPECT_EQ(static_cast<u8>(NvmeEvaluateHotplugTransition(false, true, kNvmeCstsReady, false)),
              static_cast<u8>(NvmeHotplugAction::Reattach));

    // IMPORTANT #8a: BlockSlotTable::Unregister must keep desc intact until
    // slot reuse so an in-flight snapshot never observes a torn {ops, null cookie}.
    BlockSlotTable tbl{};
    tbl.Reset();
    u32 cookie_val = 0x1234u;
    BlockDesc d{};
    d.name = "nvme0n1";
    d.ops = &kDummyBlockOps;
    d.cookie = &cookie_val;
    d.sector_size = 512u;
    d.sector_count = 1024u;
    const u32 h = tbl.Register(d);
    EXPECT_TRUE(h < kBlockMaxDevices);
    const u32 gen0 = tbl.Generation(h);
    EXPECT_TRUE(tbl.Unregister(h));
    EXPECT_FALSE(tbl.IsAlive(h));
    EXPECT_EQ(tbl.Generation(h), gen0 + 1u);
    EXPECT_TRUE(tbl.entries[h].desc.ops == &kDummyBlockOps);
    EXPECT_TRUE(tbl.entries[h].desc.cookie == &cookie_val);

    // IMPORTANT #8b: OwnedWriteRegistry must invalidate by handle and reclaim
    // freed slots across > kMaxOwnedRegions hot-unplug/reattach cycles.
    OwnedWriteRegistry reg{};
    for (u32 cycle = 0u; cycle < kMaxOwnedRegions * 2u; ++cycle)
    {
        EXPECT_TRUE(reg.Add(h, 100u + cycle, 16u, "test"));
        EXPECT_TRUE(reg.IsOwned(h, 100u + cycle, 4u));
        EXPECT_EQ(reg.InvalidateHandle(h), 1u);
        EXPECT_FALSE(reg.IsOwned(h, 100u + cycle, 4u));
        EXPECT_TRUE(reg.region_count <= kMaxOwnedRegions);
    }

    // IMPORTANT #11: Per-call scaled USB Audio push must not clobber the
    // shared device's stored master volume or mute state.
    static constexpr u8 kUac1Simple[] = {
        0x09, 0x02, 0x68, 0x00, 0x02, 0x01, 0x00, 0x80, 0x32, 0x09, 0x04, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x09, 0x24, 0x01, 0x00, 0x01, 0x28, 0x00, 0x01, 0x01, 0x0C, 0x24, 0x02, 0x01, 0x01, 0x01, 0x00, 0x02, 0x03,
        0x00, 0x00, 0x00, 0x0A, 0x24, 0x06, 0x02, 0x01, 0x01, 0x03, 0x00, 0x00, 0x00, 0x09, 0x24, 0x03, 0x03, 0x01,
        0x03, 0x00, 0x02, 0x00, 0x09, 0x04, 0x01, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x09, 0x04, 0x01, 0x01, 0x01,
        0x01, 0x02, 0x00, 0x00, 0x07, 0x24, 0x01, 0x01, 0x01, 0x01, 0x00, 0x0E, 0x24, 0x02, 0x01, 0x02, 0x02, 0x10,
        0x02, 0x44, 0xAC, 0x00, 0x80, 0xBB, 0x00, 0x07, 0x05, 0x01, 0x01, 0xC0, 0x00, 0x01,
    };
    EXPECT_TRUE(UsbAudioAttachFromConfig(/*slot_id=*/9u, kUac1Simple, sizeof(kUac1Simple)));
    UsbAudioPrimarySetVolume(80u);
    UsbAudioPrimarySetMute(false);
    UsbAudioDevice* primary = UsbAudioPrimaryDevice();
    EXPECT_TRUE(primary != nullptr);
    EXPECT_EQ(UsbAudioGetVolume(primary), 80u);
    EXPECT_FALSE(UsbAudioIsMuted(primary));

    const i16 src_pcm[4] = {10000, -8000, 4000, -2000};
    i16 out_pcm[4] = {};
    EXPECT_EQ(UsbAudioPrimaryPushPcmS16StereoScaled(src_pcm, 2u, /*volume_pct=*/25u, /*muted=*/false), 2u);
    EXPECT_EQ(UsbAudioGetVolume(primary), 80u);
    EXPECT_FALSE(UsbAudioIsMuted(primary));
    EXPECT_EQ(UsbAudioPopPcmS16Stereo(primary, out_pcm, 2u), 2u);
    EXPECT_EQ(out_pcm[0], 2500);
    EXPECT_EQ(out_pcm[1], -2000);
    EXPECT_EQ(out_pcm[2], 1000);
    EXPECT_EQ(out_pcm[3], -500);

    EXPECT_EQ(UsbAudioPrimaryPushPcmS16StereoScaled(src_pcm, 1u, /*volume_pct=*/100u, /*muted=*/true), 1u);
    EXPECT_EQ(UsbAudioGetVolume(primary), 80u);
    EXPECT_FALSE(UsbAudioIsMuted(primary));
    EXPECT_EQ(UsbAudioPopPcmS16Stereo(primary, out_pcm, 1u), 1u);
    EXPECT_EQ(out_pcm[0], 0);
    EXPECT_EQ(out_pcm[1], 0);
    EXPECT_TRUE(UsbAudioDetachSlot(9u));

    // NIT #11: Battery Strength under a secondary Input Report ID (ID 2) must
    // NOT be bound to primary Input Report ID 1; Battery Strength on ID 1 MUST be.
    static constexpr u8 kSecondaryReportBatteryDesc[] = {
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x05, // Usage (Gamepad)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x05, 0x09, //   Usage Page (Button)
        0x19, 0x01, //   Usage Minimum (1)
        0x29, 0x08, //   Usage Maximum (8)
        0x15, 0x00, //   Logical Minimum (0)
        0x25, 0x01, //   Logical Maximum (1)
        0x95, 0x08, //   Report Count (8)
        0x75, 0x01, //   Report Size (1)
        0x81, 0x02, //   Input (Data,Var,Abs)
        0x85, 0x02, //   Report ID (2) — secondary battery status report
        0x05, 0x06, //   Usage Page (Generic Device Controls)
        0x09, 0x20, //   Usage (Battery Strength)
        0x15, 0x00, //   Logical Minimum (0)
        0x25, 0x64, //   Logical Maximum (100)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x02, //   Input (Data,Var,Abs)
        0xC0,       // End Collection
    };
    HidGamepadLayout sec_lay{};
    EXPECT_TRUE(GamepadExtractLayout(kSecondaryReportBatteryDesc, sizeof(kSecondaryReportBatteryDesc), &sec_lay));
    EXPECT_EQ(sec_lay.report_id, 1u);
    EXPECT_FALSE(sec_lay.battery.present);

    static constexpr u8 kPrimaryReportBatteryDesc[] = {
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x05, // Usage (Gamepad)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x05, 0x09, //   Usage Page (Button)
        0x19, 0x01, //   Usage Minimum (1)
        0x29, 0x08, //   Usage Maximum (8)
        0x15, 0x00, //   Logical Minimum (0)
        0x25, 0x01, //   Logical Maximum (1)
        0x95, 0x08, //   Report Count (8)
        0x75, 0x01, //   Report Size (1)
        0x81, 0x02, //   Input (Data,Var,Abs)
        0x05, 0x06, //   Usage Page (Generic Device Controls)
        0x09, 0x20, //   Usage (Battery Strength)
        0x15, 0x00, //   Logical Minimum (0)
        0x25, 0x64, //   Logical Maximum (100)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x02, //   Input (Data,Var,Abs)
        0xC0,       // End Collection
    };
    HidGamepadLayout pri_lay{};
    EXPECT_TRUE(GamepadExtractLayout(kPrimaryReportBatteryDesc, sizeof(kPrimaryReportBatteryDesc), &pri_lay));
    EXPECT_EQ(pri_lay.report_id, 1u);
    EXPECT_TRUE(pri_lay.battery.present);
    EXPECT_EQ(pri_lay.battery.bit_offset, 8u);
}

} // namespace

int main()
{
    TestBlockSlotDetachReattachAndReclaim();
    TestAhciNvmeXhciHotplugPredicates();
    TestUsbAudioUac1AndUac2Parsing();
    TestUsbAudioRingTransportAndBackendRouting();
    TestGamepadBatteryAndWireV2Abi();
    TestWave19Cycle1ReviewRegressions();
    return duetos_host_test::finish_main("hotplug_usb_audio_wave19");
}
