// test_hda_thermal_wave23.cpp — hosted unit tests for Wave 23 Track 9:
//   1. HDA multi-controller prioritization (onboard analog Intel PCH / AMD FCH
//      over discrete GPU HDMI/DP controllers like RX 9060 XT / RTX 5070 Ti).
//   2. Realtek ALC887/892/897/1150/1200/1220, Conexant, Cirrus codec quirks,
//      EAPD (`0x70C` bit 1), Pin VREF + HP amp control, and jack-sense
//      (`GET_PIN_SENSE` bit 31) headphone-vs-speaker & Mic-In auto-selection.
//   3. Realtek ALC4080 USB Audio Class 2.0 descriptor parsing (Clock Source
//      `0x0A`, Clock Selector `0x0B`, UAC2 Input/Output Terminals `0x02`/`0x03`,
//      Type-I AudioFormat, and OEM VID/PID recognition).
//   4. Read-only AMD Zen 4/5 (`0x19`/`0x1A`) SMN `THM_TCON_CUR_TMP`
//      (`CurTmpTjSel` bit 19 `-49 C` offset) + per-CCD `THM_DIE_TEMP` offsets,
//      Intel 6th–15th Gen MSR thermal decode, and ACPI `_TMP` deci-Kelvin -> C.
//   5. Read-only ACPI `_BIX` (ACPI 5.0+ extended battery packet) & `_BIF`
//      decode, `_TMP` bounds, and FADT `LOW_POWER_S0_IDLE_CAPABLE` (`S0ix`) /
//      fixed power-button readiness flags.
//
// Covers:
//   - kernel/drivers/audio/hda_codec_quirks.h
//   - kernel/drivers/audio/hda_jack.h
//   - kernel/drivers/usb/usb_audio.{h,cpp}
//   - kernel/arch/x86_64/thermal.h
//   - kernel/arch/x86_64/cpu_sensor_math.h
//   - kernel/acpi/acpi_power.h

#include "host_test_helper.h"

#undef ASSERT_TRUE
#define ASSERT_TRUE(cond)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: ASSERT_TRUE(%s)\n", __FILE__, __LINE__, #cond);                        \
            ++::duetos_host_test::failure_count();                                                                     \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

#include "acpi/acpi_power.h"
#include "arch/x86_64/cpu_sensor_math.h"
#include "arch/x86_64/thermal.h"
#include "drivers/audio/hda_codec_quirks.h"
#include "drivers/usb/usb_audio.h"

using namespace duetos;
using namespace duetos_host_test;
namespace acpi = duetos::acpi;
namespace arch = duetos::arch;
namespace csm = duetos::arch::cpu_sensor_math;
namespace audio = duetos::drivers::audio;
namespace hda = duetos::drivers::audio::hda;
namespace usb = duetos::drivers::usb;

namespace
{

audio::AudioControllerInfo MakeHdaCtrl(u16 vid, u16 did, u8 bus, void* mmio = nullptr,
                                       audio::AudioKind kind = audio::AudioKind::Hda)
{
    audio::AudioControllerInfo info{};
    info.vendor_id = vid;
    info.device_id = did;
    info.bus = bus;
    info.kind = kind;
    info.mmio_virt = mmio;
    return info;
}

hda::HdaPinCandidate MakePin(u8 slot, u8 pin_node, u8 conv_node, u32 codec_vendor, u32 cfg_raw, bool present_known,
                             bool present)
{
    hda::HdaPinCandidate c{};
    c.codec_slot = slot;
    c.pin_node = pin_node;
    c.converter_node = conv_node;
    c.codec_vendor_id = codec_vendor;
    c.config = hda::HdaDecodePinConfigDefaultPure(cfg_raw);
    c.jack_present_known = present_known;
    c.jack_present = present;
    return c;
}

void TestHdaControllerPrioritization()
{
    int dummy_mmio_a = 1;
    int dummy_mmio_b = 2;
    int dummy_mmio_c = 3;

    // Classification checks.
    EXPECT_EQ(static_cast<u8>(hda::HdaClassifyController(0x1002u, 0xAB30u)),
              static_cast<u8>(hda::HdaControllerClass::GpuHdmiDp));
    EXPECT_EQ(static_cast<u8>(hda::HdaClassifyController(0x10DEu, 0x22BAu)),
              static_cast<u8>(hda::HdaControllerClass::GpuHdmiDp));
    EXPECT_EQ(static_cast<u8>(hda::HdaClassifyController(0x8086u, 0x4F90u)),
              static_cast<u8>(hda::HdaControllerClass::GpuHdmiDp));
    EXPECT_EQ(static_cast<u8>(hda::HdaClassifyController(0x8086u, 0x7A50u)),
              static_cast<u8>(hda::HdaControllerClass::OnboardAnalog));
    EXPECT_EQ(static_cast<u8>(hda::HdaClassifyController(0x1022u, 0x15E3u)),
              static_cast<u8>(hda::HdaControllerClass::OnboardAnalog));
    EXPECT_EQ(static_cast<u8>(hda::HdaClassifyController(0x1106u, 0x3288u)),
              static_cast<u8>(hda::HdaControllerClass::GenericAnalog));
    EXPECT_EQ(static_cast<u8>(hda::HdaClassifyController(0xFFFFu, 0xFFFFu)),
              static_cast<u8>(hda::HdaControllerClass::Unknown));

    // Scenario 1 (Node1 desktop): RX 9060 XT HDMI/DP (0x1002) discovered BEFORE
    // AMD Ryzen FCH analog HDA (0x1022 on internal bus 0x0C). Must pick AMD FCH!
    {
        const audio::AudioControllerInfo ctrls[2] = {
            MakeHdaCtrl(0x1002u, 0xAB30u, 0x03u, &dummy_mmio_a),
            MakeHdaCtrl(0x1022u, 0x15E3u, 0x0Cu, &dummy_mmio_b),
        };
        EXPECT_EQ(hda::HdaSelectPreferredController(ctrls, 2ULL, true), 1ULL);
    }

    // Scenario 2 (Main workstation): RTX 5070 Ti HDMI/DP (0x10DE) discovered
    // BEFORE Intel PCH onboard analog HDA (0x8086 bus 0). Must pick Intel PCH!
    {
        const audio::AudioControllerInfo ctrls[2] = {
            MakeHdaCtrl(0x10DEu, 0x22BAu, 0x01u, &dummy_mmio_a),
            MakeHdaCtrl(0x8086u, 0x7A50u, 0x00u, &dummy_mmio_b),
        };
        EXPECT_EQ(hda::HdaSelectPreferredController(ctrls, 2ULL, true), 1ULL);
    }

    // Scenario 3: Both NVIDIA + AMD GPU HDMI/DP + Intel PCH -> picks Intel PCH.
    {
        const audio::AudioControllerInfo ctrls[3] = {
            MakeHdaCtrl(0x10DEu, 0x22BAu, 0x01u, &dummy_mmio_a),
            MakeHdaCtrl(0x1002u, 0xAB30u, 0x04u, &dummy_mmio_b),
            MakeHdaCtrl(0x8086u, 0x51C8u, 0x00u, &dummy_mmio_c),
        };
        EXPECT_EQ(hda::HdaSelectPreferredController(ctrls, 3ULL, true), 2ULL);
    }

    // Scenario 4: GPU-only machine (no onboard analog HDA) -> falls back cleanly
    // to GPU HDMI/DP controller rather than returning invalid.
    {
        const audio::AudioControllerInfo ctrls[1] = {
            MakeHdaCtrl(0x10DEu, 0x22BAu, 0x01u, &dummy_mmio_a),
        };
        EXPECT_EQ(hda::HdaSelectPreferredController(ctrls, 1ULL, true), 0ULL);
    }

    // Scenario 5: require_mmio skips unmapped onboard controller and selects
    // mapped fallback; non-HDA kinds (AC'97) are ignored.
    {
        const audio::AudioControllerInfo ctrls[3] = {
            MakeHdaCtrl(0x8086u, 0x2415u, 0x00u, &dummy_mmio_a, audio::AudioKind::Ac97),
            MakeHdaCtrl(0x1022u, 0x15E3u, 0x0Cu, nullptr, audio::AudioKind::Hda),
            MakeHdaCtrl(0x1002u, 0xAB30u, 0x03u, &dummy_mmio_b, audio::AudioKind::Hda),
        };
        EXPECT_EQ(hda::HdaSelectPreferredController(ctrls, 3ULL, true), 2ULL);
        EXPECT_EQ(hda::HdaSelectPreferredController(ctrls, 3ULL, false), 1ULL);
    }

    EXPECT_EQ(hda::HdaSelectPreferredController(nullptr, 0ULL, false), hda::kHdaNoControllerIndex);
}

void TestHdaCodecQuirksEapdAndJackSense()
{
    // Realtek ALC887 / ALC892 / ALC897 / ALC1150 / ALC1200 / ALC1220 quirks.
    const u32 kRealtekIds[] = {
        0x10EC0887u, 0x10EC0892u, 0x10EC0897u, 0x10EC0900u, 0x10EC0B00u, 0x10EC1200u, 0x10EC1220u,
    };
    for (u32 i = 0u; i < sizeof(kRealtekIds) / sizeof(kRealtekIds[0]); ++i)
    {
        const hda::HdaCodecQuirkEntry q = hda::HdaLookupCodecQuirk(kRealtekIds[i]);
        EXPECT_FALSE(q.is_hdmi_dp_codec);
        EXPECT_TRUE((q.flags & hda::kHdaQuirkEapdEnable) != 0u);
        EXPECT_TRUE((q.flags & hda::kHdaQuirkHpAmpEnable) != 0u);
        EXPECT_TRUE((q.flags & hda::kHdaQuirkMicVref80) != 0u);
        EXPECT_TRUE((q.flags & hda::kHdaQuirkPowerUpD0) != 0u);
        EXPECT_TRUE(hda::HdaShouldEnableEapd(hda::HdaDefaultDevice::Speaker, kRealtekIds[i]));
        EXPECT_TRUE(hda::HdaShouldEnableEapd(hda::HdaDefaultDevice::HpOut, kRealtekIds[i]));
        EXPECT_FALSE(hda::HdaShouldEnableEapd(hda::HdaDefaultDevice::MicIn, kRealtekIds[i]));
    }

    // Conexant & Cirrus quirks + EAPD payload (verb 0x70C bit 1 = 0x02).
    const hda::HdaCodecQuirkEntry cx = hda::HdaLookupCodecQuirk(0x14F1510Fu);
    EXPECT_FALSE(cx.is_hdmi_dp_codec);
    EXPECT_TRUE((cx.flags & hda::kHdaQuirkEapdEnable) != 0u);
    const hda::HdaCodecQuirkEntry cs = hda::HdaLookupCodecQuirk(0x10134208u);
    EXPECT_FALSE(cs.is_hdmi_dp_codec);
    EXPECT_TRUE((cs.flags & hda::kHdaQuirkMicVref50) != 0u);
    EXPECT_EQ(hda::HdaComputeEapdPayload(true), 0x02u);
    EXPECT_EQ(hda::HdaComputeEapdPayload(false), 0x00u);

    // GPU HDMI/DP digital codec classification (NVIDIA / AMD / Intel Display).
    EXPECT_TRUE(hda::HdaIsGpuHdmiCodec(0x10DE00A4u));
    EXPECT_TRUE(hda::HdaIsGpuHdmiCodec(0x1002AA01u));
    EXPECT_TRUE(hda::HdaIsGpuHdmiCodec(0x80862812u));
    EXPECT_FALSE(hda::HdaIsGpuHdmiCodec(0x10EC0897u));
    EXPECT_FALSE(hda::HdaShouldEnableEapd(hda::HdaDefaultDevice::Speaker, 0x10DE00A4u));

    // Pin Widget Control: Speaker=OUT_EN (0x40), HpOut=OUT_EN|HP_EN (0xC0),
    // Realtek MicIn=IN_EN|VREF_80 (0x24), Cirrus MicIn=IN_EN|VREF_50 (0x21),
    // LineIn=IN_EN only (0x20, Hi-Z VREF).
    EXPECT_EQ(hda::HdaComputeOutputPinControl(hda::HdaDefaultDevice::Speaker, 0x10EC1220u), 0x40u);
    EXPECT_EQ(hda::HdaComputeOutputPinControl(hda::HdaDefaultDevice::HpOut, 0x10EC1220u), 0xC0u);
    EXPECT_EQ(hda::HdaComputeInputPinControl(hda::HdaDefaultDevice::MicIn, 0x10EC0897u), 0x24u);
    EXPECT_EQ(hda::HdaComputeInputPinControl(hda::HdaDefaultDevice::MicIn, 0x10134208u), 0x21u);
    EXPECT_EQ(hda::HdaComputeInputPinControl(hda::HdaDefaultDevice::LineIn, 0x10EC0897u), 0x20u);

    // Amp Gain/Mute encoding matches HDA §7.3.3.7.
    EXPECT_EQ(hda::HdaEncodeAmpGainMute(true, false, false, 0x40u), 0xB040u);
    EXPECT_EQ(hda::HdaEncodeAmpGainMute(false, true, false, 0x20u), 0x7020u);
    EXPECT_EQ(hda::HdaEncodeAmpGainMute(true, false, true, 0x00u), 0xB080u);

    // Jack-sense (GET_PIN_SENSE bit 31) headphone-vs-speaker auto-selection:
    //   0x90100010 = internal Speaker (fixed)
    //   0x0221401F = front green 1/8" HpOut (jack)
    //   0x01014010 = rear green 1/8" LineOut (jack)
    //   0x18560010 = GPU HDMI DigitalOtherOut
    constexpr u32 kCfgIntSpeaker = 0x90100010u;
    constexpr u32 kCfgFrontHp = 0x0221401Fu;
    constexpr u32 kCfgRearLineOut = 0x01014010u;
    constexpr u32 kCfgHdmiOut = 0x18560010u;
    constexpr u32 kCfgNoConn = 0x40000000u;

    EXPECT_TRUE(hda::HdaJackPresent(0x80000000u));
    EXPECT_FALSE(hda::HdaJackPresent(0x7FFFFFFFu));

    // Headphones unplugged -> internal Speaker wins over unplugged HpOut & HDMI.
    {
        const hda::HdaPinCandidate pins[3] = {
            MakePin(2u, 0x05u, 0x03u, 0x10DE00A4u, kCfgHdmiOut, true, false),
            MakePin(0u, 0x14u, 0x02u, 0x10EC1220u, kCfgIntSpeaker, false, false),
            MakePin(0u, 0x1Bu, 0x02u, 0x10EC1220u, kCfgFrontHp, true, false),
        };
        EXPECT_EQ(hda::HdaSelectOutputCandidate(pins, 3u), 1);
    }

    // Headphones plugged in (GET_PIN_SENSE bit 31 = 1) -> auto-switches to HpOut!
    {
        const hda::HdaPinCandidate pins[3] = {
            MakePin(2u, 0x05u, 0x03u, 0x10DE00A4u, kCfgHdmiOut, true, false),
            MakePin(0u, 0x14u, 0x02u, 0x10EC1220u, kCfgIntSpeaker, false, false),
            MakePin(0u, 0x1Bu, 0x02u, 0x10EC1220u, kCfgFrontHp, true, true),
        };
        EXPECT_EQ(hda::HdaSelectOutputCandidate(pins, 3u), 2);
    }

    // Desktop board: rear green LineOut plugged, front HpOut unplugged -> picks LineOut.
    {
        const hda::HdaPinCandidate pins[2] = {
            MakePin(0u, 0x1Bu, 0x02u, 0x10EC0897u, kCfgFrontHp, true, false),
            MakePin(0u, 0x14u, 0x02u, 0x10EC0897u, kCfgRearLineOut, true, true),
        };
        EXPECT_EQ(hda::HdaSelectOutputCandidate(pins, 2u), 1);
    }

    // Unconnected GPU HDMI/DP codec alone -> returns -1 (safely skipped!).
    {
        const hda::HdaPinCandidate pins[2] = {
            MakePin(0u, 0x05u, 0x03u, 0x1002AA01u, kCfgHdmiOut, true, false),
            MakePin(0u, 0x06u, 0x03u, 0x1002AA01u, kCfgNoConn, false, false),
        };
        EXPECT_EQ(hda::HdaSelectOutputCandidate(pins, 2u), -1);
    }

    // Connected GPU HDMI/DP monitor with no analog codec -> allowed as last resort.
    {
        const hda::HdaPinCandidate pins[1] = {
            MakePin(0u, 0x05u, 0x03u, 0x1002AA01u, kCfgHdmiOut, true, true),
        };
        EXPECT_EQ(hda::HdaSelectOutputCandidate(pins, 1u), 0);
    }

    // Capture Mic-In routing: plugged front Mic-In > internal Mic-In > Line-In.
    constexpr u32 kCfgRearLineIn = 0x01813020u;
    constexpr u32 kCfgIntMic = 0x90A60020u;
    constexpr u32 kCfgFrontMic = 0x02A19020u;
    {
        const hda::HdaPinCandidate in_pins[3] = {
            MakePin(0u, 0x1Au, 0x08u, 0x10EC0897u, kCfgRearLineIn, true, true),
            MakePin(0u, 0x12u, 0x08u, 0x10EC0897u, kCfgIntMic, false, false),
            MakePin(0u, 0x18u, 0x08u, 0x10EC0897u, kCfgFrontMic, true, true),
        };
        EXPECT_EQ(hda::HdaSelectInputCandidate(in_pins, 3u), 2);
    }
    {
        const hda::HdaPinCandidate in_pins[3] = {
            MakePin(0u, 0x1Au, 0x08u, 0x10EC0897u, kCfgRearLineIn, false, false),
            MakePin(0u, 0x12u, 0x08u, 0x10EC0897u, kCfgIntMic, false, false),
            MakePin(0u, 0x18u, 0x08u, 0x10EC0897u, kCfgFrontMic, true, false),
        };
        EXPECT_EQ(hda::HdaSelectInputCandidate(in_pins, 3u), 1);
    }
}

void TestAlc4080Uac2Parsing()
{
    // OEM USB VID/PID recognition for AM5 / Intel 600-800 series ALC4080 boards.
    EXPECT_TRUE(usb::UsbAudioIsAlc4080Vendor(0x0BDAu)); // Realtek
    EXPECT_TRUE(usb::UsbAudioIsAlc4080Vendor(0x0B05u)); // ASUS
    EXPECT_TRUE(usb::UsbAudioIsAlc4080Vendor(0x0DB0u)); // MSI
    EXPECT_TRUE(usb::UsbAudioIsAlc4080Vendor(0x1462u)); // MSI alt
    EXPECT_TRUE(usb::UsbAudioIsAlc4080Vendor(0x0414u)); // Gigabyte
    EXPECT_FALSE(usb::UsbAudioIsAlc4080Vendor(0x8086u));

    EXPECT_TRUE(usb::UsbAudioIsKnownAlc4080Device(0x0BDAu, 0x402Eu));
    EXPECT_TRUE(usb::UsbAudioIsKnownAlc4080Device(0x0B05u, 0x1996u));
    EXPECT_TRUE(usb::UsbAudioIsKnownAlc4080Device(0x0DB0u, 0x0D64u));
    EXPECT_TRUE(usb::UsbAudioIsKnownAlc4080Device(0x1462u, 0x7D25u));
    EXPECT_TRUE(usb::UsbAudioIsKnownAlc4080Device(0x0414u, 0xA00Eu));
    EXPECT_FALSE(usb::UsbAudioIsKnownAlc4080Device(0x1234u, 0x5678u));

    // Synthetic Realtek ALC4080 UAC 2.0 full-duplex Configuration Descriptor:
    //   Config(9) + IAD(8) + AC_IF(9) + AC_HDR(9) + CLK_SRC#40(8) + CLK_SRC#41(8)
    //   + CLK_SEL#50(9) + IT#1(17) + FU#2(18) + OT#3(12) + IT#4(17) + OT#5(12) = 136
    //   AS1_alt0(9) + AS1_alt1_24b(38) + AS1_alt2_16b(38) = 85
    //   AS2_alt0(9) + AS2_alt1_32b(38) = 47
    //   Total = 268 bytes (0x010C).
    static constexpr u8 kAlc4080Config[] = {
        // Configuration Descriptor (9 bytes, wTotalLength = 268 = 0x010C)
        0x09,
        0x02,
        0x0C,
        0x01,
        0x03,
        0x01,
        0x00,
        0x80,
        0x32,
        // IAD (8 bytes, Audio Function, UAC 2.0 protocol 0x20)
        0x08,
        0x0B,
        0x00,
        0x03,
        0x01,
        0x00,
        0x20,
        0x00,
        // Interface 0: Audio Control (protocol = 0x20)
        0x09,
        0x04,
        0x00,
        0x00,
        0x00,
        0x01,
        0x01,
        0x20,
        0x00,
        // CS_INTERFACE: UAC2 AC Header (9 bytes, bcdADC=0x0200, cat=0x01, wTotalLength=110)
        0x09,
        0x24,
        0x01,
        0x00,
        0x02,
        0x01,
        0x6E,
        0x00,
        0x00,
        // CS_INTERFACE: Clock Source (0x0A, ID=40, attr=0x03 prog, ctrl=0x07 freq RW + valid RO)
        0x08,
        0x24,
        0x0A,
        40,
        0x03,
        0x07,
        0x00,
        0x00,
        // CS_INTERFACE: Clock Source (0x0A, ID=41, attr=0x01 fixed, ctrl=0x05 freq RO + valid RO)
        0x08,
        0x24,
        0x0A,
        41,
        0x01,
        0x05,
        0x00,
        0x00,
        // CS_INTERFACE: Clock Selector (0x0B, ID=50, bNrInPins=2, pins={40, 41}, ctrl=0x03 RW)
        0x09,
        0x24,
        0x0B,
        50,
        0x02,
        40,
        41,
        0x03,
        0x00,
        // CS_INTERFACE: UAC2 Input Terminal (0x02, 17 bytes, ID=1, USB Streaming 0x0101, clk=50, 2ch)
        0x11,
        0x24,
        0x02,
        0x01,
        0x01,
        0x01,
        0x00,
        50,
        0x02,
        0x03,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        // CS_INTERFACE: UAC2 Feature Unit (0x06, 18 bytes, ID=2, src=1, ch0=0x0F Mute+Vol RW)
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
        // CS_INTERFACE: UAC2 Output Terminal (0x03, 12 bytes, ID=3, Headphones 0x0302, src=2, clk=50)
        0x0C,
        0x24,
        0x03,
        0x03,
        0x02,
        0x03,
        0x00,
        0x02,
        50,
        0x00,
        0x00,
        0x00,
        // CS_INTERFACE: UAC2 Input Terminal (0x02, 17 bytes, ID=4, Microphone 0x0201, clk=41, 2ch)
        0x11,
        0x24,
        0x02,
        0x04,
        0x01,
        0x02,
        0x00,
        41,
        0x02,
        0x03,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        // CS_INTERFACE: UAC2 Output Terminal (0x03, 12 bytes, ID=5, USB Streaming 0x0101, src=4, clk=41)
        0x0C,
        0x24,
        0x03,
        0x05,
        0x01,
        0x01,
        0x00,
        0x04,
        41,
        0x00,
        0x00,
        0x00,
        // Interface 1 alt 0: Playback zero-bandwidth
        0x09,
        0x04,
        0x01,
        0x00,
        0x00,
        0x01,
        0x02,
        0x20,
        0x00,
        // Interface 1 alt 1: Playback 24-bit / 4B subslot stereo
        0x09,
        0x04,
        0x01,
        0x01,
        0x01,
        0x01,
        0x02,
        0x20,
        0x00,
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
        0x06,
        0x24,
        0x02,
        0x01,
        0x04,
        0x18,
        0x07,
        0x05,
        0x01,
        0x05,
        0x80,
        0x01,
        0x01,
        // Interface 1 alt 2: Playback 16-bit / 2B subslot stereo (preferred!)
        0x09,
        0x04,
        0x01,
        0x02,
        0x01,
        0x01,
        0x02,
        0x20,
        0x00,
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
        0x06,
        0x24,
        0x02,
        0x01,
        0x02,
        0x10,
        0x07,
        0x05,
        0x01,
        0x05,
        0xC0,
        0x00,
        0x01,
        // Interface 2 alt 0: Capture zero-bandwidth
        0x09,
        0x04,
        0x02,
        0x00,
        0x00,
        0x01,
        0x02,
        0x20,
        0x00,
        // Interface 2 alt 1: Capture 32-bit / 4B subslot stereo (linked to OT#5 -> clk 41)
        0x09,
        0x04,
        0x02,
        0x01,
        0x01,
        0x01,
        0x02,
        0x20,
        0x00,
        0x10,
        0x24,
        0x01,
        0x05,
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
        0x06,
        0x24,
        0x02,
        0x01,
        0x04,
        0x20,
        0x07,
        0x05,
        0x82,
        0x05,
        0x80,
        0x01,
        0x01,
    };
    static_assert(sizeof(kAlc4080Config) == 268u, "ALC4080 synthetic config descriptor size mismatch");

    usb::UsbAudioDescriptorInfo info{};
    ASSERT_TRUE(usb::UsbAudioParseConfigDescriptor(kAlc4080Config, sizeof(kAlc4080Config), &info));
    EXPECT_EQ(static_cast<u8>(info.version), static_cast<u8>(usb::UsbAudioVersion::Uac2));
    EXPECT_EQ(info.bcd_adc, 0x0200u);
    EXPECT_EQ(info.ac_category, 0x01u);

    // Clock Sources (0x0A)
    EXPECT_EQ(info.clock_source_count, 2u);
    const usb::UsbAudioClockSource* cs40 = usb::UsbAudioFindClockSource(info, 40u);
    const usb::UsbAudioClockSource* cs41 = usb::UsbAudioFindClockSource(info, 41u);
    ASSERT_TRUE(cs40 != nullptr);
    ASSERT_TRUE(cs41 != nullptr);
    EXPECT_EQ(cs40->attributes, 0x03u);
    EXPECT_TRUE(cs40->freq_readable);
    EXPECT_TRUE(cs40->freq_writable);
    EXPECT_TRUE(cs40->validity_readable);
    EXPECT_EQ(cs41->attributes, 0x01u);
    EXPECT_TRUE(cs41->freq_readable);
    EXPECT_FALSE(cs41->freq_writable);

    // Clock Selector (0x0B) & resolution through selector -> Clock Source 40
    EXPECT_EQ(info.clock_selector_count, 1u);
    const usb::UsbAudioClockSelector* sel50 = usb::UsbAudioFindClockSelector(info, 50u);
    ASSERT_TRUE(sel50 != nullptr);
    EXPECT_EQ(sel50->pin_count, 2u);
    EXPECT_EQ(sel50->source_ids[0], 40u);
    EXPECT_EQ(sel50->source_ids[1], 41u);
    EXPECT_TRUE(sel50->selector_writable);
    EXPECT_EQ(usb::UsbAudioResolveClockSourceId(info, 50u), 40u);
    EXPECT_EQ(usb::UsbAudioResolveClockSourceId(info, 41u), 41u);

    // Input / Output Terminals (0x02 / 0x03) carry bCSourceID & channel config
    EXPECT_EQ(info.terminal_count, 4u);
    const usb::UsbAudioTerminal* it1 = usb::UsbAudioFindTerminal(info, 1u);
    const usb::UsbAudioTerminal* ot3 = usb::UsbAudioFindTerminal(info, 3u);
    const usb::UsbAudioTerminal* ot5 = usb::UsbAudioFindTerminal(info, 5u);
    ASSERT_TRUE(it1 != nullptr);
    ASSERT_TRUE(ot3 != nullptr);
    ASSERT_TRUE(ot5 != nullptr);
    EXPECT_EQ(it1->clock_source_id, 50u);
    EXPECT_EQ(it1->channel_config, 0x03u);
    EXPECT_EQ(ot3->type, usb::kUacTermHeadphones);
    EXPECT_EQ(ot3->clock_source_id, 50u);
    EXPECT_EQ(ot5->clock_source_id, 41u);

    // Playback prefers stereo 16-bit alt 2 and resolves clock through selector 50 -> 40.
    EXPECT_TRUE(info.playback.valid);
    EXPECT_EQ(info.playback.alt_setting, 2u);
    EXPECT_EQ(info.playback.bit_resolution, 16u);
    EXPECT_EQ(info.playback.subslot_bytes, 2u);
    EXPECT_EQ(info.playback.format_type, usb::kUacFormatTypeI);
    EXPECT_EQ(info.playback.bm_formats, usb::kUac2FormatPcmBit);
    EXPECT_EQ(info.playback.clock_source_id, 40u);

    // Capture parses 32-bit / 4B subslot Type-I format and resolves clock 41.
    EXPECT_TRUE(info.capture.valid);
    EXPECT_TRUE(info.capture.is_capture);
    EXPECT_EQ(info.capture.ep_addr, 0x82u);
    EXPECT_EQ(info.capture.bit_resolution, 32u);
    EXPECT_EQ(info.capture.subslot_bytes, 4u);
    EXPECT_EQ(info.capture.clock_source_id, 41u);

    // Malformed Clock Selector (bNrInPins=4 exceeds bLength=8) rejected cleanly.
    static constexpr u8
        kBadClockSelector[] =
            {
                0x09, 0x02, 0x23, 0x00, 0x01, 0x01, 0x00, 0x80, 0x32, 0x09, 0x04, 0x00,
                0x00, 0x00, 0x01, 0x01, 0x20, 0x00, 0x09, 0x24, 0x01, 0x00, 0x02, 0x01,
                0x11, 0x00, 0x00, 0x08, 0x24, 0x0B, 50,   0x04, 40,   41,   0x03, // needs 7+4=11 bytes, bLength=8
            };
    static_assert(sizeof(kBadClockSelector) == 35u, "bad clock selector size");
    usb::UsbAudioDescriptorInfo bad_info{};
    EXPECT_FALSE(usb::UsbAudioParseConfigDescriptor(kBadClockSelector, sizeof(kBadClockSelector), &bad_info));

    // Malformed UAC2 Type-I AudioFormat (bBitResolution=32 > bSubslotSize=2 * 8) rejected.
    static constexpr u8 kBadFormatType[] = {
        0x09, 0x02, 0x41, 0x00, 0x02, 0x01, 0x00, 0x80, 0x32, 0x09, 0x04, 0x00, 0x00, 0x00, 0x01,
        0x01, 0x20, 0x00, 0x09, 0x24, 0x01, 0x00, 0x02, 0x01, 0x09, 0x00, 0x00, 0x09, 0x04, 0x01,
        0x01, 0x01, 0x01, 0x02, 0x20, 0x00, 0x10, 0x24, 0x01, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x00, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x06, 0x24, 0x02, 0x01, 0x02, 0x20, // subslot=2B (16 bits), bit_res=32 -> invalid!
        0x07, 0x05, 0x01, 0x05, 0xC0, 0x00, 0x01,
    };
    static_assert(sizeof(kBadFormatType) == 65u, "bad format type size");
    EXPECT_FALSE(usb::UsbAudioParseConfigDescriptor(kBadFormatType, sizeof(kBadFormatType), &bad_info));
}

void TestZen45AndIntelThermalMath()
{
    // AMD Zen 4/5 THM_TCON_CUR_TMP: CurTmpTjSel bit 19 (-49 C range select).
    const u32 raw_75c_normal = 600u << arch::kZenCurTmpShift; // 600 * 0.125 = 75.0 C
    const u32 raw_75c_shifted = raw_75c_normal | arch::kZenCurTmpRangeSelBit;
    EXPECT_EQ(arch::DecodeZenCurTmpMilliC(raw_75c_normal), 75000);
    EXPECT_EQ(arch::DecodeZenCurTmpMilliC(raw_75c_shifted), 75000 - 49000);
    EXPECT_EQ(arch::DecodeZenCurTmpMilliC(raw_75c_shifted), csm::ZenTempMilliC(raw_75c_shifted));
    // Sub-zero result with bit 19 set (e.g. 200 * 0.125 - 49 = -24.0 C) clamps to 0 C.
    const i32 neg_mc = arch::DecodeZenCurTmpMilliC((200u << arch::kZenCurTmpShift) | arch::kZenCurTmpRangeSelBit);
    EXPECT_EQ(neg_mc, -24000);
    EXPECT_EQ(csm::MilliCToWholeC(neg_mc), 0u);

    // Zen 4 (Family 19h Raphael 0x61 / Genoa 0x11) and Zen 5 (Family 1Ah 9900X3D)
    // CCD THM_DIE_TEMP SMN offsets use 0x00059B08 + ccd*4; Zen 2/3 uses 0x00059954.
    EXPECT_TRUE(arch::ZenUsesZen45CcdLayout(0x1Au, 0x44u));
    EXPECT_TRUE(arch::ZenUsesZen45CcdLayout(0x19u, 0x61u));
    EXPECT_TRUE(arch::ZenUsesZen45CcdLayout(0x19u, 0x11u));
    EXPECT_FALSE(arch::ZenUsesZen45CcdLayout(0x19u, 0x21u)); // Vermeer (Zen 3)
    EXPECT_EQ(arch::ZenCcdTempSmnOffset(0x1Au, 0x44u, 0u), 0x00059B08u);
    EXPECT_EQ(arch::ZenCcdTempSmnOffset(0x1Au, 0x44u, 1u), 0x00059B0Cu);
    EXPECT_EQ(arch::ZenCcdTempSmnOffset(0x19u, 0x21u, 0u), 0x00059954u);
    EXPECT_EQ(arch::ZenCcdTempSmnOffset(0x1Au, 0x44u, 8u), 0u); // OOB CCD index
    EXPECT_EQ(arch::ZenCcdTempSmnOffset(0x15u, 0x00u, 0u), 0u); // Pre-Zen unsupported

    // CCD THM_DIE_TEMP bit 11 valid + 0.125 C/LSB - 49 C:
    //   50.0 C -> (50 + 49) * 8 = 792 = 0x318 -> with bit 11: 0x0B18
    //   95.0 C -> (95 + 49) * 8 = 1152 = 0x480 -> with bit 11: 0x0C80
    i32 ccd_mc = 0;
    EXPECT_TRUE(arch::DecodeZenCcdTempMilliC(0x00000B18u, &ccd_mc));
    EXPECT_EQ(ccd_mc, 50000);
    EXPECT_TRUE(arch::DecodeZenCcdTempMilliC(0x00000C80u, &ccd_mc));
    EXPECT_EQ(ccd_mc, 95000);
    EXPECT_FALSE(arch::DecodeZenCcdTempMilliC(0x00000318u, &ccd_mc)); // bit 11 clear
    EXPECT_FALSE(arch::DecodeZenCcdTempMilliC(0x00000000u, &ccd_mc));
    EXPECT_FALSE(arch::DecodeZenCcdTempMilliC(0xFFFFFFFFu, &ccd_mc));

    // Intel 6th-15th Gen MSR thermal decode (TjMax 100 C / 105 C Arrow Lake).
    EXPECT_TRUE(arch::IntelThermalFamilySupported(0x06u));
    EXPECT_FALSE(arch::IntelThermalFamilySupported(0x1Au));
    bool tj_valid = false;
    EXPECT_EQ(arch::DecodeIntelTjMax(105ULL << 16u, &tj_valid), 105u);
    EXPECT_TRUE(tj_valid);
    EXPECT_EQ(arch::DecodeIntelTjMax(0ULL, &tj_valid), 100u);
    EXPECT_FALSE(tj_valid);

    // Valid bit 31 set, distance 35 C from 105 C TjMax -> 70 C, throttle clear.
    const u64 msr_70c = (1ULL << 31u) | (35ULL << 16u);
    const arch::IntelThermDecoded d70 = arch::DecodeIntelThermStatus(msr_70c, 105u);
    EXPECT_TRUE(d70.valid);
    EXPECT_EQ(d70.temp_c, 70u);
    EXPECT_FALSE(d70.throttling);
    EXPECT_FALSE(d70.critical);

    // Valid bit 31 set, distance 0 C, throttle bit 0 + critical bit 10 set.
    const u64 msr_hot = (1ULL << 31u) | (1ULL << 10u) | 1ULL;
    const arch::IntelThermDecoded dhot = arch::DecodeIntelThermStatus(msr_hot, 100u);
    EXPECT_TRUE(dhot.valid);
    EXPECT_EQ(dhot.temp_c, 100u);
    EXPECT_TRUE(dhot.throttling);
    EXPECT_TRUE(dhot.critical);

    // Valid bit 31 clear -> invalid reading (honesty contract).
    const arch::IntelThermDecoded dinv = arch::DecodeIntelThermStatus(35ULL << 16u, 100u);
    EXPECT_FALSE(dinv.valid);

    // ACPI _TZ / _TMP deci-Kelvin -> C conversion & sentinel rejection.
    i32 tz_mc = 0;
    EXPECT_TRUE(arch::DecodeAcpiThermalZoneMilliC(2732ULL, &tz_mc));
    EXPECT_EQ(tz_mc, 0);
    EXPECT_TRUE(arch::DecodeAcpiThermalZoneMilliC(3182ULL, &tz_mc));
    EXPECT_EQ(tz_mc, 45000);
    EXPECT_TRUE(arch::DecodeAcpiThermalZoneMilliC(3732ULL, &tz_mc));
    EXPECT_EQ(tz_mc, 100000);
    EXPECT_FALSE(arch::DecodeAcpiThermalZoneMilliC(0ULL, &tz_mc));
    EXPECT_FALSE(arch::DecodeAcpiThermalZoneMilliC(1000ULL, &tz_mc));
    EXPECT_FALSE(arch::DecodeAcpiThermalZoneMilliC(9999ULL, &tz_mc));
    EXPECT_FALSE(arch::DecodeAcpiThermalZoneMilliC(0xFFFFFFFFULL, &tz_mc));
}

void TestAcpiBixTmpAndFadtCapabilities()
{
    // ACPI _TMP deci-Kelvin helpers in acpi_power.h.
    i32 whole_c = 0;
    i32 milli_c = 0;
    EXPECT_TRUE(acpi::AcpiDeciKelvinToWholeC(3182ULL, &whole_c));
    EXPECT_EQ(whole_c, 45);
    EXPECT_TRUE(acpi::AcpiDeciKelvinToMilliC(3000ULL, &milli_c));
    EXPECT_EQ(milli_c, 26800);
    EXPECT_FALSE(acpi::AcpiDeciKelvinToWholeC(0xFFFFFFFFULL, &whole_c));

    // ACPI 5.0+ _BIX (index 0 = Revision, shifted +1 vs _BIF, index 8 = Cycle Count)
    // mWh battery discharging at 12000 mW, 30000 / 50000 mWh remaining = 60%, 87 cycles.
    const u64 bix_mwh[10] = {
        0ULL,     // [0] Revision = 0
        0ULL,     // [1] Power Unit = 0 (mWh/mW)
        55000ULL, // [2] Design Capacity (mWh)
        50000ULL, // [3] Last Full Charge Capacity (mWh)
        1ULL,     // [4] Battery Technology (rechargeable)
        11400ULL, // [5] Design Voltage (mV)
        5000ULL,  // [6] Warning capacity
        2000ULL,  // [7] Low capacity
        87ULL,    // [8] Cycle Count
        95000ULL, // [9] Measurement Accuracy
    };
    const u64 bst_discharging[4] = {0x01ULL, 12000ULL, 30000ULL, 11200ULL};

    acpi::AcpiBatteryInfoDecoded bix_info{};
    ASSERT_TRUE(acpi::AcpiDecodeBatteryBix(bix_mwh, 10u, &bix_info));
    EXPECT_TRUE(bix_info.from_bix);
    EXPECT_EQ(bix_info.power_unit, 0u);
    EXPECT_EQ(bix_info.design_cap, 55000u);
    EXPECT_EQ(bix_info.last_full_cap, 50000u);
    EXPECT_EQ(bix_info.design_voltage_mv, 11400u);
    EXPECT_EQ(bix_info.cycle_count, 87u);

    acpi::AcpiBatteryReading reading{};
    ASSERT_TRUE(acpi::AcpiComposeBatteryReading(bix_info, bst_discharging, 4u, &reading));
    EXPECT_TRUE(reading.from_bix);
    EXPECT_TRUE(reading.cycle_count_valid);
    EXPECT_EQ(reading.cycle_count, 87u);
    EXPECT_EQ(static_cast<u8>(reading.status), static_cast<u8>(acpi::AcpiBatStatus::Discharging));
    EXPECT_EQ(reading.percent, 60u);
    EXPECT_EQ(reading.rate_mw, -12000);
    EXPECT_EQ(reading.voltage_mv, 11200u);
    EXPECT_EQ(reading.design_mwh, 55000u);
    EXPECT_EQ(reading.full_mwh, 50000u);

    // _BIX mAh-based battery (PowerUnit == 1) charging at 2000 mA @ 15000 mV -> +30000 mW.
    const u64 bix_mah[9] = {1ULL, 1ULL, 4000ULL, 4000ULL, 1ULL, 15000ULL, 400ULL, 200ULL, 0xFFFFFFFFULL};
    const u64 bst_charging[4] = {0x02ULL, 2000ULL, 3000ULL, 15000ULL};
    ASSERT_TRUE(acpi::AcpiDecodeBatteryBix(bix_mah, 9u, &bix_info));
    ASSERT_TRUE(acpi::AcpiComposeBatteryReading(bix_info, bst_charging, 4u, &reading));
    EXPECT_FALSE(reading.cycle_count_valid); // 0xFFFFFFFF unknown sentinel
    EXPECT_EQ(static_cast<u8>(reading.status), static_cast<u8>(acpi::AcpiBatStatus::Charging));
    EXPECT_EQ(reading.percent, 75u);
    EXPECT_EQ(reading.rate_mw, 30000);
    EXPECT_EQ(reading.design_mwh, 60000u);
    EXPECT_EQ(reading.full_mwh, 60000u);

    // Legacy _BIF still decodes identically (no revision shift).
    const u64 bif_pkg[5] = {0ULL, 40000ULL, 40000ULL, 1ULL, 11100ULL};
    const u64 bst_full[4] = {0x00ULL, 0ULL, 39600ULL, 11400ULL};
    acpi::AcpiBatteryInfoDecoded bif_info{};
    ASSERT_TRUE(acpi::AcpiDecodeBatteryBif(bif_pkg, 5u, &bif_info));
    EXPECT_FALSE(bif_info.from_bix);
    ASSERT_TRUE(acpi::AcpiComposeBatteryReading(bif_info, bst_full, 4u, &reading));
    EXPECT_EQ(static_cast<u8>(reading.status), static_cast<u8>(acpi::AcpiBatStatus::Full));
    EXPECT_EQ(reading.percent, 99u);
    EXPECT_FALSE(reading.from_bix);

    // Truncated _BIX (< 6) rejected cleanly.
    EXPECT_FALSE(acpi::AcpiDecodeBatteryBix(bix_mwh, 5u, &bix_info));

    // FADT LOW_POWER_S0_IDLE_CAPABLE (S0ix) + fixed power-button readiness.
    u8 fadt[116] = {};
    fadt[acpi::kAcpiFadtOffsetPmProfile] = 2u;                      // Mobile
    const u32 s0ix_fixed_flags = acpi::kAcpiFadtFlagLowPowerS0Idle; // bit 21 set, PWR_BUTTON bit 4 clear (fixed)
    fadt[acpi::kAcpiFadtOffsetFlags + 0u] = static_cast<u8>(s0ix_fixed_flags & 0xFFu);
    fadt[acpi::kAcpiFadtOffsetFlags + 1u] = static_cast<u8>((s0ix_fixed_flags >> 8u) & 0xFFu);
    fadt[acpi::kAcpiFadtOffsetFlags + 2u] = static_cast<u8>((s0ix_fixed_flags >> 16u) & 0xFFu);
    fadt[acpi::kAcpiFadtOffsetFlags + 3u] = static_cast<u8>((s0ix_fixed_flags >> 24u) & 0xFFu);

    acpi::AcpiPowerCapabilities caps{};
    ASSERT_TRUE(acpi::AcpiDecodeFadtPowerFlags(fadt, sizeof(fadt), /*pm1_evt_present=*/true, &caps));
    EXPECT_TRUE(caps.fadt_valid);
    EXPECT_EQ(caps.preferred_pm_profile, 2u);
    EXPECT_TRUE(caps.s0ix_capable);
    EXPECT_FALSE(caps.hw_reduced_acpi);
    EXPECT_FALSE(caps.control_method_pwr_btn);
    EXPECT_TRUE(caps.fixed_power_button_ready);
    EXPECT_TRUE(caps.fixed_sleep_button_ready);

    // Control-method power button (bit 4) + HW_REDUCED_ACPI (bit 20) -> fixed power button NOT ready.
    const u32 hw_red_flags = acpi::kAcpiFadtFlagLowPowerS0Idle | acpi::kAcpiFadtFlagHwReducedAcpi |
                             acpi::kAcpiFadtFlagPwrButtonControlMethod | acpi::kAcpiFadtFlagSlpButtonControlMethod;
    fadt[acpi::kAcpiFadtOffsetFlags + 0u] = static_cast<u8>(hw_red_flags & 0xFFu);
    fadt[acpi::kAcpiFadtOffsetFlags + 1u] = static_cast<u8>((hw_red_flags >> 8u) & 0xFFu);
    fadt[acpi::kAcpiFadtOffsetFlags + 2u] = static_cast<u8>((hw_red_flags >> 16u) & 0xFFu);
    fadt[acpi::kAcpiFadtOffsetFlags + 3u] = static_cast<u8>((hw_red_flags >> 24u) & 0xFFu);
    ASSERT_TRUE(acpi::AcpiDecodeFadtPowerFlags(fadt, sizeof(fadt), /*pm1_evt_present=*/true, &caps));
    EXPECT_TRUE(caps.s0ix_capable);
    EXPECT_TRUE(caps.hw_reduced_acpi);
    EXPECT_TRUE(caps.control_method_pwr_btn);
    EXPECT_FALSE(caps.fixed_power_button_ready);
    EXPECT_FALSE(caps.fixed_sleep_button_ready);

    // Truncated FADT (< 116 bytes) rejected cleanly.
    EXPECT_FALSE(acpi::AcpiDecodeFadtPowerFlags(fadt, 112u, true, &caps));
}

} // namespace

int main()
{
    TestHdaControllerPrioritization();
    TestHdaCodecQuirksEapdAndJackSense();
    TestAlc4080Uac2Parsing();
    TestZen45AndIntelThermalMath();
    TestAcpiBixTmpAndFadtCapabilities();
    return finish_main("hda_thermal_wave23");
}
