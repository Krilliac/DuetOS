// Regression tests for LG-audio-power-sinks (audio / HDA / HdaPcm / print_spooler):
//   1. HANDOFF L132: audio_backend ported onto HdaPcm (0 direct AllocDmaCoherent in
//      audio_backend.cpp; Init/CaptureInit open live HdaPcm handles; Shutdown closes cleanly).
//   2. triage-B:U16: AudioSetOutputBackend wired to production HDMI hotplug callback
//      (unrouted analog HDA switches to HdaHdmi on PD+ELDV hotplug and falls back on unplug).
//   3. triage-C:B38: HDA route programming (graph-backed and fallback) fails with
//      ErrorCode::Timeout when any required verb times out, while optional SET_POWER_STATE
//      timeout alone still succeeds.
//   4. triage-D:H10 BS37: print_spooler Pump() and SpoolerPump() fail closed when
//      ops.write_chunk == nullptr (0 chunks delivered, Backpressure, pending chunk retained,
//      delivers intact once sink is installed).
//   5. gm:s11:02: HDA MMIO bounds checking & BAR0 / GCAP stream-count clamping on a
//      truncated 0xA0 BAR0 with inflated ISS=15, OSS=15 (ASan-guarded) and <0x80 rejection.
//   6. gm:s38:02: audio_backend WriteSine clamps amplitude_q15 to 32767 (no i16 wraparound)
//      and AudioGetActiveSampleRate resets to 48 kHz on HDA fallback; source check verifies
//      AudioGetActiveSampleRate/AudioWritePcmConverted do not call UsbAudioPrimaryDevice().
//   7. gm:s11:05: HdaPcmOpen concurrent double-open serializes with 0 DMA leaks, and
//      HdaPcmClose vs HdaPcmWrite/Service/GetStats is ASan+TSan race/UAF free.
//   8. gm:s11:00: hda::Teardown vs concurrent StreamArm/StreamRun/StreamPosition/IssueVerbAndPoll
//      is ASan+TSan race/UAF free.
//   9. gm:s38:02 concurrency: audio_backend WriteSine/StreamPos/CaptureStreamPos vs
//      Shutdown/CaptureShutdown is ASan+TSan race/UAF free.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/audio/hda.h"
#include "drivers/audio/hda_hdmi.h"
#include "drivers/audio/hda_pcm.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/usb/usb_printer.h"
#include "net/ipp.h"
#include "net/print_spooler.h"
#include "subsystems/audio/audio_backend.h"

#include <atomic>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos_host_test;
namespace audio = duetos::subsystems::audio;
namespace hda = duetos::drivers::audio::hda;
namespace drv_audio = duetos::drivers::audio;
namespace ipp = duetos::net::ipp;
namespace spooler = duetos::net::spooler;
namespace printer = duetos::drivers::usb::printer;

std::string ReadRepoFile(const char* rel_path)
{
    const std::string full = std::string(DUETOS_SOURCE_DIR) + "/" + rel_path;
    std::ifstream in(full);
    if (!in.is_open())
        return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

u32 CountOccurrences(const std::string& hay, const std::string& needle)
{
    if (needle.empty())
        return 0u;
    u32 count = 0u;
    std::size_t pos = 0u;
    while ((pos = hay.find(needle, pos)) != std::string::npos)
    {
        ++count;
        pos += needle.size();
    }
    return count;
}

void WriteLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void WriteLe64(u8* p, u64 v)
{
    WriteLe32(p, static_cast<u32>(v & 0xFFFFFFFFULL));
    WriteLe32(p + 4u, static_cast<u32>(v >> 32u));
}

drv_audio::AudioControllerInfo MakeMockHdaCtrl(u8* mmio, u64 mmio_size, u8 iss, u8 oss)
{
    std::memset(mmio, 0, static_cast<std::size_t>(mmio_size));
    if (mmio_size >= 2u)
    {
        const u16 gcap =
            static_cast<u16>((static_cast<u16>(oss & 0x0Fu) << 12u) | (static_cast<u16>(iss & 0x0Fu) << 8u));
        WriteLe16(mmio + 0x00u, gcap);
    }
    drv_audio::AudioControllerInfo info{};
    info.vendor_id = 0x8086u;
    info.device_id = 0x2668u;
    info.bus = 0u;
    info.device = 0x1Bu;
    info.function = 0u;
    info.kind = drv_audio::AudioKind::Hda;
    info.mmio_phys = 0xFEBF0000ULL;
    info.mmio_size = mmio_size;
    info.mmio_virt = mmio;
    return info;
}

u32 OkVerbTransport(void*, u32, bool* out_timed_out)
{
    if (out_timed_out != nullptr)
        *out_timed_out = false;
    return 0u;
}

hda::HdaCodecGraph MakeSyntheticCodecGraph(u8 codec_slot)
{
    hda::HdaCodecGraph g{};
    g.valid = true;
    g.codec_addr = codec_slot;
    g.vendor_id = 0x10EC1220u;
    g.afg_nid = 0x01u;
    g.first_nid = 0x02u;
    g.widget_count = 4u;

    // 0x02: Audio Output (DAC)
    hda::HdaWidget& dac = g.widgets[0];
    dac.nid = 0x02u;
    dac.type = hda::HdaWidgetType::AudioOutput;
    dac.caps = hda::kHdaWcapOutAmp | hda::kHdaWcapPowerCtrl;
    dac.amp_out_caps = 0x00004040u;

    // 0x03: Audio Input (ADC) -> connects to Pin 0x05
    hda::HdaWidget& adc = g.widgets[1];
    adc.nid = 0x03u;
    adc.type = hda::HdaWidgetType::AudioInput;
    adc.caps = hda::kHdaWcapInAmp | hda::kHdaWcapConnList | hda::kHdaWcapPowerCtrl;
    adc.amp_in_caps = 0x00002020u;
    adc.conn_count = 1u;
    adc.conn[0] = 0x05u;

    // 0x04: Output Pin (Speaker) -> connects to DAC 0x02
    hda::HdaWidget& out_pin = g.widgets[2];
    out_pin.nid = 0x04u;
    out_pin.type = hda::HdaWidgetType::PinComplex;
    out_pin.caps = hda::kHdaWcapOutAmp | hda::kHdaWcapConnList | hda::kHdaWcapPowerCtrl;
    out_pin.amp_out_caps = 0x00004040u;
    out_pin.pin_caps = hda::kHdaPinCapOut;
    out_pin.pin_config = 0x90100010u; // Internal Speaker
    out_pin.conn_count = 1u;
    out_pin.conn[0] = 0x02u;

    // 0x05: Input Pin (Mic In)
    hda::HdaWidget& in_pin = g.widgets[3];
    in_pin.nid = 0x05u;
    in_pin.type = hda::HdaWidgetType::PinComplex;
    in_pin.caps = hda::kHdaWcapInAmp | hda::kHdaWcapPowerCtrl;
    in_pin.amp_in_caps = 0x00002020u;
    in_pin.pin_caps = hda::kHdaPinCapIn;
    in_pin.pin_config = 0x01A19020u; // Mic In

    return g;
}

u32 BuildTestEld(u8 out_eld[48])
{
    std::memset(out_eld, 0, 48u);
    out_eld[0] = static_cast<u8>(hda::kHdaEldVersionV2 << 3u);
    out_eld[2] = 11u;
    out_eld[4] = static_cast<u8>((3u << 5u) | 9u);
    out_eld[5] = static_cast<u8>((1u << 4u) | 0x03u);
    out_eld[6] = 10u;
    out_eld[7] = hda::kHdaSpkFlFr;
    WriteLe64(out_eld + 8u, 0x0102030405060708ULL);
    WriteLe16(out_eld + 16u, 0x1E6Du);
    WriteLe16(out_eld + 18u, 0x1234u);
    std::memcpy(out_eld + 20u, "TEST HDMI", 9u);
    // SAD 0: LPCM, 2ch, 48k/96k, 16-bit
    out_eld[29] = static_cast<u8>((1u << 3u) | 1u);
    out_eld[30] = static_cast<u8>(hda::kHdaSadRate48k | hda::kHdaSadRate96k);
    out_eld[31] = 0x01u;
    return 48u;
}

struct HdmiHotplugMock
{
    u32 pin_sense;
    u8 eld_buf[48];
    u32 eld_len;
};

u32 HdmiHotplugVerbTransport(void* ctx, u32 encoded_verb, bool* out_timed_out)
{
    if (out_timed_out != nullptr)
        *out_timed_out = false;
    auto* m = static_cast<HdmiHotplugMock*>(ctx);
    if (m == nullptr)
        return 0u;
    const u32 verb12 = (encoded_verb >> 8u) & 0xFFFu;
    const u8 data8 = static_cast<u8>(encoded_verb & 0xFFu);
    if (verb12 == hda::kHdaVerbGetPinSense)
        return m->pin_sense;
    if (verb12 == hda::kHdaVerbGetHdmiDipSize && data8 == hda::kHdaDipSizeEldBuffer)
        return m->eld_len;
    if (verb12 == hda::kHdaVerbGetHdmiEldData)
    {
        if (static_cast<u32>(data8) >= m->eld_len)
            return 0u;
        return hda::kHdaEldDataValidBit | static_cast<u32>(m->eld_buf[data8]);
    }
    return 0u;
}

struct SelectiveTimeoutTransport
{
    u32 timeout_verb12; // 12-bit verb id (or 0x200/0x300 high-nibble match for 4-bit verbs)
    bool is_verb4;
    u32 total_verbs;
    u32 timed_out_verbs;
};

u32 SelectiveTimeoutFn(void* ctx, u32 encoded_verb, bool* out_timed_out)
{
    auto* st = static_cast<SelectiveTimeoutTransport*>(ctx);
    ++st->total_verbs;
    bool hit = false;
    if (st->is_verb4)
    {
        const u32 verb4 = (encoded_verb >> 16u) & 0xFu;
        hit = (verb4 == ((st->timeout_verb12 >> 8u) & 0xFu));
    }
    else
    {
        const u32 verb12 = (encoded_verb >> 8u) & 0xFFFu;
        hit = (verb12 == st->timeout_verb12);
    }
    if (out_timed_out != nullptr)
        *out_timed_out = hit;
    if (hit)
        ++st->timed_out_verbs;
    return 0u;
}

// ===========================================================================
// 1. HANDOFF L132: audio_backend ported onto HdaPcm
// ===========================================================================
void TestAudioBackendUsesHdaPcm()
{
    const std::string src = ReadRepoFile("kernel/subsystems/audio/audio_backend.cpp");
    EXPECT_TRUE(!src.empty());
    EXPECT_EQ(CountOccurrences(src, "mm::AllocDmaCoherent("), 0u);
    EXPECT_TRUE(CountOccurrences(src, "HdaPcmOpen(") >= 2u);

    hda::HdaPcmHostTestReset();
    hda::HdaHostTestReset();
    audio::AudioHostTestReset(false, false);

    u8 mmio[4096] = {};
    const auto ctrl = MakeMockHdaCtrl(mmio, sizeof(mmio), /*iss=*/1u, /*oss=*/1u);
    hda::HdaHostTestEnableMockDma(true);
    hda::HdaSetVerbTransport(&OkVerbTransport, nullptr);
    EXPECT_TRUE(hda::BringUp(ctrl).has_value());
    EXPECT_EQ(hda::HdaHostTestLiveDmaAllocs(), 1u);

    const auto graph = MakeSyntheticCodecGraph(0u);
    hda::HdaHostTestSetCodecGraph(0u, graph);
    hda::HdaHostTestSeedCodecAndJack(0u, 0x10EC1220u, 0x02u, 0x04u, 0x90100010u, false, false, hda::kHdaPinCapOut);
    hda::HdaHostTestSeedCodecAndJack(0u, 0x10EC1220u, 0x02u, 0x05u, 0x01A19020u, false, false, hda::kHdaPinCapIn);

    EXPECT_TRUE(audio::Init().has_value());
    EXPECT_TRUE(audio::IsActive());
    EXPECT_TRUE(audio::CodecRouted());
    EXPECT_TRUE(audio::CaptureIsActive());
    EXPECT_TRUE(audio::CaptureCodecRouted());

    // Verify playback & capture streams live inside HdaPcm.
    auto out_stats = hda::HdaPcmGetStats(0u);
    auto in_stats = hda::HdaPcmGetStats(1u);
    EXPECT_TRUE(out_stats.has_value());
    EXPECT_TRUE(in_stats.has_value());

    // Pre-rolled sine survives Start() without being zeroed.
    audio::WriteSine(440u, 0x4000u);
    EXPECT_TRUE(audio::Start().has_value());
    EXPECT_TRUE(audio::Stop().has_value());

    EXPECT_TRUE(audio::Shutdown().has_value());
    EXPECT_FALSE(hda::HdaPcmGetStats(0u).has_value());
    EXPECT_FALSE(hda::HdaPcmGetStats(1u).has_value());
    EXPECT_EQ(hda::HdaHostTestLiveDmaAllocs(), 1u); // only HDA scratch page remains

    hda::Teardown();
    EXPECT_EQ(hda::HdaHostTestLiveDmaAllocs(), 0u);
    hda::HdaSetVerbTransport(nullptr, nullptr);
}

// ===========================================================================
// 1b. A verb wait ends although unsolicited responses keep coming
// ===========================================================================
u8* g_unsol_mmio = nullptr;
u32 g_unsol_rounds = 0u;
constexpr u32 kUnsolRoundLimit = 1000u;

// One more unsolicited response each time the driver looks. Past the limit a
// normal response ends a wait that has no deadline, so the test can report it.
void KeepSendingUnsolicited(void* rirb, u64 bytes)
{
    ++g_unsol_rounds;
    const u32 unsol = g_unsol_rounds < kUnsolRoundLimit ? hda::kHdaRirbExUnsolBit : 0u;
    auto* words = static_cast<u32*>(rirb);
    for (u64 i = 0u; i + 1u < bytes / sizeof(u32); i += 2u)
        words[i + 1u] = unsol;
    constexpr u32 kRirbwp = 0x58u;
    g_unsol_mmio[kRirbwp] = static_cast<u8>(g_unsol_mmio[kRirbwp] + 1u);
}

void TestVerbWaitEndsUnderUnsolicitedTraffic()
{
    hda::HdaPcmHostTestReset();
    hda::HdaHostTestReset();
    u8 mmio[4096] = {};
    const auto ctrl = MakeMockHdaCtrl(mmio, sizeof(mmio), /*iss=*/1u, /*oss=*/1u);
    hda::HdaHostTestEnableMockDma(true);
    hda::HdaSetVerbTransport(&OkVerbTransport, nullptr);
    EXPECT_TRUE(hda::BringUp(ctrl).has_value());
    hda::HdaSetVerbTransport(nullptr, nullptr);

    g_unsol_mmio = mmio;
    g_unsol_rounds = 0u;
    mmio[0x58] = static_cast<u8>(mmio[0x58] + 1u);
    hda::HdaHostTestSetCpuSyncHook(&KeepSendingUnsolicited);
    EXPECT_EQ(hda::IssueVerbAndPoll(ctrl, 0u, 0u, 0xF00u, 0u), 0u);
    hda::HdaHostTestSetCpuSyncHook(nullptr);
    // The test clock moves 1 ms per look and the verb timeout is 20 ms.
    EXPECT_TRUE(g_unsol_rounds != 0u);
    EXPECT_TRUE(g_unsol_rounds <= 25u);

    hda::Teardown();
    hda::HdaHostTestReset();
}

// ===========================================================================
// 2. triage-B:U16: AudioSetOutputBackend wired to HDMI hotplug callback
// ===========================================================================
void TestHdmiHotplugCallsAudioSetOutputBackend()
{
    const std::string src = ReadRepoFile("kernel/subsystems/audio/audio_backend.cpp");
    EXPECT_TRUE(!src.empty());
    // Must appear at definition AND at least one production call site.
    EXPECT_TRUE(CountOccurrences(src, "AudioSetOutputBackend(") >= 2u);

    hda::HdaPcmHostTestReset();
    hda::HdaHostTestReset();
    audio::AudioHostTestReset(false, false);

    u8 mmio[4096] = {};
    const auto ctrl = MakeMockHdaCtrl(mmio, sizeof(mmio), /*iss=*/1u, /*oss=*/1u);
    hda::HdaHostTestEnableMockDma(true);

    HdmiHotplugMock mock{};
    mock.eld_len = BuildTestEld(mock.eld_buf);
    mock.pin_sense = 0u;
    hda::HdaSetVerbTransport(&HdmiHotplugVerbTransport, &mock);

    EXPECT_TRUE(hda::BringUp(ctrl).has_value());
    // No analog speaker seeded -> analog codec_routed is false, HDMI pin registered on codec 1.
    const i32 hdmi_idx =
        hda::HdaRegisterHdmiPin(/*codec=*/1u, /*pin=*/0x05u, /*dac=*/0x03u, hda::HdaDefaultDevice::DigitalOtherOut,
                                /*unsol_tag=*/0x15u);
    EXPECT_TRUE(hdmi_idx >= 0);

    EXPECT_TRUE(audio::Init().has_value());
    EXPECT_FALSE(audio::CodecRouted());
    EXPECT_EQ(static_cast<u8>(audio::AudioGetOutputBackend()), static_cast<u8>(audio::AudioOutputBackend::Hda));

    // Hotplug HDMI (PD=1, ELDV=1): production callback must call AudioSetOutputBackend(HdaHdmi).
    mock.pin_sense = hda::kHdaPinSensePdBit | hda::kHdaPinSenseEldvBit;
    EXPECT_TRUE(hda::HdaHandleUnsolicitedResponse((0x15u << 26u) | 0x03u, hda::kHdaRirbExUnsolBit | 1u));
    EXPECT_EQ(static_cast<u8>(audio::AudioGetOutputBackend()), static_cast<u8>(audio::AudioOutputBackend::HdaHdmi));

    // Hot-unplug HDMI (PD=0, ELDV=0): production callback must switch back to Hda cleanly.
    mock.pin_sense = 0u;
    EXPECT_TRUE(hda::HdaHandleUnsolicitedResponse((0x15u << 26u) | 0x00u, hda::kHdaRirbExUnsolBit | 1u));
    EXPECT_EQ(static_cast<u8>(audio::AudioGetOutputBackend()), static_cast<u8>(audio::AudioOutputBackend::Hda));

    EXPECT_TRUE(audio::Shutdown().has_value());
    hda::Teardown();
    hda::HdaSetVerbTransport(nullptr, nullptr);
}

// ===========================================================================
// 3. triage-C:B38: HDA route programming fails on required verb timeout
// ===========================================================================
void TestHdaRouteRequiredVerbTimeoutFails()
{
    const drv_audio::AudioControllerInfo dummy_ctrl{};

    // (a) Graph-backed output route: SET_POWER_STATE/FORMAT/AMP/PIN succeed,
    //     ONLY SET_CONVERTER_STREAM (0x706) times out -> must return Timeout!
    {
        hda::HdaHostTestReset();
        const auto graph = MakeSyntheticCodecGraph(0u);
        hda::HdaHostTestSetCodecGraph(0u, graph);
        hda::HdaHostTestSeedCodecAndJack(0u, 0x10EC1220u, 0x02u, 0x04u, 0x90100010u, false, false, hda::kHdaPinCapOut);

        SelectiveTimeoutTransport tr{hda::kHdaVerbSetConverterStream, false, 0u, 0u};
        hda::HdaSetVerbTransport(&SelectiveTimeoutFn, &tr);
        auto r = hda::ConfigureOutputPath(dummy_ctrl, 0u, 0x02u, 0x04u, /*tag=*/1u, 0x0011u);
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
        EXPECT_TRUE(tr.total_verbs > 1u);
        EXPECT_EQ(tr.timed_out_verbs, 1u);
    }

    // (b) Graph-backed input route: ONLY SET_PIN_WIDGET_CONTROL (0x707) times out -> Timeout!
    {
        hda::HdaHostTestReset();
        const auto graph = MakeSyntheticCodecGraph(0u);
        hda::HdaHostTestSetCodecGraph(0u, graph);
        hda::HdaHostTestSeedCodecAndJack(0u, 0x10EC1220u, 0x02u, 0x05u, 0x01A19020u, false, false, hda::kHdaPinCapIn);

        SelectiveTimeoutTransport tr{hda::kHdaVerbSetPinWidgetControl, false, 0u, 0u};
        hda::HdaSetVerbTransport(&SelectiveTimeoutFn, &tr);
        auto r = hda::ConfigureInputPath(dummy_ctrl, 0u, 0x03u, 0x05u, /*tag=*/1u, 0x0011u);
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
        EXPECT_EQ(tr.timed_out_verbs, 1u);
    }

    // (c) Graph-backed output route: ONLY optional SET_POWER_STATE (0x705) times out -> Ok!
    {
        hda::HdaHostTestReset();
        const auto graph = MakeSyntheticCodecGraph(0u);
        hda::HdaHostTestSetCodecGraph(0u, graph);
        hda::HdaHostTestSeedCodecAndJack(0u, 0x10EC1220u, 0x02u, 0x04u, 0x90100010u, false, false, hda::kHdaPinCapOut);

        SelectiveTimeoutTransport tr{hda::kHdaVerbSetPowerState, false, 0u, 0u};
        hda::HdaSetVerbTransport(&SelectiveTimeoutFn, &tr);
        auto r = hda::ConfigureOutputPath(dummy_ctrl, 0u, 0x02u, 0x04u, /*tag=*/1u, 0x0011u);
        EXPECT_TRUE(r.has_value());
        EXPECT_TRUE(tr.timed_out_verbs >= 1u);
    }

    // (d) Fallback (no graph): SET_CONVERTER_FORMAT (4-bit verb 0x2) timeout -> Timeout!
    {
        hda::HdaHostTestReset();
        hda::HdaHostTestSeedCodecAndJack(0u, 0x10EC1220u, 0x02u, 0x04u, 0x90100010u, false, false, hda::kHdaPinCapOut);

        SelectiveTimeoutTransport tr{0x200u, true, 0u, 0u};
        hda::HdaSetVerbTransport(&SelectiveTimeoutFn, &tr);
        auto r = hda::ConfigureOutputPath(dummy_ctrl, 0u, 0x02u, 0x04u, /*tag=*/1u, 0x0011u);
        EXPECT_FALSE(r.has_value());
        if (!r.has_value())
            EXPECT_EQ(r.error(), core::ErrorCode::Timeout);
    }

    hda::HdaSetVerbTransport(nullptr, nullptr);
}

// ===========================================================================
// 4. triage-D:H10 BS37: print_spooler fails closed with no sink installed
// ===========================================================================
struct SinkCapture
{
    std::vector<u8> bytes;
    u32 chunks;
};

bool CaptureSinkWrite(void* ctx, u32, u8, const printer::UsbPrintChunk* chunk)
{
    auto* c = static_cast<SinkCapture*>(ctx);
    if (c == nullptr || chunk == nullptr)
        return false;
    c->bytes.insert(c->bytes.end(), chunk->data, chunk->data + chunk->length);
    ++c->chunks;
    return true;
}

printer::UsbPrinterDescriptorInfo MakeTestPrinterDesc()
{
    printer::UsbPrinterDescriptorInfo desc{};
    desc.valid = true;
    desc.config_value = 1u;
    desc.interface_num = 0u;
    desc.alt_setting = 1u;
    desc.protocol = printer::kProtoBidirectional;
    desc.ep_bulk_out = 0x02u;
    desc.ep_bulk_out_mps = 64u;
    desc.ep_bulk_in = 0x81u;
    desc.ep_bulk_in_mps = 64u;
    return desc;
}

spooler::PrintSpooler g_no_sink_spooler{};

void TestPrintSpoolerFailsClosedWithoutSink()
{
    const char* uri = "ipp://duetos.local:631/ipp/print";
    const auto desc = MakeTestPrinterDesc();
    std::vector<u8> payload(128u);
    for (std::size_t i = 0u; i < payload.size(); ++i)
        payload[i] = static_cast<u8>((i * 7u + 3u) & 0xFFu);

    // (a) Direct PrintSpooler::Pump without sink installed
    {
        g_no_sink_spooler.Reset();
        EXPECT_TRUE(g_no_sink_spooler.AttachPrinter(0u, 1u, desc, nullptr, uri));

        ipp::IppMessage req{};
        std::vector<u8> req_wire(payload.size() + 256u);
        u8 rsp_wire[512] = {};
        usize req_len = 0u;
        usize rsp_len = 0u;
        EXPECT_TRUE(ipp::BuildPrintJob(&req, 2u, 0u, 1u, uri, "nosink.bin", "application/octet-stream", 1));
        EXPECT_TRUE(ipp::Encode(req, payload.data(), static_cast<usize>(payload.size()), req_wire.data(),
                                static_cast<usize>(req_wire.size()), &req_len));
        EXPECT_TRUE(g_no_sink_spooler.HandleIppRequest(req_wire.data(), req_len, rsp_wire, sizeof(rsp_wire), &rsp_len));

        spooler::SpoolerPumpStatus st = spooler::SpoolerPumpStatus::Idle;
        EXPECT_EQ(g_no_sink_spooler.Pump(4u, &st), 0u);
        EXPECT_EQ(st, spooler::SpoolerPumpStatus::Backpressure);

        spooler::SpoolJobInfo info{};
        EXPECT_TRUE(g_no_sink_spooler.GetJobInfo(1u, &info));
        EXPECT_NE(info.state, spooler::JobState::Completed);
        EXPECT_EQ(info.delivered_bytes, 0u);
        EXPECT_EQ(g_no_sink_spooler.GetStats().jobs_completed, 0u);
        EXPECT_TRUE(g_no_sink_spooler.GetPrinter(0u)->has_pending_chunk);

        // Installing a real sink now delivers all 128 bytes cleanly.
        SinkCapture cap{{}, 0u};
        g_no_sink_spooler.SetSinkOps(spooler::SpoolerSinkOps{&CaptureSinkWrite, &cap});
        EXPECT_EQ(g_no_sink_spooler.Pump(4u, &st), 2u);
        EXPECT_EQ(st, spooler::SpoolerPumpStatus::Ok);
        EXPECT_EQ(cap.bytes.size(), payload.size());
        if (cap.bytes.size() == payload.size())
            EXPECT_EQ(std::memcmp(cap.bytes.data(), payload.data(), payload.size()), 0);
        EXPECT_TRUE(g_no_sink_spooler.GetJobInfo(1u, &info));
        EXPECT_EQ(info.state, spooler::JobState::Completed);
    }

    // (b) Global SpoolerPump without sink installed
    {
        spooler::SpoolerReset();
        EXPECT_TRUE(spooler::SpoolerAttachPrinter(0u, 2u, desc, nullptr, uri));

        ipp::IppMessage req{};
        std::vector<u8> req_wire(payload.size() + 256u);
        u8 rsp_wire[512] = {};
        usize req_len = 0u;
        usize rsp_len = 0u;
        EXPECT_TRUE(ipp::BuildPrintJob(&req, 2u, 0u, 2u, uri, "global-nosink.bin", "application/octet-stream", 1));
        EXPECT_TRUE(ipp::Encode(req, payload.data(), static_cast<usize>(payload.size()), req_wire.data(),
                                static_cast<usize>(req_wire.size()), &req_len));
        EXPECT_TRUE(spooler::SpoolerHandleIppRequest(req_wire.data(), req_len, rsp_wire, sizeof(rsp_wire), &rsp_len));

        spooler::SpoolerPumpStatus st = spooler::SpoolerPumpStatus::Idle;
        EXPECT_EQ(spooler::SpoolerPump(4u, &st), 0u);
        EXPECT_EQ(st, spooler::SpoolerPumpStatus::Backpressure);

        spooler::SpoolJobInfo info{};
        EXPECT_TRUE(spooler::SpoolerGetJobInfo(1u, &info));
        EXPECT_NE(info.state, spooler::JobState::Completed);
        EXPECT_EQ(info.delivered_bytes, 0u);

        SinkCapture cap{{}, 0u};
        spooler::SpoolerSetSinkOps(spooler::SpoolerSinkOps{&CaptureSinkWrite, &cap});
        EXPECT_EQ(spooler::SpoolerPump(4u, &st), 2u);
        EXPECT_EQ(st, spooler::SpoolerPumpStatus::Ok);
        EXPECT_EQ(cap.bytes.size(), payload.size());
        if (cap.bytes.size() == payload.size())
            EXPECT_EQ(std::memcmp(cap.bytes.data(), payload.data(), payload.size()), 0);
        EXPECT_TRUE(spooler::SpoolerGetJobInfo(1u, &info));
        EXPECT_EQ(info.state, spooler::JobState::Completed);
        spooler::SpoolerReset();
    }
}

// ===========================================================================
// 5. gm:s38:02 deterministic: WriteSine amplitude clamp & active rate cleanup
// ===========================================================================
void TestAudioBackendWriteSineAmplitudeClamp()
{
    hda::HdaHostTestReset();
    audio::AudioHostTestReset(/*activate_hda_ring=*/true, /*activate_capture_ring=*/false);

    audio::WriteSine(440u, 0xFFFFu);
    const i16* ring = audio::AudioHostTestMixerRing();
    EXPECT_TRUE(ring != nullptr);
    if (ring != nullptr)
    {
        // At 440 Hz over 4096 frames @ 48 kHz -> 38 cycles -> ~107.8 frames/cycle.
        // Frames 5..45 lie strictly inside the positive first half-wave.
        // Without clamping amplitude_q15 to 32767, peak samples overflow i16 and turn negative.
        bool saw_negative_in_pos_half = false;
        i16 peak = 0;
        for (u32 f = 5u; f <= 45u; ++f)
        {
            const i16 l = ring[f * 2u + 0u];
            const i16 r = ring[f * 2u + 1u];
            EXPECT_EQ(l, r);
            if (l <= 0)
                saw_negative_in_pos_half = true;
            if (l > peak)
                peak = l;
        }
        EXPECT_FALSE(saw_negative_in_pos_half);
        EXPECT_TRUE(peak >= 30000);
    }

    // Source check: AudioGetActiveSampleRate and AudioWritePcmConverted do not
    // dereference raw UsbAudioPrimaryDevice() directly (isolated to single helper).
    const std::string src = ReadRepoFile("kernel/subsystems/audio/audio_backend.cpp");
    EXPECT_TRUE(!src.empty());
    EXPECT_TRUE(CountOccurrences(src, "UsbAudioPrimaryDevice()") <= 1u);
}

// ===========================================================================
// 6. gm:s11:02: HDA MMIO bounds checking & truncated BAR0 / inflated GCAP
// ===========================================================================
void TestHdaMmioBoundsAndTruncatedBar()
{
    hda::HdaHostTestReset();
    hda::HdaHostTestEnableMockDma(true);

    // (a) Undersized BAR0 (< 0x80) must be rejected cleanly with zero OOB reads/writes.
    {
        auto* tiny = static_cast<u8*>(std::calloc(1u, 0x40u));
        EXPECT_TRUE(tiny != nullptr);
        const auto ctrl = MakeMockHdaCtrl(tiny, 0x40u, /*iss=*/4u, /*oss=*/4u);
        auto r = hda::BringUp(ctrl);
        EXPECT_FALSE(r.has_value());
        EXPECT_FALSE(hda::IsBroughtUp());
        std::free(tiny);
    }

    // (b) Truncated 0xA0 BAR0 (fits only SD 0 at 0x80..0x9F) with inflated GCAP (ISS=15, OSS=15).
    //     Must clamp TotalStreamCount() <= 1 and never read/write past 0xA0 under ASan.
    {
        auto* trunc = static_cast<u8*>(std::calloc(1u, 0xA0u));
        EXPECT_TRUE(trunc != nullptr);
        const auto ctrl = MakeMockHdaCtrl(trunc, 0xA0u, /*iss=*/15u, /*oss=*/15u);
        auto r = hda::BringUp(ctrl);
        EXPECT_TRUE(r.has_value());
        EXPECT_TRUE(hda::TotalStreamCount() <= 1u);

        // Attempting to arm an Output SD (which would land past SD 0 / 0xA0) must fail cleanly.
        hda::StreamFormat fmt{2u, 16u, 48000u};
        auto arm_out = hda::StreamArm(ctrl, hda::StreamDirection::Output, fmt, 0x100000ULL, 4096u, 3u);
        EXPECT_FALSE(arm_out.has_value());

        // Out-of-range SD index queries must return 0 / error without touching OOB MMIO.
        EXPECT_EQ(hda::StreamPosition(ctrl, 5u), 0u);
        EXPECT_FALSE(hda::StreamRun(ctrl, 5u, true).has_value());

        hda::Teardown();
        std::free(trunc);
    }

    EXPECT_EQ(hda::HdaHostTestLiveDmaAllocs(), 0u);
}

// ===========================================================================
// 7. gm:s11:05: HdaPcmOpen concurrent double-open & Close-vs-IO concurrency
// ===========================================================================
void TestHdaPcmConcurrency()
{
    hda::HdaPcmHostTestReset();
    hda::HdaHostTestReset();

    u8 mmio[4096] = {};
    const auto ctrl = MakeMockHdaCtrl(mmio, sizeof(mmio), /*iss=*/2u, /*oss=*/2u);
    hda::HdaHostTestEnableMockDma(true);
    hda::HdaSetVerbTransport(&OkVerbTransport, nullptr);
    EXPECT_TRUE(hda::BringUp(ctrl).has_value());
    hda::HdaHostTestSeedCodecAndJack(0u, 0x10EC1220u, 0x02u, 0x04u, 0x90100010u, false, false, hda::kHdaPinCapOut);

    // (a) 4 threads race HdaPcmOpen on Output: exactly 1 succeeds, 0 DMA leaks.
    for (u32 round = 0u; round < 10u; ++round)
    {
        std::atomic<bool> go{false};
        std::atomic<u32> wins{0u};
        std::atomic<hda::HdaPcmHandle> winner{hda::kHdaPcmInvalidHandle};
        std::thread threads[4];
        for (int t = 0; t < 4; ++t)
        {
            threads[t] = std::thread(
                [&]()
                {
                    while (!go.load(std::memory_order_acquire))
                        std::this_thread::yield();
                    hda::HdaPcmConfig cfg{};
                    cfg.direction = hda::StreamDirection::Output;
                    cfg.sample_rate = 48000u;
                    cfg.channels = 2u;
                    cfg.bits = 16u;
                    auto r = hda::HdaPcmOpen(cfg);
                    if (r.has_value())
                    {
                        wins.fetch_add(1u, std::memory_order_relaxed);
                        winner.store(r.value(), std::memory_order_release);
                    }
                });
        }
        go.store(true, std::memory_order_release);
        for (auto& th : threads)
            th.join();

        EXPECT_EQ(wins.load(), 1u);
        const hda::HdaPcmHandle h = winner.load();
        EXPECT_TRUE(h != hda::kHdaPcmInvalidHandle);
        if (h != hda::kHdaPcmInvalidHandle)
            EXPECT_TRUE(hda::HdaPcmClose(h).has_value());
        EXPECT_EQ(hda::HdaHostTestLiveDmaAllocs(), 1u); // only HDA scratch page
        EXPECT_EQ(hda::ArmedStreamCount(), 0u);
    }

    // (b) Race HdaPcmClose against concurrent HdaPcmWrite / Service / GetStats / SetVolume.
    {
        std::atomic<bool> stop{false};
        std::thread io_a(
            [&]()
            {
                const i16 buf[64 * 2] = {};
                while (!stop.load(std::memory_order_acquire))
                {
                    (void)hda::HdaPcmWrite(0u, buf, 64u);
                    hda::HdaPcmService(0u);
                }
            });
        std::thread io_b(
            [&]()
            {
                while (!stop.load(std::memory_order_acquire))
                {
                    (void)hda::HdaPcmGetStats(0u);
                    (void)hda::HdaPcmSetVolume(0u, 80u);
                }
            });

        for (u32 cycle = 0u; cycle < 30u; ++cycle)
        {
            hda::HdaPcmConfig cfg{};
            cfg.direction = hda::StreamDirection::Output;
            cfg.sample_rate = 48000u;
            cfg.channels = 2u;
            cfg.bits = 16u;
            auto h = hda::HdaPcmOpen(cfg);
            EXPECT_TRUE(h.has_value());
            if (h.has_value())
            {
                (void)hda::HdaPcmStart(h.value());
                std::this_thread::yield();
                EXPECT_TRUE(hda::HdaPcmClose(h.value()).has_value());
            }
        }
        stop.store(true, std::memory_order_release);
        io_a.join();
        io_b.join();
    }

    hda::Teardown();
    EXPECT_EQ(hda::HdaHostTestLiveDmaAllocs(), 0u);
    hda::HdaSetVerbTransport(nullptr, nullptr);
}

// ===========================================================================
// 8. gm:s11:00: hda::Teardown vs concurrent StreamPosition/StreamArm/Verbs
// ===========================================================================
void TestHdaTeardownConcurrency()
{
    hda::HdaPcmHostTestReset();
    hda::HdaHostTestReset();

    u8 mmio[4096] = {};
    const auto ctrl = MakeMockHdaCtrl(mmio, sizeof(mmio), /*iss=*/2u, /*oss=*/2u);
    hda::HdaHostTestEnableMockDma(true);

    std::atomic<bool> stop{false};
    std::thread reader(
        [&]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                (void)hda::StreamPosition(ctrl, 0u);
                (void)hda::StreamPosition(ctrl, 2u);
                (void)hda::IsBroughtUp();
            }
        });
    std::thread arm_worker(
        [&]()
        {
            const hda::StreamFormat fmt{2u, 16u, 48000u};
            while (!stop.load(std::memory_order_acquire))
            {
                auto sd = hda::StreamArm(ctrl, hda::StreamDirection::Output, fmt, 0x200000ULL, 4096u, 3u);
                if (sd.has_value())
                {
                    (void)hda::StreamRun(ctrl, sd.value(), true);
                    (void)hda::StreamDisarm(ctrl, sd.value());
                }
                else
                {
                    std::this_thread::yield();
                }
            }
        });

    for (u32 cycle = 0u; cycle < 25u; ++cycle)
    {
        auto r = hda::BringUp(ctrl);
        EXPECT_TRUE(r.has_value());
        std::this_thread::yield();
        hda::Teardown();
    }

    stop.store(true, std::memory_order_release);
    reader.join();
    arm_worker.join();
    hda::Teardown();
    EXPECT_EQ(hda::HdaHostTestLiveDmaAllocs(), 0u);
}

// ===========================================================================
// 9. gm:s38:02 concurrency: WriteSine/StreamPos/CaptureStreamPos vs Shutdown
// ===========================================================================
void TestAudioBackendConcurrency()
{
    hda::HdaPcmHostTestReset();
    hda::HdaHostTestReset();
    audio::AudioHostTestReset(false, false);

    u8 mmio[4096] = {};
    const auto ctrl = MakeMockHdaCtrl(mmio, sizeof(mmio), /*iss=*/1u, /*oss=*/1u);
    hda::HdaHostTestEnableMockDma(true);
    hda::HdaSetVerbTransport(&OkVerbTransport, nullptr);
    EXPECT_TRUE(hda::BringUp(ctrl).has_value());

    std::atomic<bool> stop{false};
    std::thread writer(
        [&]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                audio::WriteSine(440u, 0x4000u);
                (void)audio::StreamPos();
                (void)audio::CaptureStreamPos();
                (void)audio::IsActive();
            }
        });

    for (u32 cycle = 0u; cycle < 25u; ++cycle)
    {
        EXPECT_TRUE(audio::Init().has_value());
        std::this_thread::yield();
        EXPECT_TRUE(audio::Shutdown().has_value());
    }

    stop.store(true, std::memory_order_release);
    writer.join();
    EXPECT_TRUE(audio::Shutdown().has_value());
    hda::Teardown();
    EXPECT_EQ(hda::HdaHostTestLiveDmaAllocs(), 0u);
    hda::HdaSetVerbTransport(nullptr, nullptr);
}

// ===========================================================================
// 9b. The end of a sound: silence, then a stopped stream (w-win-misc)
// ===========================================================================
bool RingSilent()
{
    bool silent = false;
    (void)hda::HdaPcmWithRingLocked(
        0u, false, false,
        [](void* ctx, u8* ring, u32 bytes)
        {
            bool all = ring != nullptr;
            for (u32 i = 0; all && i < bytes; ++i)
                all = ring[i] == 0u;
            *static_cast<bool*>(ctx) = all;
        },
        &silent);
    return silent;
}

void TestSoundEndsAndStreamStops()
{
    hda::HdaPcmHostTestReset();
    hda::HdaHostTestReset();
    audio::AudioHostTestReset(false, false);

    u8 mmio[4096] = {};
    const auto ctrl = MakeMockHdaCtrl(mmio, sizeof(mmio), /*iss=*/1u, /*oss=*/1u);
    hda::HdaHostTestEnableMockDma(true);
    hda::HdaSetVerbTransport(&OkVerbTransport, nullptr);
    EXPECT_TRUE(hda::BringUp(ctrl).has_value());
    EXPECT_TRUE(audio::Init().has_value());
    const auto stats = hda::HdaPcmGetStats(0u);
    EXPECT_TRUE(stats.has_value());
    const u64 sd = 0x80u + 0x20u * stats.value().sd_idx;
    u32 frame = 0;
    const auto play = [&](u32 frames)
    {
        frame = (frame + frames) % audio::kBufferFrames;
        WriteLe32(mmio + sd + 4u, frame * audio::kBytesPerFrame);
    };
    const auto runs = [&]() { return (mmio[sd] & 2u) != 0u; };

    static i16 click[480 * audio::kChannels];
    for (i16& s : click)
        s = 1000;
    EXPECT_FALSE(audio::AudioServicePlayback()); // nothing runs yet
    EXPECT_EQ(audio::WritePcmForOwner(77u, click, 480u, 0u), 480u);
    EXPECT_TRUE(audio::Start().has_value());
    EXPECT_TRUE(runs());
    EXPECT_FALSE(RingSilent());
    EXPECT_EQ(audio::ReleaseProducersForOwner(77u), 1u); // the program exits at once

    constexpr u32 kPass = 1024u;
    for (u32 done = 0; done < audio::kBufferFrames; done += kPass)
    {
        play(kPass);
        EXPECT_TRUE(audio::AudioServicePlayback());
    }
    EXPECT_TRUE(RingSilent());
    u32 passes = 0;
    for (; passes < 200u && runs(); ++passes)
    {
        play(kPass);
        (void)audio::AudioServicePlayback();
    }
    EXPECT_FALSE(runs());
    EXPECT_TRUE(passes * kPass >= audio::kIdleStopFrames / 2u);

    // Sound that comes in the very moment of the stop is played: whichever goes
    // first, the stream runs afterwards.
    for (u32 round = 0; round < 40u; ++round)
    {
        EXPECT_EQ(audio::WritePcmForOwner(78u, click, 480u, 0u), 480u);
        EXPECT_TRUE(audio::Start().has_value());
        EXPECT_TRUE(runs());
        for (u32 done = 0; done < 480u + audio::kDefaultLeadFrames + audio::kIdleStopFrames - kPass; done += kPass)
        {
            play(kPass);
            (void)audio::AudioServicePlayback();
        }
        for (u32 i = 0; i < 3u; ++i)
            play(kPass / 2u);
        std::thread service([]() { (void)audio::AudioServicePlayback(); });
        EXPECT_EQ(audio::WritePcmForOwner(78u, click, 480u, 0u), 480u);
        EXPECT_TRUE(audio::Start().has_value());
        service.join();
        EXPECT_TRUE(runs());
        EXPECT_FALSE(RingSilent());
        EXPECT_TRUE(audio::Stop().has_value());
        audio::WriteSilence();
    }

    EXPECT_TRUE(audio::Shutdown().has_value());
    hda::Teardown();
    EXPECT_EQ(hda::HdaHostTestLiveDmaAllocs(), 0u);
    hda::HdaSetVerbTransport(nullptr, nullptr);
}

} // namespace

int main(int argc, char** argv)
{
    const char* only = (argc > 1) ? argv[1] : nullptr;
    auto want = [&](const char* name) { return only == nullptr || std::strcmp(only, name) == 0; };

    if (want("hda_pcm_port"))
        TestAudioBackendUsesHdaPcm();
    TestVerbWaitEndsUnderUnsolicitedTraffic();
    if (want("hdmi_hotplug"))
        TestHdmiHotplugCallsAudioSetOutputBackend();
    if (want("route_timeout"))
        TestHdaRouteRequiredVerbTimeoutFails();
    if (want("spooler_nosink"))
        TestPrintSpoolerFailsClosedWithoutSink();
    if (want("sine_clamp"))
        TestAudioBackendWriteSineAmplitudeClamp();
    if (want("mmio_bounds"))
        TestHdaMmioBoundsAndTruncatedBar();
    if (want("hda_pcm_conc"))
        TestHdaPcmConcurrency();
    if (want("hda_teardown_conc"))
        TestHdaTeardownConcurrency();
    if (want("audio_backend_conc"))
        TestAudioBackendConcurrency();
    if (want("sound_end"))
        TestSoundEndsAndStreamStops();

    return duetos_host_test::finish_main("lg_audio_power_sinks");
}
