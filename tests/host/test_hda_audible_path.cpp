// test_hda_audible_path.cpp - hosted unit tests for the pure pieces of the
// HDA audible-output path:
//   1. Verb encoding (12-bit + 8-bit payload, 4-bit + 16-bit payload).
//   2. Codec graph enumeration through a fake verb transport that replays a
//      recorded codec: a Realtek ALC887 (Gigabyte GA-880GM-D2H) taken from
//      the hda-emu codec corpus (alsa-info dump, Vendor Id 0x10ec0887,
//      Subsystem 0x1458a002), plus QEMU's hda-duplex codec.
//   3. Route search (pin <- mixer/selector* <- DAC, ADC <- mixer <- pin),
//      output/input pin selection, and the exact verb plan programmed.
//   4. Connection-list decoding (short form, long form, range entries).
//   5. BDL layout, PCM ring accounting (underrun silence fill, capture
//      overrun, volume/mute), integer sine generator, sink up-sampler.
//
//   6. Headphone plug / unplug while a stream is open: which pins the driver
//      enables and mutes, through a scripted codec.
//
// Covers:
//   - kernel/drivers/audio/hda_codec_graph.h
//   - kernel/drivers/audio/hda_pcm.h (pure section)
//   - kernel/drivers/audio/hda.cpp, hda_pcm.cpp (linked, section 6)

#include "host_test_helper.h"

#include "drivers/audio/audio.h"
#include "drivers/audio/hda.h"
#include "drivers/audio/hda_codec_graph.h"
#include "drivers/audio/hda_hdmi.h"
#include "drivers/audio/hda_pcm.h"

#include <cmath>
#include <cstring>

using namespace duetos;
using namespace duetos::drivers::audio::hda;

namespace
{

constexpr u32 N(u32 v)
{
    return v;
}

// ---------------------------------------------------------------------------
// Fake codec transport.
// ---------------------------------------------------------------------------

struct FakeWidget
{
    u8 nid;
    u32 caps;
    u32 pin_caps;
    u32 pin_cfg;
    u32 amp_in;
    u32 amp_out;
    u8 conn_count;
    u8 conn[16];
};

struct FakeCodec
{
    u32 vendor;
    u8 afg;
    u8 first;
    u8 count;
    const FakeWidget* widgets;
    u32 widget_len;
    u32 verbs;
    u32 unknown;
};

const FakeWidget* FindFake(const FakeCodec& c, u8 nid)
{
    for (u32 i = 0; i < c.widget_len; ++i)
    {
        if (c.widgets[i].nid == nid)
            return &c.widgets[i];
    }
    return nullptr;
}

u32 FakeTransport(void* ctx, u32 verb, bool* timed_out)
{
    auto* c = static_cast<FakeCodec*>(ctx);
    ++c->verbs;
    *timed_out = false;
    const u8 nid = static_cast<u8>((verb >> 20) & 0xFFu);
    const u32 v12 = (verb >> 8) & 0xFFFu;
    const u8 payload = static_cast<u8>(verb & 0xFFu);
    if (v12 == 0xF00u)
    {
        if (nid == 0u)
        {
            if (payload == 0x00u)
                return c->vendor;
            if (payload == 0x04u)
                return (static_cast<u32>(c->afg) << 16) | 1u;
            return 0u;
        }
        if (nid == c->afg)
        {
            if (payload == 0x05u)
                return 0x101u; // audio function group, unsol capable
            if (payload == 0x04u)
                return (static_cast<u32>(c->first) << 16) | c->count;
            return 0u; // default amp caps N/A
        }
        const FakeWidget* w = FindFake(*c, nid);
        if (w == nullptr)
            return 0u;
        switch (payload)
        {
        case 0x09:
            return w->caps;
        case 0x0C:
            return w->pin_caps;
        case 0x0D:
            return w->amp_in;
        case 0x12:
            return w->amp_out;
        case 0x0E:
            return w->conn_count;
        default:
            return 0u;
        }
    }
    const FakeWidget* w = FindFake(*c, nid);
    if (v12 == 0xF1Cu)
        return w != nullptr ? w->pin_cfg : 0u;
    if (v12 == 0xF02u)
    {
        if (w == nullptr)
            return 0u;
        u32 r = 0u;
        for (u32 i = 0; i < 4u && payload + i < w->conn_count; ++i)
            r |= static_cast<u32>(w->conn[payload + i]) << (8u * i);
        return r;
    }
    ++c->unknown;
    return 0u;
}

// Amp caps re-encoded from the dump's decoded fields:
// raw = mute<<31 | stepsize<<16 | nsteps<<8 | ofs.
constexpr u32 kDacAmp = 0x00034040u;   // ofs=0x40 nsteps=0x40 step=3 mute=0
constexpr u32 kAdcAmp = 0x80032E10u;   // ofs=0x10 nsteps=0x2e step=3 mute=1
constexpr u32 kLoopAmp = 0x80051F17u;  // ofs=0x17 nsteps=0x1f step=5 mute=1
constexpr u32 kMuteOnly = 0x80000000u; // ofs=0 nsteps=0 step=0 mute=1
constexpr u32 kPinBoost = 0x00270300u; // ofs=0 nsteps=3 step=0x27 mute=0
constexpr u32 kUnconnected = 0x411111F0u;

// Realtek ALC887, codec address 0, AFG 0x01, widgets 0x02..0x26.
const FakeWidget kAlc887[] = {
    {0x02, 0x0000041D, 0, 0, 0, kDacAmp, 0, {}},
    {0x03, 0x0000041D, 0, 0, 0, kDacAmp, 0, {}},
    {0x04, 0x0000041D, 0, 0, 0, kDacAmp, 0, {}},
    {0x05, 0x0000041D, 0, 0, 0, kDacAmp, 0, {}},
    {0x06, 0x00000611, 0, 0, 0, 0, 0, {}},
    {0x07, 0x00F00000, 0, 0, 0, 0, 0, {}},
    {0x08, 0x0010051B, 0, 0, kAdcAmp, 0, 1, {0x23}},
    {0x09, 0x0010051B, 0, 0, kAdcAmp, 0, 1, {0x22}},
    {0x0A, 0x00100711, 0, 0, 0, 0, 1, {0x1F}},
    {0x0B, 0x0020010B, 0, 0, kLoopAmp, 0, 10, {0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x14, 0x15, 0x16, 0x17}},
    {0x0C, 0x0020010B, 0, 0, kMuteOnly, 0, 2, {0x02, 0x0B}},
    {0x0D, 0x0020010B, 0, 0, kMuteOnly, 0, 2, {0x03, 0x0B}},
    {0x0E, 0x0020010B, 0, 0, kMuteOnly, 0, 2, {0x04, 0x0B}},
    {0x0F, 0x0020010B, 0, 0, kMuteOnly, 0, 2, {0x05, 0x0B}},
    {0x10, 0x00000611, 0, 0, 0, 0, 0, {}},
    {0x11, 0x00400781, 0x00000010, kUnconnected, 0, 0, 1, {0x10}},
    {0x12, 0x00400401, 0x00000020, kUnconnected, 0, 0, 0, {}},
    {0x13, 0x00F00000, 0, 0, 0, 0, 0, {}},
    {0x14, 0x0040058D, 0x0000003E, 0x01014410, 0, kMuteOnly, 1, {0x0C}},
    {0x15, 0x0040058D, 0x00000036, kUnconnected, 0, kMuteOnly, 1, {0x0D}},
    {0x16, 0x0040058D, 0x00000036, kUnconnected, 0, kMuteOnly, 1, {0x0E}},
    {0x17, 0x0040058D, 0x00000036, kUnconnected, 0, kMuteOnly, 1, {0x0F}},
    {0x18, 0x0040058F, 0x00003736, 0x01A19C40, kPinBoost, kMuteOnly, 5, {0x0C, 0x0D, 0x0E, 0x0F, 0x26}},
    {0x19, 0x0040058F, 0x0000373E, 0x02A19C50, kPinBoost, kMuteOnly, 5, {0x0C, 0x0D, 0x0E, 0x0F, 0x26}},
    {0x1A, 0x0040058F, 0x00003736, 0x0181344F, kPinBoost, kMuteOnly, 5, {0x0C, 0x0D, 0x0E, 0x0F, 0x26}},
    {0x1B, 0x0040058F, 0x0000373E, 0x02214C20, kPinBoost, kMuteOnly, 5, {0x0C, 0x0D, 0x0E, 0x0F, 0x26}},
    {0x1C, 0x00400481, 0x00000024, 0x593301F0, 0, 0, 0, {}},
    {0x1D, 0x00400400, 0x00000020, 0x4005C603, 0, 0, 0, {}},
    {0x1E, 0x00400781, 0x00000010, 0x014B6130, 0, 0, 1, {0x06}},
    {0x1F, 0x00400681, 0x00000020, 0x01CB7160, 0, 0, 0, {}},
    {0x20, 0x00F00040, 0, 0, 0, 0, 0, {}},
    {0x21, 0x00F00000, 0, 0, 0, 0, 0, {}},
    {0x22,
     0x0020010B,
     0,
     0,
     kMuteOnly,
     0,
     12,
     {0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x14, 0x15, 0x16, 0x17, 0x0B, 0x12}},
    {0x23, 0x0020010B, 0, 0, kMuteOnly, 0, 11, {0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x14, 0x15, 0x16, 0x17, 0x0B}},
    {0x24, 0x00F00000, 0, 0, 0, 0, 0, {}},
    {0x25, 0x0000041D, 0, 0, 0, kDacAmp, 0, {}},
    {0x26, 0x0020010B, 0, 0, kMuteOnly, 0, 2, {0x25, 0x0B}},
};

FakeCodec MakeAlc887()
{
    return FakeCodec{0x10EC0887u, 0x01u, 0x02u, 0x25u, kAlc887, sizeof(kAlc887) / sizeof(kAlc887[0]), 0u, 0u};
}

bool BuildAlc887(HdaCodecGraph* g)
{
    FakeCodec c = MakeAlc887();
    const bool ok = HdaBuildCodecGraph(&FakeTransport, &c, 0u, g);
    EXPECT_EQ(c.unknown, 0u); // builder only issues GET_PARAMETER / F1C / F02
    return ok;
}

// ---------------------------------------------------------------------------
// 1. Verb encoding.
// ---------------------------------------------------------------------------

void TestVerbEncoding()
{
    EXPECT_EQ(HdaEncodeVerb12(0, 0, 0xF00, 0x04), 0x000F0004u);
    EXPECT_EQ(HdaEncodeVerb12(0xF, 0xFF, 0xFFF, 0xFF), 0xFFFFFFFFu);
    EXPECT_EQ(HdaEncodeVerb12(2, 0x1B, 0x707, 0xC0), 0x21B707C0u);
    EXPECT_EQ(HdaEncodeVerb4(1, 5, 0x2, 0x4011), 0x10524011u);
    EXPECT_EQ(HdaEncodeVerb4(0, 0x10, 0x3, 0xB040), 0x0103B040u);
    // Codec address is 4 bits: higher bits must not leak into the node field.
    EXPECT_EQ(HdaEncodeVerb12(0x1F, 0x00, 0xF00, 0x00) & 0x0FF00000u, 0u);
    static_assert(HdaEncodeVerb12(0, 0x14, 0x707, 0x40) == 0x01470740u);
}

// ---------------------------------------------------------------------------
// 2. Graph enumeration.
// ---------------------------------------------------------------------------

void TestGraphEnumerationAlc887()
{
    HdaCodecGraph g{};
    EXPECT_TRUE(BuildAlc887(&g));
    EXPECT_TRUE(g.valid);
    EXPECT_EQ(g.vendor_id, 0x10EC0887u);
    EXPECT_EQ(N(g.afg_nid), 0x01u);
    EXPECT_EQ(N(g.first_nid), 0x02u);
    EXPECT_EQ(N(g.widget_count), 0x25u);
    EXPECT_EQ(g.verb_timeouts, 0u);

    u32 dacs = 0, adcs = 0, mixers = 0, pins = 0;
    for (u32 i = 0; i < g.widget_count; ++i)
    {
        switch (g.widgets[i].type)
        {
        case HdaWidgetType::AudioOutput:
            ++dacs;
            break;
        case HdaWidgetType::AudioInput:
            ++adcs;
            break;
        case HdaWidgetType::Mixer:
            ++mixers;
            break;
        case HdaWidgetType::PinComplex:
            ++pins;
            break;
        default:
            break;
        }
    }
    EXPECT_EQ(dacs, 7u);   // 0x02-0x05, 0x06(dig), 0x10(dig), 0x25
    EXPECT_EQ(adcs, 3u);   // 0x08, 0x09, 0x0a(dig)
    EXPECT_EQ(mixers, 8u); // 0x0b-0x0f, 0x22, 0x23, 0x26
    EXPECT_EQ(pins, 14u);  // 0x11, 0x12, 0x14-0x1f

    const HdaWidget* m22 = HdaGraphWidget(g, 0x22);
    EXPECT_TRUE(m22 != nullptr);
    if (m22 != nullptr)
    {
        EXPECT_EQ(N(m22->conn_count), 12u);
        EXPECT_EQ(N(m22->conn[11]), 0x12u);
        EXPECT_FALSE(m22->conn_truncated);
        EXPECT_EQ(m22->amp_in_caps, kMuteOnly);
    }
    const HdaWidget* dac = HdaGraphWidget(g, 0x02);
    EXPECT_TRUE(dac != nullptr);
    if (dac != nullptr)
    {
        EXPECT_EQ(dac->amp_out_caps, kDacAmp);
        EXPECT_EQ(N(HdaAmpGain0dB(dac->amp_out_caps)), 0x40u);
        EXPECT_EQ(N(HdaAmpGainForPercent(dac->amp_out_caps, 50)), 0x20u);
    }
    const HdaWidget* hp = HdaGraphWidget(g, 0x1B);
    EXPECT_TRUE(hp != nullptr && hp->pin_config == 0x02214C20u && hp->pin_caps == 0x0000373Eu);
    EXPECT_TRUE(HdaGraphWidget(g, 0x07) != nullptr); // vendor-defined is recorded
    EXPECT_TRUE(HdaGraphWidget(g, 0x27) == nullptr); // past the AFG range
    EXPECT_TRUE(HdaGraphWidget(g, 0x01) == nullptr); // AFG itself is not a widget

    const HdaAmpCaps loop = HdaDecodeAmpCaps(kLoopAmp);
    EXPECT_EQ(N(loop.offset), 0x17u);
    EXPECT_EQ(N(loop.num_steps), 0x1Fu);
    EXPECT_EQ(N(loop.step_size), 0x05u);
    EXPECT_TRUE(loop.mute_capable);
}

void TestGraphRejectsDeadCodec()
{
    FakeCodec c = MakeAlc887();
    c.vendor = 0xFFFFFFFFu;
    HdaCodecGraph g{};
    EXPECT_FALSE(HdaBuildCodecGraph(&FakeTransport, &c, 0u, &g));
    EXPECT_FALSE(g.valid);
    EXPECT_FALSE(HdaBuildCodecGraph(nullptr, &c, 0u, &g));
    EXPECT_FALSE(HdaBuildCodecGraph(&FakeTransport, &c, 0xFu, &g));
}

// ---------------------------------------------------------------------------
// 3. Route search + selection + verb plans.
// ---------------------------------------------------------------------------

void ExpectRoute(const HdaRoute& r, const u8* nids, const u8* idx, u32 n)
{
    EXPECT_TRUE(r.valid);
    EXPECT_EQ(N(r.hop_count), n);
    for (u32 i = 0; i < n && i < r.hop_count; ++i)
    {
        EXPECT_EQ(N(r.hops[i].nid), N(nids[i]));
        EXPECT_EQ(N(r.hops[i].conn_index), N(idx[i]));
    }
}

void TestRouteSearchAlc887()
{
    HdaCodecGraph g{};
    EXPECT_TRUE(BuildAlc887(&g));

    const u8 lo_n[] = {0x14, 0x0C, 0x02};
    const u8 lo_i[] = {0, 0, 0xFF};
    ExpectRoute(HdaFindOutputRoute(g, 0x14), lo_n, lo_i, 3);

    const u8 hp_n[] = {0x1B, 0x0C, 0x02};
    const u8 hp_i[] = {0, 0, 0xFF};
    ExpectRoute(HdaFindOutputRoute(g, 0x1B), hp_n, hp_i, 3);

    // Surround pin 0x15 reaches its own DAC through mixer 0x0d.
    const u8 sr_n[] = {0x15, 0x0D, 0x03};
    const u8 sr_i[] = {0, 0, 0xFF};
    ExpectRoute(HdaFindOutputRoute(g, 0x15), sr_n, sr_i, 3);

    // S/PDIF out pin is digital: must land on digital DAC 0x06, never 0x02.
    const u8 sp_n[] = {0x1E, 0x06};
    const u8 sp_i[] = {0, 0xFF};
    ExpectRoute(HdaFindOutputRoute(g, 0x1E), sp_n, sp_i, 2);

    // Capture: rear mic 0x18 -> mixer 0x23 index 0 -> ADC 0x08.
    const u8 mic_n[] = {0x08, 0x23, 0x18};
    const u8 mic_i[] = {0, 0, 0xFF};
    ExpectRoute(HdaFindInputRoute(g, 0x18), mic_n, mic_i, 3);

    // Line-in 0x1a is input 2 of mixer 0x23.
    const u8 li_n[] = {0x08, 0x23, 0x1A};
    const u8 li_i[] = {0, 2, 0xFF};
    ExpectRoute(HdaFindInputRoute(g, 0x1A), li_n, li_i, 3);

    // A specific ADC: 0x09 reaches line-in through 0x22 index 2.
    const u8 li9_n[] = {0x09, 0x22, 0x1A};
    const u8 li9_i[] = {0, 2, 0xFF};
    ExpectRoute(HdaFindRoute(g, 0x09, HdaRouteKind::Capture, 0x1A), li9_n, li9_i, 3);

    // Input-only CD pin has no playback route; unknown NIDs never route.
    EXPECT_FALSE(HdaFindOutputRoute(g, 0x1C).valid);
    EXPECT_FALSE(HdaFindOutputRoute(g, 0x70).valid);

    EXPECT_EQ(N(HdaRouteConverter(HdaFindOutputRoute(g, 0x14), HdaRouteKind::Playback)), 0x02u);
    EXPECT_EQ(N(HdaRoutePin(HdaFindInputRoute(g, 0x18), HdaRouteKind::Capture)), 0x18u);
}

void TestPinSelectionAlc887()
{
    HdaCodecGraph g{};
    EXPECT_TRUE(BuildAlc887(&g));

    HdaPinCandidate out[16] = {};
    const u32 n = HdaGraphOutputCandidates(g, out, 16);
    EXPECT_EQ(n, 3u); // 0x14 line-out, 0x1b HP, 0x1e S/PDIF (0x11/0x15-0x17 unconnected)

    // Jack sense unknown: front headphone wins over rear line-out.
    i32 pick = HdaSelectOutputCandidate(out, n);
    EXPECT_TRUE(pick >= 0);
    if (pick >= 0)
    {
        EXPECT_EQ(N(out[pick].pin_node), 0x1Bu);
        EXPECT_EQ(N(out[pick].converter_node), 0x02u);
    }

    // Speakers plugged into rear line-out, headphones known unplugged.
    for (u32 i = 0; i < n; ++i)
    {
        out[i].jack_present_known = true;
        out[i].jack_present = out[i].pin_node == 0x14;
    }
    pick = HdaSelectOutputCandidate(out, n);
    EXPECT_TRUE(pick >= 0 && out[pick].pin_node == 0x14);

    HdaPinCandidate in[16] = {};
    const u32 ni = HdaGraphInputCandidates(g, in, 16);
    EXPECT_EQ(ni, 3u); // 0x18 rear mic, 0x19 front mic, 0x1a line-in (CD 0x1c not a mic/line/aux device)
    const i32 ipick = HdaSelectInputCandidate(in, ni);
    EXPECT_TRUE(ipick >= 0 && in[ipick].pin_node == 0x18 && in[ipick].converter_node == 0x08);
}

void TestOutputPlanAlc887()
{
    HdaCodecGraph g{};
    EXPECT_TRUE(BuildAlc887(&g));
    const HdaRoute r = HdaFindOutputRoute(g, 0x14);
    HdaVerbPlan p{};
    EXPECT_TRUE(HdaPlanOutputRoute(g, r, /*stream_tag=*/5, /*format=*/0x0011, /*dac_gain_percent=*/100, &p));
    const u32 expect[] = {
        0x00170500u, // AFG 0x01 -> D0
        0x01470500u, // pin 0x14 -> D0 (power-ctrl wcap)
        0x00270500u, // DAC 0x02 -> D0
        0x00220011u, // DAC format 48k/16/2ch
        0x0023B040u, // DAC out amp, unmuted, 0 dB (0x40)
        0x00C37000u, // mixer 0x0c input 0 (DAC) unmuted
        0x00C37180u, // mixer 0x0c input 1 (loopback 0x0b) muted
        0x0143B000u, // pin 0x14 out amp unmuted
        0x01470740u, // pin ctl OUT_EN (line-out, no HP_EN)
        0x01470C02u, // EAPD (Realtek quirk)
        0x00270650u, // DAC stream tag 5, channel 0
    };
    EXPECT_EQ(p.count, N(sizeof(expect) / sizeof(expect[0])));
    for (u32 i = 0; i < p.count && i < sizeof(expect) / sizeof(expect[0]); ++i)
    {
        if (p.verbs[i] != expect[i])
            std::fprintf(stderr, "  plan[%u] = 0x%08x expected 0x%08x\n", i, p.verbs[i], expect[i]);
        EXPECT_EQ(p.verbs[i], expect[i]);
    }

    // Headphone route: connection select on the 5-way pin, HP_EN in pin ctl.
    HdaVerbPlan hp{};
    EXPECT_TRUE(HdaPlanOutputRoute(g, HdaFindOutputRoute(g, 0x1B), 1, 0x0011, 100, &hp));
    bool saw_sel = false, saw_hp = false, saw_pin_inamp = false;
    for (u32 i = 0; i < hp.count; ++i)
    {
        saw_sel = saw_sel || hp.verbs[i] == 0x01B70100u;
        saw_hp = saw_hp || hp.verbs[i] == 0x01B707C0u;
        saw_pin_inamp = saw_pin_inamp || ((hp.verbs[i] & 0xFFFF0000u) == 0x01B30000u && (hp.verbs[i] & 0x4000u) != 0u);
    }
    EXPECT_TRUE(saw_sel);
    EXPECT_TRUE(saw_hp);
    EXPECT_FALSE(saw_pin_inamp); // playback never touches the pin boost amp

    // Invalid inputs.
    EXPECT_FALSE(HdaPlanOutputRoute(g, r, 0, 0x0011, 100, &p));
    EXPECT_FALSE(HdaPlanOutputRoute(g, r, 16, 0x0011, 100, &p));
    EXPECT_FALSE(HdaPlanOutputRoute(g, HdaRoute{}, 1, 0x0011, 100, &p));
    EXPECT_FALSE(HdaPlanOutputRoute(g, r, 1, 0x0011, 100, nullptr));
}

void TestInputPlanAlc887()
{
    HdaCodecGraph g{};
    EXPECT_TRUE(BuildAlc887(&g));
    HdaVerbPlan p{};
    EXPECT_TRUE(HdaPlanInputRoute(g, HdaFindInputRoute(g, 0x18), /*stream_tag=*/1, 0x0011, &p));
    // AFG + 2 power (0x08, 0x18) + format + pin boost + pin ctl + 11 mixer
    // input amps + ADC input amp + stream = 19.
    EXPECT_EQ(p.count, 19u);
    EXPECT_EQ(p.verbs[0], 0x00170500u);
    EXPECT_EQ(p.verbs[1], 0x00870500u);
    EXPECT_EQ(p.verbs[2], 0x01870500u);
    EXPECT_EQ(p.verbs[3], 0x00820011u);
    EXPECT_EQ(p.verbs[4], 0x01837000u);  // pin 0x18 boost index 0, 0 dB
    EXPECT_EQ(p.verbs[5], 0x01870724u);  // IN_EN + VREF80 (pin caps support 80%)
    EXPECT_EQ(p.verbs[6], 0x02337000u);  // mixer 0x23 input 0 (mic) unmuted
    EXPECT_EQ(p.verbs[7], 0x02337180u);  // input 1 muted
    EXPECT_EQ(p.verbs[16], 0x02337A80u); // input 10 (loopback 0x0b) muted
    EXPECT_EQ(p.verbs[17], 0x00837010u); // ADC 0x08 input amp at 0 dB (ofs 0x10)
    EXPECT_EQ(p.verbs[18], 0x00870610u); // ADC stream tag 1
}

// QEMU hw/audio/hda-codec.c "hda-duplex" (mixer variant): DAC 0x02 ->
// line-out pin 0x03, line-in pin 0x05 -> ADC 0x04. Widget caps, pin config,
// amp caps and connection lists as recorded from the codec on a live QEMU
// 8.2.2 boot (the [hda-graph] / [hda-jack] lines of the audible smoke log:
// pin 0x03 cfg 0x4010 line-out green, pin 0x05 cfg 0x805020 line-in red).
const FakeWidget kQemuDuplex[] = {
    {0x02, 0x0000001D, 0, 0, 0, 0x80034A4Au, 0, {}},
    {0x03, 0x00400101, 0x00000010, 0x00004010, 0, 0, 1, {0x02}},
    {0x04, 0x0010011B, 0, 0, 0x80034A4Au, 0, 1, {0x05}},
    {0x05, 0x00400001, 0x00000020, 0x00805020, 0, 0, 0, {}},
};

void TestQemuDuplexRoute()
{
    FakeCodec c{0x1AF40022u, 0x01u, 0x02u, 0x04u, kQemuDuplex, 4, 0u, 0u};
    HdaCodecGraph g{};
    EXPECT_TRUE(HdaBuildCodecGraph(&FakeTransport, &c, 0u, &g));
    EXPECT_EQ(c.unknown, 0u);
    HdaPinCandidate out[4] = {};
    const u32 n = HdaGraphOutputCandidates(g, out, 4);
    EXPECT_EQ(n, 1u);
    const i32 pick = HdaSelectOutputCandidate(out, n);
    EXPECT_TRUE(pick == 0 && out[0].pin_node == 0x03 && out[0].converter_node == 0x02);

    HdaVerbPlan p{};
    EXPECT_TRUE(HdaPlanOutputRoute(g, HdaFindOutputRoute(g, 0x03), 5, 0x0011, 100, &p));
    // AFG D0, format, DAC amp 0 dB (=0x4a), pin ctl OUT_EN, stream. No EAPD,
    // no per-widget power (no power-ctrl wcap) on the QEMU codec.
    const u32 expect[] = {0x00170500u, 0x00220011u, 0x0023B04Au, 0x00370740u, 0x00270650u};
    EXPECT_EQ(p.count, 5u);
    for (u32 i = 0; i < p.count && i < 5u; ++i)
        EXPECT_EQ(p.verbs[i], expect[i]);

    HdaPinCandidate in[4] = {};
    const u32 ni = HdaGraphInputCandidates(g, in, 4);
    EXPECT_EQ(ni, 1u);
    EXPECT_TRUE(ni == 1u && in[0].pin_node == 0x05 && in[0].converter_node == 0x04);
}

// ---------------------------------------------------------------------------
// 4. Connection-list decoding.
// ---------------------------------------------------------------------------

void TestConnListDecoding()
{
    // Long form with a range: 0x10, range-to 0x14 (=> 0x11..0x14), 0x20.
    HdaWidget w{};
    u32 prev = 0;
    EXPECT_EQ(HdaAppendConnResponse(&w, (0x8014u << 16) | 0x0010u, true, 3, &prev), 2u);
    EXPECT_EQ(HdaAppendConnResponse(&w, 0x0020u, true, 1, &prev), 1u);
    const u8 want[] = {0x10, 0x11, 0x12, 0x13, 0x14, 0x20};
    EXPECT_EQ(N(w.conn_count), 6u);
    for (u32 i = 0; i < 6u && i < w.conn_count; ++i)
        EXPECT_EQ(N(w.conn[i]), N(want[i]));

    // Short form: 4 per response, stop at `remaining`.
    HdaWidget s{};
    prev = 0;
    EXPECT_EQ(HdaAppendConnResponse(&s, 0x0F0E0D0Cu, false, 5, &prev), 4u);
    EXPECT_EQ(HdaAppendConnResponse(&s, 0x00000026u, false, 1, &prev), 1u);
    EXPECT_EQ(N(s.conn_count), 5u);
    EXPECT_EQ(N(s.conn[4]), 0x26u);

    // Short-form range 0x02..0x05 then overflow past kHdaGraphMaxConn.
    HdaWidget r{};
    prev = 0;
    EXPECT_EQ(HdaAppendConnResponse(&r, 0x00008502u, false, 2, &prev), 2u);
    EXPECT_EQ(N(r.conn_count), 4u);
    EXPECT_EQ(N(r.conn[3]), 0x05u);
    HdaWidget big{};
    prev = 0;
    (void)HdaAppendConnResponse(&big, ((0x80u | 0x40u) << 8) | 0x10u, false, 2, &prev); // 0x10..0x40
    EXPECT_EQ(N(big.conn_count), N(kHdaGraphMaxConn));
    EXPECT_TRUE(big.conn_truncated);
}

// ---------------------------------------------------------------------------
// 5. BDL layout, ring accounting, tone, sink adapter.
// ---------------------------------------------------------------------------

void TestBdlLayout()
{
    BdlEntry e[8] = {};
    u32 n = 0;
    EXPECT_TRUE(HdaPlanBdl(0x12340000ull, 16384, 4, true, e, 8, &n));
    EXPECT_EQ(n, 4u);
    for (u32 i = 0; i < 4; ++i)
    {
        EXPECT_EQ(e[i].phys, 0x12340000ull + i * 4096ull);
        EXPECT_EQ(e[i].length, 4096u);
        EXPECT_EQ(e[i].flags, 1u);
    }
    EXPECT_TRUE(HdaPlanBdl(0x1000ull, 1024, 8, false, e, 8, &n));
    EXPECT_EQ(e[7].phys, 0x1000ull + 7 * 128ull);
    EXPECT_EQ(e[7].flags, 0u);

    EXPECT_FALSE(HdaPlanBdl(0x1000ull, 16384, 1, true, e, 8, &n)); // < 2 entries
    EXPECT_EQ(n, 0u);
    EXPECT_FALSE(HdaPlanBdl(0x1040ull, 16384, 4, true, e, 8, &n));  // base not 128-aligned
    EXPECT_FALSE(HdaPlanBdl(0x1000ull, 1000, 4, true, e, 8, &n));   // period not 128-multiple
    EXPECT_FALSE(HdaPlanBdl(0x1000ull, 16384, 16, true, e, 8, &n)); // exceeds caller capacity
    EXPECT_FALSE(HdaPlanBdl(0x1000ull, 16384, 4, true, nullptr, 8, &n));
    static_assert(sizeof(BdlEntry) == 16, "BDL entry wire size");
}

void FillPattern(i16* s, u32 frames, i16 v)
{
    for (u32 i = 0; i < frames * 2u; ++i)
        s[i] = v;
}

void TestPlaybackRingUnderrun()
{
    HdaPcmRingState st{};
    EXPECT_TRUE(HdaPcmRingInit(&st, 512, 128, 4));
    u8 ring[512];
    for (u8& b : ring)
        b = 0xAA;

    EXPECT_EQ(HdaPcmPlaybackSpace(&st), 512u);
    i16 src[128 * 2] = {};
    FillPattern(src, 64, 0x1111);
    EXPECT_EQ(HdaPcmPlaybackWrite(&st, ring, src, 64), 64u); // 256 bytes queued
    EXPECT_EQ(HdaPcmPlaybackQueued(&st), 256u);
    EXPECT_FALSE(HdaPcmPlaybackService(&st, ring));
    // Everything past the write head is zeroed, queued audio untouched.
    EXPECT_EQ(N(ring[0]), 0x11u);
    EXPECT_EQ(N(ring[255]), 0x11u);
    EXPECT_EQ(N(ring[256]), 0u);
    EXPECT_EQ(N(ring[511]), 0u);

    // Ring full: producer may not overtake the DMA engine.
    FillPattern(src, 128, 0x2222);
    EXPECT_EQ(HdaPcmPlaybackWrite(&st, ring, src, 128), 64u);
    EXPECT_EQ(HdaPcmPlaybackSpace(&st), 0u);

    // Hardware consumes 384 bytes; 128 queued remain.
    HdaPcmRingAdvanceHw(&st, 384);
    EXPECT_EQ(st.hw_total, 384ull);
    EXPECT_FALSE(HdaPcmPlaybackService(&st, ring));
    EXPECT_EQ(HdaPcmPlaybackSpace(&st), 384u);
    // Bytes the hardware has already played (0..383) were re-zeroed.
    EXPECT_EQ(N(ring[0]), 0u);
    EXPECT_EQ(N(ring[383]), 0u);
    EXPECT_EQ(N(ring[384]), 0x22u);

    // Starve: hardware wraps past the write head -> one underrun episode.
    HdaPcmRingAdvanceHw(&st, 64); // 384 -> 576 (wrapped) > appl 512
    EXPECT_TRUE(HdaPcmPlaybackService(&st, ring));
    EXPECT_EQ(st.xruns, 1ull);
    EXPECT_EQ(st.appl_total, 576ull + 128ull); // re-anchored one period ahead
    for (u32 i = 0; i < 512; ++i)
        EXPECT_EQ(N(ring[i]), 0u); // nothing stale left to replay
    HdaPcmRingAdvanceHw(&st, 320); // 576 -> 832 > 704, same episode
    EXPECT_FALSE(HdaPcmPlaybackService(&st, ring));
    EXPECT_EQ(st.xruns, 1ull);

    // Producer resumes -> episode ends; next starvation is a new episode.
    FillPattern(src, 4, 0x3333);
    EXPECT_EQ(HdaPcmPlaybackWrite(&st, ring, src, 4), 4u);
    HdaPcmRingAdvanceHw(&st, 0); // 832 -> 1024
    EXPECT_TRUE(HdaPcmPlaybackService(&st, ring));
    EXPECT_EQ(st.xruns, 2ull);
}

void TestVolumeMute()
{
    HdaPcmRingState st{};
    EXPECT_TRUE(HdaPcmRingInit(&st, 512, 128, 4));
    u8 ring[512] = {};
    i16 src[2] = {1000, -1000};
    st.volume_q15 = HdaPcmVolumeFromPercent(50);
    EXPECT_EQ(HdaPcmPlaybackWrite(&st, ring, src, 1), 1u);
    EXPECT_EQ(static_cast<i16>(static_cast<u16>(ring[0] | (ring[1] << 8))), static_cast<i16>(500));
    EXPECT_EQ(static_cast<i16>(static_cast<u16>(ring[2] | (ring[3] << 8))), static_cast<i16>(-500));
    st.muted = true;
    EXPECT_EQ(HdaPcmPlaybackWrite(&st, ring, src, 1), 1u);
    EXPECT_EQ(N(ring[4]), 0u);
    EXPECT_EQ(N(ring[5]), 0u);
    EXPECT_EQ(HdaPcmVolumeFromPercent(100), kHdaPcmUnityQ15);
    EXPECT_EQ(HdaPcmVolumeFromPercent(200), kHdaPcmUnityQ15);
    EXPECT_EQ(HdaPcmScaleSample(-32768, kHdaPcmUnityQ15, false), static_cast<i16>(-32768));
    EXPECT_EQ(HdaPcmScaleSample(32767, 0, false), static_cast<i16>(0));
}

void TestCaptureOverrun()
{
    HdaPcmRingState st{};
    EXPECT_TRUE(HdaPcmRingInit(&st, 512, 128, 4));
    u8 ring[512];
    for (u32 i = 0; i < 512; ++i)
        ring[i] = static_cast<u8>(i);
    HdaPcmRingAdvanceHw(&st, 256);
    EXPECT_EQ(HdaPcmCaptureAvail(&st), 256u);
    i16 out[64 * 2] = {};
    EXPECT_EQ(HdaPcmCaptureRead(&st, ring, out, 16), 16u);
    EXPECT_EQ(static_cast<u16>(out[0]), static_cast<u16>(0x0100u)); // bytes 0x00,0x01 little-endian
    EXPECT_EQ(st.appl_total, 64ull);
    // Reader stalls for more than a ring: overrun, keep ring - period.
    HdaPcmRingAdvanceHw(&st, 0);   // 256 -> 512
    HdaPcmRingAdvanceHw(&st, 256); // 512 -> 768
    EXPECT_EQ(HdaPcmCaptureAvail(&st), 384u);
    EXPECT_EQ(st.xruns, 1ull);
    EXPECT_EQ(HdaPcmCaptureRead(&st, ring, out, 64), 64u);
    EXPECT_EQ(HdaPcmCaptureAvail(&st), 128u);
}

void TestSineGenerator()
{
    i32 max_err = 0;
    for (u32 p = 0; p < 65536u; ++p)
    {
        const double ref = std::sin(2.0 * 3.14159265358979323846 * static_cast<double>(p) / 65536.0) * 32767.0;
        const i32 err =
            static_cast<i32>(std::lround(std::fabs(ref - static_cast<double>(HdaSineQ15(static_cast<u16>(p))))));
        if (err > max_err)
            max_err = err;
    }
    EXPECT_TRUE(max_err <= 70); // Bhaskara bound ~0.0016 FS
    EXPECT_EQ(HdaSineQ15(0), static_cast<i16>(0));
    EXPECT_EQ(HdaSineQ15(16384), static_cast<i16>(32767));
    EXPECT_EQ(HdaSineQ15(49152), static_cast<i16>(-32767));

    // 1 kHz at 48 kHz: exactly 1000 rising zero crossings in one second,
    // identical left/right, peak within the requested amplitude.
    HdaToneGen t = HdaToneInit(1000, 48000, 16384);
    static i16 buf[48000 * 2];
    HdaToneFill(&t, buf, 48000, 2);
    u32 rising = 0;
    i32 peak = 0;
    for (u32 i = 1; i < 48000u; ++i)
    {
        if (buf[(i - 1) * 2] < 0 && buf[i * 2] >= 0)
            ++rising;
        EXPECT_TRUE(buf[i * 2] == buf[i * 2 + 1]);
        const i32 a = buf[i * 2] < 0 ? -buf[i * 2] : buf[i * 2];
        if (a > peak)
            peak = a;
    }
    EXPECT_TRUE(rising >= 999u && rising <= 1000u);
    EXPECT_TRUE(peak >= 16300 && peak <= 16384);
}

void TestSinkAdapter()
{
    HdaSinkAdapter a{};
    EXPECT_FALSE(HdaSinkAdapterInit(&a, 44100, 1)); // not an integer divisor of 48k
    EXPECT_FALSE(HdaSinkAdapterInit(&a, 8000, 3));
    EXPECT_TRUE(HdaSinkAdapterInit(&a, 8000, 1));
    EXPECT_EQ(a.ratio, 6u);
    const i16 in[3] = {0, 600, -600};
    i16 out[18 * 2] = {};
    u32 produced = 0;
    EXPECT_EQ(HdaSinkAdapt(&a, in, 3, out, 18, &produced), 3u);
    EXPECT_EQ(produced, 18u);
    // First input primes (holds 0), then a linear ramp 0 -> 600 in 6 steps.
    EXPECT_EQ(out[6 * 2], static_cast<i16>(100));
    EXPECT_EQ(out[11 * 2], static_cast<i16>(600));
    EXPECT_EQ(out[11 * 2 + 1], static_cast<i16>(600)); // mono duplicated to right
    EXPECT_EQ(out[17 * 2], static_cast<i16>(-600));
    // Output capacity smaller than one ratio block consumes nothing.
    EXPECT_EQ(HdaSinkAdapt(&a, in, 3, out, 5, &produced), 0u);
    EXPECT_EQ(produced, 0u);

    HdaSinkAdapter s{};
    EXPECT_TRUE(HdaSinkAdapterInit(&s, 48000, 2));
    const i16 st_in[4] = {1, 2, 3, 4};
    EXPECT_EQ(HdaSinkAdapt(&s, st_in, 2, out, 18, &produced), 2u);
    EXPECT_EQ(produced, 2u);
    EXPECT_EQ(out[2], static_cast<i16>(3));
    EXPECT_EQ(out[3], static_cast<i16>(4));
}

// ---------------------------------------------------------------------------
// Headphone plug / unplug on an open stream.
// ---------------------------------------------------------------------------

constexpr u8 kLinePin = 0x14u; // ALC887 rear line out, plugged
constexpr u8 kHpPin = 0x1Bu;   // ALC887 front headphone jack

constexpr u64 kMs = 1000ULL * 1000;

struct JackCodec
{
    bool present[256];
    u8 pin_ctl[256];
    bool amp_muted[256];
    u8 unsol[256];
    u32 pin_ctl_writes;
    u8 timeout_nid; // every SET_PIN_WIDGET_CONTROL on this pin times out
};

u32 JackTransport(void* ctx, u32 verb, bool* timed_out)
{
    auto* c = static_cast<JackCodec*>(ctx);
    *timed_out = false;
    const u8 nid = static_cast<u8>((verb >> 20) & 0xFFu);
    const u32 v12 = (verb >> 8) & 0xFFFu;
    const u8 payload = static_cast<u8>(verb & 0xFFu);
    if (v12 == kHdaVerbGetPinSense)
        return c->present[nid] ? kHdaPinSensePresentBit : 0u;
    if (v12 == kHdaVerbSetPinWidgetControl)
    {
        if (nid == c->timeout_nid)
        {
            *timed_out = true;
            return 0u;
        }
        c->pin_ctl[nid] = payload;
        ++c->pin_ctl_writes;
    }
    else if (v12 == kHdaVerbSetUnsolEnable)
    {
        c->unsol[nid] = payload;
    }
    else if (((verb >> 16) & 0xFu) == 0x3u && (verb & 0x8000u) != 0u) // SET_AMP_GAIN_MUTE, output amp
    {
        c->amp_muted[nid] = (verb & 0x80u) != 0u;
    }
    return 0u;
}

bool Audible(const JackCodec& c, u8 pin)
{
    return (c.pin_ctl[pin] & kHdaPinCtlOutEnable) != 0u && !c.amp_muted[pin];
}

// HDA 1.0a 3.3.7: while GCTL bit 8 is clear the controller drops unsolicited
// responses, so no jack or HDMI hot-plug event reaches the RIRB.
constexpr u32 kGctlCrst = 1u << 0;
constexpr u32 kGctlUnsol = 1u << 8;

u32 MockGctl(const u8* mmio)
{
    u32 v = 0u;
    std::memcpy(&v, mmio + 0x08, sizeof(v));
    return v;
}

void SendJackEvent(u8 pin)
{
    EXPECT_TRUE(HdaHandleUnsolicitedResponse(static_cast<u32>(pin & kHdaUnsolTagMask) << 26, kHdaRirbExUnsolBit));
}

void TestHeadphoneSwitch()
{
    HdaPcmHostTestReset();
    HdaHostTestReset();
    static u8 mmio[4096] = {};
    mmio[1] = 0x11u; // GCAP: one output, one input stream
    duetos::drivers::audio::AudioControllerInfo ctrl{};
    ctrl.vendor_id = 0x8086u;
    ctrl.device_id = 0x2668u;
    ctrl.kind = duetos::drivers::audio::AudioKind::Hda;
    ctrl.mmio_phys = 0xFEBF0000ULL;
    ctrl.mmio_size = sizeof(mmio);
    ctrl.mmio_virt = mmio;

    static JackCodec codec{};
    codec.present[kLinePin] = true;
    HdaHostTestEnableMockDma(true);
    HdaSetVerbTransport(&JackTransport, &codec);
    EXPECT_TRUE(BringUp(ctrl).has_value());
    EXPECT_EQ(MockGctl(mmio), kGctlCrst | kGctlUnsol);
    static HdaCodecGraph graph{};
    EXPECT_TRUE(BuildAlc887(&graph));
    HdaHostTestSetCodecGraph(0u, graph);
    HdaHostTestSeedCodecAndJack(0u, 0x10EC0887u, 0x02u, kLinePin, 0x01014410u, true, true, 0x3Eu);
    HdaHostTestSeedCodecAndJack(0u, 0x10EC0887u, 0x02u, kHpPin, 0x02214C20u, true, false, 0x373Eu);

    HdaPcmConfig cfg{};
    cfg.direction = StreamDirection::Output;
    cfg.sample_rate = 48000u;
    cfg.channels = 2u;
    cfg.bits = 16u;
    auto h = HdaPcmOpen(cfg);
    EXPECT_TRUE(h.has_value());
    if (!h.has_value())
        return;
    EXPECT_EQ(HdaPcmJackPollMs(h.value()), kHdaJackIdlePollMs);
    EXPECT_TRUE(HdaPcmStart(h.value()).has_value());
    EXPECT_EQ(HdaPcmJackPollMs(h.value()), kHdaJackPollMs);
    EXPECT_TRUE(Audible(codec, kLinePin));
    EXPECT_FALSE(Audible(codec, kHpPin));
    // The jacks were asked to report changes.
    EXPECT_EQ(codec.unsol[kHpPin], HdaEncodeUnsolEnable(true, kHpPin));
    EXPECT_EQ(codec.unsol[kLinePin], HdaEncodeUnsolEnable(true, kLinePin));

    // Plug the headphones in: sound moves there and the other pin goes quiet.
    // A contact that bounces moves nothing until it holds for 200 ms.
    u64 now = 10ULL * 1000 * 1000 * 1000;
    EXPECT_FALSE(HdaPcmJackService(h.value(), now));
    const u32 writes0 = codec.pin_ctl_writes;
    codec.present[kHpPin] = true;
    SendJackEvent(kHpPin);
    EXPECT_FALSE(HdaPcmJackService(h.value(), now));
    codec.present[kHpPin] = false;
    SendJackEvent(kHpPin);
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 100 * kMs));
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 250 * kMs));
    EXPECT_EQ(codec.pin_ctl_writes, writes0);
    codec.present[kHpPin] = true;
    SendJackEvent(kHpPin);
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 100 * kMs));
    EXPECT_TRUE(HdaPcmJackService(h.value(), now += 200 * kMs));
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 200 * kMs));
    EXPECT_TRUE(Audible(codec, kHpPin));
    EXPECT_FALSE(Audible(codec, kLinePin));

    // Pull them out of a codec that sends no events: the 2 s re-sense finds it.
    codec.present[kHpPin] = false;
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 200 * kMs));
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 2000 * kMs));
    EXPECT_TRUE(HdaPcmJackService(h.value(), now += 200 * kMs));
    EXPECT_FALSE(Audible(codec, kHpPin));
    EXPECT_TRUE(Audible(codec, kLinePin));

    // The headphone pin stops answering: sound stays where it was, and the
    // switch is not tried again on every pass.
    codec.timeout_nid = kHpPin;
    codec.present[kHpPin] = true;
    SendJackEvent(kHpPin);
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 200 * kMs));
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 200 * kMs));
    EXPECT_TRUE(Audible(codec, kLinePin));
    EXPECT_FALSE(Audible(codec, kHpPin));
    const u32 writes1 = codec.pin_ctl_writes;
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 200 * kMs));
    EXPECT_EQ(codec.pin_ctl_writes, writes1);
    codec.timeout_nid = 0u;
    EXPECT_TRUE(HdaPcmJackService(h.value(), now += kHdaJackRetryNs));
    EXPECT_TRUE(Audible(codec, kHpPin));
    EXPECT_FALSE(Audible(codec, kLinePin));

    // Nothing plays: polled slowly, except while a switch waits to settle. A
    // pin that does not answer is not a reason to poll fast.
    EXPECT_TRUE(HdaPcmStop(h.value()).has_value());
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 100 * kMs));
    EXPECT_EQ(HdaPcmJackPollMs(h.value()), kHdaJackIdlePollMs);
    codec.present[kHpPin] = false;
    SendJackEvent(kHpPin);
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 1000 * kMs));
    EXPECT_EQ(HdaPcmJackPollMs(h.value()), kHdaJackPollMs);
    EXPECT_TRUE(HdaPcmJackService(h.value(), now += kHdaJackPollMs * kMs));
    EXPECT_TRUE(Audible(codec, kLinePin));
    EXPECT_EQ(HdaPcmJackPollMs(h.value()), kHdaJackIdlePollMs);
    codec.timeout_nid = kHpPin;
    codec.present[kHpPin] = true;
    SendJackEvent(kHpPin);
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += 1000 * kMs));
    EXPECT_FALSE(HdaPcmJackService(h.value(), now += kHdaJackPollMs * kMs));
    EXPECT_EQ(HdaPcmJackPollMs(h.value()), kHdaJackIdlePollMs);
    EXPECT_EQ(HdaPcmJackPollMs(kHdaPcmInvalidHandle), kHdaJackIdlePollMs);

    EXPECT_TRUE(HdaPcmClose(h.value()).has_value());
    EXPECT_EQ(HdaPcmJackPollMs(h.value()), kHdaJackIdlePollMs);
    Teardown();
    EXPECT_EQ(MockGctl(mmio), 0u);
    HdaSetVerbTransport(nullptr, nullptr);
}

// A controller whose CORB/RIRB never moves is driven through the immediate
// command registers, and then nobody reads the RIRB: no events into it.
void TestNoUnsolicitedInImmediateMode()
{
    HdaPcmHostTestReset();
    HdaHostTestReset();
    static u8 mmio[4096] = {};
    mmio[1] = 0x11u;
    mmio[9] = 0x01u; // firmware left GCTL bit 8 set
    duetos::drivers::audio::AudioControllerInfo ctrl{};
    ctrl.vendor_id = 0x8086u;
    ctrl.device_id = 0x2668u;
    ctrl.kind = duetos::drivers::audio::AudioKind::Hda;
    ctrl.mmio_phys = 0xFEBF0000ULL;
    ctrl.mmio_size = sizeof(mmio);
    ctrl.mmio_virt = mmio;
    HdaHostTestEnableMockDma(true);
    EXPECT_TRUE(BringUp(ctrl).has_value());
    EXPECT_EQ(MockGctl(mmio), kGctlCrst);
    Teardown();
    EXPECT_EQ(MockGctl(mmio), 0u);
}

} // namespace

int main()
{
    TestVerbEncoding();
    TestGraphEnumerationAlc887();
    TestGraphRejectsDeadCodec();
    TestRouteSearchAlc887();
    TestPinSelectionAlc887();
    TestOutputPlanAlc887();
    TestInputPlanAlc887();
    TestQemuDuplexRoute();
    TestConnListDecoding();
    TestBdlLayout();
    TestPlaybackRingUnderrun();
    TestVolumeMute();
    TestCaptureOverrun();
    TestSineGenerator();
    TestSinkAdapter();
    TestHeadphoneSwitch();
    TestNoUnsolicitedInImmediateMode();
    return ::duetos_host_test::finish_main("hda_audible_path");
}
