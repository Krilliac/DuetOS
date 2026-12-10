#pragma once

#include "drivers/audio/hda_codec_quirks.h"
#include "drivers/audio/hda_jack.h"
#include "util/types.h"

/*
 * DuetOS - Intel HDA codec widget graph: enumeration, path search and
 * verb-plan generation.
 *
 * Header-only and freestanding (no MMIO, no globals, no kernel-only
 * dependencies) so the exact code the kernel runs is exercised by hosted
 * unit tests against recorded codec dumps.
 *
 * Pieces:
 *   - Verb encoders (HDA 1.0a section 7.3.1): 12-bit verb + 8-bit payload and
 *     4-bit verb + 16-bit payload forms.
 *   - `HdaBuildCodecGraph`: walks one codec through a caller-supplied verb
 *     transport (GET verbs only, never changes codec state) and records every
 *     widget of the first Audio Function Group: type, widget caps, pin caps,
 *     pin Configuration Default, effective amp caps (honouring the AFG default
 *     when the widget's Amp Param Override bit is clear) and the full
 *     connection list (short and long form, including range entries).
 *   - `HdaFindRoute`: breadth-first search along connection lists from a
 *     sink widget (pin for playback, ADC for capture) to a source (DAC for
 *     playback, a specific pin for capture) through mixers and selectors.
 *   - `HdaPlanOutputRoute` / `HdaPlanInputRoute`: turn a route into the
 *     ordered verb list that powers the widgets, selects connections,
 *     unmutes the amplifiers on the route (and mutes the other mixer inputs),
 *     programs converter format, pin widget control, EAPD and finally binds
 *     the converter to the stream tag.
 *
 * Ownership: every type here is a plain value type. `HdaCodecGraph` is
 * ~3.3 KiB; the kernel keeps a small fixed array of them inside the HDA
 * driver state, tests keep them on the stack. No allocation anywhere.
 *
 * Thread-safety: all functions are re-entrant; they only touch the objects
 * passed in. `HdaBuildCodecGraph` calls the transport synchronously from the
 * caller's context.
 */

namespace duetos::drivers::audio::hda
{

// ---------------------------------------------------------------------------
// Verb encoding (HDA 1.0a section 7.3.1).
// ---------------------------------------------------------------------------

/// 12-bit verb id + 8-bit payload: codec[31:28] node[27:20] verb[19:8] data[7:0].
inline constexpr u32 HdaEncodeVerb12(u8 codec, u8 nid, u32 verb12, u8 payload)
{
    return (static_cast<u32>(codec & 0xFu) << 28) | (static_cast<u32>(nid) << 20) | ((verb12 & 0xFFFu) << 8) |
           static_cast<u32>(payload);
}

/// 4-bit verb id + 16-bit payload: codec[31:28] node[27:20] verb[19:16] data[15:0].
/// Used by SET_CONVERTER_FORMAT (0x2) and SET_AMP_GAIN_MUTE (0x3).
inline constexpr u32 HdaEncodeVerb4(u8 codec, u8 nid, u32 verb4, u16 payload)
{
    return (static_cast<u32>(codec & 0xFu) << 28) | (static_cast<u32>(nid) << 20) | ((verb4 & 0xFu) << 16) |
           static_cast<u32>(payload);
}

inline constexpr u32 kHdaGraphVerbGetParameter = 0xF00u;
inline constexpr u32 kHdaGraphVerbGetConnListEntry = 0xF02u;
inline constexpr u32 kHdaGraphVerb4SetConverterFormat = 0x2u;
inline constexpr u32 kHdaGraphVerb4SetAmpGainMute = 0x3u;

inline constexpr u8 kHdaGraphParamVendorId = 0x00u;
inline constexpr u8 kHdaGraphParamSubNodeCount = 0x04u;
inline constexpr u8 kHdaGraphParamFgType = 0x05u;
inline constexpr u8 kHdaGraphParamWidgetCaps = 0x09u;
inline constexpr u8 kHdaGraphParamAmpInCaps = 0x0Du;
inline constexpr u8 kHdaGraphParamConnListLen = 0x0Eu;
inline constexpr u8 kHdaGraphParamAmpOutCaps = 0x12u;

// Audio Widget Capabilities (parameter 0x09) bits, section 7.3.4.6.
inline constexpr u32 kHdaWcapStereo = 1u << 0;
inline constexpr u32 kHdaWcapInAmp = 1u << 1;
inline constexpr u32 kHdaWcapOutAmp = 1u << 2;
inline constexpr u32 kHdaWcapAmpOverride = 1u << 3;
inline constexpr u32 kHdaWcapFormatOverride = 1u << 4;
inline constexpr u32 kHdaWcapUnsol = 1u << 7;
inline constexpr u32 kHdaWcapConnList = 1u << 8;
inline constexpr u32 kHdaWcapDigital = 1u << 9;
inline constexpr u32 kHdaWcapPowerCtrl = 1u << 10;

enum class HdaWidgetType : u8
{
    AudioOutput = 0x0,
    AudioInput = 0x1,
    Mixer = 0x2,
    Selector = 0x3,
    PinComplex = 0x4,
    Power = 0x5,
    VolumeKnob = 0x6,
    BeepGen = 0x7,
    VendorDefined = 0xF,
    Absent = 0xFE, // slot not populated (no widget at this NID / timed out)
};

inline constexpr HdaWidgetType HdaWidgetTypeFromCaps(u32 caps)
{
    const u32 t = (caps >> 20) & 0xFu;
    switch (t)
    {
    case 0x0:
        return HdaWidgetType::AudioOutput;
    case 0x1:
        return HdaWidgetType::AudioInput;
    case 0x2:
        return HdaWidgetType::Mixer;
    case 0x3:
        return HdaWidgetType::Selector;
    case 0x4:
        return HdaWidgetType::PinComplex;
    case 0x5:
        return HdaWidgetType::Power;
    case 0x6:
        return HdaWidgetType::VolumeKnob;
    case 0x7:
        return HdaWidgetType::BeepGen;
    default:
        return HdaWidgetType::VendorDefined;
    }
}

inline constexpr const char* HdaWidgetTypeName(HdaWidgetType t)
{
    switch (t)
    {
    case HdaWidgetType::AudioOutput:
        return "dac";
    case HdaWidgetType::AudioInput:
        return "adc";
    case HdaWidgetType::Mixer:
        return "mixer";
    case HdaWidgetType::Selector:
        return "selector";
    case HdaWidgetType::PinComplex:
        return "pin";
    case HdaWidgetType::Power:
        return "power";
    case HdaWidgetType::VolumeKnob:
        return "volknob";
    case HdaWidgetType::BeepGen:
        return "beep";
    case HdaWidgetType::VendorDefined:
        return "vendor";
    default:
        return "absent";
    }
}

// ---------------------------------------------------------------------------
// Amplifier capabilities (parameters 0x0D / 0x12, section 7.3.4.10).
// ---------------------------------------------------------------------------

struct HdaAmpCaps
{
    u8 offset;    // step index that corresponds to 0 dB
    u8 num_steps; // highest valid gain index
    u8 step_size; // (step_size + 1) * 0.25 dB per step
    bool mute_capable;
};

inline constexpr HdaAmpCaps HdaDecodeAmpCaps(u32 raw)
{
    HdaAmpCaps c{};
    c.offset = static_cast<u8>(raw & 0x7Fu);
    c.num_steps = static_cast<u8>((raw >> 8) & 0x7Fu);
    c.step_size = static_cast<u8>((raw >> 16) & 0x7Fu);
    c.mute_capable = (raw & 0x80000000u) != 0u;
    return c;
}

/// Gain index that yields 0 dB on an amp (clamped to the step range).
inline constexpr u8 HdaAmpGain0dB(u32 raw_caps)
{
    const HdaAmpCaps c = HdaDecodeAmpCaps(raw_caps);
    return c.offset > c.num_steps ? c.num_steps : c.offset;
}

/// Map `percent` (0..100) linearly onto the amp's gain range, capped at the
/// 0 dB step so a percentage never drives a codec amp into positive gain.
inline constexpr u8 HdaAmpGainForPercent(u32 raw_caps, u8 percent)
{
    const u8 top = HdaAmpGain0dB(raw_caps);
    const u32 p = percent > 100u ? 100u : percent;
    return static_cast<u8>((static_cast<u32>(top) * p + 50u) / 100u);
}

// ---------------------------------------------------------------------------
// Codec graph storage.
// ---------------------------------------------------------------------------

inline constexpr u32 kHdaGraphMaxWidgets = 80u; // NIDs first_nid .. first_nid+79
inline constexpr u32 kHdaGraphMaxConn = 16u;    // Realtek mixers top out at 12
inline constexpr u32 kHdaRouteMaxHops = 8u;

struct HdaWidget
{
    u8 nid;
    HdaWidgetType type;
    u8 conn_count;       // entries stored in `conn`
    bool conn_truncated; // codec reported more than kHdaGraphMaxConn entries
    u32 caps;            // Audio Widget Capabilities
    u32 pin_caps;        // Pin Capabilities (pins only)
    u32 pin_config;      // Configuration Default (pins only)
    u32 amp_in_caps;     // effective (widget or AFG default)
    u32 amp_out_caps;    // effective (widget or AFG default)
    u8 conn[kHdaGraphMaxConn];
};

struct HdaCodecGraph
{
    bool valid;
    u8 codec_addr;
    u8 afg_nid;
    u8 first_nid;
    u8 widget_count; // populated slots in `widgets` (contiguous from first_nid)
    bool widgets_truncated;
    u32 vendor_id;
    u32 afg_amp_in_caps;
    u32 afg_amp_out_caps;
    u32 verbs_issued;
    u32 verb_timeouts;
    HdaWidget widgets[kHdaGraphMaxWidgets];
};

inline constexpr const HdaWidget* HdaGraphWidget(const HdaCodecGraph& g, u8 nid)
{
    if (!g.valid || nid < g.first_nid)
        return nullptr;
    const u32 idx = static_cast<u32>(nid - g.first_nid);
    if (idx >= g.widget_count)
        return nullptr;
    const HdaWidget& w = g.widgets[idx];
    if (w.type == HdaWidgetType::Absent)
        return nullptr;
    return &w;
}

/// Index of `src_nid` in `w`'s connection list, or -1.
inline constexpr i32 HdaWidgetConnIndex(const HdaWidget& w, u8 src_nid)
{
    for (u32 i = 0u; i < w.conn_count; ++i)
    {
        if (w.conn[i] == src_nid)
            return static_cast<i32>(i);
    }
    return -1;
}

// ---------------------------------------------------------------------------
// Connection list decoding (section 7.3.3.3).
// ---------------------------------------------------------------------------

/// Append the entries of one GET_CONNECTION_LIST_ENTRY response to `w`.
/// Short form packs four 8-bit entries (bit 7 = range), long form two 16-bit
/// entries (bit 15 = range). `remaining` is the number of list entries not
/// yet consumed; `prev_nid` carries the last decoded NID across calls so a
/// range entry can expand from it. Returns the number of list entries
/// consumed from this response.
inline constexpr u32 HdaAppendConnResponse(HdaWidget* w, u32 resp, bool long_form, u32 remaining, u32* prev_nid)
{
    if (w == nullptr || prev_nid == nullptr)
        return 0u;
    const u32 per = long_form ? 2u : 4u;
    const u32 shift = long_form ? 16u : 8u;
    const u32 mask = long_form ? 0xFFFFu : 0xFFu;
    const u32 range_bit = long_form ? 0x8000u : 0x80u;
    u32 used = 0u;
    for (u32 i = 0u; i < per && used < remaining; ++i, ++used)
    {
        const u32 entry = (resp >> (i * shift)) & mask;
        const u32 nid = entry & (range_bit - 1u);
        u32 first = nid;
        if ((entry & range_bit) != 0u && *prev_nid != 0u && *prev_nid < nid)
            first = *prev_nid + 1u;
        for (u32 n = first; n <= nid; ++n)
        {
            if (n > 0xFFu)
                break;
            if (w->conn_count >= kHdaGraphMaxConn)
            {
                w->conn_truncated = true;
                break;
            }
            w->conn[w->conn_count++] = static_cast<u8>(n);
        }
        *prev_nid = nid;
    }
    return used;
}

// ---------------------------------------------------------------------------
// Graph builder.
// ---------------------------------------------------------------------------

/// Verb transport: receives a fully encoded verb, returns the response and
/// sets `*timed_out` when the codec did not answer.
using HdaGraphVerbFn = u32 (*)(void* ctx, u32 encoded_verb, bool* timed_out);

namespace graph_detail
{

struct Query
{
    HdaGraphVerbFn fn;
    void* ctx;
    HdaCodecGraph* g;
    bool timed_out;

    u32 Param(u8 nid, u8 param) { return Verb(HdaEncodeVerb12(g->codec_addr, nid, kHdaGraphVerbGetParameter, param)); }

    u32 Verb(u32 encoded)
    {
        bool to = false;
        const u32 r = fn(ctx, encoded, &to);
        ++g->verbs_issued;
        timed_out = to;
        if (to)
            ++g->verb_timeouts;
        return to ? 0u : r;
    }
};

} // namespace graph_detail

/// Enumerate the first Audio Function Group of codec `codec_addr` into
/// `*out`. Issues only GET verbs. Returns true when an AFG with at least one
/// widget was recorded (out->valid). Widgets that time out are stored as
/// `HdaWidgetType::Absent`.
inline bool HdaBuildCodecGraph(HdaGraphVerbFn fn, void* ctx, u8 codec_addr, HdaCodecGraph* out)
{
    if (fn == nullptr || out == nullptr || codec_addr > 0xEu)
        return false;
    *out = HdaCodecGraph{};
    out->codec_addr = codec_addr;
    graph_detail::Query q{fn, ctx, out, false};

    out->vendor_id = q.Param(0u, kHdaGraphParamVendorId);
    if (q.timed_out || out->vendor_id == 0u || out->vendor_id == 0xFFFFFFFFu)
        return false;

    const u32 root = q.Param(0u, kHdaGraphParamSubNodeCount);
    if (q.timed_out)
        return false;
    const u32 fg_start = (root >> 16) & 0xFFu;
    const u32 fg_count = root & 0xFFu;
    u8 afg = 0u;
    for (u32 i = 0u; i < fg_count && i < 8u; ++i)
    {
        const u8 nid = static_cast<u8>(fg_start + i);
        const u32 type = q.Param(nid, kHdaGraphParamFgType);
        if (!q.timed_out && (type & 0xFFu) == 0x01u)
        {
            afg = nid;
            break;
        }
    }
    if (afg == 0u)
        return false;
    out->afg_nid = afg;
    out->afg_amp_in_caps = q.Param(afg, kHdaGraphParamAmpInCaps);
    out->afg_amp_out_caps = q.Param(afg, kHdaGraphParamAmpOutCaps);

    const u32 sub = q.Param(afg, kHdaGraphParamSubNodeCount);
    if (q.timed_out)
        return false;
    const u32 w_start = (sub >> 16) & 0xFFu;
    u32 w_count = sub & 0xFFu;
    if (w_start == 0u || w_count == 0u)
        return false;
    if (w_count > kHdaGraphMaxWidgets)
    {
        w_count = kHdaGraphMaxWidgets;
        out->widgets_truncated = true;
    }
    out->first_nid = static_cast<u8>(w_start);
    out->widget_count = static_cast<u8>(w_count);

    u32 consecutive_timeouts = 0u;
    for (u32 i = 0u; i < w_count; ++i)
    {
        HdaWidget& w = out->widgets[i];
        w = HdaWidget{};
        w.nid = static_cast<u8>(w_start + i);
        w.type = HdaWidgetType::Absent;
        if (consecutive_timeouts >= 4u)
            continue; // codec stopped answering; leave the rest absent
        w.caps = q.Param(w.nid, kHdaGraphParamWidgetCaps);
        if (q.timed_out)
        {
            ++consecutive_timeouts;
            continue;
        }
        consecutive_timeouts = 0u;
        w.type = HdaWidgetTypeFromCaps(w.caps);
        if (w.type == HdaWidgetType::VendorDefined)
            continue;

        const bool override_amp = (w.caps & kHdaWcapAmpOverride) != 0u;
        if ((w.caps & kHdaWcapInAmp) != 0u)
            w.amp_in_caps = override_amp ? q.Param(w.nid, kHdaGraphParamAmpInCaps) : out->afg_amp_in_caps;
        if ((w.caps & kHdaWcapOutAmp) != 0u)
            w.amp_out_caps = override_amp ? q.Param(w.nid, kHdaGraphParamAmpOutCaps) : out->afg_amp_out_caps;

        if (w.type == HdaWidgetType::PinComplex)
        {
            w.pin_caps = q.Param(w.nid, static_cast<u8>(kHdaParamPinCaps));
            w.pin_config = q.Verb(HdaEncodeVerb12(codec_addr, w.nid, kHdaVerbGetConfigDefault, 0u));
        }

        if ((w.caps & kHdaWcapConnList) != 0u)
        {
            const u32 len_raw = q.Param(w.nid, kHdaGraphParamConnListLen);
            if (q.timed_out)
                continue;
            const bool long_form = (len_raw & 0x80u) != 0u;
            const u32 len = len_raw & 0x7Fu;
            const u32 per = long_form ? 2u : 4u;
            u32 prev = 0u;
            u32 consumed = 0u;
            while (consumed < len)
            {
                const u32 resp = q.Verb(
                    HdaEncodeVerb12(codec_addr, w.nid, kHdaGraphVerbGetConnListEntry, static_cast<u8>(consumed)));
                if (q.timed_out)
                    break;
                const u32 used = HdaAppendConnResponse(&w, resp, long_form, len - consumed, &prev);
                if (used == 0u)
                    break;
                consumed += used;
                if (used < per)
                    break;
            }
        }
    }
    out->valid = true;
    return true;
}

// ---------------------------------------------------------------------------
// Route search.
// ---------------------------------------------------------------------------

struct HdaRouteHop
{
    u8 nid;
    u8 conn_index; // index into this widget's conn list selecting the next hop; 0xFF at the far end
};

/// Ordered from the sink end to the source end:
///   playback: hops[0] = pin, ..., hops[n-1] = DAC
///   capture : hops[0] = ADC, ..., hops[n-1] = pin
struct HdaRoute
{
    bool valid;
    u8 hop_count;
    HdaRouteHop hops[kHdaRouteMaxHops];
};

enum class HdaRouteKind : u8
{
    Playback, // sink = output pin, source = any analog/digital DAC
    Capture,  // sink = ADC, source = the specific pin `source_nid`
};

/// Breadth-first search from `sink_nid` along connection lists. For
/// `Playback` the search ends at the first AudioOutput widget whose digital
/// bit matches the pin's digital bit; for `Capture` it ends at
/// `source_nid`. Intermediate hops may only be mixers or selectors. Ties are
/// broken by connection-list order, so the codec's default (index 0)
/// connection is preferred - the same choice Linux's generic parser makes on
/// the shortest path. Returns an invalid route when nothing is reachable
/// within kHdaRouteMaxHops.
inline HdaRoute HdaFindRoute(const HdaCodecGraph& g, u8 sink_nid, HdaRouteKind kind, u8 source_nid = 0u)
{
    HdaRoute r{};
    const HdaWidget* sink = HdaGraphWidget(g, sink_nid);
    if (sink == nullptr)
        return r;
    const bool want_digital = (sink->caps & kHdaWcapDigital) != 0u;

    // BFS bookkeeping over NIDs (u8 space).
    u8 parent[256] = {};
    u8 parent_idx[256] = {};
    u8 depth[256] = {};
    bool seen[256] = {};
    u8 queue[256] = {};
    u32 qh = 0u;
    u32 qt = 0u;
    queue[qt++] = sink_nid;
    seen[sink_nid] = true;
    i32 found = -1;
    while (qh < qt && found < 0)
    {
        const u8 cur = queue[qh++];
        const HdaWidget* w = HdaGraphWidget(g, cur);
        if (w == nullptr || depth[cur] + 1u >= kHdaRouteMaxHops)
            continue;
        for (u32 i = 0u; i < w->conn_count; ++i)
        {
            const u8 src = w->conn[i];
            if (seen[src])
                continue;
            const HdaWidget* s = HdaGraphWidget(g, src);
            if (s == nullptr)
                continue;
            bool is_target = false;
            if (kind == HdaRouteKind::Playback)
                is_target =
                    s->type == HdaWidgetType::AudioOutput && ((s->caps & kHdaWcapDigital) != 0u) == want_digital;
            else
                is_target = src == source_nid;
            const bool passable = s->type == HdaWidgetType::Mixer || s->type == HdaWidgetType::Selector;
            if (!is_target && !passable)
                continue;
            seen[src] = true;
            parent[src] = cur;
            parent_idx[src] = static_cast<u8>(i);
            depth[src] = static_cast<u8>(depth[cur] + 1u);
            if (is_target)
            {
                found = src;
                break;
            }
            queue[qt++] = src;
        }
    }
    if (found < 0)
        return r;

    // Walk back from the source to the sink, then reverse into hops[].
    u8 chain[kHdaRouteMaxHops] = {};
    u32 n = 0u;
    u8 cur = static_cast<u8>(found);
    for (;;)
    {
        if (n >= kHdaRouteMaxHops)
            return HdaRoute{};
        chain[n++] = cur;
        if (cur == sink_nid)
            break;
        cur = parent[cur];
    }
    r.hop_count = static_cast<u8>(n);
    for (u32 i = 0u; i < n; ++i)
    {
        const u8 nid = chain[n - 1u - i];
        r.hops[i].nid = nid;
        r.hops[i].conn_index = 0xFFu;
    }
    for (u32 i = 0u; i + 1u < n; ++i)
        r.hops[i].conn_index = parent_idx[r.hops[i + 1u].nid];
    r.valid = true;
    return r;
}

/// First playback route from output pin `pin_nid` to any DAC.
inline HdaRoute HdaFindOutputRoute(const HdaCodecGraph& g, u8 pin_nid)
{
    return HdaFindRoute(g, pin_nid, HdaRouteKind::Playback);
}

/// First capture route from any ADC (lowest NID first) to input pin `pin_nid`.
inline HdaRoute HdaFindInputRoute(const HdaCodecGraph& g, u8 pin_nid)
{
    for (u32 i = 0u; i < g.widget_count; ++i)
    {
        const HdaWidget& w = g.widgets[i];
        if (w.type != HdaWidgetType::AudioInput || (w.caps & kHdaWcapDigital) != 0u)
            continue;
        const HdaRoute r = HdaFindRoute(g, w.nid, HdaRouteKind::Capture, pin_nid);
        if (r.valid)
            return r;
    }
    return HdaRoute{};
}

inline constexpr u8 HdaRouteConverter(const HdaRoute& r, HdaRouteKind kind)
{
    if (!r.valid || r.hop_count == 0u)
        return 0u;
    return kind == HdaRouteKind::Playback ? r.hops[r.hop_count - 1u].nid : r.hops[0].nid;
}

inline constexpr u8 HdaRoutePin(const HdaRoute& r, HdaRouteKind kind)
{
    if (!r.valid || r.hop_count == 0u)
        return 0u;
    return kind == HdaRouteKind::Playback ? r.hops[0].nid : r.hops[r.hop_count - 1u].nid;
}

/// True iff pin `w` can drive an output (pin caps OUT) and is wired.
inline constexpr bool HdaPinIsOutputCapable(const HdaWidget& w)
{
    if (w.type != HdaWidgetType::PinComplex || (w.pin_caps & kHdaPinCapOut) == 0u || w.conn_count == 0u)
        return false;
    return HdaDecodePinConfigDefaultPure(w.pin_config).port_connectivity != HdaPortConnectivity::NoPhysicalConn;
}

/// True iff pin `w` can capture (pin caps IN) and is wired.
inline constexpr bool HdaPinIsInputCapable(const HdaWidget& w)
{
    if (w.type != HdaWidgetType::PinComplex || (w.pin_caps & kHdaPinCapIn) == 0u)
        return false;
    return HdaDecodePinConfigDefaultPure(w.pin_config).port_connectivity != HdaPortConnectivity::NoPhysicalConn;
}

/// Fill `out[0..cap)` with one candidate per routable output pin (converter
/// = the route's DAC). Presence is left unknown; the caller overlays jack
/// sense before `HdaSelectOutputCandidate`. Returns the candidate count.
inline u32 HdaGraphOutputCandidates(const HdaCodecGraph& g, HdaPinCandidate* out, u32 cap)
{
    u32 n = 0u;
    if (out == nullptr)
        return 0u;
    for (u32 i = 0u; i < g.widget_count && n < cap; ++i)
    {
        const HdaWidget& w = g.widgets[i];
        if (!HdaPinIsOutputCapable(w))
            continue;
        const HdaDefaultDevice dev = HdaDecodePinConfigDefaultPure(w.pin_config).default_device;
        if (!HdaIsAnalogOutputDevice(dev) && !HdaIsDigitalOutputDevice(dev))
            continue;
        const HdaRoute r = HdaFindOutputRoute(g, w.nid);
        if (!r.valid)
            continue;
        HdaPinCandidate& c = out[n++];
        c = HdaPinCandidate{};
        c.codec_slot = g.codec_addr;
        c.pin_node = w.nid;
        c.converter_node = HdaRouteConverter(r, HdaRouteKind::Playback);
        c.codec_vendor_id = g.vendor_id;
        c.config = HdaDecodePinConfigDefaultPure(w.pin_config);
    }
    return n;
}

/// Same as HdaGraphOutputCandidates for capture pins (converter = ADC).
inline u32 HdaGraphInputCandidates(const HdaCodecGraph& g, HdaPinCandidate* out, u32 cap)
{
    u32 n = 0u;
    if (out == nullptr)
        return 0u;
    for (u32 i = 0u; i < g.widget_count && n < cap; ++i)
    {
        const HdaWidget& w = g.widgets[i];
        if (!HdaPinIsInputCapable(w))
            continue;
        if (!HdaIsAnalogInputDevice(HdaDecodePinConfigDefaultPure(w.pin_config).default_device))
            continue;
        const HdaRoute r = HdaFindInputRoute(g, w.nid);
        if (!r.valid)
            continue;
        HdaPinCandidate& c = out[n++];
        c = HdaPinCandidate{};
        c.codec_slot = g.codec_addr;
        c.pin_node = w.nid;
        c.converter_node = HdaRouteConverter(r, HdaRouteKind::Capture);
        c.codec_vendor_id = g.vendor_id;
        c.config = HdaDecodePinConfigDefaultPure(w.pin_config);
    }
    return n;
}

// ---------------------------------------------------------------------------
// Verb plans.
// ---------------------------------------------------------------------------

inline constexpr u32 kHdaPlanMaxVerbs = 96u;

struct HdaVerbPlan
{
    u32 count;
    bool overflow;
    u32 verbs[kHdaPlanMaxVerbs];
};

namespace graph_detail
{

inline void Push(HdaVerbPlan* p, u32 v)
{
    if (p->count >= kHdaPlanMaxVerbs)
    {
        p->overflow = true;
        return;
    }
    p->verbs[p->count++] = v;
}

inline void PushAmp(HdaVerbPlan* p, u8 codec, u8 nid, bool out, bool mute, u8 gain, u8 index)
{
    Push(p, HdaEncodeVerb4(codec, nid, kHdaGraphVerb4SetAmpGainMute,
                           HdaEncodeAmpGainMute(/*set_output=*/out, /*set_input=*/!out, mute, gain, index)));
}

inline void PushPower(HdaVerbPlan* p, u8 codec, const HdaWidget& w)
{
    if ((w.caps & kHdaWcapPowerCtrl) != 0u)
        Push(p, HdaEncodeVerb12(codec, w.nid, kHdaVerbSetPowerState, kHdaPowerStateD0));
}

// Program the amps / connection select of one intermediate or pin hop.
// `sel` is the connection index toward the converter (0xFF if none).
inline void PushHopRouting(HdaVerbPlan* p, u8 codec, const HdaWidget& w, u8 sel)
{
    if (sel != 0xFFu && w.conn_count > 1u &&
        (w.type == HdaWidgetType::Selector || w.type == HdaWidgetType::PinComplex ||
         w.type == HdaWidgetType::AudioInput))
    {
        Push(p, HdaEncodeVerb12(codec, w.nid, kHdaVerbSetConnectionSelect, sel));
    }
    // Pin input amps are the capture-side boost; capture plans program them
    // explicitly, playback plans leave them alone.
    if ((w.caps & kHdaWcapInAmp) != 0u && sel != 0xFFu && w.type != HdaWidgetType::PinComplex)
    {
        if (w.type == HdaWidgetType::Mixer)
        {
            // Mixer: unmute the routed input at 0 dB, mute every other input so
            // analog loopback paths cannot leak into the route.
            for (u32 i = 0u; i < w.conn_count; ++i)
            {
                const bool routed = i == sel;
                PushAmp(p, codec, w.nid, /*out=*/false, /*mute=*/!routed, routed ? HdaAmpGain0dB(w.amp_in_caps) : 0u,
                        static_cast<u8>(i));
            }
        }
        else
        {
            // Selector / ADC: one input amp per connection index.
            PushAmp(p, codec, w.nid, /*out=*/false, /*mute=*/false, HdaAmpGain0dB(w.amp_in_caps), sel);
        }
    }
    if ((w.caps & kHdaWcapOutAmp) != 0u && w.type != HdaWidgetType::AudioOutput)
        PushAmp(p, codec, w.nid, /*out=*/true, /*mute=*/false, HdaAmpGain0dB(w.amp_out_caps), 0u);
}

} // namespace graph_detail

/// Build the playback verb plan for `route` (hops[0] = pin, last = DAC).
/// `dac_gain_percent` scales the DAC output amp (100 = 0 dB).
inline bool HdaPlanOutputRoute(const HdaCodecGraph& g, const HdaRoute& route, u8 stream_tag, u16 format,
                               u8 dac_gain_percent, HdaVerbPlan* plan)
{
    if (plan == nullptr)
        return false;
    *plan = HdaVerbPlan{};
    if (!g.valid || !route.valid || route.hop_count < 2u || stream_tag == 0u || stream_tag > 15u)
        return false;
    const u8 codec = g.codec_addr;
    const HdaWidget* pin = HdaGraphWidget(g, route.hops[0].nid);
    const HdaWidget* dac = HdaGraphWidget(g, route.hops[route.hop_count - 1u].nid);
    if (pin == nullptr || dac == nullptr || pin->type != HdaWidgetType::PinComplex ||
        dac->type != HdaWidgetType::AudioOutput)
        return false;

    graph_detail::Push(plan, HdaEncodeVerb12(codec, g.afg_nid, kHdaVerbSetPowerState, kHdaPowerStateD0));
    for (u32 i = 0u; i < route.hop_count; ++i)
    {
        const HdaWidget* w = HdaGraphWidget(g, route.hops[i].nid);
        if (w != nullptr)
            graph_detail::PushPower(plan, codec, *w);
    }

    // Converter first: format + output amp.
    graph_detail::Push(plan, HdaEncodeVerb4(codec, dac->nid, kHdaGraphVerb4SetConverterFormat, format));
    if ((dac->caps & kHdaWcapOutAmp) != 0u)
        graph_detail::PushAmp(plan, codec, dac->nid, /*out=*/true, /*mute=*/false,
                              HdaAmpGainForPercent(dac->amp_out_caps, dac_gain_percent), 0u);

    // Intermediate hops then the pin, walking toward the sink.
    for (i32 i = static_cast<i32>(route.hop_count) - 2; i >= 0; --i)
    {
        const HdaWidget* w = HdaGraphWidget(g, route.hops[i].nid);
        if (w == nullptr)
            return false;
        graph_detail::PushHopRouting(plan, codec, *w, route.hops[i].conn_index);
    }

    const HdaPinConfigDefault cfg = HdaDecodePinConfigDefaultPure(pin->pin_config);
    graph_detail::Push(plan,
                       HdaEncodeVerb12(codec, pin->nid, kHdaVerbSetPinWidgetControl,
                                       HdaComputeOutputPinControl(cfg.default_device, g.vendor_id, pin->pin_caps)));
    if ((pin->pin_caps & kHdaPinCapEapd) != 0u || HdaShouldEnableEapd(cfg.default_device, g.vendor_id, 0u))
        graph_detail::Push(plan,
                           HdaEncodeVerb12(codec, pin->nid, kHdaVerbSetEapdBtlEnable, HdaComputeEapdPayload(true)));

    // Bind the converter last so it only starts consuming once the route is live.
    graph_detail::Push(
        plan, HdaEncodeVerb12(codec, dac->nid, kHdaVerbSetConverterStream, static_cast<u8>((stream_tag & 0xFu) << 4)));
    return !plan->overflow;
}

/// Build the capture verb plan for `route` (hops[0] = ADC, last = pin).
inline bool HdaPlanInputRoute(const HdaCodecGraph& g, const HdaRoute& route, u8 stream_tag, u16 format,
                              HdaVerbPlan* plan)
{
    if (plan == nullptr)
        return false;
    *plan = HdaVerbPlan{};
    if (!g.valid || !route.valid || route.hop_count < 2u || stream_tag == 0u || stream_tag > 15u)
        return false;
    const u8 codec = g.codec_addr;
    const HdaWidget* adc = HdaGraphWidget(g, route.hops[0].nid);
    const HdaWidget* pin = HdaGraphWidget(g, route.hops[route.hop_count - 1u].nid);
    if (pin == nullptr || adc == nullptr || pin->type != HdaWidgetType::PinComplex ||
        adc->type != HdaWidgetType::AudioInput)
        return false;

    graph_detail::Push(plan, HdaEncodeVerb12(codec, g.afg_nid, kHdaVerbSetPowerState, kHdaPowerStateD0));
    for (u32 i = 0u; i < route.hop_count; ++i)
    {
        const HdaWidget* w = HdaGraphWidget(g, route.hops[i].nid);
        if (w != nullptr)
            graph_detail::PushPower(plan, codec, *w);
    }

    graph_detail::Push(plan, HdaEncodeVerb4(codec, adc->nid, kHdaGraphVerb4SetConverterFormat, format));

    // Pin: input amp (boost) at 0 dB, then IN_EN + VREF.
    if ((pin->caps & kHdaWcapInAmp) != 0u)
        graph_detail::PushAmp(plan, codec, pin->nid, /*out=*/false, /*mute=*/false, HdaAmpGain0dB(pin->amp_in_caps),
                              0u);
    const HdaPinConfigDefault cfg = HdaDecodePinConfigDefaultPure(pin->pin_config);
    graph_detail::Push(plan,
                       HdaEncodeVerb12(codec, pin->nid, kHdaVerbSetPinWidgetControl,
                                       HdaComputeInputPinControl(cfg.default_device, g.vendor_id, pin->pin_caps)));

    // Hops from the pin side back toward the ADC (ADC itself included: its
    // input amp + connection select).
    for (i32 i = static_cast<i32>(route.hop_count) - 2; i >= 0; --i)
    {
        const HdaWidget* w = HdaGraphWidget(g, route.hops[i].nid);
        if (w == nullptr)
            return false;
        graph_detail::PushHopRouting(plan, codec, *w, route.hops[i].conn_index);
    }

    graph_detail::Push(
        plan, HdaEncodeVerb12(codec, adc->nid, kHdaVerbSetConverterStream, static_cast<u8>((stream_tag & 0xFu) << 4)));
    return !plan->overflow;
}

} // namespace duetos::drivers::audio::hda
