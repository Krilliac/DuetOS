#include "drivers/usb/usb_audio.h"

#if defined(DUETOS_HOSTED_TEST)
#include "host_test_helper.h"
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#elif defined(DUETOS_HOST_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "log/klog.h"
#include "sync/spinlock.h"
#endif

namespace duetos::drivers::usb
{

namespace
{

constexpr u8 kEpAttrTransferMask = 0x03u;
constexpr u8 kEpAttrIsochronous = 0x01u;
constexpr u8 kEpDirInMask = 0x80u;

constinit UsbAudioDevice g_usb_audio_devices[kUsbAudioMaxDevices] = {};

#if defined(DUETOS_HOSTED_TEST) || defined(DUETOS_HOST_TEST)
struct UsbAudioRegistryLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit UsbAudioRegistryLock g_usb_audio_lock = {};

class UsbAudioRegistryLockGuard
{
  public:
    explicit UsbAudioRegistryLockGuard(UsbAudioRegistryLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1) != 0)
            _mm_pause();
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }
    ~UsbAudioRegistryLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }
    UsbAudioRegistryLockGuard(const UsbAudioRegistryLockGuard&) = delete;
    UsbAudioRegistryLockGuard& operator=(const UsbAudioRegistryLockGuard&) = delete;

  private:
    UsbAudioRegistryLock& m_lock;
};
#else
constinit sync::SpinLock g_usb_audio_lock = {};
using UsbAudioRegistryLockGuard = sync::SpinLockGuard;
#endif

UsbAudioDevice* FindPrimaryDeviceLocked()
{
    for (u32 i = 0u; i < kUsbAudioMaxDevices; ++i)
    {
        if (g_usb_audio_devices[i].attached && g_usb_audio_devices[i].info.playback.valid)
            return &g_usb_audio_devices[i];
    }
    return nullptr;
}

void ZeroBytes(void* ptr, u64 len)
{
    auto* b = reinterpret_cast<volatile u8*>(ptr);
    for (u64 i = 0; i < len; ++i)
        b[i] = 0u;
}

u16 ReadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

u32 ReadLe24(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u);
}

u32 ReadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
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

u16 MakeUac2Value(u8 control_selector, u8 channel)
{
    return static_cast<u16>((static_cast<u16>(control_selector) << 8u) | static_cast<u16>(channel));
}

u16 MakeUac2Index(u8 entity_id, u8 control_iface)
{
    return static_cast<u16>((static_cast<u16>(entity_id) << 8u) | static_cast<u16>(control_iface));
}

i16 ApplyAudioGain(i16 sample, u8 volume_pct, bool muted)
{
    if (muted || volume_pct == 0u)
        return 0;
    if (volume_pct >= 100u)
        return sample;
    const i32 scaled = (static_cast<i32>(sample) * static_cast<i32>(volume_pct)) / 100;
    return static_cast<i16>(scaled);
}

bool SupportedPcmShape(u8 channels, u8 bit_res, u8 subslot_bytes)
{
    const bool ch_ok = (channels == 1u || channels == 2u);
    const bool bits_ok = (bit_res == 16u || bit_res == 24u || bit_res == 32u);
    const bool slot_ok = (subslot_bytes >= 1u && subslot_bytes <= 4u &&
                          static_cast<u32>(bit_res) <= static_cast<u32>(subslot_bytes) * 8u);
    return ch_ok && bits_ok && slot_ok;
}

u32 FormatPreferenceScore(const UsbAudioFormatDesc& fmt)
{
    u32 score = 0u;
    if (fmt.channels == 2u)
        score += 100u;
    else if (fmt.channels == 1u)
        score += 50u;
    if (fmt.bit_resolution == 16u)
        score += 30u;
    else if (fmt.bit_resolution == 24u)
        score += 20u;
    else if (fmt.bit_resolution == 32u)
        score += 10u;
    if (UsbAudioFormatSupportsRate(fmt, 48000u))
        score += 5u;
    return score;
}

// Track pending Audio Streaming state while scanning one alternate setting.
struct PendingAsState
{
    bool active;
    u8 iface_num;
    u8 alt_setting;
    u8 protocol;
    bool has_general;
    bool pcm_format_ok;
    u8 terminal_link;
    u8 general_channels;
    u8 format_type;
    u32 bm_formats;
    u32 channel_config;
    bool has_format_type;
    UsbAudioFormatDesc fmt;
};

void CommitPendingStream(UsbAudioDescriptorInfo* out, const PendingAsState& st, u8 ep_addr, u16 ep_mps, u8 ep_interval)
{
    if (!st.active || !st.has_format_type || !st.pcm_format_ok)
        return;

    UsbAudioFormatDesc cand = st.fmt;
    cand.iface_num = st.iface_num;
    cand.alt_setting = st.alt_setting;
    cand.terminal_link = st.terminal_link;
    cand.format_type = st.format_type;
    cand.bm_formats = st.bm_formats;
    cand.channel_config = st.channel_config;
    cand.is_capture = (ep_addr & kEpDirInMask) != 0u;
    cand.ep_addr = ep_addr;
    cand.ep_max_packet = static_cast<u16>(ep_mps & 0x07FFu);
    cand.ep_interval = ep_interval;

    // UAC2 carries bNrChannels on AS_GENERAL rather than FORMAT_TYPE.
    if (cand.channels == 0u && st.general_channels != 0u)
        cand.channels = st.general_channels;
    const UsbAudioTerminal* linked_term = UsbAudioFindTerminal(*out, cand.terminal_link);
    if (cand.channels == 0u && linked_term != nullptr && linked_term->channels != 0u)
        cand.channels = linked_term->channels;

    if (out->version == UsbAudioVersion::Uac2)
    {
        if (linked_term != nullptr && linked_term->clock_source_id != 0u)
            cand.clock_source_id = UsbAudioResolveClockSourceId(*out, linked_term->clock_source_id);
        if (cand.clock_source_id == 0u)
            cand.clock_source_id = out->clock_source_id;
    }

    // UAC2 clock-driven devices discover sample rates over the Clock Source
    // control at runtime; seed canonical 44.1 kHz / 48 kHz defaults when the
    // descriptor carries no inline UAC1 rate list.
    if (out->version == UsbAudioVersion::Uac2 && !cand.continuous_rates && cand.discrete_rate_count == 0u)
    {
        cand.discrete_rate_count = 2u;
        cand.discrete_rates_hz[0] = 44100u;
        cand.discrete_rates_hz[1] = 48000u;
    }

    if (!SupportedPcmShape(cand.channels, cand.bit_resolution, cand.subslot_bytes))
        return;
    if (!cand.continuous_rates && cand.discrete_rate_count == 0u)
        return;
    cand.valid = true;

    UsbAudioFormatDesc* dst = cand.is_capture ? &out->capture : &out->playback;
    // Prefer stereo 16-bit 48 kHz over 24/32-bit or mono if multiple alt settings exist.
    if (!dst->valid)
    {
        *dst = cand;
        return;
    }
    if (FormatPreferenceScore(cand) > FormatPreferenceScore(*dst))
        *dst = cand;
}

void SeedDeviceClockRanges(UsbAudioDevice* dev, const UsbAudioFormatDesc& fmt)
{
    if (dev == nullptr)
        return;
    ZeroBytes(&dev->clock_ranges, sizeof(dev->clock_ranges));
    if (!fmt.valid)
        return;
    if (fmt.continuous_rates && fmt.min_sample_rate_hz > 0u && fmt.max_sample_rate_hz >= fmt.min_sample_rate_hz)
    {
        dev->clock_ranges.valid = true;
        dev->clock_ranges.total_sub_ranges = 1u;
        dev->clock_ranges.stored_count = 1u;
        dev->clock_ranges.ranges[0].min_hz = fmt.min_sample_rate_hz;
        dev->clock_ranges.ranges[0].max_hz = fmt.max_sample_rate_hz;
        dev->clock_ranges.ranges[0].res_hz = 1u;
        return;
    }
    u8 stored = 0u;
    for (u8 i = 0u; i < fmt.discrete_rate_count && i < kUsbAudioMaxDiscreteRates && stored < kUsbAudioMaxClockSubRanges;
         ++i)
    {
        if (fmt.discrete_rates_hz[i] == 0u)
            continue;
        dev->clock_ranges.ranges[stored].min_hz = fmt.discrete_rates_hz[i];
        dev->clock_ranges.ranges[stored].max_hz = fmt.discrete_rates_hz[i];
        dev->clock_ranges.ranges[stored].res_hz = 0u;
        ++stored;
    }
    dev->clock_ranges.stored_count = stored;
    dev->clock_ranges.total_sub_ranges = stored;
    dev->clock_ranges.valid = (stored > 0u);
}

void SyncDeviceIsochPacer(UsbAudioDevice* dev)
{
    if (dev == nullptr || !dev->attached)
        return;
    const UsbAudioFormatDesc& active_fmt = dev->info.playback.valid ? dev->info.playback : dev->info.capture;
    const UsbAudioIsochSpeed speed = (dev->info.version == UsbAudioVersion::Uac2) ? UsbAudioIsochSpeed::HighSpeed8000Hz
                                                                                  : UsbAudioIsochSpeed::FullSpeed1000Hz;
    u8 bps = active_fmt.subslot_bytes;
    if (bps < 2u || bps > 4u)
        bps = 2u;
    const u8 ch = (dev->channels == 0u || dev->channels > 8u) ? 2u : dev->channels;
    const u32 rate = (dev->sample_rate_hz >= 8000u && dev->sample_rate_hz <= 768000u) ? dev->sample_rate_hz : 48000u;
    (void)UsbAudioIsochPacerInit(&dev->isoch_pacer, speed, rate, ch, bps, active_fmt.ep_max_packet);
}

u8 ResolveDeviceClockSourceId(const UsbAudioDevice* dev)
{
    if (dev == nullptr)
        return 0u;
    if (dev->info.playback.valid && dev->info.playback.clock_source_id != 0u)
        return dev->info.playback.clock_source_id;
    if (dev->info.capture.valid && dev->info.capture.clock_source_id != 0u)
        return dev->info.capture.clock_source_id;
    return dev->info.clock_source_id;
}

} // namespace

bool UsbAudioParseConfigDescriptor(const u8* buf, u32 len, UsbAudioDescriptorInfo* out)
{
    if (out == nullptr)
        return false;
    ZeroBytes(out, sizeof(*out));

    if (buf == nullptr || len < 9u)
        return false;
    if (buf[0] < 9u || buf[1] != kUsbDescTypeConfig)
        return false;

    const u16 w_total = ReadLe16(buf + 2u);
    if (w_total < 9u || static_cast<u32>(w_total) > len)
        return false;

    out->config_value = buf[5];

    bool in_ac_iface = false;
    u8 ac_iface_num = 0u;
    u8 ac_protocol = 0u;
    bool seen_ac_header = false;
    PendingAsState as_state{};

    u32 off = buf[0];
    while (off < static_cast<u32>(w_total))
    {
        if (off + 2u > static_cast<u32>(w_total))
            return false;
        const u8 b_len = buf[off];
        const u8 b_type = buf[off + 1u];
        if (b_len < 2u || off + static_cast<u32>(b_len) > static_cast<u32>(w_total))
            return false;

        const u8* d = buf + off;
        if (b_type == kUsbDescTypeIad)
        {
            if (b_len >= 8u && d[4] == kUsbAudioClass && d[6] == kUsbAudioProtocolUac2 &&
                out->version == UsbAudioVersion::Unknown)
            {
                out->version = UsbAudioVersion::Uac2;
            }
        }
        else if (b_type == kUsbDescTypeInterface)
        {
            if (b_len < 9u)
                return false;
            const u8 iface_num = d[2];
            const u8 alt_setting = d[3];
            const u8 iface_class = d[5];
            const u8 iface_subclass = d[6];
            const u8 iface_proto = d[7];

            in_ac_iface = (iface_class == kUsbAudioClass && iface_subclass == kUsbAudioSubClassControl);
            if (in_ac_iface)
            {
                ac_iface_num = iface_num;
                ac_protocol = iface_proto;
                out->control_iface = iface_num;
                if (iface_proto == kUsbAudioProtocolUac2 && out->version == UsbAudioVersion::Unknown)
                    out->version = UsbAudioVersion::Uac2;
                else if (out->version == UsbAudioVersion::Unknown)
                    out->version = UsbAudioVersion::Uac1;
            }

            ZeroBytes(&as_state, sizeof(as_state));
            if (iface_class == kUsbAudioClass && iface_subclass == kUsbAudioSubClassStreaming)
            {
                as_state.active = true;
                as_state.iface_num = iface_num;
                as_state.alt_setting = alt_setting;
                as_state.protocol = iface_proto;
                if (iface_proto == kUsbAudioProtocolUac2 && out->version == UsbAudioVersion::Unknown)
                    out->version = UsbAudioVersion::Uac2;
            }
        }
        else if (b_type == kUsbDescTypeCsInterface && b_len >= 3u)
        {
            const u8 subtype = d[2];
            if (in_ac_iface)
            {
                if (subtype == kUacAcHeader && b_len >= 8u)
                {
                    const u16 bcd = ReadLe16(d + 3u);
                    out->bcd_adc = bcd;
                    seen_ac_header = true;
                    if (bcd >= 0x0200u || ac_protocol == kUsbAudioProtocolUac2)
                    {
                        out->version = UsbAudioVersion::Uac2;
                        if (b_len >= 9u)
                            out->ac_category = d[5];
                    }
                    else
                    {
                        out->version = UsbAudioVersion::Uac1;
                    }
                }
                else if (subtype == kUacAcInputTerminal)
                {
                    const bool is_uac2 =
                        (out->version == UsbAudioVersion::Uac2 || ac_protocol == kUsbAudioProtocolUac2);
                    const u8 min_len = is_uac2 ? 17u : 12u;
                    if (b_len >= min_len && out->terminal_count < kUsbAudioMaxTerminals)
                    {
                        UsbAudioTerminal& t = out->terminals[out->terminal_count++];
                        t.id = d[3];
                        t.type = ReadLe16(d + 4u);
                        t.assoc_terminal = d[6];
                        if (is_uac2)
                        {
                            t.clock_source_id = d[7];
                            t.channels = d[8];
                            t.channel_config = ReadLe32(d + 9u);
                            t.controls = ReadLe16(d + 14u);
                        }
                        else
                        {
                            t.clock_source_id = 0u;
                            t.channels = d[7];
                            t.channel_config = ReadLe16(d + 8u);
                            t.controls = 0u;
                        }
                        t.source_id = 0u;
                        t.is_output = false;
                    }
                }
                else if (subtype == kUacAcOutputTerminal)
                {
                    const bool is_uac2 =
                        (out->version == UsbAudioVersion::Uac2 || ac_protocol == kUsbAudioProtocolUac2);
                    const u8 min_len = is_uac2 ? 12u : 9u;
                    if (b_len >= min_len && out->terminal_count < kUsbAudioMaxTerminals)
                    {
                        UsbAudioTerminal& t = out->terminals[out->terminal_count++];
                        t.id = d[3];
                        t.type = ReadLe16(d + 4u);
                        t.assoc_terminal = d[6];
                        t.channels = 0u;
                        t.source_id = d[7];
                        t.clock_source_id = is_uac2 ? d[8] : 0u;
                        t.channel_config = 0u;
                        t.controls = is_uac2 ? ReadLe16(d + 9u) : 0u;
                        t.is_output = true;
                    }
                }
                else if (subtype == kUacAcFeatureUnit)
                {
                    const bool is_uac2 =
                        (out->version == UsbAudioVersion::Uac2 || ac_protocol == kUsbAudioProtocolUac2);
                    if (is_uac2)
                    {
                        if (b_len >= 10u && !out->feature_unit.present)
                        {
                            const u32 ch0 = ReadLe32(d + 5u);
                            const u32 ch1 = (b_len >= 14u) ? ReadLe32(d + 9u) : 0u;
                            const u32 combined = ch0 | ch1;
                            out->feature_unit.present = true;
                            out->feature_unit.unit_id = d[3];
                            out->feature_unit.source_id = d[4];
                            out->feature_unit.control_iface = ac_iface_num;
                            out->feature_unit.has_mute = ((combined & 0x03u) != 0u);
                            out->feature_unit.has_volume = (((combined >> 2u) & 0x03u) != 0u);
                        }
                    }
                    else
                    {
                        if (b_len >= 7u && !out->feature_unit.present)
                        {
                            const u8 ctrl_size = d[5];
                            if (ctrl_size >= 1u && ctrl_size <= 4u && static_cast<u32>(6u + ctrl_size) <= b_len)
                            {
                                u32 ctrl_bits = 0u;
                                for (u8 c = 0u; c < ctrl_size; ++c)
                                    ctrl_bits |= static_cast<u32>(d[6u + c]) << (8u * c);
                                // Also inspect channel 1 if present (some UAC1 headsets put Volume on ch1).
                                if (static_cast<u32>(6u + ctrl_size * 2u) <= b_len)
                                {
                                    for (u8 c = 0u; c < ctrl_size; ++c)
                                        ctrl_bits |= static_cast<u32>(d[6u + ctrl_size + c]) << (8u * c);
                                }
                                out->feature_unit.present = true;
                                out->feature_unit.unit_id = d[3];
                                out->feature_unit.source_id = d[4];
                                out->feature_unit.control_iface = ac_iface_num;
                                out->feature_unit.has_mute = ((ctrl_bits & 0x01u) != 0u);
                                out->feature_unit.has_volume = ((ctrl_bits & 0x02u) != 0u);
                            }
                        }
                    }
                }
                else if (subtype == kUacAcClockSource)
                {
                    if (b_len < 8u)
                        return false;
                    const u8 clk_id = d[3];
                    if (clk_id != 0u)
                    {
                        if (out->clock_source_id == 0u)
                            out->clock_source_id = clk_id;
                        if (out->clock_source_count < kUsbAudioMaxClockSources)
                        {
                            UsbAudioClockSource& cs = out->clock_sources[out->clock_source_count++];
                            cs.id = clk_id;
                            cs.attributes = d[4];
                            cs.controls = d[5];
                            cs.assoc_terminal = d[6];
                            cs.freq_readable = ((cs.controls & 0x03u) != 0u);
                            cs.freq_writable = ((cs.controls & 0x03u) == 0x03u);
                            cs.validity_readable = (((cs.controls >> 2u) & 0x03u) != 0u);
                        }
                    }
                }
                else if (subtype == kUacAcClockSelector)
                {
                    // UAC 2.0 §4.7.2.2: bLength = 7 + bNrInPins.
                    if (b_len < 7u)
                        return false;
                    const u8 sel_id = d[3];
                    const u8 nr_pins = d[4];
                    if (nr_pins == 0u || static_cast<u32>(7u + nr_pins) > static_cast<u32>(b_len))
                        return false;
                    if (sel_id != 0u && out->clock_selector_count < kUsbAudioMaxClockSelectors)
                    {
                        UsbAudioClockSelector& sel = out->clock_selectors[out->clock_selector_count++];
                        sel.id = sel_id;
                        const u8 keep = (nr_pins > kUsbAudioMaxClockSelectorPins)
                                            ? static_cast<u8>(kUsbAudioMaxClockSelectorPins)
                                            : nr_pins;
                        sel.pin_count = keep;
                        for (u8 p = 0u; p < keep; ++p)
                            sel.source_ids[p] = d[5u + p];
                        sel.controls = d[5u + nr_pins];
                        sel.selector_writable = ((sel.controls & 0x03u) == 0x03u);
                    }
                }
            }
            else if (as_state.active)
            {
                const bool is_uac2 =
                    (out->version == UsbAudioVersion::Uac2 || as_state.protocol == kUsbAudioProtocolUac2);
                if (subtype == kUacAsGeneral)
                {
                    if (is_uac2)
                    {
                        if (b_len >= 16u)
                        {
                            as_state.has_general = true;
                            as_state.terminal_link = d[3];
                            const u8 fmt_type = d[5];
                            const u32 bm_formats = ReadLe32(d + 6u);
                            as_state.format_type = fmt_type;
                            as_state.bm_formats = bm_formats;
                            as_state.general_channels = d[10];
                            as_state.channel_config = ReadLe32(d + 11u);
                            as_state.pcm_format_ok =
                                (fmt_type == kUacFormatTypeI) && ((bm_formats & kUac2FormatPcmBit) != 0u);
                        }
                    }
                    else
                    {
                        if (b_len >= 7u)
                        {
                            as_state.has_general = true;
                            as_state.terminal_link = d[3];
                            as_state.format_type = kUacFormatTypeI;
                            const u16 fmt_tag = ReadLe16(d + 5u);
                            as_state.bm_formats = fmt_tag;
                            as_state.pcm_format_ok = (fmt_tag == kUacFormatTagPcm);
                        }
                    }
                }
                else if (subtype == kUacAsFormatType && b_len >= 6u)
                {
                    const u8 fmt_type = d[3];
                    if (fmt_type == kUacFormatTypeI)
                    {
                        if (is_uac2)
                        {
                            const u8 subslot = d[4];
                            const u8 bit_res = d[5];
                            if (subslot == 0u || subslot > 4u || bit_res == 0u ||
                                static_cast<u32>(bit_res) > static_cast<u32>(subslot) * 8u)
                            {
                                return false;
                            }
                            as_state.has_format_type = true;
                            as_state.format_type = fmt_type;
                            as_state.fmt.subslot_bytes = subslot;
                            as_state.fmt.bit_resolution = bit_res;
                            as_state.fmt.channels = as_state.general_channels;
                        }
                        else if (b_len >= 11u)
                        {
                            as_state.has_format_type = true;
                            as_state.format_type = fmt_type;
                            as_state.fmt.channels = d[4];
                            as_state.fmt.subslot_bytes = d[5];
                            as_state.fmt.bit_resolution = d[6];
                            const u8 sam_freq_type = d[7];
                            if (sam_freq_type == 0u)
                            {
                                if (b_len < 14u)
                                    return false;
                                const u32 lo = ReadLe24(d + 8u);
                                const u32 hi = ReadLe24(d + 11u);
                                if (lo == 0u || hi < lo)
                                    return false;
                                as_state.fmt.continuous_rates = true;
                                as_state.fmt.min_sample_rate_hz = lo;
                                as_state.fmt.max_sample_rate_hz = hi;
                            }
                            else
                            {
                                const u32 needed = 8u + static_cast<u32>(sam_freq_type) * 3u;
                                if (needed > static_cast<u32>(b_len))
                                    return false;
                                u8 stored = 0u;
                                for (u8 r = 0u; r < sam_freq_type && stored < kUsbAudioMaxDiscreteRates; ++r)
                                {
                                    const u32 hz = ReadLe24(d + 8u + static_cast<u32>(r) * 3u);
                                    if (hz != 0u)
                                        as_state.fmt.discrete_rates_hz[stored++] = hz;
                                }
                                as_state.fmt.discrete_rate_count = stored;
                            }
                        }
                    }
                }
            }
        }
        else if (b_type == kUsbDescTypeEndpoint && as_state.active)
        {
            if (b_len < 7u)
                return false;
            const u8 ep_addr = d[2];
            const u8 ep_attr = d[3];
            const u16 ep_mps = ReadLe16(d + 4u);
            const u8 ep_interval = d[6];
            if ((ep_attr & kEpAttrTransferMask) == kEpAttrIsochronous)
            {
                CommitPendingStream(out, as_state, ep_addr, ep_mps, ep_interval);
            }
        }

        off += static_cast<u32>(b_len);
    }

    if (out->version == UsbAudioVersion::Uac2 && out->clock_source_id == 0u)
    {
        if (out->playback.valid && out->playback.clock_source_id != 0u)
            out->clock_source_id = out->playback.clock_source_id;
        else if (out->capture.valid && out->capture.clock_source_id != 0u)
            out->clock_source_id = out->capture.clock_source_id;
        else if (out->clock_selector_count > 0u)
            out->clock_source_id = UsbAudioResolveClockSourceId(*out, out->clock_selectors[0].id);
    }

    out->valid = seen_ac_header && (out->playback.valid || out->capture.valid);
    return out->valid;
}

bool UsbAudioIsKnownAlc4080Device(u16 vendor_id, u16 product_id)
{
    struct Alc4080Id
    {
        u16 vid;
        u16 pid;
    };
    static constexpr Alc4080Id kKnownAlc4080[] = {
        // Realtek reference ALC4080 / ALC4082
        {kUsbVidRealtek, 0x4014u},
        {kUsbVidRealtek, 0x402Eu},
        {kUsbVidRealtek, 0x4990u},
        {kUsbVidRealtek, 0x4B80u},
        {kUsbVidRealtek, 0x4C54u},
        {kUsbVidRealtek, 0x4E80u},
        // ASUS ROG / ProArt / TUF AM5 & Intel 600-800 series ALC4080
        {kUsbVidAsus, 0x1996u},
        {kUsbVidAsus, 0x19ACu},
        {kUsbVidAsus, 0x1A16u},
        {kUsbVidAsus, 0x1A52u},
        {kUsbVidAsus, 0x1A53u},
        {kUsbVidAsus, 0x1B0Au},
        {kUsbVidAsus, 0x1B0Bu},
        {kUsbVidAsus, 0x1B2Cu},
        // MSI MAG / MPG / MEG AM5 & Intel 600-800 series ALC4080
        {kUsbVidMsi, 0x005Au},
        {kUsbVidMsi, 0x0D64u},
        {kUsbVidMsi, 0x151Fu},
        {kUsbVidMsi, 0x1FEBu},
        {kUsbVidMsi, 0x36E7u},
        {kUsbVidMsi, 0x419Cu},
        {kUsbVidMsi, 0x6C09u},
        {kUsbVidMsi, 0x7696u},
        {kUsbVidMsi, 0xA073u},
        {kUsbVidMsi, 0xB202u},
        {kUsbVidMsi, 0xD6E7u},
        {kUsbVidMsiAlt, 0x7D25u},
        {kUsbVidMsiAlt, 0x7D31u},
        {kUsbVidMsiAlt, 0x7E06u},
        // Gigabyte AORUS / Aero AM5 & Intel 600-800 series ALC4080/4082
        {kUsbVidGigabyte, 0xA00Eu},
        {kUsbVidGigabyte, 0xA010u},
        {kUsbVidGigabyte, 0xA011u},
        {kUsbVidGigabyte, 0xA012u},
        {kUsbVidGigabyte, 0xA014u},
    };

    for (u32 i = 0u; i < sizeof(kKnownAlc4080) / sizeof(kKnownAlc4080[0]); ++i)
    {
        if (kKnownAlc4080[i].vid == vendor_id && kKnownAlc4080[i].pid == product_id)
            return true;
    }
    return false;
}

const UsbAudioTerminal* UsbAudioFindTerminal(const UsbAudioDescriptorInfo& info, u8 terminal_id)
{
    if (terminal_id == 0u)
        return nullptr;
    for (u8 i = 0u; i < info.terminal_count && i < kUsbAudioMaxTerminals; ++i)
    {
        if (info.terminals[i].id == terminal_id)
            return &info.terminals[i];
    }
    return nullptr;
}

const UsbAudioClockSource* UsbAudioFindClockSource(const UsbAudioDescriptorInfo& info, u8 clock_id)
{
    if (clock_id == 0u)
        return nullptr;
    for (u8 i = 0u; i < info.clock_source_count && i < kUsbAudioMaxClockSources; ++i)
    {
        if (info.clock_sources[i].id == clock_id)
            return &info.clock_sources[i];
    }
    return nullptr;
}

const UsbAudioClockSelector* UsbAudioFindClockSelector(const UsbAudioDescriptorInfo& info, u8 selector_id)
{
    if (selector_id == 0u)
        return nullptr;
    for (u8 i = 0u; i < info.clock_selector_count && i < kUsbAudioMaxClockSelectors; ++i)
    {
        if (info.clock_selectors[i].id == selector_id)
            return &info.clock_selectors[i];
    }
    return nullptr;
}

u8 UsbAudioResolveClockSourceId(const UsbAudioDescriptorInfo& info, u8 clock_entity_id)
{
    u8 cur = clock_entity_id;
    for (u32 hop = 0u; hop < 4u && cur != 0u; ++hop)
    {
        if (UsbAudioFindClockSource(info, cur) != nullptr)
            return cur;
        const UsbAudioClockSelector* sel = UsbAudioFindClockSelector(info, cur);
        if (sel == nullptr || sel->pin_count == 0u)
            return 0u;
        cur = sel->source_ids[0];
    }
    return 0u;
}

bool UsbAudioFormatSupportsRate(const UsbAudioFormatDesc& fmt, u32 rate_hz)
{
    if (!fmt.valid || rate_hz == 0u)
        return false;
    if (fmt.continuous_rates)
        return rate_hz >= fmt.min_sample_rate_hz && rate_hz <= fmt.max_sample_rate_hz;
    for (u8 i = 0u; i < fmt.discrete_rate_count && i < kUsbAudioMaxDiscreteRates; ++i)
    {
        if (fmt.discrete_rates_hz[i] == rate_hz)
            return true;
    }
    return false;
}

u32 UsbAudioSelectBestRate(const UsbAudioFormatDesc& fmt, u32 preferred_hz)
{
    if (!fmt.valid)
        return 0u;
    if (preferred_hz != 0u && UsbAudioFormatSupportsRate(fmt, preferred_hz))
        return preferred_hz;
    if (UsbAudioFormatSupportsRate(fmt, 48000u))
        return 48000u;
    if (UsbAudioFormatSupportsRate(fmt, 44100u))
        return 44100u;
    if (fmt.continuous_rates)
        return fmt.min_sample_rate_hz;
    if (fmt.discrete_rate_count > 0u)
        return fmt.discrete_rates_hz[0];
    return 0u;
}

void UsbAudioDeviceReset(UsbAudioDevice* dev)
{
    if (dev == nullptr)
        return;
    ZeroBytes(dev, sizeof(*dev));
    dev->volume_pct = 100u;
    dev->volume_min_q8_8 = kUac2DefaultVolMinQ8_8;
    dev->volume_max_q8_8 = kUac2DefaultVolMaxQ8_8;
    dev->volume_res_q8_8 = kUac2DefaultVolResQ8_8;
    dev->volume_q8_8 = kUac2DefaultVolMaxQ8_8;
}

bool UsbAudioDeviceAttach(UsbAudioDevice* dev, u8 slot_id, const UsbAudioDescriptorInfo& info)
{
    if (dev == nullptr || slot_id == 0u || !info.valid)
        return false;
    if (!info.playback.valid && !info.capture.valid)
        return false;

    UsbAudioDeviceReset(dev);
    dev->attached = true;
    dev->streaming = false;
    dev->slot_id = slot_id;
    dev->volume_pct = 100u;
    dev->muted = false;
    dev->info = info;

    const UsbAudioFormatDesc& active_fmt = info.playback.valid ? info.playback : info.capture;
    dev->sample_rate_hz = UsbAudioSelectBestRate(active_fmt, 48000u);
    dev->channels = active_fmt.channels;
    dev->bit_resolution = active_fmt.bit_resolution;
    dev->volume_q8_8 =
        UsbAudioPercentToVolumeQ8_8(dev->volume_pct, dev->volume_min_q8_8, dev->volume_max_q8_8, dev->volume_res_q8_8);
    SeedDeviceClockRanges(dev, active_fmt);
    SyncDeviceIsochPacer(dev);
    return true;
}

void UsbAudioDeviceDetach(UsbAudioDevice* dev)
{
    if (dev == nullptr)
        return;
    UsbAudioDeviceReset(dev);
}

u32 UsbAudioPushPcmS16StereoScaled(UsbAudioDevice* dev, const i16* samples, u32 frame_count, u8 volume_pct, bool muted)
{
    if (dev == nullptr || samples == nullptr || frame_count == 0u)
        return 0u;
    if (!dev->attached || !dev->info.playback.valid)
        return 0u;

    const u8 vol = (volume_pct > 100u) ? 100u : volume_pct;
    for (u32 f = 0u; f < frame_count; ++f)
    {
        if (dev->buffered_frames >= kUsbAudioRingFrames)
        {
            dev->read_idx = (dev->read_idx + 1u) % kUsbAudioRingFrames;
            --dev->buffered_frames;
            ++dev->head_abs;
            ++dev->overrun_count;
        }
        const u32 dst = dev->write_idx * 2u;
        const u32 src = f * 2u;
        dev->pcm_ring[dst + 0u] = ApplyAudioGain(samples[src + 0u], vol, muted);
        dev->pcm_ring[dst + 1u] = ApplyAudioGain(samples[src + 1u], vol, muted);
        dev->write_idx = (dev->write_idx + 1u) % kUsbAudioRingFrames;
        ++dev->buffered_frames;
    }
    dev->frames_pushed += frame_count;
    dev->streaming = true;
    return frame_count;
}

u32 UsbAudioPushPcmS16Stereo(UsbAudioDevice* dev, const i16* samples, u32 frame_count)
{
    if (dev == nullptr)
        return 0u;
    return UsbAudioPushPcmS16StereoScaled(dev, samples, frame_count, dev->volume_pct, dev->muted);
}

u32 UsbAudioPopPcmS16Stereo(UsbAudioDevice* dev, i16* out_samples, u32 max_frames)
{
    if (dev == nullptr || out_samples == nullptr || max_frames == 0u || !dev->attached)
        return 0u;
    if (dev->buffered_frames == 0u)
    {
        ++dev->underrun_count;
        return 0u;
    }
    const u32 to_pop = (max_frames < dev->buffered_frames) ? max_frames : dev->buffered_frames;
    for (u32 f = 0u; f < to_pop; ++f)
    {
        const u32 src = dev->read_idx * 2u;
        const u32 dst = f * 2u;
        out_samples[dst + 0u] = dev->pcm_ring[src + 0u];
        out_samples[dst + 1u] = dev->pcm_ring[src + 1u];
        dev->read_idx = (dev->read_idx + 1u) % kUsbAudioRingFrames;
    }
    dev->buffered_frames -= to_pop;
    dev->head_abs += to_pop;
    dev->frames_popped += to_pop;
    return to_pop;
}

u32 UsbAudioAvailableFrames(const UsbAudioDevice* dev)
{
    if (dev == nullptr || !dev->attached)
        return 0u;
    return dev->buffered_frames;
}

bool UsbAudioSetVolume(UsbAudioDevice* dev, u8 volume_pct)
{
    if (dev == nullptr || !dev->attached)
        return false;
    dev->volume_pct = (volume_pct > 100u) ? 100u : volume_pct;
    dev->volume_q8_8 =
        UsbAudioPercentToVolumeQ8_8(dev->volume_pct, dev->volume_min_q8_8, dev->volume_max_q8_8, dev->volume_res_q8_8);
    UsbAudioControlRequest req{};
    if (UsbAudioBuildSetVolumeRequest(dev, dev->volume_pct, &req, 0u, &dev->volume_q8_8))
    {
        dev->last_volume_req = req;
        ++dev->control_requests_staged;
    }
    return true;
}

u8 UsbAudioGetVolume(const UsbAudioDevice* dev)
{
    if (dev == nullptr || !dev->attached)
        return 0u;
    return dev->volume_pct;
}

bool UsbAudioSetMute(UsbAudioDevice* dev, bool muted)
{
    if (dev == nullptr || !dev->attached)
        return false;
    dev->muted = muted;
    UsbAudioControlRequest req{};
    if (UsbAudioBuildSetMuteRequest(dev, muted, &req, 0u))
    {
        dev->last_mute_req = req;
        ++dev->control_requests_staged;
    }
    return true;
}

bool UsbAudioIsMuted(const UsbAudioDevice* dev)
{
    if (dev == nullptr || !dev->attached)
        return true;
    return dev->muted;
}

bool UsbAudioAttachFromConfig(u8 slot_id, const u8* cfg_buf, u32 cfg_len)
{
    if (slot_id == 0u || cfg_buf == nullptr || cfg_len < 9u)
        return false;

    UsbAudioDescriptorInfo info{};
    if (!UsbAudioParseConfigDescriptor(cfg_buf, cfg_len, &info))
        return false;

    u32 sample_rate_hz = 0u;
    bool attached = false;
    {
        UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
        // Re-use slot if this slot_id was already registered, otherwise pick first free.
        UsbAudioDevice* target = nullptr;
        for (u32 i = 0u; i < kUsbAudioMaxDevices; ++i)
        {
            if (g_usb_audio_devices[i].attached && g_usb_audio_devices[i].slot_id == slot_id)
            {
                target = &g_usb_audio_devices[i];
                break;
            }
            if (!g_usb_audio_devices[i].attached && target == nullptr)
                target = &g_usb_audio_devices[i];
        }
        if (target != nullptr && UsbAudioDeviceAttach(target, slot_id, info))
        {
            target->isoch_drain_online = false;
            target->isoch_packets_filled = 0u;
            target->isoch_underrun_frames = 0u;
            sample_rate_hz = target->sample_rate_hz;
            attached = true;
        }
    }
    if (!attached)
        return false;

#if !defined(DUETOS_HOSTED_TEST) && !defined(DUETOS_HOST_TEST)
    KLOG_INFO_2V("drivers/usb/audio", "USB Audio device attached", "slot", static_cast<u64>(slot_id), "rate_hz",
                 static_cast<u64>(sample_rate_hz));
#else
    (void)sample_rate_hz;
#endif
    return true;
}

bool UsbAudioDetachSlot(u8 slot_id)
{
    if (slot_id == 0u)
        return false;
    bool detached_any = false;
    {
        UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
        for (u32 i = 0u; i < kUsbAudioMaxDevices; ++i)
        {
            if (g_usb_audio_devices[i].attached && g_usb_audio_devices[i].slot_id == slot_id)
            {
                UsbAudioDeviceDetach(&g_usb_audio_devices[i]);
                g_usb_audio_devices[i].isoch_drain_online = false;
                detached_any = true;
            }
        }
    }
#if !defined(DUETOS_HOSTED_TEST) && !defined(DUETOS_HOST_TEST)
    if (detached_any)
        KLOG_INFO_V("drivers/usb/audio", "USB Audio device detached", static_cast<u64>(slot_id));
#endif
    return detached_any;
}

u32 UsbAudioDeviceCount()
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    u32 count = 0u;
    for (u32 i = 0u; i < kUsbAudioMaxDevices; ++i)
    {
        if (g_usb_audio_devices[i].attached)
            ++count;
    }
    return count;
}

bool UsbAudioHasActiveOutput()
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    // A registered device whose PCM ring nothing consumes is silent: it is an
    // audible output only while its isochronous drain (usb_audio_isoch.cpp)
    // is online and completing playback batches.
    const UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    return dev != nullptr && dev->isoch_drain_online;
}

namespace
{
UsbAudioDevice* FindDeviceBySlotLocked(u8 slot_id)
{
    if (slot_id == 0u)
        return nullptr;
    for (u32 i = 0u; i < kUsbAudioMaxDevices; ++i)
    {
        if (g_usb_audio_devices[i].attached && g_usb_audio_devices[i].slot_id == slot_id)
            return &g_usb_audio_devices[i];
    }
    return nullptr;
}
} // namespace

bool UsbAudioPrimaryGetInfo(UsbAudioPrimaryInfo* out)
{
    if (out == nullptr)
        return false;
    ZeroBytes(out, sizeof(*out));
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    const UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
        return false;
    out->attached = dev->attached;
    out->isoch_drain_online = dev->isoch_drain_online;
    out->slot_id = dev->slot_id;
    out->sample_rate_hz = dev->sample_rate_hz;
    out->channels = dev->channels;
    out->bit_resolution = dev->bit_resolution;
    out->version = dev->info.version;
    out->has_volume = dev->info.feature_unit.present && dev->info.feature_unit.has_volume;
    out->has_mute = dev->info.feature_unit.present && dev->info.feature_unit.has_mute;
    out->has_uac2_clock = (dev->info.version == UsbAudioVersion::Uac2) && (ResolveDeviceClockSourceId(dev) != 0u);
    return true;
}

u8 UsbAudioPrimarySlot()
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    const UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    return (dev != nullptr) ? dev->slot_id : 0u;
}

bool UsbAudioPlaybackEndpoint(u8 slot_id, UsbAudioIsochEndpointInfo* out)
{
    if (out == nullptr)
        return false;
    ZeroBytes(out, sizeof(*out));
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    const UsbAudioDevice* dev = FindDeviceBySlotLocked(slot_id);
    if (dev == nullptr || !dev->info.playback.valid || dev->info.playback.ep_addr == 0u)
        return false;
    out->ep_addr = dev->info.playback.ep_addr;
    out->w_max_packet = dev->info.playback.ep_max_packet;
    out->b_interval = dev->info.playback.ep_interval;
    out->as_iface = dev->info.playback.iface_num;
    out->alt_setting = dev->info.playback.alt_setting;
    out->sample_rate_hz = dev->sample_rate_hz;
    out->s16_stereo = (dev->info.playback.channels == 2u && dev->info.playback.subslot_bytes == 2u);
    return true;
}

bool UsbAudioSetIsochDrainOnline(u8 slot_id, bool online)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindDeviceBySlotLocked(slot_id);
    if (dev == nullptr)
        return false;
    dev->isoch_drain_online = online;
    return true;
}

u32 UsbAudioIsochFillPacket(u8 slot_id, u8* out, u32 out_cap, u32 interval_us)
{
    if (slot_id == 0u || out == nullptr || interval_us == 0u)
        return 0u;
    const u32 cap_frames = out_cap / 4u;
    if (cap_frames == 0u)
        return 0u;

    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindDeviceBySlotLocked(slot_id);
    if (dev == nullptr || !dev->info.playback.valid || dev->sample_rate_hz == 0u)
        return 0u;
    if (!dev->isoch_pacer.initialized)
        SyncDeviceIsochPacer(dev);
    if (!dev->isoch_pacer.initialized)
        return 0u;

    // Derive frame count from the single device UsbAudioIsochPacer (updated by
    // UsbAudioSetSampleRate / AudioRequestSampleRate). Pass ring_capacity=0 so
    // an empty ring still paces nominal frames and zero-fills silence.
    const u32 step_us = (dev->isoch_pacer.packets_per_sec == 8000u) ? 125u : 1000u;
    u32 steps = interval_us / step_us;
    if (steps == 0u)
        steps = 1u;
    if (steps > 64u)
        steps = 64u;

    u32 frames = 0u;
    for (u32 s = 0u; s < steps; ++s)
    {
        UsbAudioIsochPacketPlan plan{};
        if (!UsbAudioIsochPlanPacket(&dev->isoch_pacer, 0u, 0u, &plan))
            return 0u;
        frames += plan.frame_count;
    }
    if (frames > cap_frames)
        frames = cap_frames;
    if (frames == 0u)
        return 0u;

    u32 written_frames = 0u;
    u32 popped_total = 0u;
    i16 chunk[128u * 2u] = {};
    while (written_frames < frames)
    {
        const u32 rem = frames - written_frames;
        const u32 want = (rem > 128u) ? 128u : rem;
        const u32 got = UsbAudioPopPcmS16Stereo(dev, chunk, want);
        popped_total += got;
        for (u32 f = 0u; f < got; ++f)
        {
            const u32 dst_off = (written_frames + f) * 4u;
            WriteLe16(out + dst_off + 0u, static_cast<u16>(chunk[f * 2u + 0u]));
            WriteLe16(out + dst_off + 2u, static_cast<u16>(chunk[f * 2u + 1u]));
        }
        if (got < want)
        {
            const u32 zero_start = (written_frames + got) * 4u;
            const u32 zero_bytes = (frames - (written_frames + got)) * 4u;
            ZeroBytes(out + zero_start, zero_bytes);
            written_frames = frames;
            break;
        }
        written_frames += got;
    }

    dev->isoch_underrun_frames += static_cast<u64>(frames - popped_total);
    ++dev->isoch_packets_filled;
    return frames * 4u;
}

bool UsbAudioIsochStats(u8 slot_id, u64* out_packets_filled, u64* out_underrun_frames)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    const UsbAudioDevice* dev = FindDeviceBySlotLocked(slot_id);
    if (dev == nullptr)
        return false;
    if (out_packets_filled != nullptr)
        *out_packets_filled = dev->isoch_packets_filled;
    if (out_underrun_frames != nullptr)
        *out_underrun_frames = dev->isoch_underrun_frames;
    return true;
}

UsbAudioDevice* UsbAudioPrimaryDevice()
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    return FindPrimaryDeviceLocked();
}

namespace
{
// The part of `frame_count` that fits into the ring. A producer paces itself by
// what is refused, so frames already accepted must not make room for new ones.
u32 FramesThatFit(const UsbAudioDevice& dev, u32 frame_count)
{
    const u32 room = kUsbAudioRingFrames - dev.buffered_frames;
    return (frame_count < room) ? frame_count : room;
}
} // namespace

u32 UsbAudioPrimaryPushPcmS16Stereo(const i16* samples, u32 frame_count)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
        return 0u;
    return UsbAudioPushPcmS16Stereo(dev, samples, FramesThatFit(*dev, frame_count));
}

u32 UsbAudioPrimaryPushPcmS16StereoScaled(const i16* samples, u32 frame_count, u8 volume_pct, bool muted)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
        return 0u;
    return UsbAudioPushPcmS16StereoScaled(dev, samples, FramesThatFit(*dev, frame_count), volume_pct, muted);
}

u32 UsbAudioPrimaryMixPcmS16Stereo(u64* cursor, const i16* samples, u32 frame_count, u8 volume_pct, bool muted)
{
    if (cursor == nullptr || samples == nullptr || frame_count == 0u)
        return 0u;
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr || !dev->info.playback.valid)
        return 0u;

    if (*cursor < dev->head_abs || *cursor > dev->head_abs + dev->buffered_frames)
        *cursor = dev->head_abs;
    const u32 ahead = static_cast<u32>(*cursor - dev->head_abs);
    const u32 room = kUsbAudioRingFrames - ahead;
    const u32 frames = (frame_count < room) ? frame_count : room;
    for (u32 f = 0u; f < frames; ++f)
    {
        i16* const dst = &dev->pcm_ring[((dev->read_idx + ahead + f) % kUsbAudioRingFrames) * 2u];
        const bool fresh = ahead + f >= dev->buffered_frames; // past everybody's sound: old samples lie there
        for (u32 c = 0u; c < 2u; ++c)
        {
            const i32 sum = (fresh ? 0 : dst[c]) + ApplyAudioGain(samples[f * 2u + c], volume_pct, muted);
            dst[c] = static_cast<i16>(sum > 32767 ? 32767 : (sum < -32768 ? -32768 : sum));
        }
    }
    if (ahead + frames > dev->buffered_frames)
    {
        dev->buffered_frames = ahead + frames;
        dev->write_idx = (dev->read_idx + dev->buffered_frames) % kUsbAudioRingFrames;
    }
    *cursor += frames;
    dev->frames_pushed += frames;
    dev->streaming = true;
    return frames;
}

u32 UsbAudioPrimaryQueuedFrames(u64 cursor)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    const UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr || cursor < dev->head_abs || cursor > dev->head_abs + dev->buffered_frames)
        return 0u;
    return static_cast<u32>(cursor - dev->head_abs);
}

void UsbAudioPrimarySetVolume(u8 volume_pct)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev != nullptr)
        (void)UsbAudioSetVolume(dev, volume_pct);
}

void UsbAudioPrimarySetMute(bool muted)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev != nullptr)
        (void)UsbAudioSetMute(dev, muted);
}

void UsbAudioPrimaryClearRing()
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
        return;
    dev->read_idx = 0u;
    dev->write_idx = 0u;
    dev->head_abs += dev->buffered_frames;
    dev->buffered_frames = 0u;
    ZeroBytes(dev->pcm_ring, sizeof(dev->pcm_ring));
}

bool UsbAudioBuildSetVolumeRequest(const UsbAudioDevice* dev, u8 volume_pct, UsbAudioControlRequest* out_req,
                                   u8 channel, i16* out_vol_q8_8)
{
    if (out_req == nullptr)
        return false;
    ZeroBytes(out_req, sizeof(*out_req));
    if (dev == nullptr || !dev->attached || dev->info.version != UsbAudioVersion::Uac2)
        return false;
    if (!dev->info.feature_unit.present || !dev->info.feature_unit.has_volume || dev->info.feature_unit.unit_id == 0u)
        return false;

    const i16 vol_q8_8 =
        UsbAudioPercentToVolumeQ8_8(volume_pct, dev->volume_min_q8_8, dev->volume_max_q8_8, dev->volume_res_q8_8);
    u8 payload[2] = {};
    if (!UsbAudioBuildFeatureVolumeSetCur(dev->info.feature_unit.control_iface, dev->info.feature_unit.unit_id, channel,
                                          vol_q8_8, dev->volume_min_q8_8, dev->volume_max_q8_8, dev->volume_res_q8_8,
                                          &out_req->setup, payload))
    {
        return false;
    }
    out_req->valid = true;
    out_req->payload_len = 2u;
    out_req->payload[0] = payload[0];
    out_req->payload[1] = payload[1];
    if (out_vol_q8_8 != nullptr)
        *out_vol_q8_8 = vol_q8_8;
    return true;
}

bool UsbAudioBuildSetMuteRequest(const UsbAudioDevice* dev, bool muted, UsbAudioControlRequest* out_req, u8 channel)
{
    if (out_req == nullptr)
        return false;
    ZeroBytes(out_req, sizeof(*out_req));
    if (dev == nullptr || !dev->attached || dev->info.version != UsbAudioVersion::Uac2)
        return false;
    if (!dev->info.feature_unit.present || !dev->info.feature_unit.has_mute || dev->info.feature_unit.unit_id == 0u)
        return false;

    u8 payload[1] = {};
    if (!UsbAudioBuildFeatureMuteSetCur(dev->info.feature_unit.control_iface, dev->info.feature_unit.unit_id, channel,
                                        muted, &out_req->setup, payload))
    {
        return false;
    }
    out_req->valid = true;
    out_req->payload_len = 1u;
    out_req->payload[0] = payload[0];
    return true;
}

bool UsbAudioBuildSetSampleRateRequest(const UsbAudioDevice* dev, u32 sample_rate_hz, UsbAudioControlRequest* out_req)
{
    if (out_req == nullptr)
        return false;
    ZeroBytes(out_req, sizeof(*out_req));
    if (dev == nullptr || !dev->attached || dev->info.version != UsbAudioVersion::Uac2 || sample_rate_hz == 0u)
        return false;
    const u8 clk_id = ResolveDeviceClockSourceId(dev);
    if (clk_id == 0u)
        return false;

    u8 payload[4] = {};
    if (!UsbAudioBuildClockFreqSetCur(dev->info.control_iface, clk_id, sample_rate_hz, &out_req->setup, payload))
        return false;
    out_req->valid = true;
    out_req->payload_len = 4u;
    out_req->payload[0] = payload[0];
    out_req->payload[1] = payload[1];
    out_req->payload[2] = payload[2];
    out_req->payload[3] = payload[3];
    return true;
}

bool UsbAudioApplyClockFreqRange(UsbAudioDevice* dev, const u8* range_buf, u32 len)
{
    if (dev == nullptr || !dev->attached)
        return false;
    UsbAudioClockRangeList parsed{};
    if (!UsbAudioParseClockFreqRange(range_buf, len, &parsed))
        return false;
    dev->clock_ranges = parsed;
    return true;
}

bool UsbAudioApplyVolumeRange(UsbAudioDevice* dev, const u8* range_buf, u32 len)
{
    if (dev == nullptr || !dev->attached)
        return false;
    i16 min_q8_8 = 0;
    i16 max_q8_8 = 0;
    u16 res_q8_8 = 0u;
    if (!UsbAudioParseFeatureVolumeRange(range_buf, len, &min_q8_8, &max_q8_8, &res_q8_8))
        return false;
    dev->volume_min_q8_8 = min_q8_8;
    dev->volume_max_q8_8 = max_q8_8;
    dev->volume_res_q8_8 = res_q8_8;
    dev->volume_q8_8 =
        UsbAudioPercentToVolumeQ8_8(dev->volume_pct, dev->volume_min_q8_8, dev->volume_max_q8_8, dev->volume_res_q8_8);
    return true;
}

bool UsbAudioSetSampleRate(UsbAudioDevice* dev, u32 requested_rate_hz, u32* out_applied_rate_hz)
{
    if (out_applied_rate_hz != nullptr)
        *out_applied_rate_hz = 0u;
    if (dev == nullptr || !dev->attached || requested_rate_hz == 0u)
        return false;

    u32 chosen_hz = 0u;
    if (dev->clock_ranges.valid)
    {
        chosen_hz = UsbAudioClockRangeSelectClosest(dev->clock_ranges, requested_rate_hz);
    }
    if (chosen_hz == 0u)
    {
        const UsbAudioFormatDesc& active_fmt = dev->info.playback.valid ? dev->info.playback : dev->info.capture;
        chosen_hz = UsbAudioSelectBestRate(active_fmt, requested_rate_hz);
    }
    if (chosen_hz == 0u)
        return false;

    dev->sample_rate_hz = chosen_hz;
    UsbAudioControlRequest req{};
    if (UsbAudioBuildSetSampleRateRequest(dev, chosen_hz, &req))
    {
        dev->last_rate_req = req;
        ++dev->control_requests_staged;
    }
    SyncDeviceIsochPacer(dev);

    if (out_applied_rate_hz != nullptr)
        *out_applied_rate_hz = chosen_hz;
    return true;
}

bool UsbAudioPlanIsochPacket(UsbAudioDevice* dev, UsbAudioIsochPacketPlan* out_plan)
{
    if (dev == nullptr || !dev->attached || out_plan == nullptr)
        return false;
    if (!dev->isoch_pacer.initialized)
        SyncDeviceIsochPacer(dev);
    return UsbAudioIsochPlanPacket(&dev->isoch_pacer, dev->buffered_frames, kUsbAudioRingFrames, out_plan);
}

bool UsbAudioApplyIsochFeedback(UsbAudioDevice* dev, const u8* fb_bytes, u32 fb_len)
{
    if (dev == nullptr || !dev->attached)
        return false;
    if (!dev->isoch_pacer.initialized)
        SyncDeviceIsochPacer(dev);
    return UsbAudioIsochApplyFeedback(&dev->isoch_pacer, fb_bytes, fb_len);
}

bool UsbAudioPrimarySetSampleRate(u32 requested_rate_hz, u32* out_applied_rate_hz)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
    {
        if (out_applied_rate_hz != nullptr)
            *out_applied_rate_hz = 0u;
        return false;
    }
    return UsbAudioSetSampleRate(dev, requested_rate_hz, out_applied_rate_hz);
}

bool UsbAudioPrimaryApplyClockFreqRange(const u8* range_buf, u32 len)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
        return false;
    return UsbAudioApplyClockFreqRange(dev, range_buf, len);
}

bool UsbAudioPrimaryApplyVolumeRange(const u8* range_buf, u32 len)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
        return false;
    return UsbAudioApplyVolumeRange(dev, range_buf, len);
}

bool UsbAudioPrimaryPlanIsochPacket(UsbAudioIsochPacketPlan* out_plan)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
        return false;
    return UsbAudioPlanIsochPacket(dev, out_plan);
}

bool UsbAudioPrimaryApplyIsochFeedback(const u8* fb_bytes, u32 fb_len)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
        return false;
    return UsbAudioApplyIsochFeedback(dev, fb_bytes, fb_len);
}

bool UsbAudioPrimaryGetLastControlRequests(UsbAudioControlRequest* out_vol, UsbAudioControlRequest* out_mute,
                                           UsbAudioControlRequest* out_rate)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
        return false;
    if (out_vol != nullptr)
        *out_vol = dev->last_volume_req;
    if (out_mute != nullptr)
        *out_mute = dev->last_mute_req;
    if (out_rate != nullptr)
        *out_rate = dev->last_rate_req;
    return true;
}

void UsbAudioResetAll()
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    for (u32 i = 0u; i < kUsbAudioMaxDevices; ++i)
        UsbAudioDeviceReset(&g_usb_audio_devices[i]);
}

void UsbAudioSelfTest()
{
    // Synthetic UAC 1.0 stereo headset config descriptor:
    //   Config (9)
    //   AC Interface 0 (9) + AC Header (9) + IT USB Streaming (12) + Feature Unit (10) + OT Speaker (9)
    //   AS Interface 1 alt 0 (9)
    //   AS Interface 1 alt 1 (9) + AS_GENERAL (7) + FORMAT_TYPE I 16-bit 2ch 44.1k/48k (14) + Iso OUT EP 0x01 (7)
    //   Total = 104 bytes (0x0068)
    static constexpr u8 kUac1HeadsetConfig[] = {
        0x09,
        0x02,
        0x68,
        0x00,
        0x02,
        0x01,
        0x00,
        0x80,
        0x32,
        // Interface 0: Audio Control (UAC1)
        0x09,
        0x04,
        0x00,
        0x00,
        0x00,
        0x01,
        0x01,
        0x00,
        0x00,
        // CS_INTERFACE: AC Header (bcdADC = 0x0100, wTotalLength = 40, bInCollection = 1, baInterfaceNr = 1)
        0x09,
        0x24,
        0x01,
        0x00,
        0x01,
        0x28,
        0x00,
        0x01,
        0x01,
        // CS_INTERFACE: Input Terminal (ID=1, USB Streaming 0x0101, 2ch)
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
        // CS_INTERFACE: Feature Unit (ID=2, src=1, bControlSize=1, master=Mute|Vol(0x03), ch1=0, ch2=0)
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
        // CS_INTERFACE: Output Terminal (ID=3, Speaker 0x0301, src=2)
        0x09,
        0x24,
        0x03,
        0x03,
        0x01,
        0x03,
        0x00,
        0x02,
        0x00,
        // Interface 1 alt 0: Audio Streaming (zero-bandwidth)
        0x09,
        0x04,
        0x01,
        0x00,
        0x00,
        0x01,
        0x02,
        0x00,
        0x00,
        // Interface 1 alt 1: Audio Streaming (active)
        0x09,
        0x04,
        0x01,
        0x01,
        0x01,
        0x01,
        0x02,
        0x00,
        0x00,
        // CS_INTERFACE: AS_GENERAL (link=1, delay=1, PCM=0x0001)
        0x07,
        0x24,
        0x01,
        0x01,
        0x01,
        0x01,
        0x00,
        // CS_INTERFACE: FORMAT_TYPE I (2ch, 2B subslot, 16-bit, 2 discrete rates: 44100, 48000)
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
        // Endpoint: Isochronous OUT EP 0x01, mps=192, interval=1
        0x07,
        0x05,
        0x01,
        0x01,
        0xC0,
        0x00,
        0x01,
    };

    UsbAudioDescriptorInfo info{};
    bool ok = UsbAudioParseConfigDescriptor(kUac1HeadsetConfig, sizeof(kUac1HeadsetConfig), &info);
    ok = ok && info.valid && info.version == UsbAudioVersion::Uac1 && info.bcd_adc == 0x0100u;
    ok = ok && info.terminal_count == 2u && info.feature_unit.present && info.feature_unit.has_mute &&
         info.feature_unit.has_volume;
    ok = ok && info.playback.valid && !info.playback.is_capture && info.playback.ep_addr == 0x01u &&
         info.playback.channels == 2u && info.playback.bit_resolution == 16u;
    ok = ok && UsbAudioFormatSupportsRate(info.playback, 44100u) && UsbAudioFormatSupportsRate(info.playback, 48000u) &&
         !UsbAudioFormatSupportsRate(info.playback, 96000u);

    // Keep the test UsbAudioDevice in static storage so this function stays
    // well below the kernel's `-Wframe-larger-than=4096` stack ceiling.
    static UsbAudioDevice test_dev = {};
    ok = ok && UsbAudioDeviceAttach(&test_dev, /*slot_id=*/7u, info);
    ok = ok && test_dev.sample_rate_hz == 48000u;
    ok = ok && UsbAudioSetVolume(&test_dev, 50u) && UsbAudioGetVolume(&test_dev) == 50u;

    const i16 in_pcm[4] = {10000, -8000, 4000, -2000};
    i16 out_pcm[4] = {};
    ok = ok && UsbAudioPushPcmS16Stereo(&test_dev, in_pcm, 2u) == 2u;
    ok = ok && UsbAudioAvailableFrames(&test_dev) == 2u;
    ok = ok && UsbAudioPopPcmS16Stereo(&test_dev, out_pcm, 2u) == 2u;
    ok = ok && out_pcm[0] == 5000 && out_pcm[1] == -4000 && out_pcm[2] == 2000 && out_pcm[3] == -1000;

    ok = ok && UsbAudioSetMute(&test_dev, true) && UsbAudioIsMuted(&test_dev);
    ok = ok && UsbAudioPushPcmS16Stereo(&test_dev, in_pcm, 1u) == 1u;
    ok = ok && UsbAudioPopPcmS16Stereo(&test_dev, out_pcm, 1u) == 1u;
    ok = ok && out_pcm[0] == 0 && out_pcm[1] == 0;

    UsbAudioDeviceDetach(&test_dev);
    ok = ok && !test_dev.attached && UsbAudioAvailableFrames(&test_dev) == 0u;

#if defined(DUETOS_HOSTED_TEST)
    EXPECT_TRUE(ok);
#elif defined(DUETOS_HOST_TEST)
    (void)ok;
#else
    if (!ok)
    {
        arch::SerialWrite("[usb-audio-selftest] FAIL\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x0AC1u);
    }
    else
    {
        arch::SerialWrite("[usb-audio-selftest] PASS (UAC1/UAC2 parser + Feature Unit + bounded S16 ring)\n");
    }
#endif
}

// -------------------------------------------------------------------
// UAC 2.0 Clock Control, Feature Unit Q8.8 Volume/Mute, & Isoch Pacer.
// -------------------------------------------------------------------

bool UsbAudioBuildClockFreqSetCur(u8 control_iface, u8 clock_source_id, u32 sample_rate_hz,
                                  UsbAudioSetupPacket* out_setup, u8 out_payload[4])
{
    if (clock_source_id == 0u || sample_rate_hz == 0u || out_setup == nullptr || out_payload == nullptr)
        return false;
    out_setup->bm_request_type = kUac2ReqTypeOut;
    out_setup->b_request = kUac2ReqCur;
    out_setup->w_value = MakeUac2Value(kUac2CsSamFreqControl, 0u);
    out_setup->w_index = MakeUac2Index(clock_source_id, control_iface);
    out_setup->w_length = 4u;
    WriteLe32(out_payload, sample_rate_hz);
    return true;
}

bool UsbAudioBuildClockFreqGetCur(u8 control_iface, u8 clock_source_id, UsbAudioSetupPacket* out_setup)
{
    if (clock_source_id == 0u || out_setup == nullptr)
        return false;
    out_setup->bm_request_type = kUac2ReqTypeIn;
    out_setup->b_request = kUac2ReqCur;
    out_setup->w_value = MakeUac2Value(kUac2CsSamFreqControl, 0u);
    out_setup->w_index = MakeUac2Index(clock_source_id, control_iface);
    out_setup->w_length = 4u;
    return true;
}

bool UsbAudioDecodeClockFreqCur(const u8* payload, u32 len, u32* out_rate_hz)
{
    if (payload == nullptr || len < 4u || out_rate_hz == nullptr)
        return false;
    const u32 hz = ReadLe32(payload);
    if (hz == 0u || hz > 0x7FFFFFFFu)
        return false;
    *out_rate_hz = hz;
    return true;
}

bool UsbAudioBuildClockFreqGetRange(u8 control_iface, u8 clock_source_id, u16 max_len, UsbAudioSetupPacket* out_setup)
{
    if (clock_source_id == 0u || max_len < 2u || out_setup == nullptr)
        return false;
    out_setup->bm_request_type = kUac2ReqTypeIn;
    out_setup->b_request = kUac2ReqRange;
    out_setup->w_value = MakeUac2Value(kUac2CsSamFreqControl, 0u);
    out_setup->w_index = MakeUac2Index(clock_source_id, control_iface);
    out_setup->w_length = max_len;
    return true;
}

bool UsbAudioParseClockFreqRange(const u8* buf, u32 len, UsbAudioClockRangeList* out)
{
    if (out == nullptr)
        return false;
    ZeroBytes(out, sizeof(*out));
    if (buf == nullptr || len < 2u)
        return false;

    const u16 num_ranges = ReadLe16(buf);
    if (num_ranges == 0u)
        return false;

    const u64 required_bytes = 2ULL + static_cast<u64>(num_ranges) * 12ULL;
    if (required_bytes > static_cast<u64>(len))
        return false;

    u8 stored = 0u;
    for (u16 i = 0u; i < num_ranges; ++i)
    {
        const u8* entry = buf + 2u + static_cast<u32>(i) * 12u;
        const u32 d_min = ReadLe32(entry + 0u);
        const u32 d_max = ReadLe32(entry + 4u);
        const u32 d_res = ReadLe32(entry + 8u);

        // UAC 2.0 Layout 3 frequencies are positive signed 32-bit values;
        // continuous/stepped sub-ranges (dMAX > dMIN) must carry non-zero dRES.
        if (d_min == 0u || d_min > 0x7FFFFFFFu || d_max > 0x7FFFFFFFu || d_res > 0x7FFFFFFFu || d_max < d_min)
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }
        if (d_max > d_min && d_res == 0u)
        {
            ZeroBytes(out, sizeof(*out));
            return false;
        }

        if (stored < kUsbAudioMaxClockSubRanges)
        {
            out->ranges[stored].min_hz = d_min;
            out->ranges[stored].max_hz = d_max;
            out->ranges[stored].res_hz = d_res;
            ++stored;
        }
    }

    out->valid = (stored > 0u);
    out->total_sub_ranges = num_ranges;
    out->stored_count = stored;
    return out->valid;
}

u32 UsbAudioClockRangeSelectClosest(const UsbAudioClockRangeList& list, u32 target_hz)
{
    if (!list.valid || list.stored_count == 0u || target_hz == 0u)
        return 0u;

    u32 best_hz = 0u;
    u32 best_dist = 0xFFFFFFFFu;

    for (u8 i = 0u; i < list.stored_count && i < kUsbAudioMaxClockSubRanges; ++i)
    {
        const UsbAudioClockSubRange& r = list.ranges[i];
        u32 cand = r.min_hz;
        if (r.min_hz == r.max_hz || target_hz <= r.min_hz)
        {
            cand = r.min_hz;
        }
        else if (target_hz >= r.max_hz)
        {
            const u32 steps = (r.res_hz > 0u) ? ((r.max_hz - r.min_hz) / r.res_hz) : 0u;
            cand = r.min_hz + steps * r.res_hz;
        }
        else if (r.res_hz > 0u)
        {
            const u32 steps = (target_hz - r.min_hz) / r.res_hz;
            const u32 lo = r.min_hz + steps * r.res_hz;
            cand = lo;
            const u64 hi64 = static_cast<u64>(lo) + static_cast<u64>(r.res_hz);
            if (hi64 <= static_cast<u64>(r.max_hz))
            {
                const u32 hi = static_cast<u32>(hi64);
                const u32 d_lo = target_hz - lo;
                const u32 d_hi = hi - target_hz;
                if (d_hi < d_lo || (d_hi == d_lo && hi > lo))
                    cand = hi;
            }
        }

        const u32 dist = (cand >= target_hz) ? (cand - target_hz) : (target_hz - cand);
        if (best_hz == 0u || dist < best_dist || (dist == best_dist && cand > best_hz))
        {
            best_hz = cand;
            best_dist = dist;
            if (best_dist == 0u)
                break;
        }
    }

    return best_hz;
}

bool UsbAudioParseClockFreqRangeAndSelect(const u8* buf, u32 len, u32 target_hz, u32* out_best_hz)
{
    if (out_best_hz == nullptr || target_hz == 0u)
        return false;
    *out_best_hz = 0u;

    UsbAudioClockRangeList list{};
    if (!UsbAudioParseClockFreqRange(buf, len, &list))
        return false;
    const u32 best = UsbAudioClockRangeSelectClosest(list, target_hz);
    if (best == 0u)
        return false;
    *out_best_hz = best;
    return true;
}

bool UsbAudioBuildClockValidGetCur(u8 control_iface, u8 clock_source_id, UsbAudioSetupPacket* out_setup)
{
    if (clock_source_id == 0u || out_setup == nullptr)
        return false;
    out_setup->bm_request_type = kUac2ReqTypeIn;
    out_setup->b_request = kUac2ReqCur;
    out_setup->w_value = MakeUac2Value(kUac2CsClockValidControl, 0u);
    out_setup->w_index = MakeUac2Index(clock_source_id, control_iface);
    out_setup->w_length = 1u;
    return true;
}

bool UsbAudioDecodeClockValidCur(const u8* payload, u32 len, bool* out_valid)
{
    if (payload == nullptr || len < 1u || out_valid == nullptr)
        return false;
    if (payload[0] > 1u)
        return false;
    *out_valid = (payload[0] == 1u);
    return true;
}

bool UsbAudioBuildClockSelectorSetCur(u8 control_iface, u8 clock_selector_id, u8 pin_index_1based,
                                      UsbAudioSetupPacket* out_setup, u8 out_payload[1])
{
    if (clock_selector_id == 0u || pin_index_1based == 0u || out_setup == nullptr || out_payload == nullptr)
        return false;
    out_setup->bm_request_type = kUac2ReqTypeOut;
    out_setup->b_request = kUac2ReqCur;
    out_setup->w_value = MakeUac2Value(kUac2CxClockSelectorControl, 0u);
    out_setup->w_index = MakeUac2Index(clock_selector_id, control_iface);
    out_setup->w_length = 1u;
    out_payload[0] = pin_index_1based;
    return true;
}

i16 UsbAudioEncodeVolumeQ8_8(i32 db_milli)
{
    const i64 scaled = static_cast<i64>(db_milli) * 256LL;
    const i64 rounded = (scaled >= 0LL) ? ((scaled + 500LL) / 1000LL) : ((scaled - 500LL) / 1000LL);
    if (rounded < static_cast<i64>(kUac2VolMinDbQ8_8))
        return kUac2VolMinDbQ8_8;
    if (rounded > static_cast<i64>(kUac2VolMaxDbQ8_8))
        return kUac2VolMaxDbQ8_8;
    return static_cast<i16>(rounded);
}

i32 UsbAudioDecodeVolumeMilliDb(i16 vol_q8_8)
{
    if (vol_q8_8 == kUac2VolSilenceQ8_8)
        return -128000;
    const i64 scaled = static_cast<i64>(vol_q8_8) * 1000LL;
    const i64 rounded = (scaled >= 0LL) ? ((scaled + 128LL) / 256LL) : ((scaled - 128LL) / 256LL);
    return static_cast<i32>(rounded);
}

i16 UsbAudioClampVolumeQ8_8(i16 vol_q8_8, i16 min_q8_8, i16 max_q8_8, u16 res_q8_8)
{
    i32 lo = static_cast<i32>(min_q8_8);
    i32 hi = static_cast<i32>(max_q8_8);
    if (lo > hi)
    {
        const i32 tmp = lo;
        lo = hi;
        hi = tmp;
    }

    i32 v = static_cast<i32>(vol_q8_8);
    if (v < lo)
        v = lo;
    if (v > hi)
        v = hi;

    if (res_q8_8 > 0u)
    {
        const i32 res = static_cast<i32>(res_q8_8);
        const i32 offset = v - lo;
        const i32 steps = (offset + (res / 2)) / res;
        v = lo + steps * res;
        if (v > hi)
            v = lo + ((hi - lo) / res) * res;
        if (v < lo)
            v = lo;
    }

    return static_cast<i16>(v);
}

i16 UsbAudioPercentToVolumeQ8_8(u8 volume_pct, i16 min_q8_8, i16 max_q8_8, u16 res_q8_8)
{
    const u8 pct = (volume_pct > 100u) ? 100u : volume_pct;
    i32 lo = static_cast<i32>(min_q8_8);
    i32 hi = static_cast<i32>(max_q8_8);
    if (lo > hi)
    {
        const i32 tmp = lo;
        lo = hi;
        hi = tmp;
    }

    const i32 span = hi - lo;
    const i32 raw = lo + (span * static_cast<i32>(pct) + 50) / 100;
    return UsbAudioClampVolumeQ8_8(static_cast<i16>(raw), static_cast<i16>(lo), static_cast<i16>(hi), res_q8_8);
}

bool UsbAudioBuildFeatureMuteSetCur(u8 control_iface, u8 feature_unit_id, u8 channel, bool muted,
                                    UsbAudioSetupPacket* out_setup, u8 out_payload[1])
{
    if (feature_unit_id == 0u || out_setup == nullptr || out_payload == nullptr)
        return false;
    out_setup->bm_request_type = kUac2ReqTypeOut;
    out_setup->b_request = kUac2ReqCur;
    out_setup->w_value = MakeUac2Value(kUac2FuMuteControl, channel);
    out_setup->w_index = MakeUac2Index(feature_unit_id, control_iface);
    out_setup->w_length = 1u;
    out_payload[0] = muted ? 1u : 0u;
    return true;
}

bool UsbAudioBuildFeatureMuteGetCur(u8 control_iface, u8 feature_unit_id, u8 channel, UsbAudioSetupPacket* out_setup)
{
    if (feature_unit_id == 0u || out_setup == nullptr)
        return false;
    out_setup->bm_request_type = kUac2ReqTypeIn;
    out_setup->b_request = kUac2ReqCur;
    out_setup->w_value = MakeUac2Value(kUac2FuMuteControl, channel);
    out_setup->w_index = MakeUac2Index(feature_unit_id, control_iface);
    out_setup->w_length = 1u;
    return true;
}

bool UsbAudioBuildFeatureVolumeSetCur(u8 control_iface, u8 feature_unit_id, u8 channel, i16 vol_q8_8, i16 min_q8_8,
                                      i16 max_q8_8, u16 res_q8_8, UsbAudioSetupPacket* out_setup, u8 out_payload[2])
{
    if (feature_unit_id == 0u || out_setup == nullptr || out_payload == nullptr)
        return false;
    const i16 clamped = UsbAudioClampVolumeQ8_8(vol_q8_8, min_q8_8, max_q8_8, res_q8_8);
    out_setup->bm_request_type = kUac2ReqTypeOut;
    out_setup->b_request = kUac2ReqCur;
    out_setup->w_value = MakeUac2Value(kUac2FuVolumeControl, channel);
    out_setup->w_index = MakeUac2Index(feature_unit_id, control_iface);
    out_setup->w_length = 2u;
    WriteLe16(out_payload, static_cast<u16>(clamped));
    return true;
}

bool UsbAudioBuildFeatureVolumeGetCur(u8 control_iface, u8 feature_unit_id, u8 channel, UsbAudioSetupPacket* out_setup)
{
    if (feature_unit_id == 0u || out_setup == nullptr)
        return false;
    out_setup->bm_request_type = kUac2ReqTypeIn;
    out_setup->b_request = kUac2ReqCur;
    out_setup->w_value = MakeUac2Value(kUac2FuVolumeControl, channel);
    out_setup->w_index = MakeUac2Index(feature_unit_id, control_iface);
    out_setup->w_length = 2u;
    return true;
}

bool UsbAudioBuildFeatureVolumeGetRange(u8 control_iface, u8 feature_unit_id, u8 channel, u16 max_len,
                                        UsbAudioSetupPacket* out_setup)
{
    if (feature_unit_id == 0u || max_len < 2u || out_setup == nullptr)
        return false;
    out_setup->bm_request_type = kUac2ReqTypeIn;
    out_setup->b_request = kUac2ReqRange;
    out_setup->w_value = MakeUac2Value(kUac2FuVolumeControl, channel);
    out_setup->w_index = MakeUac2Index(feature_unit_id, control_iface);
    out_setup->w_length = max_len;
    return true;
}

bool UsbAudioParseFeatureVolumeRange(const u8* buf, u32 len, i16* out_min_q8_8, i16* out_max_q8_8, u16* out_res_q8_8)
{
    if (buf == nullptr || len < 2u || out_min_q8_8 == nullptr || out_max_q8_8 == nullptr || out_res_q8_8 == nullptr)
        return false;

    const u16 num_ranges = ReadLe16(buf);
    if (num_ranges == 0u)
        return false;
    const u64 required_bytes = 2ULL + static_cast<u64>(num_ranges) * 6ULL;
    if (required_bytes > static_cast<u64>(len))
        return false;

    i16 overall_min = kUac2VolMaxDbQ8_8;
    i16 overall_max = kUac2VolSilenceQ8_8;
    u16 first_res = 0u;

    for (u16 i = 0u; i < num_ranges; ++i)
    {
        const u8* e = buf + 2u + static_cast<u32>(i) * 6u;
        const i16 w_min = static_cast<i16>(ReadLe16(e + 0u));
        const i16 w_max = static_cast<i16>(ReadLe16(e + 2u));
        const u16 w_res = ReadLe16(e + 4u);
        if (w_max < w_min)
            return false;
        if (w_max > w_min && w_res == 0u)
            return false;

        if (i == 0u || w_min < overall_min)
            overall_min = w_min;
        if (i == 0u || w_max > overall_max)
            overall_max = w_max;
        if (i == 0u)
            first_res = w_res;
    }

    *out_min_q8_8 = overall_min;
    *out_max_q8_8 = overall_max;
    *out_res_q8_8 = first_res;
    return true;
}

bool UsbAudioIsochPacerInit(UsbAudioIsochPacer* pacer, UsbAudioIsochSpeed speed, u32 sample_rate_hz, u8 channels,
                            u8 bytes_per_sample, u16 ep_max_packet_bytes)
{
    if (pacer == nullptr)
        return false;
    ZeroBytes(pacer, sizeof(*pacer));

    if (sample_rate_hz < 8000u || sample_rate_hz > 768000u)
        return false;
    if (channels == 0u || channels > 8u || bytes_per_sample < 2u || bytes_per_sample > 4u)
        return false;

    const u32 pps = (speed == UsbAudioIsochSpeed::HighSpeed8000Hz) ? 8000u : 1000u;
    const u32 bpf = static_cast<u32>(channels) * static_cast<u32>(bytes_per_sample);
    const u32 nom_q16 = static_cast<u32>(((static_cast<u64>(sample_rate_hz) << 16u) + (pps / 2u)) / pps);
    const u64 nom_q32 = ((static_cast<u64>(sample_rate_hz) << 32u) + (pps / 2u)) / pps;
    if (nom_q16 == 0u)
        return false;

    const u32 min_q16 = static_cast<u32>((static_cast<u64>(nom_q16) * 95ULL) / 100ULL);
    const u32 max_q16 = static_cast<u32>((static_cast<u64>(nom_q16) * 105ULL + 99ULL) / 100ULL);

    pacer->initialized = true;
    pacer->speed = speed;
    pacer->sample_rate_hz = sample_rate_hz;
    pacer->channels = channels;
    pacer->bytes_per_sample = bytes_per_sample;
    pacer->ep_max_packet_bytes = ep_max_packet_bytes;
    pacer->packets_per_sec = pps;
    pacer->bytes_per_frame = bpf;
    pacer->nominal_q16_16 = nom_q16;
    pacer->active_q16_16 = nom_q16;
    pacer->min_q16_16 = (min_q16 == 0u) ? 1u : min_q16;
    pacer->max_q16_16 = max_q16;
    pacer->active_q32_32 = nom_q32;
    pacer->frac_accum_q32 = 0ULL;
    pacer->nominal_rem = 0u;
    pacer->using_feedback = false;
    return true;
}

bool UsbAudioIsochDecodeFeedback10_14(const u8* buf, u32 len, u32* out_q16_16)
{
    if (buf == nullptr || len < 3u || out_q16_16 == nullptr)
        return false;
    const u32 q10_14 = ReadLe24(buf);
    if (q10_14 == 0u)
        return false;
    *out_q16_16 = q10_14 << 2u;
    return true;
}

bool UsbAudioIsochDecodeFeedback16_16(const u8* buf, u32 len, u32* out_q16_16)
{
    if (buf == nullptr || len < 4u || out_q16_16 == nullptr)
        return false;
    const u32 q16_16 = ReadLe32(buf);
    if (q16_16 == 0u)
        return false;
    *out_q16_16 = q16_16;
    return true;
}

bool UsbAudioIsochApplyFeedback(UsbAudioIsochPacer* pacer, const u8* fb_bytes, u32 fb_len)
{
    if (pacer == nullptr || !pacer->initialized || fb_bytes == nullptr)
        return false;

    u32 fb_q16 = 0u;
    const bool decoded = (pacer->speed == UsbAudioIsochSpeed::HighSpeed8000Hz)
                             ? UsbAudioIsochDecodeFeedback16_16(fb_bytes, fb_len, &fb_q16)
                             : UsbAudioIsochDecodeFeedback10_14(fb_bytes, fb_len, &fb_q16);
    if (!decoded || fb_q16 < pacer->min_q16_16 || fb_q16 > pacer->max_q16_16)
    {
        ++pacer->feedback_rejected;
        return false;
    }

    const i64 delta = static_cast<i64>(fb_q16) - static_cast<i64>(pacer->nominal_q16_16);
    const i64 ppm = (delta * 1000000LL) / static_cast<i64>(pacer->nominal_q16_16);

    pacer->active_q16_16 = fb_q16;
    pacer->active_q32_32 = static_cast<u64>(fb_q16) << 16u;
    pacer->using_feedback = true;
    pacer->last_drift_ppm = static_cast<i32>(ppm);
    ++pacer->feedback_updates;
    return true;
}

bool UsbAudioIsochPlanPacket(UsbAudioIsochPacer* pacer, u32 ring_buffered_frames, u32 ring_capacity_frames,
                             UsbAudioIsochPacketPlan* out_plan)
{
    if (pacer == nullptr || !pacer->initialized || out_plan == nullptr)
        return false;
    ZeroBytes(out_plan, sizeof(*out_plan));

    u32 frames = 0u;
    if (!pacer->using_feedback)
    {
        const u64 acc = static_cast<u64>(pacer->nominal_rem) + static_cast<u64>(pacer->sample_rate_hz);
        frames = static_cast<u32>(acc / static_cast<u64>(pacer->packets_per_sec));
        pacer->nominal_rem = static_cast<u32>(acc % static_cast<u64>(pacer->packets_per_sec));
        pacer->frac_accum_q32 =
            (static_cast<u64>(pacer->nominal_rem) << 32u) / static_cast<u64>(pacer->packets_per_sec);
    }
    else
    {
        const u64 sum = pacer->frac_accum_q32 + pacer->active_q32_32;
        frames = static_cast<u32>(sum >> 32u);
        pacer->frac_accum_q32 = sum & 0xFFFFFFFFULL;
    }

    const u32 mps_max_frames = (pacer->ep_max_packet_bytes > 0u)
                                   ? (static_cast<u32>(pacer->ep_max_packet_bytes) / pacer->bytes_per_frame)
                                   : 0u;

    if (ring_capacity_frames > 0u)
    {
        const u32 clamped_buf =
            (ring_buffered_frames > ring_capacity_frames) ? ring_capacity_frames : ring_buffered_frames;
        // High watermark (>= 75% full): nudge +1 frame to drain before overrun.
        if (static_cast<u64>(clamped_buf) * 4ULL >= static_cast<u64>(ring_capacity_frames) * 3ULL)
        {
            const u32 nudged = frames + 1u;
            const bool fits_mps = (mps_max_frames == 0u || nudged <= mps_max_frames);
            if (fits_mps && nudged <= clamped_buf)
            {
                frames = nudged;
                out_plan->overrun_guard_active = true;
                ++pacer->overrun_adjustments;
            }
        }
        // Low watermark (<= 25% full): clamp or trim -1 frame to prevent underrun.
        else if (static_cast<u64>(clamped_buf) * 4ULL <= static_cast<u64>(ring_capacity_frames))
        {
            if (clamped_buf < frames)
            {
                frames = clamped_buf;
                out_plan->underrun_guard_active = true;
                ++pacer->underrun_adjustments;
            }
            else if (frames > 1u)
            {
                --frames;
                out_plan->underrun_guard_active = true;
                ++pacer->underrun_adjustments;
            }
        }
    }

    if (mps_max_frames > 0u && frames > mps_max_frames)
    {
        frames = mps_max_frames;
        out_plan->clamped_to_mps = true;
    }

    out_plan->frame_count = frames;
    out_plan->byte_count = frames * pacer->bytes_per_frame;
    ++pacer->packets_planned;
    pacer->total_frames_planned += frames;
    return true;
}

} // namespace duetos::drivers::usb
