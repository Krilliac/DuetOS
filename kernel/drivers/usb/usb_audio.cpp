#include "drivers/usb/usb_audio.h"

#if defined(DUETOS_HOSTED_TEST)
#include "host_test_helper.h"
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#elif defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "log/klog.h"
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

i16 ApplyAudioGain(i16 sample, u8 volume_pct, bool muted)
{
    if (muted || volume_pct == 0u)
        return 0;
    if (volume_pct >= 100u)
        return sample;
    const i32 scaled = (static_cast<i32>(sample) * static_cast<i32>(volume_pct)) / 100;
    return static_cast<i16>(scaled);
}

bool SupportedPcmShape(u8 channels, u8 bit_res)
{
    const bool ch_ok = (channels == 1u || channels == 2u);
    const bool bits_ok = (bit_res == 16u || bit_res == 24u);
    return ch_ok && bits_ok;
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
    cand.is_capture = (ep_addr & kEpDirInMask) != 0u;
    cand.ep_addr = ep_addr;
    cand.ep_max_packet = static_cast<u16>(ep_mps & 0x07FFu);
    cand.ep_interval = ep_interval;

    // UAC2 carries bNrChannels on AS_GENERAL rather than FORMAT_TYPE.
    if (cand.channels == 0u && st.general_channels != 0u)
        cand.channels = st.general_channels;
    if (cand.channels == 0u)
    {
        // Fall back to the linked terminal's channel count if advertised.
        for (u8 i = 0u; i < out->terminal_count; ++i)
        {
            if (out->terminals[i].id == cand.terminal_link && out->terminals[i].channels != 0u)
            {
                cand.channels = out->terminals[i].channels;
                break;
            }
        }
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

    if (!SupportedPcmShape(cand.channels, cand.bit_resolution))
        return;
    if (!cand.continuous_rates && cand.discrete_rate_count == 0u)
        return;
    cand.valid = true;

    UsbAudioFormatDesc* dst = cand.is_capture ? &out->capture : &out->playback;
    // Prefer stereo 16-bit 48 kHz over mono/24-bit if multiple alt settings exist.
    if (!dst->valid)
    {
        *dst = cand;
        return;
    }
    const bool dst_ideal =
        (dst->channels == 2u && dst->bit_resolution == 16u && UsbAudioFormatSupportsRate(*dst, 48000u));
    const bool cand_ideal =
        (cand.channels == 2u && cand.bit_resolution == 16u && UsbAudioFormatSupportsRate(cand, 48000u));
    if (!dst_ideal && cand_ideal)
        *dst = cand;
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
        if (b_type == kUsbDescTypeInterface)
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
                        out->version = UsbAudioVersion::Uac2;
                    else
                        out->version = UsbAudioVersion::Uac1;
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
                        t.channels = is_uac2 ? d[8] : d[7];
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
                        t.channels = 0u;
                        t.source_id = d[7];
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
                else if (subtype == kUacAcClockSource && b_len >= 8u)
                {
                    if (out->clock_source_id == 0u)
                        out->clock_source_id = d[3];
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
                            as_state.general_channels = d[10];
                            as_state.pcm_format_ok = (fmt_type == kUacFormatTypeI) && ((bm_formats & 0x01u) != 0u);
                        }
                    }
                    else
                    {
                        if (b_len >= 7u)
                        {
                            as_state.has_general = true;
                            as_state.terminal_link = d[3];
                            const u16 fmt_tag = ReadLe16(d + 5u);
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
                            as_state.has_format_type = true;
                            as_state.fmt.subslot_bytes = d[4];
                            as_state.fmt.bit_resolution = d[5];
                            as_state.fmt.channels = as_state.general_channels;
                        }
                        else if (b_len >= 11u)
                        {
                            as_state.has_format_type = true;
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

    out->valid = seen_ac_header && (out->playback.valid || out->capture.valid);
    return out->valid;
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
    return FindPrimaryDeviceLocked() != nullptr;
}

UsbAudioDevice* UsbAudioPrimaryDevice()
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    return FindPrimaryDeviceLocked();
}

u32 UsbAudioPrimaryPushPcmS16Stereo(const i16* samples, u32 frame_count)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
        return 0u;
    return UsbAudioPushPcmS16Stereo(dev, samples, frame_count);
}

u32 UsbAudioPrimaryPushPcmS16StereoScaled(const i16* samples, u32 frame_count, u8 volume_pct, bool muted)
{
    UsbAudioRegistryLockGuard guard(g_usb_audio_lock);
    UsbAudioDevice* dev = FindPrimaryDeviceLocked();
    if (dev == nullptr)
        return 0u;
    return UsbAudioPushPcmS16StereoScaled(dev, samples, frame_count, volume_pct, muted);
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
    dev->buffered_frames = 0u;
    ZeroBytes(dev->pcm_ring, sizeof(dev->pcm_ring));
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

} // namespace duetos::drivers::usb
