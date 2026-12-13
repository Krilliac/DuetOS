#include "subsystems/audio/audio_backend.h"

#include "drivers/audio/audio.h"
#include "drivers/audio/hda.h"
#include "drivers/audio/hda_hdmi.h"
#include "drivers/usb/usb_audio.h"
#include "subsystems/audio/audio_capture_readers.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/zone.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#endif

namespace duetos::subsystems::audio
{

namespace
{

#if defined(DUETOS_HOST_TEST)
namespace mm
{
using PhysAddr = duetos::u64;
enum class Zone : duetos::u8
{
    Dma32 = 0,
};
struct DmaBuffer
{
    void* virt;
    PhysAddr phys;
    duetos::u64 size;
};
// Incomplete registry slot type: the host allocator always refuses, so no
// DmaDevice is ever dereferenced.
using DmaDevice = ::duetos::mm::DmaDevice;
inline ::duetos::core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice&, duetos::u64, Zone)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}
inline void FreeDmaCoherent(const DmaBuffer&) {}
inline void DmaSyncForCpu(const DmaBuffer&, duetos::u64, duetos::u64) {}
} // namespace mm

namespace sync
{
struct SpinLock
{
    duetos::u32 state;
};
inline duetos::u64 SpinLockAcquire(SpinLock&)
{
    return 0ULL;
}
inline void SpinLockRelease(SpinLock&, duetos::u64) {}
} // namespace sync

namespace arch
{
inline void SerialWrite(const char*) {}
} // namespace arch

namespace time
{
constinit duetos::u64 g_host_ns = 0ULL;
inline duetos::u64 MonotonicNs()
{
    g_host_ns += 1000000ULL;
    return g_host_ns;
}
// Same arm / check shape as the kernel's time::SpinDeadline, over the fake
// clock above.
struct SpinDeadline
{
    duetos::u64 deadline_ns;
};
inline SpinDeadline SpinDeadlineAfterNs(duetos::u64 ns)
{
    return SpinDeadline{MonotonicNs() + ns};
}
inline bool SpinDeadlineExpired(const SpinDeadline& d)
{
    return MonotonicNs() >= d.deadline_ns;
}
} // namespace time

#define KLOG_WARN(subsys, msg)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(subsys);                                                                                                \
        (void)(msg);                                                                                                   \
    } while (0)

#define KLOG_ONCE_WARN(subsys, msg) KLOG_WARN(subsys, msg)

alignas(16) duetos::i16 g_host_pcm_ring[kBufferFrames * kChannels] = {};
alignas(16) duetos::i16 g_host_cap_ring[kCaptureBufferFrames * kChannels] = {};
#endif

inline duetos::u8 AtomicLoadU8(const duetos::u8* p)
{
#if defined(_MSC_VER) && !defined(__clang__)
    const duetos::u8 v = *reinterpret_cast<const volatile duetos::u8*>(p);
    _ReadWriteBarrier();
    return v;
#else
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
#endif
}

inline void AtomicStoreU8(duetos::u8* p, duetos::u8 v)
{
#if defined(_MSC_VER) && !defined(__clang__)
    _ReadWriteBarrier();
    *reinterpret_cast<volatile duetos::u8*>(p) = v;
    _ReadWriteBarrier();
#else
    __atomic_store_n(p, v, __ATOMIC_RELEASE);
#endif
}

inline duetos::u32 AtomicLoadU32(const duetos::u32* p)
{
#if defined(_MSC_VER) && !defined(__clang__)
    const duetos::u32 v = *reinterpret_cast<const volatile duetos::u32*>(p);
    _ReadWriteBarrier();
    return v;
#else
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
#endif
}

inline void AtomicStoreU32(duetos::u32* p, duetos::u32 v)
{
#if defined(_MSC_VER) && !defined(__clang__)
    _ReadWriteBarrier();
    *reinterpret_cast<volatile duetos::u32*>(p) = v;
    _ReadWriteBarrier();
#else
    __atomic_store_n(p, v, __ATOMIC_RELEASE);
#endif
}

inline bool AtomicLoadBool(const bool* p)
{
#if defined(_MSC_VER) && !defined(__clang__)
    const bool v = *reinterpret_cast<const volatile bool*>(p);
    _ReadWriteBarrier();
    return v;
#else
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
#endif
}

inline void AtomicStoreBool(bool* p, bool v)
{
#if defined(_MSC_VER) && !defined(__clang__)
    _ReadWriteBarrier();
    *reinterpret_cast<volatile bool*>(p) = v;
    _ReadWriteBarrier();
#else
    __atomic_store_n(p, v, __ATOMIC_RELEASE);
#endif
}

inline bool AtomicExchangeBool(bool* p, bool v)
{
#if defined(_MSC_VER) && !defined(__clang__)
    const char prev = _InterlockedExchange8(reinterpret_cast<volatile char*>(p), v ? 1 : 0);
    return prev != 0;
#else
    return __atomic_exchange_n(p, v, __ATOMIC_ACQ_REL);
#endif
}

// SD_FORMAT word for 48 kHz / 16-bit / stereo. Field encoding
// (HDA spec §3.7.1):
//   bits 14    = base-rate select (0 = 48 kHz base, 1 = 44.1)
//   bits 13:11 = base-rate multiplier (×1..×4)
//   bits 10:8  = base-rate divisor (÷1..÷8)
//   bits 6:4   = bits per sample (1 = 16-bit)
//   bits 3:0   = channels - 1 (1 = stereo)
// For 48 kHz / 16-bit / stereo: BSEL=0, mul=0, div=0, bps=1,
// chan-1=1 → 0x0011. Matches what hda::EncodeFormat produces
// internally for the same StreamFormat; we keep it as a literal
// here so the audio backend doesn't depend on the HDA driver
// exposing its encoder.
constexpr duetos::u16 kSdFormatWord = 0x0011;

// Stream tag we advertise to the codec. HDA's StreamArm uses
// `sd_idx + 1` for the controller-side tag; the codec side
// (CodecSetConverterStream) takes whatever we hand it. Keeping
// the two in sync is the caller's job — we hold the SD index in
// `g.sd_idx` and pass `g.sd_idx + 1` everywhere.
constexpr duetos::u8 kCodecChannel = 0; // lower channel of a stereo stream pair

struct State
{
    bool active;
    bool running;        // true iff HDA stream RUN bit is asserted
    bool codec_routed;   // true iff a DAC→pin speaker path was configured
    duetos::u8 sd_idx;   // HDA stream descriptor index armed by Init
    duetos::u8 codec;    // codec slot selected by FindFirstOutputPath
    duetos::u8 dac_node; // DAC node id
    duetos::u8 pin_node; // pin complex node id

    mm::DmaBuffer bdl; // 4 KiB page; first 4 entries used
    mm::DmaBuffer pcm; // kBufferPages * 4 KiB; the audio ring
};

constinit State g = {false, false, false, 0, 0, 0, 0, {}, {}};
constinit duetos::u8 g_preferred_backend = static_cast<duetos::u8>(AudioOutputBackend::Hda);
constinit duetos::u32 g_active_sample_rate_hz = kSampleRateHz;
constinit sync::SpinLock g_mixer_lock = {};
constinit AudioCursorTable g_cursor_table = {};

struct CaptureState
{
    bool active;
    bool running;
    bool codec_routed;
    duetos::u8 sd_idx;
    duetos::u8 codec;
    duetos::u8 adc_node;
    duetos::u8 pin_node;

    mm::DmaBuffer bdl;
    mm::DmaBuffer pcm;
};

constinit CaptureState g_cap = {false, false, false, 0, 0, 0, 0, {}, {}};
constinit sync::SpinLock g_capture_lock = {};
constinit AudioCaptureRingState g_cap_ring = {};
// One read cursor per recording process over the shared g_cap_ring
// (audio_capture_readers.h). Guarded by g_capture_lock.
constinit AudioCaptureReaderTable g_cap_readers = {};

const drivers::audio::AudioControllerInfo* FindHdaController()
{
#if defined(DUETOS_HOST_TEST)
    return nullptr;
#else
    // The controller hda::BringUp actually brought up (it may prefer the
    // onboard PCH/FCH controller over an earlier GPU HDMI one). The stream
    // descriptors programmed below, and the DMA identity the buffers are
    // mapped for, both belong to this one controller.
    return drivers::audio::hda::ActiveController();
#endif
}

void FreeDma()
{
    if (g.bdl.virt != nullptr)
    {
        mm::FreeDmaCoherent(g.bdl);
        g.bdl = {};
    }
    if (g.pcm.virt != nullptr)
    {
        mm::FreeDmaCoherent(g.pcm);
        g.pcm = {};
    }
}

void FreeCaptureDma()
{
    if (g_cap.bdl.virt != nullptr)
    {
        mm::FreeDmaCoherent(g_cap.bdl);
        g_cap.bdl = {};
    }
    if (g_cap.pcm.virt != nullptr)
    {
        mm::FreeDmaCoherent(g_cap.pcm);
        g_cap.pcm = {};
    }
}

void LogPhase(const char* msg)
{
    arch::SerialWrite("[audio-backend] ");
    arch::SerialWrite(msg);
    arch::SerialWrite("\n");
}

} // namespace

::duetos::core::Result<void> Init()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;

    // Idempotent: tear down and re-init if already active.
    if (g.active)
        (void)Shutdown();

    if (!drivers::audio::hda::IsBroughtUp())
    {
        LogPhase("no HDA controller has been brought up — skipping init");
        return Err{ErrorCode::NotReady};
    }

    const auto* ac = FindHdaController();
    if (ac == nullptr)
    {
        LogPhase("no HDA controller in registry — skipping init");
        return Err{ErrorCode::NotReady};
    }

    // Route arbitration with the HdaPcm layer (drivers/audio/hda_pcm.h): the
    // output converter is bound to exactly one stream descriptor owner.
    constexpr auto kOut = drivers::audio::hda::StreamDirection::Output;
    constexpr auto kMe = drivers::audio::hda::HdaRouteOwner::AudioBackend;
    if (!drivers::audio::hda::HdaClaimRoute(kOut, kMe))
    {
        LogPhase("output route owned by the HDA PCM layer — skipping init");
        return Err{ErrorCode::Busy};
    }

    // The controller DMAs the BDL and the ring: both are mapped in its IOMMU
    // domain (DP-20).
    mm::DmaDevice* const dma_dev = drivers::audio::hda::ControllerDmaDevice();
    if (dma_dev == nullptr)
    {
        drivers::audio::hda::HdaReleaseRoute(kOut, kMe);
        LogPhase("HDA controller has no DMA identity - skipping init");
        return Err{ErrorCode::NotReady};
    }

    // Allocate BDL (one page — covers up to 256 entries; we use 4).
    auto bdl_r = mm::AllocDmaCoherent(*dma_dev, 4096, mm::Zone::Dma32);
    if (!bdl_r.has_value())
    {
        drivers::audio::hda::HdaReleaseRoute(kOut, kMe);
        LogPhase("BDL allocation failed");
        return Err{bdl_r.error()};
    }
    g.bdl = bdl_r.value();

    // Allocate the audio ring.
    auto pcm_r = mm::AllocDmaCoherent(*dma_dev, kBufferBytes, mm::Zone::Dma32);
    if (!pcm_r.has_value())
    {
        mm::FreeDmaCoherent(g.bdl);
        g.bdl = {};
        drivers::audio::hda::HdaReleaseRoute(kOut, kMe);
        LogPhase("PCM ring allocation failed");
        return Err{pcm_r.error()};
    }
    g.pcm = pcm_r.value();

    // Build BDL: one entry per buffer page, IOC clear (no IRQ
    // refill in v0). Mirrors HDA::BdlEntry layout.
    drivers::audio::hda::BdlEntry entries[kBufferPages];
    for (duetos::u32 i = 0; i < kBufferPages; ++i)
    {
        entries[i].phys = g.pcm.phys + i * 4096u;
        entries[i].length = 4096u;
        entries[i].flags = 0;
    }
    auto fill_r = drivers::audio::hda::StreamFillBdl(g.bdl.virt, entries, kBufferPages);
    if (!fill_r.has_value())
    {
        FreeDma();
        drivers::audio::hda::HdaReleaseRoute(kOut, kMe);
        LogPhase("StreamFillBdl failed");
        return Err{fill_r.error()};
    }

    // Arm the stream descriptor. Format struct mirrors kSdFormatWord
    // (HDA's StreamArm re-encodes from this; we keep both in sync).
    drivers::audio::hda::StreamFormat fmt = {};
    fmt.channels = static_cast<duetos::u8>(kChannels);
    fmt.bits_per_sample = static_cast<duetos::u8>(kBitsPerSample);
    fmt.sample_rate = kSampleRateHz;
    auto arm_r = drivers::audio::hda::StreamArm(*ac, drivers::audio::hda::StreamDirection::Output, fmt, g.bdl.phys,
                                                kBufferBytes, static_cast<duetos::u8>(kBufferPages - 1));
    if (!arm_r.has_value())
    {
        FreeDma();
        drivers::audio::hda::HdaReleaseRoute(kOut, kMe);
        LogPhase("StreamArm failed");
        return Err{arm_r.error()};
    }
    g.sd_idx = arm_r.value();

    // Codec routing is best-effort. A missing DAC→pin path (the
    // pre-existing HDA codec-walker limitation on QEMU virtual
    // codecs — 0 function groups — tracked in wiki/drivers/Audio.md)
    // means no *audible* speaker output, but it must NOT tear down
    // the stream: the controller-side DMA byte path (BDL → SD →
    // LPIB) is independent of codec routing and is exactly what a
    // producer feeds and what the self-test verifies. So on a
    // routing miss we keep the stream armed and active with
    // codec_routed=false rather than failing Init.
    g.codec_routed = false;
    const duetos::u8 stream_tag = static_cast<duetos::u8>(g.sd_idx + 1);
    auto path_r = drivers::audio::hda::FindFirstOutputPath();
    if (path_r.has_value())
    {
        g.codec = path_r.value().codec;
        g.dac_node = path_r.value().dac_node;
        g.pin_node = path_r.value().pin_node;
        auto cfg_r =
            drivers::audio::hda::ConfigureOutputPath(*ac, g.codec, g.dac_node, g.pin_node, stream_tag, kSdFormatWord);
        auto chr = cfg_r.has_value() ? drivers::audio::hda::CodecSetConverterStream(*ac, g.codec, g.dac_node,
                                                                                    stream_tag, kCodecChannel)
                                     : ::duetos::core::Result<void>{Err{cfg_r.error()}};
        if (cfg_r.has_value() && chr.has_value())
        {
            g.codec_routed = true;
            LogPhase("codec output path configured (audible)");
        }
        else
        {
            LogPhase("codec configure failed — DMA byte path still armed (no audible output)");
        }
    }
    else
    {
        LogPhase("no codec output path (QEMU codec-walker limit) — DMA byte "
                 "path still armed (no audible output)");
    }

    // Initial state: silence in the ring, RUN clear. Whoever
    // calls Start() is responsible for having filled the buffer
    // with the audio they want to hear.
    {
        auto flags = sync::SpinLockAcquire(g_mixer_lock);
        CursorTableInit(&g_cursor_table, kBufferFrames, kDefaultLeadFrames);
        sync::SpinLockRelease(g_mixer_lock, flags);
    }
    WriteSilence();

    AtomicStoreBool(&g.running, false);
    g.active = true;
    AtomicStoreU32(&g_active_sample_rate_hz, kSampleRateHz);
    LogPhase(g.codec_routed ? "init complete — stream armed, codec routed, RUN=0"
                            : "init complete — stream armed, codec NOT routed, RUN=0");

    // Best-effort bring-up of the HDA capture/input stream alongside playback.
    // Controllers without input stream descriptors (ISS == 0) leave capture
    // inactive without failing playback Init().
    auto cap_r = CaptureInit();
    if (!cap_r.has_value())
        LogPhase("capture stream unavailable (no input SD or DMA OOM) — playback still active");

    return {};
}

bool CodecRouted()
{
    return g.codec_routed;
}

duetos::u32 StreamPos()
{
    if (!g.active)
        return 0;
    const auto* ac = FindHdaController();
    if (ac == nullptr)
        return 0;
    return drivers::audio::hda::StreamPosition(*ac, g.sd_idx);
}

bool IsActive()
{
    return g.active || drivers::usb::UsbAudioHasActiveOutput() || drivers::audio::hda::HdaHasActiveHdmiOutput();
}

bool AudioIsUsbAudioAvailable()
{
    return drivers::usb::UsbAudioHasActiveOutput();
}

bool AudioIsHdaHdmiAvailable()
{
    return drivers::audio::hda::HdaHasActiveHdmiOutput();
}

bool AudioSetOutputBackend(AudioOutputBackend backend)
{
    if (backend == AudioOutputBackend::UsbAudio)
    {
        if (!drivers::usb::UsbAudioHasActiveOutput())
            return false;
        AtomicStoreU8(&g_preferred_backend, static_cast<duetos::u8>(backend));
        drivers::usb::UsbAudioPrimarySetVolume(AudioGetMasterVolume());
        drivers::usb::UsbAudioPrimarySetMute(AudioIsMuted());
        const drivers::usb::UsbAudioDevice* dev = drivers::usb::UsbAudioPrimaryDevice();
        if (dev != nullptr && dev->sample_rate_hz != 0u)
            AtomicStoreU32(&g_active_sample_rate_hz, dev->sample_rate_hz);
        return true;
    }
    if (backend == AudioOutputBackend::HdaHdmi)
    {
        const duetos::i32 hdmi_idx = drivers::audio::hda::HdaFindActiveHdmiPinIndex();
        if (hdmi_idx < 0)
            return false;
        drivers::audio::hda::HdaHdmiEndpointInfo info{};
        if (!drivers::audio::hda::HdaGetHdmiPinInfo(static_cast<duetos::u32>(hdmi_idx), &info))
            return false;
        if (info.eld_parsed && info.eld.valid)
        {
            const duetos::u32 target_rate =
                (info.configured_rate_hz != 0u)
                    ? info.configured_rate_hz
                    : ((info.best_lpcm_rate_hz != 0u) ? info.best_lpcm_rate_hz : kSampleRateHz);
            const duetos::u8 ch = (info.configured_channels != 0u) ? info.configured_channels : 2u;
            const duetos::u8 bits = (info.configured_bits_per_sample != 0u) ? info.configured_bits_per_sample : 16u;
            const duetos::u8 stream_tag = (info.configured_stream_tag != 0u)
                                              ? info.configured_stream_tag
                                              : (g.active ? static_cast<duetos::u8>(g.sd_idx + 1u) : 1u);
            if (info.configured_rate_hz == 0u)
            {
                auto cfg_r = drivers::audio::hda::HdaConfigureHdmiOutput(static_cast<duetos::u32>(hdmi_idx),
                                                                         target_rate, ch, bits, stream_tag);
                if (!cfg_r.has_value())
                    return false;
            }
            AtomicStoreU32(&g_active_sample_rate_hz, target_rate);
        }
        AtomicStoreU8(&g_preferred_backend, static_cast<duetos::u8>(AudioOutputBackend::HdaHdmi));
        return true;
    }
    AtomicStoreU8(&g_preferred_backend, static_cast<duetos::u8>(AudioOutputBackend::Hda));
    AtomicStoreU32(&g_active_sample_rate_hz, kSampleRateHz);
    return true;
}

AudioOutputBackend AudioGetOutputBackend()
{
    const auto pref = static_cast<AudioOutputBackend>(AtomicLoadU8(&g_preferred_backend));
    return AudioResolveEffectiveBackend(pref, g.active, drivers::usb::UsbAudioHasActiveOutput(),
                                        drivers::audio::hda::HdaHasActiveHdmiOutput());
}

duetos::u32 BufferFrames()
{
    return kBufferFrames;
}

::duetos::core::Result<void> Start()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (AudioGetOutputBackend() == AudioOutputBackend::UsbAudio && drivers::usb::UsbAudioHasActiveOutput())
        return {};
    if (!g.active)
        return Err{ErrorCode::NotReady};
    const auto* ac = FindHdaController();
    if (ac == nullptr)
        return Err{ErrorCode::NotReady};
    // Streaming producers (WASAPI / waveOutWrite) invoke Start() on every
    // buffer submit; skip redundant HDA MMIO + COM1 serial logs when the
    // stream is already running.
    if (AtomicLoadBool(&g.running))
        return {};
    auto r = drivers::audio::hda::StreamRun(*ac, g.sd_idx, true);
    if (r.has_value())
    {
        if (!AtomicExchangeBool(&g.running, true))
            LogPhase("RUN=1");
    }
    return r;
}

::duetos::core::Result<void> Stop()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (AudioGetOutputBackend() == AudioOutputBackend::UsbAudio && drivers::usb::UsbAudioHasActiveOutput())
        return {};
    if (!g.active)
        return Err{ErrorCode::NotReady};
    const auto* ac = FindHdaController();
    if (ac == nullptr)
        return Err{ErrorCode::NotReady};
    if (!AtomicLoadBool(&g.running))
        return {};
    auto r = drivers::audio::hda::StreamRun(*ac, g.sd_idx, false);
    if (r.has_value())
    {
        if (AtomicExchangeBool(&g.running, false))
            LogPhase("RUN=0");
    }
    return r;
}

void WriteSilence()
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    if (g.pcm.virt != nullptr)
    {
        auto* dst = static_cast<duetos::u8*>(g.pcm.virt);
        for (duetos::u32 i = 0; i < kBufferBytes; ++i)
            dst[i] = 0;
    }
    if (g_cursor_table.buffer_frames == 0)
        CursorTableInit(&g_cursor_table, kBufferFrames, kDefaultLeadFrames);
    else
        CursorTableOnSilence(&g_cursor_table);
    sync::SpinLockRelease(g_mixer_lock, flags);
    if (drivers::usb::UsbAudioHasActiveOutput())
        drivers::usb::UsbAudioPrimaryClearRing();
}

namespace
{

// Master output volume (0..100 percent) + mute. Applied as a gain to each
// producer sample at write time — the HDA DMA reads the ring directly with
// no kernel hook, so a level change affects samples written after it (fine
// for streaming producers like waveOutWrite). Muting forces the applied
// gain to 0 while retaining the stored level for un-mute. Not applied to
// WriteSine (a raw tone/self-test generator with its own amplitude arg).
// Default 100 (full) so the gain is identity out of the box — existing
// producers and the mixer self-test see unscaled samples until the user
// lowers the slider. Dropping below 100 engages the per-sample scale.
duetos::u8 g_master_volume = 100;
bool g_muted = false;

constexpr duetos::u32 kAudioMaxOwnerMixers = 16;

struct OwnerMixerSlot
{
    bool used;
    duetos::u64 pid;
    duetos::u8 volume_pct;
    bool muted;
    duetos::u8 abi_kind;
    char name[24];
};

constinit OwnerMixerSlot g_owner_mixers[kAudioMaxOwnerMixers] = {};

void CopyMixerName(char (&dst)[24], const char* src)
{
    duetos::u32 i = 0;
    if (src != nullptr)
    {
        for (; src[i] != '\0' && i + 1 < 24; ++i)
        {
            dst[i] = src[i];
        }
    }
    dst[i] = '\0';
}

void FormatDefaultPidName(char (&dst)[24], duetos::u64 pid, bool is_tag)
{
    const char* prefix = is_tag ? "Tag #" : "PID #";
    duetos::u32 pos = 0;
    for (duetos::u32 i = 0; prefix[i] != '\0' && pos + 1 < 24; ++i)
    {
        dst[pos++] = prefix[i];
    }
    duetos::u64 v = pid;
    char tmp[20]{};
    duetos::u32 ti = 0;
    if (v == 0)
    {
        tmp[ti++] = '0';
    }
    else
    {
        while (v != 0 && ti < 20)
        {
            tmp[ti++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
    }
    while (ti > 0 && pos + 1 < 24)
    {
        dst[pos++] = tmp[--ti];
    }
    dst[pos] = '\0';
}

OwnerMixerSlot* FindOrAllocOwnerMixerLocked(duetos::u64 pid, bool create)
{
    duetos::i32 free_idx = -1;
    duetos::i32 stale_idx = -1;
    for (duetos::u32 i = 0; i < kAudioMaxOwnerMixers; ++i)
    {
        if (g_owner_mixers[i].used)
        {
            if (g_owner_mixers[i].pid == pid)
            {
                return &g_owner_mixers[i];
            }
            if (stale_idx < 0)
            {
                bool has_active_producer = false;
                for (duetos::u32 p = 0; p < kMaxAudioProducers; ++p)
                {
                    const AudioProducerSlot& ps = g_cursor_table.slots[p];
                    if (!ps.active)
                    {
                        continue;
                    }
                    const duetos::u64 ps_pid = ps.owner_bound ? ps.owner_pid : static_cast<duetos::u64>(ps.owner_tag);
                    if (ps_pid == g_owner_mixers[i].pid)
                    {
                        has_active_producer = true;
                        break;
                    }
                }
                if (!has_active_producer)
                {
                    stale_idx = static_cast<duetos::i32>(i);
                }
            }
        }
        else if (free_idx < 0)
        {
            free_idx = static_cast<duetos::i32>(i);
        }
    }
    if (!create)
    {
        return nullptr;
    }
    const duetos::i32 target_idx = (free_idx >= 0) ? free_idx : stale_idx;
    if (target_idx < 0)
    {
        return nullptr;
    }
    OwnerMixerSlot& s = g_owner_mixers[static_cast<duetos::u32>(target_idx)];
    s = {};
    s.used = true;
    s.pid = pid;
    s.volume_pct = 100u;
    s.muted = false;
    s.abi_kind = (pid != 0) ? 1u : 0u;
    FormatDefaultPidName(s.name, pid, false);
    return &s;
}

inline duetos::u8 ResolveEffectiveOwnerVolLocked(duetos::u64 owner_pid, duetos::u8 master_vol, bool master_muted,
                                                 bool* out_muted)
{
    const OwnerMixerSlot* s = FindOrAllocOwnerMixerLocked(owner_pid, false);
    const duetos::u8 own_vol = (s != nullptr) ? s->volume_pct : 100u;
    const bool own_muted = (s != nullptr) ? s->muted : false;
    if (out_muted != nullptr)
    {
        *out_muted = master_muted || own_muted;
    }
    return static_cast<duetos::u8>((static_cast<duetos::u32>(master_vol) * static_cast<duetos::u32>(own_vol)) / 100u);
}

inline duetos::i16 ApplyMasterGain(duetos::i16 sample)
{
    const duetos::u8 vol = AtomicLoadU8(&g_master_volume);
    const bool muted = AtomicLoadBool(&g_muted);
    return ApplyGainS16(sample, vol, muted);
}

} // namespace

duetos::u32 WritePcmS16Stereo(const duetos::i16* samples, duetos::u32 frame_count, duetos::u32 frame_offset)
{
    if (samples == nullptr || frame_count == 0)
        return 0;
    if (AudioGetOutputBackend() == AudioOutputBackend::UsbAudio && drivers::usb::UsbAudioHasActiveOutput())
    {
        return drivers::usb::UsbAudioPrimaryPushPcmS16StereoScaled(samples, frame_count, AudioGetMasterVolume(),
                                                                   AudioIsMuted());
    }
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    if (g.pcm.virt == nullptr)
    {
        sync::SpinLockRelease(g_mixer_lock, flags);
        return 0;
    }
    auto* dst = static_cast<duetos::i16*>(g.pcm.virt);
    const duetos::u32 total_samples = kBufferFrames * kChannels;
    duetos::u32 cursor = (frame_offset % kBufferFrames) * kChannels;
    for (duetos::u32 f = 0; f < frame_count; ++f)
    {
        for (duetos::u32 c = 0; c < kChannels; ++c)
        {
            dst[cursor] = SatAddS16(dst[cursor], ApplyMasterGain(samples[f * kChannels + c]));
            cursor = (cursor + 1) % total_samples;
        }
    }
    sync::SpinLockRelease(g_mixer_lock, flags);
    return frame_count;
}

duetos::u32 WritePcmS16StereoOverwrite(const duetos::i16* samples, duetos::u32 frame_count, duetos::u32 frame_offset)
{
    if (samples == nullptr || frame_count == 0)
        return 0;
    if (AudioGetOutputBackend() == AudioOutputBackend::UsbAudio && drivers::usb::UsbAudioHasActiveOutput())
    {
        return drivers::usb::UsbAudioPrimaryPushPcmS16StereoScaled(samples, frame_count, AudioGetMasterVolume(),
                                                                   AudioIsMuted());
    }
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    if (g.pcm.virt == nullptr)
    {
        sync::SpinLockRelease(g_mixer_lock, flags);
        return 0;
    }
    auto* dst = static_cast<duetos::i16*>(g.pcm.virt);
    const duetos::u32 total_samples = kBufferFrames * kChannels;
    duetos::u32 cursor = (frame_offset % kBufferFrames) * kChannels;
    for (duetos::u32 f = 0; f < frame_count; ++f)
    {
        for (duetos::u32 c = 0; c < kChannels; ++c)
        {
            dst[cursor] = ApplyMasterGain(samples[f * kChannels + c]);
            cursor = (cursor + 1) % total_samples;
        }
    }
    sync::SpinLockRelease(g_mixer_lock, flags);
    return frame_count;
}

duetos::u32 AcquireProducer(duetos::u32 owner_tag)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    if (g_cursor_table.buffer_frames == 0)
        CursorTableInit(&g_cursor_table, kBufferFrames, kDefaultLeadFrames);
    const duetos::u32 id = CursorTableAcquire(&g_cursor_table, owner_tag);
    sync::SpinLockRelease(g_mixer_lock, flags);
    return id;
}

bool ReleaseProducer(duetos::u32 producer_id)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    const bool ok = CursorTableRelease(&g_cursor_table, producer_id);
    sync::SpinLockRelease(g_mixer_lock, flags);
    return ok;
}

bool ResetProducerCursor(duetos::u32 producer_id)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    const bool ok = CursorTableResetProducer(&g_cursor_table, producer_id);
    sync::SpinLockRelease(g_mixer_lock, flags);
    return ok;
}

bool GetProducerCursorInfo(duetos::u32 producer_id, AudioProducerCursorInfo* out)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    const bool ok = CursorTableQuery(&g_cursor_table, producer_id, out);
    sync::SpinLockRelease(g_mixer_lock, flags);
    return ok;
}

duetos::u32 WritePcmProducer(duetos::u32 producer_id, const duetos::i16* samples, duetos::u32 frame_count)
{
    if (samples == nullptr || frame_count == 0)
        return 0;
    if (AudioGetOutputBackend() == AudioOutputBackend::UsbAudio && drivers::usb::UsbAudioHasActiveOutput())
    {
        bool has_slot = false;
        duetos::u8 eff_vol = 100u;
        bool eff_muted = false;
        {
            auto flags = sync::SpinLockAcquire(g_mixer_lock);
            const duetos::u8 vol = AtomicLoadU8(&g_master_volume);
            const bool master_muted = AtomicLoadBool(&g_muted);
            has_slot = (producer_id < kMaxAudioProducers && g_cursor_table.slots[producer_id].active);
            if (has_slot)
            {
                const duetos::u64 slot_pid =
                    g_cursor_table.slots[producer_id].owner_bound
                        ? g_cursor_table.slots[producer_id].owner_pid
                        : static_cast<duetos::u64>(g_cursor_table.slots[producer_id].owner_tag);
                eff_muted = master_muted;
                eff_vol = ResolveEffectiveOwnerVolLocked(slot_pid, vol, master_muted, &eff_muted);
            }
            sync::SpinLockRelease(g_mixer_lock, flags);
        }
        if (!has_slot)
            return 0;
        return drivers::usb::UsbAudioPrimaryPushPcmS16StereoScaled(samples, frame_count, eff_vol, eff_muted);
    }
    const duetos::u32 lpib = StreamPos();
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    if (g.pcm.virt == nullptr)
    {
        sync::SpinLockRelease(g_mixer_lock, flags);
        return 0;
    }
    if (g_cursor_table.buffer_frames == 0)
        CursorTableInit(&g_cursor_table, kBufferFrames, kDefaultLeadFrames);
    const duetos::u8 vol = AtomicLoadU8(&g_master_volume);
    const bool master_muted = AtomicLoadBool(&g_muted);
    const bool has_slot = (producer_id < kMaxAudioProducers && g_cursor_table.slots[producer_id].active);
    const duetos::u64 slot_pid = has_slot
                                     ? (g_cursor_table.slots[producer_id].owner_bound
                                            ? g_cursor_table.slots[producer_id].owner_pid
                                            : static_cast<duetos::u64>(g_cursor_table.slots[producer_id].owner_tag))
                                     : 0u;
    bool eff_muted = master_muted;
    const duetos::u8 eff_vol = has_slot ? ResolveEffectiveOwnerVolLocked(slot_pid, vol, master_muted, &eff_muted) : vol;
    const duetos::u32 written = CursorTableWritePcm(&g_cursor_table, static_cast<duetos::i16*>(g.pcm.virt), producer_id,
                                                    samples, frame_count, lpib, eff_vol, eff_muted);
    sync::SpinLockRelease(g_mixer_lock, flags);
    return written;
}

duetos::u32 WritePcmForOwner(duetos::u64 owner_pid, const duetos::i16* samples, duetos::u32 frame_count)
{
    if (samples == nullptr || frame_count == 0)
        return 0;
    if (AudioGetOutputBackend() == AudioOutputBackend::UsbAudio && drivers::usb::UsbAudioHasActiveOutput())
    {
        bool eff_muted = false;
        const duetos::u8 eff_vol = AudioEffectiveOwnerVolume(owner_pid, &eff_muted);
        return drivers::usb::UsbAudioPrimaryPushPcmS16StereoScaled(samples, frame_count, eff_vol, eff_muted);
    }
    const duetos::u32 lpib = StreamPos();
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    if (g.pcm.virt == nullptr)
    {
        sync::SpinLockRelease(g_mixer_lock, flags);
        return 0;
    }
    if (g_cursor_table.buffer_frames == 0)
        CursorTableInit(&g_cursor_table, kBufferFrames, kDefaultLeadFrames);
    const duetos::u8 vol = AtomicLoadU8(&g_master_volume);
    const bool master_muted = AtomicLoadBool(&g_muted);
    bool eff_muted = master_muted;
    const duetos::u8 eff_vol = ResolveEffectiveOwnerVolLocked(owner_pid, vol, master_muted, &eff_muted);
    const duetos::u32 written = CursorTableWriteForOwner(&g_cursor_table, static_cast<duetos::i16*>(g.pcm.virt),
                                                         owner_pid, samples, frame_count, lpib, eff_vol, eff_muted);
    sync::SpinLockRelease(g_mixer_lock, flags);
    return written;
}

duetos::u32 ReleaseProducersForOwner(duetos::u64 owner_pid)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    const duetos::u32 released = CursorTableReleaseForOwner(&g_cursor_table, owner_pid);
    for (duetos::u32 i = 0; i < kAudioMaxOwnerMixers; ++i)
    {
        if (g_owner_mixers[i].used && g_owner_mixers[i].pid == owner_pid)
        {
            g_owner_mixers[i] = {};
        }
    }
    sync::SpinLockRelease(g_mixer_lock, flags);
    // Same teardown hook releases the owner's capture read cursor (and stops
    // the microphone when it was the last recorder).
    (void)ReleaseCaptureReaderForOwner(owner_pid);
    return released;
}

::duetos::core::Result<void> CaptureInit()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;

    if (g_cap.active)
        (void)CaptureShutdown();

    if (!drivers::audio::hda::IsBroughtUp())
        return Err{ErrorCode::NotReady};

    const auto* ac = FindHdaController();
    if (ac == nullptr)
        return Err{ErrorCode::NotReady};

    // Route arbitration with the HdaPcm layer (capture direction).
    constexpr auto kIn = drivers::audio::hda::StreamDirection::Input;
    constexpr auto kMe = drivers::audio::hda::HdaRouteOwner::AudioBackend;
    if (!drivers::audio::hda::HdaClaimRoute(kIn, kMe))
        return Err{ErrorCode::Busy};

    // Capture BDL + ring: mapped in the controller's IOMMU domain (DP-20).
    mm::DmaDevice* const dma_dev = drivers::audio::hda::ControllerDmaDevice();
    if (dma_dev == nullptr)
    {
        drivers::audio::hda::HdaReleaseRoute(kIn, kMe);
        return Err{ErrorCode::NotReady};
    }
    auto bdl_r = mm::AllocDmaCoherent(*dma_dev, 4096, mm::Zone::Dma32);
    if (!bdl_r.has_value())
    {
        drivers::audio::hda::HdaReleaseRoute(kIn, kMe);
        return Err{bdl_r.error()};
    }
    g_cap.bdl = bdl_r.value();

    auto pcm_r = mm::AllocDmaCoherent(*dma_dev, kCaptureBufferBytes, mm::Zone::Dma32);
    if (!pcm_r.has_value())
    {
        FreeCaptureDma();
        drivers::audio::hda::HdaReleaseRoute(kIn, kMe);
        return Err{pcm_r.error()};
    }
    g_cap.pcm = pcm_r.value();

    drivers::audio::hda::BdlEntry entries[kCaptureBufferPages];
    for (duetos::u32 i = 0; i < kCaptureBufferPages; ++i)
    {
        entries[i].phys = g_cap.pcm.phys + static_cast<duetos::u64>(i) * 4096u;
        entries[i].length = 4096u;
        entries[i].flags = 0;
    }
    auto fill_r = drivers::audio::hda::StreamFillBdl(g_cap.bdl.virt, entries, kCaptureBufferPages);
    if (!fill_r.has_value())
    {
        FreeCaptureDma();
        drivers::audio::hda::HdaReleaseRoute(kIn, kMe);
        return Err{fill_r.error()};
    }

    drivers::audio::hda::StreamFormat fmt = {};
    fmt.channels = static_cast<duetos::u8>(kChannels);
    fmt.bits_per_sample = static_cast<duetos::u8>(kBitsPerSample);
    fmt.sample_rate = kSampleRateHz;
    auto arm_r = drivers::audio::hda::StreamArm(*ac, drivers::audio::hda::StreamDirection::Input, fmt, g_cap.bdl.phys,
                                                kCaptureBufferBytes, static_cast<duetos::u8>(kCaptureBufferPages - 1));
    if (!arm_r.has_value())
    {
        FreeCaptureDma();
        drivers::audio::hda::HdaReleaseRoute(kIn, kMe);
        return Err{arm_r.error()};
    }
    g_cap.sd_idx = arm_r.value();

    g_cap.codec_routed = false;
    const duetos::u8 stream_tag = static_cast<duetos::u8>(g_cap.sd_idx + 1);
    auto path_r = drivers::audio::hda::FindFirstInputPath();
    if (path_r.has_value())
    {
        g_cap.codec = path_r.value().codec;
        g_cap.adc_node = path_r.value().adc_node;
        g_cap.pin_node = path_r.value().pin_node;
        auto cfg_r = drivers::audio::hda::ConfigureInputPath(*ac, g_cap.codec, g_cap.adc_node, g_cap.pin_node,
                                                             stream_tag, kSdFormatWord);
        auto chr = cfg_r.has_value() ? drivers::audio::hda::CodecSetConverterStream(*ac, g_cap.codec, g_cap.adc_node,
                                                                                    stream_tag, kCodecChannel)
                                     : ::duetos::core::Result<void>{Err{cfg_r.error()}};
        if (cfg_r.has_value() && chr.has_value())
        {
            g_cap.codec_routed = true;
            LogPhase("capture codec input path configured");
        }
        else
        {
            LogPhase("capture codec configure failed — input DMA ring still armed");
        }
    }
    else
    {
        LogPhase("no codec input path (QEMU missing input-codec) — input DMA ring still armed");
    }

    CaptureWriteSilence();
    AtomicStoreBool(&g_cap.running, false);
    g_cap.active = true;
    LogPhase(g_cap.codec_routed ? "capture init complete — input SD armed, codec routed, RUN=0"
                                : "capture init complete — input SD armed, codec NOT routed, RUN=0");
    return {};
}

::duetos::core::Result<void> CaptureShutdown()
{
    bool was_active = false;
    duetos::u8 sd_idx = 0;
    {
        auto flags = sync::SpinLockAcquire(g_capture_lock);
        was_active = g_cap.active;
        sd_idx = g_cap.sd_idx;
        g_cap.active = false;
        g_cap.codec_routed = false;
        sync::SpinLockRelease(g_capture_lock, flags);
    }

    bool dma_quiesced = true;
    if (was_active)
    {
        const auto* ac = FindHdaController();
        if (ac != nullptr)
        {
            auto r = drivers::audio::hda::StreamDisarm(*ac, sd_idx);
            if (!r.has_value())
                dma_quiesced = false;
        }
    }
    AtomicStoreBool(&g_cap.running, false);

    mm::DmaBuffer old_bdl = {};
    mm::DmaBuffer old_pcm = {};
    {
        auto flags = sync::SpinLockAcquire(g_capture_lock);
        if (dma_quiesced)
        {
            old_bdl = g_cap.bdl;
            old_pcm = g_cap.pcm;
            g_cap.bdl = {};
            g_cap.pcm = {};
        }
        g_cap.sd_idx = 0;
        g_cap.codec = 0;
        g_cap.adc_node = 0;
        g_cap.pin_node = 0;
        CaptureRingInit(&g_cap_ring, kCaptureBufferFrames);
        CaptureReadersResetCursors(&g_cap_readers, g_cap_ring.write_abs_frame);
        sync::SpinLockRelease(g_capture_lock, flags);
    }

    if (dma_quiesced)
    {
        if (old_bdl.virt != nullptr)
            mm::FreeDmaCoherent(old_bdl);
        if (old_pcm.virt != nullptr)
            mm::FreeDmaCoherent(old_pcm);
        // Input SD halted: the HdaPcm layer may now take the capture route.
        drivers::audio::hda::HdaReleaseRoute(drivers::audio::hda::StreamDirection::Input,
                                             drivers::audio::hda::HdaRouteOwner::AudioBackend);
    }
    else
    {
        KLOG_WARN("subsystems/audio", "CaptureShutdown: HDA input stream did not halt; retaining DMA buffers");
    }
    return {};
}

::duetos::core::Result<void> CaptureStart()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (!g_cap.active)
        return Err{ErrorCode::NotReady};
    const auto* ac = FindHdaController();
    if (ac == nullptr)
        return Err{ErrorCode::NotReady};
    if (AtomicLoadBool(&g_cap.running))
        return {};
    auto r = drivers::audio::hda::StreamRun(*ac, g_cap.sd_idx, true);
    if (r.has_value())
    {
        if (!AtomicExchangeBool(&g_cap.running, true))
            LogPhase("capture RUN=1");
    }
    return r;
}

::duetos::core::Result<void> CaptureStop()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (!g_cap.active)
        return Err{ErrorCode::NotReady};
    const auto* ac = FindHdaController();
    if (ac == nullptr)
        return Err{ErrorCode::NotReady};
    if (!AtomicLoadBool(&g_cap.running))
        return {};
    auto r = drivers::audio::hda::StreamRun(*ac, g_cap.sd_idx, false);
    if (r.has_value())
    {
        if (AtomicExchangeBool(&g_cap.running, false))
            LogPhase("capture RUN=0");
    }
    return r;
}

bool CaptureIsActive()
{
    return g_cap.active;
}

bool CaptureCodecRouted()
{
    return g_cap.active && g_cap.codec_routed;
}

duetos::u32 CaptureStreamPos()
{
    if (!g_cap.active)
        return 0;
    const auto* ac = FindHdaController();
    if (ac == nullptr)
        return 0;
    return drivers::audio::hda::StreamPosition(*ac, g_cap.sd_idx);
}

duetos::u32 CaptureBufferFrames()
{
    return kCaptureBufferFrames;
}

void CaptureWriteSilence()
{
    auto flags = sync::SpinLockAcquire(g_capture_lock);
    if (g_cap.pcm.virt != nullptr)
    {
        auto* dst = static_cast<duetos::u8*>(g_cap.pcm.virt);
        for (duetos::u32 i = 0; i < kCaptureBufferBytes; ++i)
            dst[i] = 0;
    }
    CaptureRingInit(&g_cap_ring, kCaptureBufferFrames);
    CaptureReadersResetCursors(&g_cap_readers, g_cap_ring.write_abs_frame);
    sync::SpinLockRelease(g_capture_lock, flags);
}

duetos::u32 ReadCapturePcmS16Stereo(duetos::u64 owner_pid, duetos::i16* out_samples, duetos::u32 max_frames)
{
    if (out_samples == nullptr || max_frames == 0)
        return 0;
    const bool running = AtomicLoadBool(&g_cap.running);
    const duetos::u32 dma_pos = running ? CaptureStreamPos() : 0u;
    auto flags = sync::SpinLockAcquire(g_capture_lock);
    if (!g_cap.active || g_cap.pcm.virt == nullptr)
    {
        sync::SpinLockRelease(g_capture_lock, flags);
        return 0;
    }
    if (running)
        mm::DmaSyncForCpu(g_cap.pcm, 0, kCaptureBufferBytes);
    if (g_cap_ring.buffer_frames == 0)
    {
        CaptureRingInit(&g_cap_ring, kCaptureBufferFrames);
        CaptureReadersResetCursors(&g_cap_readers, g_cap_ring.write_abs_frame);
    }
    if (running && dma_pos != 0)
        CaptureRingSyncDmaPos(&g_cap_ring, dma_pos);
    // Each recorder reads through its own cursor (audio_capture_readers.h):
    // the shared ring's write position is synced above, but no reader moves
    // another reader's cursor, so one recorder cannot drain or skip audio
    // another recorder has not read yet.
    const duetos::u32 reader_id = CaptureReaderFindOrAcquire(&g_cap_readers, &g_cap_ring, owner_pid);
    duetos::u32 frames = 0;
    if (reader_id != kInvalidCaptureReader)
    {
        frames = CaptureReaderRead(&g_cap_readers.slots[reader_id], &g_cap_ring,
                                   static_cast<const duetos::i16*>(g_cap.pcm.virt), out_samples, max_frames);
    }
    sync::SpinLockRelease(g_capture_lock, flags);
    if (reader_id == kInvalidCaptureReader)
        KLOG_ONCE_WARN("subsystems/audio", "capture reader table full; extra recorder reads 0 frames");
    return frames;
}

bool ReleaseCaptureReaderForOwner(duetos::u64 owner_pid)
{
    auto flags = sync::SpinLockAcquire(g_capture_lock);
    const bool released = CaptureReaderRelease(&g_cap_readers, owner_pid);
    const bool last_reader_gone = released && CaptureReaderCount(&g_cap_readers) == 0;
    sync::SpinLockRelease(g_capture_lock, flags);
    // The microphone runs only while a recorder holds a cursor. Stop it
    // outside g_capture_lock (StreamRun touches HDA MMIO). A recorder that
    // reads concurrently re-runs CaptureStart on its next SYS_AUDIO_READ, so
    // losing that race costs one empty read, never a stuck-off microphone.
    if (last_reader_gone && AtomicLoadBool(&g_cap.running))
        (void)CaptureStop();
    return released;
}

duetos::u32 WriteCaptureTestPattern(const duetos::i16* samples, duetos::u32 frame_count)
{
    if (samples == nullptr || frame_count == 0)
        return 0;
    auto flags = sync::SpinLockAcquire(g_capture_lock);
    if (!g_cap.active || g_cap.pcm.virt == nullptr)
    {
        sync::SpinLockRelease(g_capture_lock, flags);
        return 0;
    }
    if (g_cap_ring.buffer_frames == 0)
    {
        CaptureRingInit(&g_cap_ring, kCaptureBufferFrames);
        CaptureReadersResetCursors(&g_cap_readers, g_cap_ring.write_abs_frame);
    }
    const duetos::u32 written =
        CaptureRingWriteInject(&g_cap_ring, static_cast<duetos::i16*>(g_cap.pcm.virt), samples, frame_count);
    sync::SpinLockRelease(g_capture_lock, flags);
    return written;
}

void AudioSetMasterVolume(duetos::u8 pct)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    const duetos::u8 clamped = (pct > 100u) ? 100u : pct;
    AtomicStoreU8(&g_master_volume, clamped);
    sync::SpinLockRelease(g_mixer_lock, flags);
    drivers::usb::UsbAudioPrimarySetVolume(clamped);
}

duetos::u8 AudioGetMasterVolume()
{
    return AtomicLoadU8(&g_master_volume);
}

void AudioSetMuted(bool muted)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    AtomicStoreBool(&g_muted, muted);
    sync::SpinLockRelease(g_mixer_lock, flags);
    drivers::usb::UsbAudioPrimarySetMute(muted);
}

bool AudioIsMuted()
{
    return AtomicLoadBool(&g_muted);
}

bool AudioGetActiveEndpointCapabilities(AudioEndpointCaps* out)
{
    if (out == nullptr)
        return false;
    *out = {};

    const AudioOutputBackend active = AudioGetOutputBackend();
    if (active == AudioOutputBackend::UsbAudio)
    {
        const drivers::usb::UsbAudioDevice* dev = drivers::usb::UsbAudioPrimaryDevice();
        if (dev == nullptr || !dev->attached)
            return false;
        out->valid = true;
        out->backend = AudioOutputBackend::UsbAudio;
        out->active_sample_rate_hz = (dev->sample_rate_hz != 0u) ? dev->sample_rate_hz : kSampleRateHz;
        out->preferred_sample_rate_hz = out->active_sample_rate_hz;
        out->max_channels = (dev->channels != 0u) ? dev->channels : 2u;
        out->active_channels = out->max_channels;
        out->bits_per_sample = (dev->bit_resolution != 0u) ? dev->bit_resolution : 16u;
        out->supports_volume_control = dev->info.feature_unit.present && dev->info.feature_unit.has_volume;
        out->supports_mute_control = dev->info.feature_unit.present && dev->info.feature_unit.has_mute;
        out->supports_uac2_clock =
            (dev->info.version == drivers::usb::UsbAudioVersion::Uac2 && dev->info.clock_source_id != 0u);
        out->volume_pct = AudioGetMasterVolume();
        out->muted = AudioIsMuted();
        CopyMixerName(out->name,
                      (dev->info.version == drivers::usb::UsbAudioVersion::Uac2) ? "USB Audio 2.0" : "USB Audio 1.0");
        return true;
    }

    if (active == AudioOutputBackend::HdaHdmi)
    {
        const duetos::i32 hdmi_idx = drivers::audio::hda::HdaFindActiveHdmiPinIndex();
        if (hdmi_idx < 0)
            return false;
        drivers::audio::hda::HdaHdmiEndpointInfo info{};
        if (!drivers::audio::hda::HdaGetHdmiPinInfo(static_cast<duetos::u32>(hdmi_idx), &info))
            return false;
        out->valid = true;
        out->backend = AudioOutputBackend::HdaHdmi;
        out->preferred_sample_rate_hz = (info.best_lpcm_rate_hz != 0u) ? info.best_lpcm_rate_hz : kSampleRateHz;
        out->active_sample_rate_hz =
            (info.configured_rate_hz != 0u) ? info.configured_rate_hz : out->preferred_sample_rate_hz;
        out->max_channels = (info.max_lpcm_channels != 0u) ? info.max_lpcm_channels : 2u;
        out->active_channels = (info.configured_channels != 0u) ? info.configured_channels : 2u;
        out->bits_per_sample = (info.configured_bits_per_sample != 0u) ? info.configured_bits_per_sample : 16u;
        out->supports_volume_control = true;
        out->supports_mute_control = true;
        out->supports_uac2_clock = false;
        out->hdmi_eld_valid = info.eld_valid && info.eld_parsed;
        out->hdmi_hdcp = info.eld_parsed && info.eld.hdcp;
        out->volume_pct = AudioGetMasterVolume();
        out->muted = AudioIsMuted();
        CopyMixerName(out->name,
                      (info.eld_parsed && info.eld.monitor_name[0] != '\0') ? info.eld.monitor_name : "HDA HDMI/DP");
        return true;
    }

    if (!g.active)
        return false;

    out->valid = true;
    out->backend = AudioOutputBackend::Hda;
    out->active_sample_rate_hz = kSampleRateHz;
    out->preferred_sample_rate_hz = kSampleRateHz;
    out->max_channels = static_cast<duetos::u8>(kChannels);
    out->active_channels = static_cast<duetos::u8>(kChannels);
    out->bits_per_sample = static_cast<duetos::u8>(kBitsPerSample);
    out->supports_volume_control = true;
    out->supports_mute_control = true;
    out->supports_uac2_clock = false;
    out->volume_pct = AudioGetMasterVolume();
    out->muted = AudioIsMuted();
    CopyMixerName(out->name, "HDA Analog");
    return true;
}

duetos::u32 AudioRequestSampleRate(duetos::u32 sample_rate_hz)
{
    if (sample_rate_hz == 0u)
        return 0u;

    const AudioOutputBackend active = AudioGetOutputBackend();
    if (active == AudioOutputBackend::UsbAudio)
    {
        duetos::u32 applied_hz = 0u;
        if (!drivers::usb::UsbAudioPrimarySetSampleRate(sample_rate_hz, &applied_hz) || applied_hz == 0u)
            return 0u;
        AtomicStoreU32(&g_active_sample_rate_hz, applied_hz);
        return applied_hz;
    }

    if (active == AudioOutputBackend::HdaHdmi)
    {
        const duetos::i32 hdmi_idx = drivers::audio::hda::HdaFindActiveHdmiPinIndex();
        if (hdmi_idx < 0)
            return 0u;
        drivers::audio::hda::HdaHdmiEndpointInfo info{};
        if (!drivers::audio::hda::HdaGetHdmiPinInfo(static_cast<duetos::u32>(hdmi_idx), &info))
            return 0u;
        if (!info.eld_parsed || !info.eld.valid)
            return 0u;

        duetos::u8 ch = (info.configured_channels != 0u) ? info.configured_channels : 2u;
        duetos::u8 bits = (info.configured_bits_per_sample != 0u) ? info.configured_bits_per_sample : 16u;
        duetos::u32 chosen_hz = 0u;
        if (drivers::audio::hda::HdaEldSupportsLpcm(info.eld, sample_rate_hz, ch, bits))
        {
            chosen_hz = sample_rate_hz;
        }
        else
        {
            chosen_hz = drivers::audio::hda::HdaEldBestLpcmRate(info.eld, sample_rate_hz);
            if (chosen_hz != 0u && !drivers::audio::hda::HdaEldSupportsLpcm(info.eld, chosen_hz, ch, bits))
            {
                ch = 2u;
                bits = drivers::audio::hda::HdaEldSupportsLpcm(info.eld, chosen_hz, 2u, 16u) ? 16u : 24u;
            }
        }
        if (chosen_hz == 0u)
            return 0u;

        const duetos::u8 stream_tag = (info.configured_stream_tag != 0u)
                                          ? info.configured_stream_tag
                                          : (g.active ? static_cast<duetos::u8>(g.sd_idx + 1u) : 1u);
        auto cfg_r = drivers::audio::hda::HdaConfigureHdmiOutput(static_cast<duetos::u32>(hdmi_idx), chosen_hz, ch,
                                                                 bits, stream_tag);
        if (!cfg_r.has_value())
            return 0u;
        AtomicStoreU32(&g_active_sample_rate_hz, chosen_hz);
        return chosen_hz;
    }

    if (!g.active)
        return 0u;
    AtomicStoreU32(&g_active_sample_rate_hz, kSampleRateHz);
    return kSampleRateHz;
}

duetos::u32 AudioGetActiveSampleRate()
{
    const AudioOutputBackend active = AudioGetOutputBackend();
    if (active == AudioOutputBackend::UsbAudio)
    {
        const drivers::usb::UsbAudioDevice* dev = drivers::usb::UsbAudioPrimaryDevice();
        if (dev != nullptr && dev->attached && dev->sample_rate_hz != 0u)
            return dev->sample_rate_hz;
    }
    return AtomicLoadU32(&g_active_sample_rate_hz);
}

duetos::u32 AudioWritePcmConverted(const duetos::i16* samples, duetos::u32 frame_count, duetos::u32 src_rate_hz,
                                   duetos::u8 src_channels, duetos::u32 frame_offset)
{
    if (samples == nullptr || frame_count == 0u || src_rate_hz < 8000u || src_rate_hz > 384000u || src_channels == 0u ||
        src_channels > drivers::audio::hda::kPcmMaxChannels)
    {
        return 0u;
    }

    duetos::u32 dst_rate_hz = kSampleRateHz;
    if (AudioGetOutputBackend() == AudioOutputBackend::UsbAudio && drivers::usb::UsbAudioHasActiveOutput())
    {
        const drivers::usb::UsbAudioDevice* dev = drivers::usb::UsbAudioPrimaryDevice();
        if (dev != nullptr && dev->sample_rate_hz >= 8000u && dev->sample_rate_hz <= 384000u)
            dst_rate_hz = dev->sample_rate_hz;
    }

    if (src_channels == 2u && src_rate_hz == dst_rate_hz)
        return WritePcmS16Stereo(samples, frame_count, frame_offset);

    constexpr duetos::u32 kInChunkFrames = 64u;
    constexpr duetos::u32 kOutChunkFrames = 256u;
    duetos::i16 stereo_chunk[kInChunkFrames * 2u] = {};
    duetos::i16 resampled_chunk[kOutChunkFrames * 2u] = {};

    const bool need_resample = (src_rate_hz != dst_rate_hz);
    drivers::audio::hda::PcmResamplerState rs{};
    if (need_resample)
    {
        if (!drivers::audio::hda::PcmResamplerInit(&rs, src_rate_hz, dst_rate_hz, 2u,
                                                   drivers::audio::hda::PcmResampleMode::Hermite))
        {
            return 0u;
        }
    }

    duetos::u32 total_written = 0u;
    duetos::u32 cur_offset = frame_offset;
    duetos::u32 in_offset = 0u;
    while (in_offset < frame_count)
    {
        const duetos::u32 remaining = frame_count - in_offset;
        const duetos::u32 chunk_frames = (remaining > kInChunkFrames) ? kInChunkFrames : remaining;
        const duetos::i16* in_ptr =
            samples + static_cast<duetos::usize>(in_offset) * static_cast<duetos::usize>(src_channels);
        const duetos::u32 dm_frames = drivers::audio::hda::PcmDownmixToStereoS16(in_ptr, src_channels, chunk_frames,
                                                                                 stereo_chunk, /*include_lfe=*/false);
        if (dm_frames == 0u)
            break;

        if (!need_resample)
        {
            const duetos::u32 written = WritePcmS16Stereo(stereo_chunk, dm_frames, cur_offset);
            total_written += written;
            cur_offset += written;
        }
        else
        {
            duetos::u32 src_pos = 0u;
            while (src_pos < dm_frames)
            {
                duetos::u32 consumed = 0u;
                const duetos::u32 produced = drivers::audio::hda::PcmResampleProcessS16(
                    &rs, stereo_chunk + src_pos * 2u, dm_frames - src_pos, resampled_chunk, kOutChunkFrames, &consumed);
                if (produced > 0u)
                {
                    const duetos::u32 written = WritePcmS16Stereo(resampled_chunk, produced, cur_offset);
                    total_written += written;
                    cur_offset += written;
                }
                if (consumed == 0u && produced == 0u)
                    break;
                src_pos += consumed;
            }
        }
        in_offset += chunk_frames;
    }

    return total_written;
}

#if defined(DUETOS_HOST_TEST)
void AudioHostTestReset(bool activate_hda_ring, bool activate_capture_ring)
{
    g = {};
    g_cap = {};
    AtomicStoreU8(&g_preferred_backend, static_cast<duetos::u8>(AudioOutputBackend::Hda));
    AtomicStoreU32(&g_active_sample_rate_hz, kSampleRateHz);
    AtomicStoreU8(&g_master_volume, 100u);
    AtomicStoreBool(&g_muted, false);
    CursorTableInit(&g_cursor_table, kBufferFrames, kDefaultLeadFrames);
    CaptureRingInit(&g_cap_ring, kCaptureBufferFrames);
    g_cap_readers = {};
    for (duetos::u32 i = 0u; i < kCaptureBufferFrames * kChannels; ++i)
        g_host_cap_ring[i] = 0;
    if (activate_capture_ring)
    {
        // Armed-but-stopped capture stream backed by a host buffer: reads
        // and WriteCaptureTestPattern run the real ring + reader code.
        g_cap.active = true;
        g_cap.pcm.virt = g_host_cap_ring;
        g_cap.pcm.size = kCaptureBufferBytes;
    }
    for (duetos::u32 i = 0u; i < kAudioMaxOwnerMixers; ++i)
        g_owner_mixers[i] = {};
    for (duetos::u32 i = 0u; i < kBufferFrames * kChannels; ++i)
        g_host_pcm_ring[i] = 0;
    if (activate_hda_ring)
    {
        g.active = true;
        g.pcm.virt = g_host_pcm_ring;
        g.pcm.size = kBufferBytes;
    }
}

const duetos::i16* AudioHostTestMixerRing()
{
    return (g.pcm.virt == g_host_pcm_ring) ? g_host_pcm_ring : nullptr;
}
#endif

void AudioRegisterOwnerLabel(duetos::u64 owner_pid, const char* name, duetos::u8 abi_kind)
{
    if (owner_pid == 0 || name == nullptr || name[0] == '\0')
    {
        return;
    }
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    OwnerMixerSlot* slot = FindOrAllocOwnerMixerLocked(owner_pid, true);
    if (slot != nullptr)
    {
        CopyMixerName(slot->name, name);
        slot->abi_kind = abi_kind;
    }
    sync::SpinLockRelease(g_mixer_lock, flags);
}

duetos::u32 AudioListOwnerMixers(AudioOwnerMixerEntry* out, duetos::u32 max_entries)
{
    if (out == nullptr || max_entries == 0)
    {
        return 0;
    }
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    duetos::u32 count = 0;
    for (duetos::u32 i = 0; i < kMaxAudioProducers && count < max_entries; ++i)
    {
        const AudioProducerSlot& ps = g_cursor_table.slots[i];
        if (!ps.active)
        {
            continue;
        }
        const duetos::u64 pid = ps.owner_bound ? ps.owner_pid : static_cast<duetos::u64>(ps.owner_tag);
        bool duplicate = false;
        for (duetos::u32 j = 0; j < count; ++j)
        {
            if (out[j].pid == pid)
            {
                duplicate = true;
                break;
            }
        }
        if (duplicate)
        {
            continue;
        }
        OwnerMixerSlot* mix = FindOrAllocOwnerMixerLocked(pid, false);
        AudioOwnerMixerEntry& dst = out[count++];
        dst = {};
        dst.pid = pid;
        if (mix != nullptr)
        {
            dst.volume_pct = mix->volume_pct;
            dst.muted = mix->muted;
            dst.abi_kind = mix->abi_kind;
            CopyMixerName(dst.name, mix->name);
        }
        else
        {
            dst.volume_pct = 100u;
            dst.muted = false;
            dst.abi_kind = ps.owner_bound ? 1u : 0u;
            FormatDefaultPidName(dst.name, pid, !ps.owner_bound);
        }
    }
    sync::SpinLockRelease(g_mixer_lock, flags);
    return count;
}

bool AudioSetOwnerVolume(duetos::u64 owner_pid, duetos::u8 volume_pct)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    OwnerMixerSlot* slot = FindOrAllocOwnerMixerLocked(owner_pid, true);
    if (slot == nullptr)
    {
        sync::SpinLockRelease(g_mixer_lock, flags);
        return false;
    }
    slot->volume_pct = (volume_pct > 100u) ? 100u : volume_pct;
    slot->muted = false;
    sync::SpinLockRelease(g_mixer_lock, flags);
    return true;
}

bool AudioSetOwnerMute(duetos::u64 owner_pid, bool muted)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    OwnerMixerSlot* slot = FindOrAllocOwnerMixerLocked(owner_pid, true);
    if (slot == nullptr)
    {
        sync::SpinLockRelease(g_mixer_lock, flags);
        return false;
    }
    slot->muted = muted;
    sync::SpinLockRelease(g_mixer_lock, flags);
    return true;
}

bool AudioToggleOwnerMute(duetos::u64 owner_pid)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    OwnerMixerSlot* slot = FindOrAllocOwnerMixerLocked(owner_pid, true);
    if (slot == nullptr)
    {
        sync::SpinLockRelease(g_mixer_lock, flags);
        return false;
    }
    slot->muted = !slot->muted;
    sync::SpinLockRelease(g_mixer_lock, flags);
    return true;
}

duetos::u8 AudioEffectiveOwnerVolume(duetos::u64 owner_pid, bool* out_muted)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    const duetos::u8 master_vol = AtomicLoadU8(&g_master_volume);
    const bool master_muted = AtomicLoadBool(&g_muted);
    const duetos::u8 eff = ResolveEffectiveOwnerVolLocked(owner_pid, master_vol, master_muted, out_muted);
    sync::SpinLockRelease(g_mixer_lock, flags);
    return eff;
}

namespace
{

// Twelve-iteration CORDIC-style sine on the unit circle would be
// overkill; we just want a clean tone, so a fixed-point Bhaskara
// I approximation does the job inside a kernel TU that has no
// libm. Accuracy is ~0.16 % which is well below audible
// sine-vs-distorted-sine for a boot beep. Input theta is in
// fixed-point Q16 turns (0..0xFFFF maps to 0..2π). Output is
// signed Q15.
duetos::i32 SinQ15(duetos::u32 theta_q16)
{
    // Reduce to [0, 2π) by taking the low 16 bits.
    duetos::u32 t = theta_q16 & 0xFFFFu;
    // Quadrant: top two bits.
    const duetos::u32 quadrant = t >> 14;
    // Phase within quadrant, scaled 0..0x3FFF.
    duetos::u32 phase = t & 0x3FFFu;
    // Bhaskara I: sin(x) ≈ 16x(π - x) / (5π² - 4x(π - x)) for x in [0, π].
    // We scale phase into [0, π] = 0..0x7FFF for quadrants 0+1,
    // [0, π] = 0..0x7FFF reversed for quadrants 2+3.
    if (quadrant == 0)
    {
        // x ∈ [0, π/2]
    }
    else if (quadrant == 1)
    {
        phase = 0x3FFFu - phase; // mirror
    }
    else if (quadrant == 2)
    {
        // negative side, x ∈ [π, 3π/2]
    }
    else
    {
        phase = 0x3FFFu - phase;
    }
    // Compute sin(p) where p = phase / 0x3FFF * π/2, output Q15.
    // Use a 7-term Maclaurin reduced for accuracy on [0, π/2]:
    //   sin(x) ≈ x - x^3/6 + x^5/120
    // With x in Q15 [0..1.0 representing 0..π/2], the rounding error
    // is well under one Q15 LSB for our purposes.
    // Convert phase to Q15 in [0, 32768 = 1.0]:
    duetos::i64 x = static_cast<duetos::i64>(phase) * 32768 / 0x3FFF; // [0, 32768]
    // Multiply by π/2 (= 0xC910 in Q15 ≈ 1.5707).
    x = (x * 0xC910) >> 15;
    // x^3 / 6
    duetos::i64 x3 = (x * x) >> 15;
    x3 = (x3 * x) >> 15;
    x3 = x3 / 6;
    // x^5 / 120
    duetos::i64 x5 = (x * x) >> 15;
    x5 = (x5 * x5) >> 15;
    x5 = (x5 * x) >> 15;
    x5 = x5 / 120;
    duetos::i64 s = x - x3 + x5;
    if (s > 32767)
        s = 32767;
    if (s < -32767)
        s = -32767;
    if (quadrant >= 2)
        s = -s;
    return static_cast<duetos::i32>(s);
}

} // namespace

void WriteSine(duetos::u32 freq_hz, duetos::u16 amplitude_q15)
{
    if (g.pcm.virt == nullptr)
        return;
    if (amplitude_q15 == 0 || freq_hz == 0)
    {
        WriteSilence();
        return;
    }
    // Round frequency so an integer number of cycles fits in the
    // buffer. Buffer is `kBufferFrames` frames; cycles =
    // round(freq_hz * frames / rate). Then the actual emitted
    // frequency is `cycles * rate / frames`, avoiding the boundary
    // click that a fractional cycle would produce.
    const duetos::u64 cycles64 =
        (static_cast<duetos::u64>(freq_hz) * kBufferFrames + kSampleRateHz / 2) / kSampleRateHz;
    const duetos::u32 cycles = (cycles64 == 0) ? 1u : static_cast<duetos::u32>(cycles64);

    // Sine fills the ENTIRE ring with one tone; that's an
    // overwrite semantic by design (each sample is the single
    // tone-generator's value, not a contribution to a mix). Using
    // the overwrite path keeps a `WriteSine(440)` after a
    // `WriteSine(880)` from compounding into a louder square-ish
    // waveform.
    auto* dst = static_cast<duetos::i16*>(g.pcm.virt);
    for (duetos::u32 f = 0; f < kBufferFrames; ++f)
    {
        // theta_q16 advances by (cycles * 0x10000 / frames) per
        // frame; multiplying first to keep precision.
        const duetos::u32 theta =
            static_cast<duetos::u32>((static_cast<duetos::u64>(cycles) * f * 0x10000ull / kBufferFrames) & 0xFFFFull);
        const duetos::i32 s = static_cast<duetos::i32>(
            (static_cast<duetos::i64>(SinQ15(theta)) * static_cast<duetos::i64>(amplitude_q15)) >> 15);
        const duetos::i16 sample = static_cast<duetos::i16>(s);
        dst[f * kChannels + 0] = sample;
        dst[f * kChannels + 1] = sample;
    }
}

::duetos::core::Result<void> Shutdown()
{
    (void)CaptureShutdown();

    bool was_active = false;
    duetos::u8 sd_idx = 0;
    {
        auto flags = sync::SpinLockAcquire(g_mixer_lock);
        was_active = g.active;
        sd_idx = g.sd_idx;
        g.active = false;
        g.codec_routed = false;
        sync::SpinLockRelease(g_mixer_lock, flags);
    }

    bool dma_quiesced = true;
    if (was_active)
    {
        const auto* ac = FindHdaController();
        if (ac != nullptr)
        {
            auto r = drivers::audio::hda::StreamDisarm(*ac, sd_idx);
            if (!r.has_value())
                dma_quiesced = false;
        }
    }
    AtomicStoreBool(&g.running, false);

    mm::DmaBuffer old_bdl = {};
    mm::DmaBuffer old_pcm = {};
    {
        auto flags = sync::SpinLockAcquire(g_mixer_lock);
        if (dma_quiesced)
        {
            old_bdl = g.bdl;
            old_pcm = g.pcm;
            g.bdl = {};
            g.pcm = {};
        }
        g.sd_idx = 0;
        g.codec = 0;
        g.dac_node = 0;
        g.pin_node = 0;
        CursorTableInit(&g_cursor_table, kBufferFrames, kDefaultLeadFrames);
        sync::SpinLockRelease(g_mixer_lock, flags);
    }

    if (dma_quiesced)
    {
        if (old_bdl.virt != nullptr)
            mm::FreeDmaCoherent(old_bdl);
        if (old_pcm.virt != nullptr)
            mm::FreeDmaCoherent(old_pcm);
        // Output SD halted: the HdaPcm layer may now take the output route.
        drivers::audio::hda::HdaReleaseRoute(drivers::audio::hda::StreamDirection::Output,
                                             drivers::audio::hda::HdaRouteOwner::AudioBackend);
    }
    else
    {
        KLOG_WARN("subsystems/audio", "Shutdown: HDA output stream did not halt; retaining DMA buffers");
    }
    return {};
}

void SelfTest()
{
    bool ok = true;

    // Master-gain math (F-030). Host-independent — exercises the pure
    // ApplyMasterGain scale directly so it proves the gain stage even
    // when no HDA controller is present (audio is never audible on this
    // host; this deterministic check is the gain's strongest proof).
    // 100% = identity, 50% = half (truncating), mute = 0 while the
    // stored level is retained for un-mute. Restores the live state on
    // exit so no producer sees a residual scale.
    {
        const duetos::u8 saved_vol = g_master_volume;
        const bool saved_mute = g_muted;

        g_master_volume = 100;
        g_muted = false;
        const bool unity_ok = (ApplyMasterGain(10000) == 10000 && ApplyMasterGain(-8000) == -8000);

        g_master_volume = 50;
        // 10000*50/100 = 5000, -8000*50/100 = -4000.
        const bool half_ok = (ApplyMasterGain(10000) == 5000 && ApplyMasterGain(-8000) == -4000);

        g_muted = true;
        const bool mute_ok = (ApplyMasterGain(10000) == 0 && ApplyMasterGain(-8000) == 0);
        const bool level_kept = (g_master_volume == 50); // mute must not clobber the stored level

        g_master_volume = saved_vol;
        g_muted = saved_mute;

        if (!unity_ok || !half_ok || !mute_ok || !level_kept)
        {
            arch::SerialWrite("[audio-selftest] FAIL master gain\n");
            ok = false;
        }
        else
        {
            arch::SerialWrite("[audio-selftest] gain PASS (unity/half/mute/level-kept)\n");
        }
    }

    if (!g.active)
    {
        // No HDA controller on this host (common in headless QEMU
        // configs that don't add -device intel-hda). The DMA/codec
        // checks below can't run, but the gain-math check above did —
        // so report its verdict rather than an unconditional SKIP.
        arch::SerialWrite(ok ? "[audio-selftest] SKIP — backend not active (gain PASS, no HDA on this host)\n"
                             : "[audio-selftest] FAIL — gain check failed (backend not active)\n");
        return;
    }

    // BufferFrames consistency.
    if (BufferFrames() != kBufferFrames)
    {
        arch::SerialWrite("[audio-selftest] FAIL BufferFrames\n");
        ok = false;
    }

    // WriteSilence then read-back: every byte must be zero.
    WriteSilence();
    {
        const auto* src = static_cast<const duetos::u8*>(g.pcm.virt);
        for (duetos::u32 i = 0; i < kBufferBytes; ++i)
        {
            if (src[i] != 0)
            {
                arch::SerialWrite("[audio-selftest] FAIL WriteSilence non-zero\n");
                ok = false;
                break;
            }
        }
    }

    // WriteSine at 440 Hz amplitude 0x4000 — verify at least one
    // sample exceeds 0x1000 in magnitude. Any working sine over
    // half-amplitude has plenty of those.
    WriteSine(440, 0x4000);
    {
        const auto* src = static_cast<const duetos::i16*>(g.pcm.virt);
        bool found_loud_sample = false;
        const duetos::u32 nsamples = kBufferFrames * kChannels;
        for (duetos::u32 i = 0; i < nsamples; ++i)
        {
            duetos::i32 v = src[i];
            if (v < 0)
                v = -v;
            if (v > 0x1000)
            {
                found_loud_sample = true;
                break;
            }
        }
        if (!found_loud_sample)
        {
            arch::SerialWrite("[audio-selftest] FAIL WriteSine amplitude\n");
            ok = false;
        }
    }

    // DMA byte-path verification: fill a tone, RUN the stream, and
    // confirm the controller's DMA engine actually consumes bytes
    // (SD_LPIB advances). This is the roadmap's "observe samples
    // land at the codec" proof and does not require a speaker — it
    // is silent on CI (audiodev=none, and/or codec not routed).
    WriteSine(440, 0x4000);
    if (Start().has_value())
    {
        const duetos::u32 pos0 = StreamPos();
        // 50 ms, bounded even if the clocksource froze.
        const time::SpinDeadline deadline = time::SpinDeadlineAfterNs(50ull * 1000 * 1000);
        duetos::u32 pos1 = pos0;
        while (!time::SpinDeadlineExpired(deadline))
        {
            pos1 = StreamPos();
            if (pos1 != pos0)
                break;
        }
        (void)Stop();
        const bool advanced = (pos1 != pos0);
        if (CodecRouted())
        {
            // Routed path: a non-advancing LPIB is a real DMA
            // regression — gate on it.
            if (!advanced)
            {
                arch::SerialWrite("[audio-selftest] FAIL DMA LPIB did not advance (routed)\n");
                ok = false;
            }
            else
            {
                arch::SerialWrite("[audio-selftest] DMA LPIB advanced (routed, audible path)\n");
            }
        }
        else
        {
            // Unrouted: QEMU may not drain an unbound codec stream,
            // so LPIB advancement is emulator-dependent — report,
            // don't gate.
            arch::SerialWrite(advanced ? "[audio-selftest] DMA LPIB advanced (unrouted byte path)\n"
                                       : "[audio-selftest] DMA LPIB static (unrouted; codec-walker limit)\n");
        }
    }

    // Mixer behaviour — two `WritePcmS16Stereo` calls at the same
    // offset must SUM (saturating-add) instead of overwrite, so
    // two PEs writing concurrently compose rather than stomp.
    // `WritePcmS16StereoOverwrite` retains the legacy replace
    // semantic for fill-the-buffer producers (WriteSine).
    {
        WriteSilence();
        // Two contributors of equal magnitude at frame 0; result
        // should be 2× one of them, saturating-capped if needed.
        const duetos::i16 a[2] = {1000, 2000};
        const duetos::i16 b[2] = {500, -3000};
        WritePcmS16Stereo(a, 1, 0);
        WritePcmS16Stereo(b, 1, 0);
        const auto* mix = static_cast<const duetos::i16*>(g.pcm.virt);
        const bool sum_ok = (mix[0] == 1500 && mix[1] == -1000);
        if (!sum_ok)
        {
            arch::SerialWrite("[audio-selftest] FAIL mixer sum\n");
            ok = false;
        }
        // Saturation: two writes that would overflow stay clamped.
        WriteSilence();
        const duetos::i16 loud[2] = {30000, -30000};
        WritePcmS16Stereo(loud, 1, 0);
        WritePcmS16Stereo(loud, 1, 0);
        const bool sat_ok = (mix[0] == 32767 && mix[1] == -32768);
        if (!sat_ok)
        {
            arch::SerialWrite("[audio-selftest] FAIL mixer saturation\n");
            ok = false;
        }
        // Overwrite path: same two writes via the overwrite entry
        // must yield only the SECOND set of samples.
        WriteSilence();
        WritePcmS16StereoOverwrite(a, 1, 0);
        WritePcmS16StereoOverwrite(b, 1, 0);
        const bool ow_ok = (mix[0] == 500 && mix[1] == -3000);
        if (!ow_ok)
        {
            arch::SerialWrite("[audio-selftest] FAIL overwrite replaces\n");
            ok = false;
        }

        // Per-producer cursor table: two concurrent producers anchor ahead
        // of LPIB and compose via saturating-add, while sequential writes
        // from the same producer advance its cursor instead of colliding at 0.
        WriteSilence();
        const duetos::u32 p0 = AcquireProducer(0x101u);
        const duetos::u32 p1 = AcquireProducer(0x202u);
        const duetos::i16 p0_two[4] = {1000, 2000, 300, 400};
        const duetos::i16 p1_one[2] = {500, -3000};
        bool cursor_ok = (p0 != kInvalidProducerId && p1 != kInvalidProducerId && p0 != p1);
        if (cursor_ok)
        {
            const duetos::u32 w0_first = WritePcmProducer(p0, p0_two, 1);
            const duetos::u32 w0_second = WritePcmProducer(p0, p0_two + 2, 1);
            const duetos::u32 w1_first = WritePcmProducer(p1, p1_one, 1);
            AudioProducerCursorInfo info0{};
            AudioProducerCursorInfo info1{};
            cursor_ok = (w0_first == 1 && w0_second == 1 && w1_first == 1 && GetProducerCursorInfo(p0, &info0) &&
                         GetProducerCursorInfo(p1, &info1) && info0.frames_written == 2 && info1.frames_written == 1);
            if (cursor_ok)
            {
                const duetos::u32 anchor = (info1.write_frame + kBufferFrames - 1u) % kBufferFrames;
                const duetos::u32 next_frame = (anchor + 1u) % kBufferFrames;
                cursor_ok = (mix[anchor * kChannels + 0] == 1500 && mix[anchor * kChannels + 1] == -1000 &&
                             mix[next_frame * kChannels + 0] == 300 && mix[next_frame * kChannels + 1] == 400);
            }
        }
        if (p0 != kInvalidProducerId)
            (void)ReleaseProducer(p0);
        if (p1 != kInvalidProducerId)
            (void)ReleaseProducer(p1);
        if (!cursor_ok)
        {
            arch::SerialWrite("[audio-selftest] FAIL producer cursors\n");
            ok = false;
        }

        // Per-PID owner cursor reuse + cleanup check.
        WriteSilence();
        const duetos::i16 pid_a[2] = {1200, -1200};
        const duetos::i16 pid_b[2] = {800, 200};
        const duetos::u32 wa = WritePcmForOwner(9001ULL, pid_a, 1);
        const duetos::u32 wb = WritePcmForOwner(9002ULL, pid_b, 1);
        const duetos::u32 rel_a = ReleaseProducersForOwner(9001ULL);
        const duetos::u32 rel_b = ReleaseProducersForOwner(9002ULL);
        const duetos::u32 rel_again = ReleaseProducersForOwner(9001ULL);
        if (wa != 1 || wb != 1 || rel_a != 1 || rel_b != 1 || rel_again != 0)
        {
            arch::SerialWrite("[audio-selftest] FAIL owner producer cursors\n");
            ok = false;
        }
    }

    // HDA capture/input stream self-test. Exercises the DMA capture ring
    // read/write round-trip and start/stop transitions; missing input codec
    // routing on QEMU virtual codecs is reported cleanly without false FAIL.
    if (CaptureIsActive())
    {
        CaptureWriteSilence();
        // Two kernel-sentinel owners (never a real PID) register their read
        // cursors first (a first read acquires the cursor at the write head
        // and returns 0), then BOTH must receive the whole injected pattern:
        // one recorder must not drain the other's audio.
        constexpr duetos::u64 kSelfTestReaderA = 0xFFFFFFFFFFFFFF01ULL;
        constexpr duetos::u64 kSelfTestReaderB = 0xFFFFFFFFFFFFFF02ULL;
        const duetos::i16 pat[4 * kChannels] = {111, -222, 333, -444, 555, -666, 777, -888};
        duetos::i16 out_a[4 * kChannels] = {};
        duetos::i16 out_b[4 * kChannels] = {};
        const duetos::u32 pre_a = ReadCapturePcmS16Stereo(kSelfTestReaderA, out_a, 4);
        const duetos::u32 pre_b = ReadCapturePcmS16Stereo(kSelfTestReaderB, out_b, 4);
        const duetos::u32 inj = WriteCaptureTestPattern(pat, 4);
        const duetos::u32 rd_a = ReadCapturePcmS16Stereo(kSelfTestReaderA, out_a, 4);
        const duetos::u32 rd_b = ReadCapturePcmS16Stereo(kSelfTestReaderB, out_b, 4);
        const bool rel_a = ReleaseCaptureReaderForOwner(kSelfTestReaderA);
        const bool rel_b = ReleaseCaptureReaderForOwner(kSelfTestReaderB);
        bool cap_ok = (pre_a == 0 && pre_b == 0 && inj == 4 && rd_a == 4 && rd_b == 4 && rel_a && rel_b &&
                       CaptureBufferFrames() == kCaptureBufferFrames);
        for (duetos::u32 i = 0; cap_ok && i < 4 * kChannels; ++i)
        {
            if (out_a[i] != pat[i] || out_b[i] != pat[i])
                cap_ok = false;
        }
        if (CaptureStart().has_value())
        {
            (void)CaptureStreamPos();
            (void)CaptureStop();
        }
        else
        {
            cap_ok = false;
        }
        CaptureWriteSilence();
        if (!cap_ok)
        {
            arch::SerialWrite("[audio-selftest] FAIL capture ring\n");
            ok = false;
        }
        else
        {
            arch::SerialWrite(CaptureCodecRouted()
                                  ? "[audio-selftest] capture PASS (input SD armed, codec routed)\n"
                                  : "[audio-selftest] capture PASS (input SD armed, unrouted codec — QEMU limit)\n");
        }
    }
    else
    {
        arch::SerialWrite("[audio-selftest] capture SKIP (no HDA input stream)\n");
    }

    // Leave the buffer in a known state (silence) with the stream
    // stopped. A real producer (winmm waveOutWrite → SYS_AUDIO_WRITE)
    // re-fills + Start()s on demand.
    WriteSilence();

    if (ok)
        arch::SerialWrite("[audio-selftest] PASS\n");
}

} // namespace duetos::subsystems::audio
