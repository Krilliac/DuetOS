#include "subsystems/audio/audio_backend.h"

#include "drivers/audio/audio.h"
#include "drivers/audio/hda.h"
#include "drivers/audio/hda_hdmi.h"
#include "drivers/audio/hda_pcm.h"
#include "drivers/usb/usb_audio.h"
#include "subsystems/audio/audio_capture_readers.h"

#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

#if defined(DUETOS_HOST_TEST)
#include <atomic>
#include <mutex>
#include <thread>
#else
#include "arch/x86_64/serial.h"
#include "drivers/audio/hda_jack_inventory.h"
#include "drivers/video/notify.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#endif

namespace duetos::subsystems::audio
{

namespace
{

#if defined(DUETOS_HOST_TEST)
namespace sync
{
struct SpinLock
{
    std::atomic<duetos::u32> state{0u};
};
inline duetos::u64 SpinLockAcquire(SpinLock& l)
{
    while (l.state.exchange(1u, std::memory_order_acquire) != 0u)
        std::this_thread::yield();
    return 0ULL;
}
inline void SpinLockRelease(SpinLock& l, duetos::u64)
{
    l.state.store(0u, std::memory_order_release);
}
} // namespace sync

std::mutex g_audio_lifecycle_mutex;
struct AudioLifecycleLockGuard
{
    AudioLifecycleLockGuard() { g_audio_lifecycle_mutex.lock(); }
    ~AudioLifecycleLockGuard() { g_audio_lifecycle_mutex.unlock(); }
    AudioLifecycleLockGuard(const AudioLifecycleLockGuard&) = delete;
    AudioLifecycleLockGuard& operator=(const AudioLifecycleLockGuard&) = delete;
};

namespace arch
{
inline void SerialWrite(const char*) {}
} // namespace arch

namespace time
{
std::atomic<duetos::u64> g_host_ns{0ULL};
inline duetos::u64 MonotonicNs()
{
    return g_host_ns.fetch_add(1000000ULL, std::memory_order_relaxed) + 1000000ULL;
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
#else
constinit sched::Mutex g_audio_lifecycle_mutex{};
struct AudioLifecycleLockGuard
{
    AudioLifecycleLockGuard() { sched::MutexLock(&g_audio_lifecycle_mutex); }
    ~AudioLifecycleLockGuard() { sched::MutexUnlock(&g_audio_lifecycle_mutex); }
    AudioLifecycleLockGuard(const AudioLifecycleLockGuard&) = delete;
    AudioLifecycleLockGuard& operator=(const AudioLifecycleLockGuard&) = delete;
};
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

struct State
{
    bool active;
    bool running;      // true iff HDA stream RUN bit is asserted
    bool codec_routed; // true iff a DAC->pin speaker path was configured
    duetos::u8 sd_idx; // HDA stream descriptor index armed by HdaPcmOpen
    duetos::u8 codec;
    duetos::u8 dac_node;
    duetos::u8 pin_node;
    drivers::audio::hda::HdaPcmHandle pcm_handle;
#if defined(DUETOS_HOST_TEST)
    duetos::i16* host_ring;
#endif
};

#if defined(DUETOS_HOST_TEST)
constinit State g = {false, false, false, 0, 0, 0, 0, drivers::audio::hda::kHdaPcmInvalidHandle, nullptr};
#else
constinit State g = {false, false, false, 0, 0, 0, 0, drivers::audio::hda::kHdaPcmInvalidHandle};
#endif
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
    drivers::audio::hda::HdaPcmHandle pcm_handle;
#if defined(DUETOS_HOST_TEST)
    duetos::i16* host_ring;
#endif
};

#if defined(DUETOS_HOST_TEST)
constinit CaptureState g_cap = {false, false, false, 0, 0, 0, 0, drivers::audio::hda::kHdaPcmInvalidHandle, nullptr};
#else
constinit CaptureState g_cap = {false, false, false, 0, 0, 0, 0, drivers::audio::hda::kHdaPcmInvalidHandle};
#endif
constinit sync::SpinLock g_capture_lock = {};
constinit AudioCaptureRingState g_cap_ring = {};
// One read cursor per recording process over the shared g_cap_ring
// (audio_capture_readers.h). Guarded by g_capture_lock.
constinit AudioCaptureReaderTable g_cap_readers = {};

// Value snapshot of the primary USB Audio device obtained through the
// lock-protected UsbAudioPrimaryGetInfo() getter so audio_backend never
// dereferences a raw UsbAudioDevice* outside g_usb_audio_lock (gm:s38:02).
struct UsbPrimarySnapshot
{
    bool attached;
    duetos::u32 sample_rate_hz;
    duetos::u8 channels;
    duetos::u8 bit_resolution;
    drivers::usb::UsbAudioVersion version;
    bool has_volume;
    bool has_mute;
    bool has_uac2_clock;
};

bool ReadUsbPrimarySnapshot(UsbPrimarySnapshot* out)
{
    if (out == nullptr)
        return false;
    *out = {};
    drivers::usb::UsbAudioPrimaryInfo info{};
    if (!drivers::usb::UsbAudioPrimaryGetInfo(&info) || !info.attached)
        return false;
    out->attached = true;
    out->sample_rate_hz = info.sample_rate_hz;
    out->channels = info.channels;
    out->bit_resolution = info.bit_resolution;
    out->version = info.version;
    out->has_volume = info.has_volume;
    out->has_mute = info.has_mute;
    out->has_uac2_clock = info.has_uac2_clock;
    return true;
}

// The DMA position, read with g_mixer_lock held. The cursor table takes a
// position behind the last one as a full turn of the ring, so two tasks must
// not read it first and then take the lock in the other order.
duetos::u32 StreamPosMixerLocked()
{
    return g.pcm_handle == drivers::audio::hda::kHdaPcmInvalidHandle
               ? 0u
               : drivers::audio::hda::HdaPcmStreamPos(g.pcm_handle);
}

template <typename Fn> bool WithPlaybackRingLocked(bool sync_for_device, Fn&& fn)
{
    if (g.pcm_handle != drivers::audio::hda::kHdaPcmInvalidHandle)
    {
        struct Thunk
        {
            Fn* fn;
            bool ok;
        } thunk{&fn, false};
        auto cb = [](void* ctx, duetos::u8* ring_virt, duetos::u32 ring_bytes)
        {
            auto* t = static_cast<Thunk*>(ctx);
            if (ring_virt == nullptr || ring_bytes < kBufferBytes)
                return;
            (*t->fn)(reinterpret_cast<duetos::i16*>(ring_virt));
            t->ok = true;
        };
        return drivers::audio::hda::HdaPcmWithRingLocked(g.pcm_handle, /*sync_for_cpu=*/false, sync_for_device, cb,
                                                         &thunk) &&
               thunk.ok;
    }
#if defined(DUETOS_HOST_TEST)
    if (g.host_ring != nullptr)
    {
        fn(g.host_ring);
        return true;
    }
#endif
    return false;
}

template <typename Fn> bool WithCaptureRingLocked(bool sync_for_cpu, Fn&& fn)
{
    if (g_cap.pcm_handle != drivers::audio::hda::kHdaPcmInvalidHandle)
    {
        struct Thunk
        {
            Fn* fn;
            bool ok;
        } thunk{&fn, false};
        auto cb = [](void* ctx, duetos::u8* ring_virt, duetos::u32 ring_bytes)
        {
            auto* t = static_cast<Thunk*>(ctx);
            if (ring_virt == nullptr || ring_bytes < kCaptureBufferBytes)
                return;
            (*t->fn)(reinterpret_cast<duetos::i16*>(ring_virt));
            t->ok = true;
        };
        return drivers::audio::hda::HdaPcmWithRingLocked(g_cap.pcm_handle, sync_for_cpu, /*sync_for_device=*/false, cb,
                                                         &thunk) &&
               thunk.ok;
    }
#if defined(DUETOS_HOST_TEST)
    if (g_cap.host_ring != nullptr)
    {
        fn(g_cap.host_ring);
        return true;
    }
#endif
    return false;
}

bool PlaybackActiveSnapshot(duetos::u8* out_sd_idx = nullptr, bool* out_routed = nullptr,
                            drivers::audio::hda::HdaPcmHandle* out_handle = nullptr)
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    const bool active = g.active;
    if (out_sd_idx != nullptr)
        *out_sd_idx = g.sd_idx;
    if (out_routed != nullptr)
        *out_routed = g.codec_routed;
    if (out_handle != nullptr)
        *out_handle = g.pcm_handle;
    sync::SpinLockRelease(g_mixer_lock, flags);
    return active;
}

bool CaptureActiveSnapshot(bool* out_routed = nullptr, drivers::audio::hda::HdaPcmHandle* out_handle = nullptr)
{
    auto flags = sync::SpinLockAcquire(g_capture_lock);
    const bool active = g_cap.active;
    if (out_routed != nullptr)
        *out_routed = g_cap.codec_routed;
    if (out_handle != nullptr)
        *out_handle = g_cap.pcm_handle;
    sync::SpinLockRelease(g_capture_lock, flags);
    return active;
}

void OnHdaHdmiHotplug(void*, duetos::u32, bool)
{
    AudioOnOutputDeviceChange();
}

::duetos::core::Result<void> CaptureInitLocked();
::duetos::core::Result<void> CaptureShutdownLocked();
::duetos::core::Result<void> ShutdownLocked();

void LogPhase(const char* msg)
{
    arch::SerialWrite("[audio-backend] ");
    arch::SerialWrite(msg);
    arch::SerialWrite("\n");
}

#if !defined(DUETOS_HOST_TEST)
constinit bool g_jack_task_started = false; // AudioLifecycleLock

const char* OutputPinText(duetos::u8 codec, duetos::u8 pin)
{
    using drivers::audio::hda::HdaDefaultDevice;
    drivers::audio::hda::HdaJackRecord rec{};
    if (!drivers::audio::hda::HdaJackInventoryFindByCodecPin(codec, pin, &rec))
        return "Sound output changed";
    switch (rec.config.default_device)
    {
    case HdaDefaultDevice::HpOut:
        return "Sound now plays through the headphones";
    case HdaDefaultDevice::LineOut:
        return "Sound now plays through the line output";
    default:
        return "Sound now plays through the speakers";
    }
}

// Follows the headphone jack for the analog output. Started only when the
// codec has jacks that report their state, so a machine without any (QEMU)
// pays nothing. Task context; HdaPcmJackService takes the PCM lifecycle mutex.
void JackFollowTask(void*)
{
    duetos::u32 wait_ms = drivers::audio::hda::kHdaJackIdlePollMs;
    for (;;)
    {
        sched::SchedSleepTicks(wait_ms / 10u); // 100 Hz tick
        wait_ms = drivers::audio::hda::kHdaJackIdlePollMs;
        drivers::audio::hda::HdaPcmHandle h = drivers::audio::hda::kHdaPcmInvalidHandle;
        if (AtomicLoadU8(&g_preferred_backend) != static_cast<duetos::u8>(AudioOutputBackend::Hda) ||
            !PlaybackActiveSnapshot(nullptr, nullptr, &h))
            continue;
        const bool moved = drivers::audio::hda::HdaPcmJackService(h, time::MonotonicNs());
        wait_ms = drivers::audio::hda::HdaPcmJackPollMs(h);
        if (!moved)
            continue;
        const auto stats = drivers::audio::hda::HdaPcmGetStats(h);
        if (!stats.has_value())
            continue;
        const drivers::audio::hda::HdaPcmStats& st = stats.value();
        {
            const auto flags = sync::SpinLockAcquire(g_mixer_lock);
            if (g.active && g.pcm_handle == h)
            {
                g.codec = st.codec;
                g.dac_node = st.converter_nid;
                g.pin_node = st.pin_nid;
                g.codec_routed = st.routed;
            }
            sync::SpinLockRelease(g_mixer_lock, flags);
        }
        const char* text = OutputPinText(st.codec, st.pin_nid);
        drivers::video::CompositorLock();
        drivers::video::NotifyShow(text);
        drivers::video::CompositorUnlock();
    }
}

constinit bool g_service_started = false; // AudioLifecycleLock
constinit sched::WaitQueue g_service_wait = {};
constinit duetos::u64 g_service_starts = 0; // stream starts; moves before each wake

// Runs AudioServicePlayback while the stream does, and is parked otherwise.
[[noreturn]] void PlaybackServiceTask(void*)
{
    sched::SchedExemptCurrentFromHungTask(); // parked for as long as nothing plays
    for (;;)
    {
        const duetos::u64 seen = __atomic_load_n(&g_service_starts, __ATOMIC_ACQUIRE);
        if (AudioServicePlayback())
            sched::SchedSleepTicks(2); // 20 ms; one turn of the ring takes 85
        else
            (void)sched::WaitQueueBlockIfSequenceUnchanged(&g_service_wait, &g_service_starts, seen);
    }
}

void WakePlaybackService()
{
    __atomic_add_fetch(&g_service_starts, 1u, __ATOMIC_RELEASE);
    (void)sched::WaitQueueWakeOne(&g_service_wait);
}
#else
void WakePlaybackService() {}
#endif

} // namespace

::duetos::core::Result<void> Init()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;

    {
        AudioLifecycleLockGuard life_guard;

        // Idempotent: tear down and re-init if already active.
        if (PlaybackActiveSnapshot())
            (void)ShutdownLocked();

        if (!drivers::audio::hda::IsBroughtUp())
        {
            LogPhase("no HDA controller has been brought up — skipping init");
            return Err{ErrorCode::NotReady};
        }

        drivers::audio::hda::HdaPcmConfig cfg{};
        cfg.direction = drivers::audio::hda::StreamDirection::Output;
        cfg.sample_rate = kSampleRateHz;
        cfg.channels = static_cast<duetos::u8>(kChannels);
        cfg.bits = static_cast<duetos::u8>(kBitsPerSample);
        cfg.period_frames = kBufferFrames / kBufferPages;
        cfg.periods = kBufferPages;
        cfg.allow_unrouted = true;
        cfg.raw_ring_mode = true;

        auto open_r = drivers::audio::hda::HdaPcmOpen(cfg);
        if (!open_r.has_value())
        {
            LogPhase("HdaPcmOpen playback failed");
            return Err{open_r.error()};
        }
        const drivers::audio::hda::HdaPcmHandle h = open_r.value();
        auto stats_r = drivers::audio::hda::HdaPcmGetStats(h);
        const drivers::audio::hda::HdaPcmStats st =
            stats_r.has_value() ? stats_r.value() : drivers::audio::hda::HdaPcmStats{};

        {
            auto flags = sync::SpinLockAcquire(g_mixer_lock);
            g.pcm_handle = h;
#if defined(DUETOS_HOST_TEST)
            g.host_ring = nullptr;
#endif
            g.sd_idx = st.sd_idx;
            g.codec = st.codec;
            g.dac_node = st.converter_nid;
            g.pin_node = st.pin_nid;
            g.codec_routed = st.routed;
            AtomicStoreBool(&g.running, false);
            g.active = true;
            CursorTableInit(&g_cursor_table, kBufferFrames, kDefaultLeadFrames);
            (void)WithPlaybackRingLocked(/*sync_for_device=*/true,
                                         [](duetos::i16* dst)
                                         {
                                             auto* bytes = reinterpret_cast<duetos::u8*>(dst);
                                             for (duetos::u32 i = 0; i < kBufferBytes; ++i)
                                                 bytes[i] = 0;
                                         });
            sync::SpinLockRelease(g_mixer_lock, flags);
        }

        AtomicStoreU32(&g_active_sample_rate_hz, kSampleRateHz);
        drivers::audio::hda::HdaSetHdmiHotplugCallback(&OnHdaHdmiHotplug, nullptr);

        LogPhase(st.routed ? "init complete — HdaPcm stream armed, codec routed, RUN=0"
                           : "init complete — HdaPcm stream armed, codec NOT routed, RUN=0");

#if !defined(DUETOS_HOST_TEST)
        if (st.watched_jacks != 0u && !g_jack_task_started)
            g_jack_task_started = sched::SchedCreate(&JackFollowTask, nullptr, "audio-jack") != nullptr;
        if (!g_service_started)
            g_service_started = sched::SchedCreate(&PlaybackServiceTask, nullptr, "audio-service") != nullptr;
#endif

        // Best-effort bring-up of the HDA capture/input stream alongside playback.
        // Controllers without input stream descriptors (ISS == 0) leave capture
        // inactive without failing playback Init().
        auto cap_r = CaptureInitLocked();
        if (!cap_r.has_value())
            LogPhase("capture stream unavailable (no input SD or DMA OOM) — playback still active");
    }

    // Re-evaluate output backend outside lifecycle mutex (e.g. auto-select
    // HDMI/DP or USB Audio when analog HDA is unrouted).
    AudioOnOutputDeviceChange();
    return {};
}

bool CodecRouted()
{
    bool routed = false;
    const bool active = PlaybackActiveSnapshot(nullptr, &routed);
    return active && routed;
}

duetos::u32 StreamPos()
{
    drivers::audio::hda::HdaPcmHandle h = drivers::audio::hda::kHdaPcmInvalidHandle;
    if (!PlaybackActiveSnapshot(nullptr, nullptr, &h) || h == drivers::audio::hda::kHdaPcmInvalidHandle)
        return 0;
    return drivers::audio::hda::HdaPcmStreamPos(h);
}

bool IsActive()
{
    return PlaybackActiveSnapshot() || drivers::usb::UsbAudioHasActiveOutput() ||
           drivers::audio::hda::HdaHasActiveHdmiOutput();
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
        UsbPrimarySnapshot snap{};
        if (ReadUsbPrimarySnapshot(&snap) && snap.sample_rate_hz != 0u)
            AtomicStoreU32(&g_active_sample_rate_hz, snap.sample_rate_hz);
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
            duetos::u8 sd_idx = 0u;
            const bool hda_active = PlaybackActiveSnapshot(&sd_idx);
            const duetos::u8 stream_tag = (info.configured_stream_tag != 0u)
                                              ? info.configured_stream_tag
                                              : (hda_active ? static_cast<duetos::u8>(sd_idx + 1u) : 1u);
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

void AudioOnOutputDeviceChange()
{
    const auto pref = static_cast<AudioOutputBackend>(AtomicLoadU8(&g_preferred_backend));
    const bool hdmi_avail = drivers::audio::hda::HdaHasActiveHdmiOutput();
    const bool usb_avail = drivers::usb::UsbAudioHasActiveOutput();
    bool analog_routed = false;
    const bool hda_active = PlaybackActiveSnapshot(nullptr, &analog_routed);
    const bool analog_ready = hda_active && analog_routed;

    if (pref == AudioOutputBackend::HdaHdmi && !hdmi_avail)
    {
        if (!analog_ready && usb_avail)
            (void)AudioSetOutputBackend(AudioOutputBackend::UsbAudio);
        else
            (void)AudioSetOutputBackend(AudioOutputBackend::Hda);
        return;
    }
    if (pref == AudioOutputBackend::UsbAudio && !usb_avail)
    {
        if (!analog_ready && hdmi_avail)
            (void)AudioSetOutputBackend(AudioOutputBackend::HdaHdmi);
        else
            (void)AudioSetOutputBackend(AudioOutputBackend::Hda);
        return;
    }
    if (pref == AudioOutputBackend::Hda && !analog_ready)
    {
        if (hdmi_avail)
            (void)AudioSetOutputBackend(AudioOutputBackend::HdaHdmi);
        else if (usb_avail)
            (void)AudioSetOutputBackend(AudioOutputBackend::UsbAudio);
    }
}

AudioOutputBackend AudioGetOutputBackend()
{
    const auto pref = static_cast<AudioOutputBackend>(AtomicLoadU8(&g_preferred_backend));
    return AudioResolveEffectiveBackend(pref, PlaybackActiveSnapshot(), drivers::usb::UsbAudioHasActiveOutput(),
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
    drivers::audio::hda::HdaPcmHandle h = drivers::audio::hda::kHdaPcmInvalidHandle;
    if (!PlaybackActiveSnapshot(nullptr, nullptr, &h) || h == drivers::audio::hda::kHdaPcmInvalidHandle)
        return Err{ErrorCode::NotReady};
    // Streaming producers (WASAPI / waveOutWrite) invoke Start() on every
    // buffer submit; skip redundant HDA MMIO + COM1 serial logs when the
    // stream is already running.
    if (AtomicLoadBool(&g.running))
        return {};
    AudioLifecycleLockGuard life_guard;
    if (!PlaybackActiveSnapshot(nullptr, nullptr, &h) || h == drivers::audio::hda::kHdaPcmInvalidHandle)
        return Err{ErrorCode::NotReady};
    auto r = drivers::audio::hda::HdaPcmStart(h);
    if (r.has_value())
    {
        if (!AtomicExchangeBool(&g.running, true))
            LogPhase("RUN=1");
        WakePlaybackService();
    }
    return r;
}

::duetos::core::Result<void> Stop()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (AudioGetOutputBackend() == AudioOutputBackend::UsbAudio && drivers::usb::UsbAudioHasActiveOutput())
        return {};
    AudioLifecycleLockGuard life_guard;
    drivers::audio::hda::HdaPcmHandle h = drivers::audio::hda::kHdaPcmInvalidHandle;
    if (!PlaybackActiveSnapshot(nullptr, nullptr, &h) || h == drivers::audio::hda::kHdaPcmInvalidHandle)
        return Err{ErrorCode::NotReady};
    if (!AtomicLoadBool(&g.running))
        return {};
    auto r = drivers::audio::hda::HdaPcmStop(h);
    if (r.has_value())
    {
        if (AtomicExchangeBool(&g.running, false))
            LogPhase("RUN=0");
    }
    return r;
}

bool AudioServicePlayback()
{
    AudioLifecycleLockGuard life_guard; // no Start between the decision and the stop
    drivers::audio::hda::HdaPcmHandle h = drivers::audio::hda::kHdaPcmInvalidHandle;
    {
        const auto flags = sync::SpinLockAcquire(g_mixer_lock);
        bool idle = false;
        const bool running = g.active && AtomicLoadBool(&g.running);
        if (running)
        {
            const duetos::u32 lpib = StreamPosMixerLocked();
            (void)WithPlaybackRingLocked(
                /*sync_for_device=*/true, [&](duetos::i16* dst)
                { idle = CursorTableRetirePlayed(&g_cursor_table, dst, lpib) >= kIdleStopFrames; });
        }
        // A producer writes under this lock and calls Start() after it, so it
        // either was seen above or sees the flag and waits for the stop below.
        if (idle)
            AtomicStoreBool(&g.running, false);
        h = g.pcm_handle;
        sync::SpinLockRelease(g_mixer_lock, flags);
        if (!idle)
            return running;
    }
    if (!drivers::audio::hda::HdaPcmStop(h).has_value())
    {
        AtomicStoreBool(&g.running, true); // still on: try again in the next pass
        return true;
    }
    LogPhase("RUN=0 (nothing to play)");
    return false;
}

void WriteSilence()
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    (void)WithPlaybackRingLocked(/*sync_for_device=*/true,
                                 [](duetos::i16* dst)
                                 {
                                     auto* bytes = reinterpret_cast<duetos::u8*>(dst);
                                     for (duetos::u32 i = 0; i < kBufferBytes; ++i)
                                         bytes[i] = 0;
                                 });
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
    const bool ok = WithPlaybackRingLocked(
        /*sync_for_device=*/true,
        [&](duetos::i16* dst)
        {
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
        });
    sync::SpinLockRelease(g_mixer_lock, flags);
    return ok ? frame_count : 0u;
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
    const bool ok = WithPlaybackRingLocked(
        /*sync_for_device=*/true,
        [&](duetos::i16* dst)
        {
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
        });
    sync::SpinLockRelease(g_mixer_lock, flags);
    return ok ? frame_count : 0u;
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

namespace
{
// Mix into `slot_id` on the active output. Under g_mixer_lock; the USB
// registry lock and the HDA stream's own lock nest inside it.
duetos::u32 WriteSlotLocked(duetos::u32 slot_id, const duetos::i16* samples, duetos::u32 frame_count, bool usb_out)
{
    if (slot_id >= kMaxAudioProducers || !g_cursor_table.slots[slot_id].active)
        return 0;
    AudioProducerSlot& slot = g_cursor_table.slots[slot_id];
    const duetos::u64 mixer_pid = slot.owner_bound ? slot.owner_pid : static_cast<duetos::u64>(slot.owner_tag);
    bool muted = false;
    const duetos::u8 vol =
        ResolveEffectiveOwnerVolLocked(mixer_pid, AtomicLoadU8(&g_master_volume), AtomicLoadBool(&g_muted), &muted);
    if (usb_out)
        return drivers::usb::UsbAudioPrimaryMixPcmS16Stereo(&slot.usb_abs_frame, samples, frame_count, vol, muted);

    const duetos::u32 lpib = StreamPosMixerLocked();
    duetos::u32 written = 0u;
    (void)WithPlaybackRingLocked(
        /*sync_for_device=*/true, [&](duetos::i16* dst)
        { written = CursorTableWritePcm(&g_cursor_table, dst, slot_id, samples, frame_count, lpib, vol, muted); });
    return written;
}

bool UsbIsTheOutput()
{
    return AudioGetOutputBackend() == AudioOutputBackend::UsbAudio && drivers::usb::UsbAudioHasActiveOutput();
}
} // namespace

duetos::u32 WritePcmProducer(duetos::u32 producer_id, const duetos::i16* samples, duetos::u32 frame_count)
{
    if (samples == nullptr || frame_count == 0)
        return 0;
    const bool usb_out = UsbIsTheOutput();
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    const duetos::u32 written = WriteSlotLocked(producer_id, samples, frame_count, usb_out);
    sync::SpinLockRelease(g_mixer_lock, flags);
    return written;
}

duetos::u32 WritePcmForOwner(duetos::u64 owner_pid, const duetos::i16* samples, duetos::u32 frame_count,
                             duetos::u32 stream)
{
    if (samples == nullptr || frame_count == 0 || stream >= kMaxStreamsPerOwner)
        return 0;
    const bool usb_out = UsbIsTheOutput();
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    const duetos::u32 slot_id = CursorTableFindOrAcquireOwner(&g_cursor_table, owner_pid, stream);
    const duetos::u32 written = WriteSlotLocked(slot_id, samples, frame_count, usb_out);
    sync::SpinLockRelease(g_mixer_lock, flags);
    return written;
}

duetos::u32 QueuedFramesForOwner(duetos::u64 owner_pid, duetos::u32 stream)
{
    const bool usb_out = UsbIsTheOutput();
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    duetos::u32 queued = 0u;
    if (usb_out)
    {
        for (const AudioProducerSlot& s : g_cursor_table.slots)
        {
            if (s.active && s.owner_bound && s.owner_pid == owner_pid && s.owner_stream == stream)
                queued = drivers::usb::UsbAudioPrimaryQueuedFrames(s.usb_abs_frame);
        }
    }
    else
    {
        CursorTableSyncLpib(&g_cursor_table, StreamPosMixerLocked());
        queued = CursorTableQueuedForOwner(&g_cursor_table, owner_pid, stream);
    }
    sync::SpinLockRelease(g_mixer_lock, flags);
    return queued;
}

duetos::u32 UsbQueuedFramesForProducer(duetos::u32 producer_id)
{
    if (producer_id >= kMaxAudioProducers || !UsbIsTheOutput())
        return 0;
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    const AudioProducerSlot& slot = g_cursor_table.slots[producer_id];
    const duetos::u32 queued = slot.active ? drivers::usb::UsbAudioPrimaryQueuedFrames(slot.usb_abs_frame) : 0u;
    sync::SpinLockRelease(g_mixer_lock, flags);
    return queued;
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

namespace
{

::duetos::core::Result<void> CaptureInitLocked()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;

    if (CaptureActiveSnapshot())
        (void)CaptureShutdownLocked();

    if (!drivers::audio::hda::IsBroughtUp())
        return Err{ErrorCode::NotReady};

    drivers::audio::hda::HdaPcmConfig cfg{};
    cfg.direction = drivers::audio::hda::StreamDirection::Input;
    cfg.sample_rate = kSampleRateHz;
    cfg.channels = static_cast<duetos::u8>(kChannels);
    cfg.bits = static_cast<duetos::u8>(kBitsPerSample);
    cfg.period_frames = kCaptureBufferFrames / kCaptureBufferPages;
    cfg.periods = kCaptureBufferPages;
    cfg.allow_unrouted = true;
    cfg.raw_ring_mode = true;

    auto open_r = drivers::audio::hda::HdaPcmOpen(cfg);
    if (!open_r.has_value())
        return Err{open_r.error()};
    const drivers::audio::hda::HdaPcmHandle h = open_r.value();
    auto stats_r = drivers::audio::hda::HdaPcmGetStats(h);
    const drivers::audio::hda::HdaPcmStats st =
        stats_r.has_value() ? stats_r.value() : drivers::audio::hda::HdaPcmStats{};

    {
        auto flags = sync::SpinLockAcquire(g_capture_lock);
        g_cap.pcm_handle = h;
#if defined(DUETOS_HOST_TEST)
        g_cap.host_ring = nullptr;
#endif
        g_cap.sd_idx = st.sd_idx;
        g_cap.codec = st.codec;
        g_cap.adc_node = st.converter_nid;
        g_cap.pin_node = st.pin_nid;
        g_cap.codec_routed = st.routed;
        AtomicStoreBool(&g_cap.running, false);
        g_cap.active = true;
        (void)WithCaptureRingLocked(/*sync_for_cpu=*/false,
                                    [](duetos::i16* dst)
                                    {
                                        auto* bytes = reinterpret_cast<duetos::u8*>(dst);
                                        for (duetos::u32 i = 0; i < kCaptureBufferBytes; ++i)
                                            bytes[i] = 0;
                                    });
        CaptureRingInit(&g_cap_ring, kCaptureBufferFrames);
        CaptureReadersResetCursors(&g_cap_readers, g_cap_ring.write_abs_frame);
        sync::SpinLockRelease(g_capture_lock, flags);
    }

    LogPhase(st.routed ? "capture init complete — HdaPcm input SD armed, codec routed, RUN=0"
                       : "capture init complete — HdaPcm input SD armed, codec NOT routed, RUN=0");
    return {};
}

::duetos::core::Result<void> CaptureShutdownLocked()
{
    drivers::audio::hda::HdaPcmHandle old_handle = drivers::audio::hda::kHdaPcmInvalidHandle;
    {
        auto flags = sync::SpinLockAcquire(g_capture_lock);
        old_handle = g_cap.pcm_handle;
        g_cap.pcm_handle = drivers::audio::hda::kHdaPcmInvalidHandle;
#if defined(DUETOS_HOST_TEST)
        g_cap.host_ring = nullptr;
#endif
        g_cap.active = false;
        g_cap.codec_routed = false;
        g_cap.sd_idx = 0;
        g_cap.codec = 0;
        g_cap.adc_node = 0;
        g_cap.pin_node = 0;
        AtomicStoreBool(&g_cap.running, false);
        CaptureRingInit(&g_cap_ring, kCaptureBufferFrames);
        CaptureReadersResetCursors(&g_cap_readers, g_cap_ring.write_abs_frame);
        sync::SpinLockRelease(g_capture_lock, flags);
    }

    if (old_handle != drivers::audio::hda::kHdaPcmInvalidHandle)
    {
        auto r = drivers::audio::hda::HdaPcmClose(old_handle);
        if (!r.has_value())
            KLOG_WARN("subsystems/audio", "CaptureShutdown: HdaPcmClose failed; DMA buffers retained by HdaPcm");
    }
    return {};
}

} // namespace

::duetos::core::Result<void> CaptureInit()
{
    AudioLifecycleLockGuard life_guard;
    return CaptureInitLocked();
}

::duetos::core::Result<void> CaptureShutdown()
{
    AudioLifecycleLockGuard life_guard;
    return CaptureShutdownLocked();
}

::duetos::core::Result<void> CaptureStart()
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    drivers::audio::hda::HdaPcmHandle h = drivers::audio::hda::kHdaPcmInvalidHandle;
    if (!CaptureActiveSnapshot(nullptr, &h) || h == drivers::audio::hda::kHdaPcmInvalidHandle)
        return Err{ErrorCode::NotReady};
    if (AtomicLoadBool(&g_cap.running))
        return {};
    auto r = drivers::audio::hda::HdaPcmStart(h);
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
    drivers::audio::hda::HdaPcmHandle h = drivers::audio::hda::kHdaPcmInvalidHandle;
    if (!CaptureActiveSnapshot(nullptr, &h) || h == drivers::audio::hda::kHdaPcmInvalidHandle)
        return Err{ErrorCode::NotReady};
    if (!AtomicLoadBool(&g_cap.running))
        return {};
    auto r = drivers::audio::hda::HdaPcmStop(h);
    if (r.has_value())
    {
        if (AtomicExchangeBool(&g_cap.running, false))
            LogPhase("capture RUN=0");
    }
    return r;
}

bool CaptureIsActive()
{
    return CaptureActiveSnapshot();
}

bool CaptureCodecRouted()
{
    bool routed = false;
    const bool active = CaptureActiveSnapshot(&routed);
    return active && routed;
}

duetos::u32 CaptureStreamPos()
{
    drivers::audio::hda::HdaPcmHandle h = drivers::audio::hda::kHdaPcmInvalidHandle;
    if (!CaptureActiveSnapshot(nullptr, &h) || h == drivers::audio::hda::kHdaPcmInvalidHandle)
        return 0;
    return drivers::audio::hda::HdaPcmStreamPos(h);
}

duetos::u32 CaptureBufferFrames()
{
    return kCaptureBufferFrames;
}

void CaptureWriteSilence()
{
    auto flags = sync::SpinLockAcquire(g_capture_lock);
    (void)WithCaptureRingLocked(/*sync_for_cpu=*/false,
                                [](duetos::i16* dst)
                                {
                                    auto* bytes = reinterpret_cast<duetos::u8*>(dst);
                                    for (duetos::u32 i = 0; i < kCaptureBufferBytes; ++i)
                                        bytes[i] = 0;
                                });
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
    if (!g_cap.active)
    {
        sync::SpinLockRelease(g_capture_lock, flags);
        return 0;
    }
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
        (void)WithCaptureRingLocked(
            /*sync_for_cpu=*/running,
            [&](duetos::i16* src) {
                frames = CaptureReaderRead(&g_cap_readers.slots[reader_id], &g_cap_ring, src, out_samples, max_frames);
            });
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
    // outside g_capture_lock (HdaPcmStop touches HDA MMIO). A recorder that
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
    if (!g_cap.active)
    {
        sync::SpinLockRelease(g_capture_lock, flags);
        return 0;
    }
    if (g_cap_ring.buffer_frames == 0)
    {
        CaptureRingInit(&g_cap_ring, kCaptureBufferFrames);
        CaptureReadersResetCursors(&g_cap_readers, g_cap_ring.write_abs_frame);
    }
    duetos::u32 written = 0u;
    (void)WithCaptureRingLocked(/*sync_for_cpu=*/false, [&](duetos::i16* dst)
                                { written = CaptureRingWriteInject(&g_cap_ring, dst, samples, frame_count); });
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
        UsbPrimarySnapshot snap{};
        if (!ReadUsbPrimarySnapshot(&snap))
            return false;
        out->valid = true;
        out->backend = AudioOutputBackend::UsbAudio;
        out->active_sample_rate_hz = (snap.sample_rate_hz != 0u) ? snap.sample_rate_hz : kSampleRateHz;
        out->preferred_sample_rate_hz = out->active_sample_rate_hz;
        out->max_channels = (snap.channels != 0u) ? snap.channels : 2u;
        out->active_channels = out->max_channels;
        out->bits_per_sample = (snap.bit_resolution != 0u) ? snap.bit_resolution : 16u;
        out->supports_volume_control = snap.has_volume;
        out->supports_mute_control = snap.has_mute;
        out->supports_uac2_clock = snap.has_uac2_clock;
        out->volume_pct = AudioGetMasterVolume();
        out->muted = AudioIsMuted();
        CopyMixerName(out->name,
                      (snap.version == drivers::usb::UsbAudioVersion::Uac2) ? "USB Audio 2.0" : "USB Audio 1.0");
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

    if (!PlaybackActiveSnapshot())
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

        duetos::u8 sd_idx = 0u;
        const bool hda_active = PlaybackActiveSnapshot(&sd_idx);
        const duetos::u8 stream_tag = (info.configured_stream_tag != 0u)
                                          ? info.configured_stream_tag
                                          : (hda_active ? static_cast<duetos::u8>(sd_idx + 1u) : 1u);
        auto cfg_r = drivers::audio::hda::HdaConfigureHdmiOutput(static_cast<duetos::u32>(hdmi_idx), chosen_hz, ch,
                                                                 bits, stream_tag);
        if (!cfg_r.has_value())
            return 0u;
        AtomicStoreU32(&g_active_sample_rate_hz, chosen_hz);
        return chosen_hz;
    }

    if (!PlaybackActiveSnapshot())
        return 0u;
    AtomicStoreU32(&g_active_sample_rate_hz, kSampleRateHz);
    return kSampleRateHz;
}

duetos::u32 AudioGetActiveSampleRate()
{
    const AudioOutputBackend active = AudioGetOutputBackend();
    if (active == AudioOutputBackend::Hda)
        return kSampleRateHz;
    const duetos::u32 hz = AtomicLoadU32(&g_active_sample_rate_hz);
    return (hz != 0u) ? hz : kSampleRateHz;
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
        const duetos::u32 active_hz = AtomicLoadU32(&g_active_sample_rate_hz);
        if (active_hz >= 8000u && active_hz <= 384000u)
            dst_rate_hz = active_hz;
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
    AudioLifecycleLockGuard life_guard;
    drivers::audio::hda::HdaSetHdmiHotplugCallback(nullptr, nullptr);
    {
        auto flags = sync::SpinLockAcquire(g_capture_lock);
        g_cap = {};
        g_cap.pcm_handle = drivers::audio::hda::kHdaPcmInvalidHandle;
        CaptureRingInit(&g_cap_ring, kCaptureBufferFrames);
        g_cap_readers = {};
        for (duetos::u32 i = 0u; i < kCaptureBufferFrames * kChannels; ++i)
            g_host_cap_ring[i] = 0;
        if (activate_capture_ring)
        {
            g_cap.active = true;
            g_cap.host_ring = g_host_cap_ring;
        }
        sync::SpinLockRelease(g_capture_lock, flags);
    }
    {
        auto flags = sync::SpinLockAcquire(g_mixer_lock);
        g = {};
        g.pcm_handle = drivers::audio::hda::kHdaPcmInvalidHandle;
        AtomicStoreU8(&g_preferred_backend, static_cast<duetos::u8>(AudioOutputBackend::Hda));
        AtomicStoreU32(&g_active_sample_rate_hz, kSampleRateHz);
        AtomicStoreU8(&g_master_volume, 100u);
        AtomicStoreBool(&g_muted, false);
        CursorTableInit(&g_cursor_table, kBufferFrames, kDefaultLeadFrames);
        for (duetos::u32 i = 0u; i < kAudioMaxOwnerMixers; ++i)
            g_owner_mixers[i] = {};
        for (duetos::u32 i = 0u; i < kBufferFrames * kChannels; ++i)
            g_host_pcm_ring[i] = 0;
        if (activate_hda_ring)
        {
            g.active = true;
            g.host_ring = g_host_pcm_ring;
        }
        sync::SpinLockRelease(g_mixer_lock, flags);
    }
}

const duetos::i16* AudioHostTestMixerRing()
{
    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    const duetos::i16* ptr = (g.host_ring == g_host_pcm_ring) ? g_host_pcm_ring : nullptr;
    sync::SpinLockRelease(g_mixer_lock, flags);
    return ptr;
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
    if (amplitude_q15 == 0 || freq_hz == 0)
    {
        WriteSilence();
        return;
    }
    // Clamp amplitude_q15 to signed Q15 max (32767) so full-scale inputs never
    // wrap past +32767 / -32768 into inverted i16 polarity.
    const duetos::i64 amp = (amplitude_q15 > 32767u) ? 32767LL : static_cast<duetos::i64>(amplitude_q15);
    const duetos::u64 cycles64 =
        (static_cast<duetos::u64>(freq_hz) * kBufferFrames + kSampleRateHz / 2) / kSampleRateHz;
    const duetos::u32 cycles = (cycles64 == 0) ? 1u : static_cast<duetos::u32>(cycles64);

    auto flags = sync::SpinLockAcquire(g_mixer_lock);
    (void)WithPlaybackRingLocked(
        /*sync_for_device=*/true,
        [&](duetos::i16* dst)
        {
            for (duetos::u32 f = 0; f < kBufferFrames; ++f)
            {
                const duetos::u32 theta = static_cast<duetos::u32>(
                    (static_cast<duetos::u64>(cycles) * f * 0x10000ull / kBufferFrames) & 0xFFFFull);
                duetos::i64 s = (static_cast<duetos::i64>(SinQ15(theta)) * amp) >> 15;
                if (s > 32767LL)
                    s = 32767LL;
                if (s < -32768LL)
                    s = -32768LL;
                const duetos::i16 sample = static_cast<duetos::i16>(s);
                dst[f * kChannels + 0] = sample;
                dst[f * kChannels + 1] = sample;
            }
        });
    sync::SpinLockRelease(g_mixer_lock, flags);
}

namespace
{

::duetos::core::Result<void> ShutdownLocked()
{
    drivers::audio::hda::HdaSetHdmiHotplugCallback(nullptr, nullptr);
    (void)CaptureShutdownLocked();

    drivers::audio::hda::HdaPcmHandle old_handle = drivers::audio::hda::kHdaPcmInvalidHandle;
    {
        auto flags = sync::SpinLockAcquire(g_mixer_lock);
        old_handle = g.pcm_handle;
        g.pcm_handle = drivers::audio::hda::kHdaPcmInvalidHandle;
#if defined(DUETOS_HOST_TEST)
        g.host_ring = nullptr;
#endif
        g.active = false;
        g.codec_routed = false;
        g.sd_idx = 0;
        g.codec = 0;
        g.dac_node = 0;
        g.pin_node = 0;
        AtomicStoreBool(&g.running, false);
        CursorTableInit(&g_cursor_table, kBufferFrames, kDefaultLeadFrames);
        sync::SpinLockRelease(g_mixer_lock, flags);
    }

    if (old_handle != drivers::audio::hda::kHdaPcmInvalidHandle)
    {
        auto r = drivers::audio::hda::HdaPcmClose(old_handle);
        if (!r.has_value())
            KLOG_WARN("subsystems/audio", "Shutdown: HdaPcmClose failed; DMA buffers retained by HdaPcm");
    }
    return {};
}

} // namespace

::duetos::core::Result<void> Shutdown()
{
    AudioLifecycleLockGuard life_guard;
    return ShutdownLocked();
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

    if (!PlaybackActiveSnapshot())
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
        bool all_zero = false;
        auto flags = sync::SpinLockAcquire(g_mixer_lock);
        (void)WithPlaybackRingLocked(/*sync_for_device=*/false,
                                     [&](duetos::i16* src_i16)
                                     {
                                         const auto* src = reinterpret_cast<const duetos::u8*>(src_i16);
                                         all_zero = true;
                                         for (duetos::u32 i = 0; i < kBufferBytes; ++i)
                                         {
                                             if (src[i] != 0)
                                             {
                                                 all_zero = false;
                                                 break;
                                             }
                                         }
                                     });
        sync::SpinLockRelease(g_mixer_lock, flags);
        if (!all_zero)
        {
            arch::SerialWrite("[audio-selftest] FAIL WriteSilence non-zero\n");
            ok = false;
        }
    }

    // WriteSine at 440 Hz amplitude 0x4000 — verify at least one
    // sample exceeds 0x1000 in magnitude. Any working sine over
    // half-amplitude has plenty of those.
    WriteSine(440, 0x4000);
    {
        bool found_loud_sample = false;
        auto flags = sync::SpinLockAcquire(g_mixer_lock);
        (void)WithPlaybackRingLocked(/*sync_for_device=*/false,
                                     [&](duetos::i16* src)
                                     {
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
                                     });
        sync::SpinLockRelease(g_mixer_lock, flags);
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
        auto read_frame = [](duetos::u32 frame, duetos::i16 out[2]) -> bool
        {
            bool ok_rd = false;
            auto flags = sync::SpinLockAcquire(g_mixer_lock);
            ok_rd = WithPlaybackRingLocked(/*sync_for_device=*/false,
                                           [&](duetos::i16* mix)
                                           {
                                               out[0] = mix[frame * kChannels + 0];
                                               out[1] = mix[frame * kChannels + 1];
                                           });
            sync::SpinLockRelease(g_mixer_lock, flags);
            return ok_rd;
        };

        WriteSilence();
        // Two contributors of equal magnitude at frame 0; result
        // should be 2× one of them, saturating-capped if needed.
        const duetos::i16 a[2] = {1000, 2000};
        const duetos::i16 b[2] = {500, -3000};
        WritePcmS16Stereo(a, 1, 0);
        WritePcmS16Stereo(b, 1, 0);
        duetos::i16 s0[2] = {};
        const bool sum_ok = read_frame(0u, s0) && (s0[0] == 1500 && s0[1] == -1000);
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
        const bool sat_ok = read_frame(0u, s0) && (s0[0] == 32767 && s0[1] == -32768);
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
        const bool ow_ok = read_frame(0u, s0) && (s0[0] == 500 && s0[1] == -3000);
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
                duetos::i16 s_anchor[2] = {};
                duetos::i16 s_next[2] = {};
                cursor_ok = read_frame(anchor, s_anchor) && read_frame(next_frame, s_next) &&
                            (s_anchor[0] == 1500 && s_anchor[1] == -1000 && s_next[0] == 300 && s_next[1] == 400);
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
