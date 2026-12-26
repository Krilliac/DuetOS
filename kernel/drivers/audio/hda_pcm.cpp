/*
 * DuetOS - HDA PCM stream layer: kernel implementation.
 *
 * See hda_pcm.h for the contract. Ownership and threading:
 *   - g_streams[] is a fixed table (one playback, one capture slot). Each
 *     open stream owns two DMA-coherent DMA32 allocations (BDL page + ring),
 *     both mapped in the controller's DMA domain (hda::ControllerDmaDevice),
 *     and one armed stream descriptor; HdaPcmClose returns all three.
 *   - Open / Start / Stop / Close issue codec verbs and MMIO and run in task
 *     context; they are not re-entrant with each other for the same slot
 *     (callers serialise lifecycle operations).
 *   - Write / Read / Service / SetVolume / SetMute / GetStats touch the
 *     ring state under the per-stream spinlock and may be called from any
 *     task; none of them is IRQ-safe. Service samples the DMA position
 *     INSIDE that spinlock, so concurrent Service calls fold positions into
 *     the ring counters in sample order (a stale sample applied after a
 *     newer one would read as a full-ring wrap). The HDA MSI handler never
 *     touches this layer: it only bumps per-SD IOC counters that Service
 *     reads. Codec verbs (route programming, the unsolicited drain) go
 *     through the driver's verb-transport mutex.
 *   - Route arbitration: Open claims the codec route for its direction
 *     (HdaClaimRoute(..., PcmLayer)) before arming anything and fails Busy
 *     while subsystems/audio/audio_backend owns it; Close releases it only
 *     after the stream descriptor has been disarmed.
 */

#include "drivers/audio/hda_pcm.h"

#if defined(DUETOS_HOST_TEST)
#include <atomic>
#include <mutex>
#include <thread>
#else
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#endif

namespace duetos::drivers::audio::hda
{

namespace
{

#if defined(DUETOS_HOST_TEST)
namespace mm
{
using PhysAddr = u64;
enum class Zone : u8
{
    Dma32 = 0,
};
struct DmaBuffer
{
    void* virt;
    PhysAddr phys;
    u64 size;
};
using DmaDevice = ::duetos::mm::DmaDevice;
inline ::duetos::core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice&, u64 bytes, Zone)
{
    void* virt = nullptr;
    u64 phys = 0ULL;
    if (!HdaHostTestAllocDma(bytes, &virt, &phys))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    return DmaBuffer{virt, phys, bytes};
}
inline void FreeDmaCoherent(const DmaBuffer& buf)
{
    HdaHostTestFreeDma(buf.virt);
}
inline void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
inline void DmaSyncForCpu(const DmaBuffer&, u64, u64) {}
} // namespace mm

namespace sync
{
struct SpinLock
{
    std::atomic<u32> locked{0u};
};
struct SpinLockGuard
{
    SpinLock& lock;
    explicit SpinLockGuard(SpinLock& l) : lock(l)
    {
        while (lock.locked.exchange(1u, std::memory_order_acquire) != 0u)
            std::this_thread::yield();
    }
    ~SpinLockGuard() { lock.locked.store(0u, std::memory_order_release); }
    SpinLockGuard(const SpinLockGuard&) = delete;
    SpinLockGuard& operator=(const SpinLockGuard&) = delete;
};
} // namespace sync

namespace arch
{
inline void Inb(u16) {}
inline void SerialWrite(const char*) {}
inline void SerialWriteHex(u64) {}
} // namespace arch

namespace time
{
std::atomic<u64> g_host_pcm_ns{0ULL};
inline u64 MonotonicNs()
{
    return g_host_pcm_ns.fetch_add(1000000ULL, std::memory_order_relaxed) + 1000000ULL;
}
struct SpinDeadline
{
    u64 deadline_ns;
};
inline SpinDeadline SpinDeadlineAfterNs(u64 ns)
{
    return SpinDeadline{MonotonicNs() + ns};
}
inline bool SpinDeadlineExpired(const SpinDeadline& d)
{
    return MonotonicNs() >= d.deadline_ns;
}
} // namespace time

#define KLOG_WARN_V(subsys, msg, val)                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(subsys);                                                                                                \
        (void)(msg);                                                                                                   \
        (void)(val);                                                                                                   \
    } while (0)
#define KLOG_DEBUG_V(subsys, msg, val) KLOG_WARN_V(subsys, msg, val)
#endif

// Jack-follow state of one playback stream.
struct JackFollow
{
    OutputPath want;      // better output seen, waiting out the debounce
    u64 pending_since_ns; // valid while `pending`
    u64 last_sense_ns;
    u64 retry_at_ns; // after a failed switch
    bool pending;
};

struct PcmStream
{
    bool open;
    bool running;
    bool routed;
    bool irq_driven;
    bool raw_ring_mode;
    StreamDirection dir;
    u8 sd_idx;
    u8 stream_tag;
    u8 codec;
    u8 converter;
    u8 pin;
    u32 sample_rate;
    mm::DmaBuffer bdl;
    mm::DmaBuffer ring;
    HdaPcmRingState st;
    u64 ioc_base; // StreamIocCount at open, so stats report this stream's IOCs
    u32 watched_jacks;
    JackFollow jack; // g_pcm_lifecycle_mutex, not `lock`
    sync::SpinLock lock;
};

constinit PcmStream g_streams[kHdaPcmMaxStreams] = {};

// Sink adapter state (serialised by g_pcm_sink_mutex).
constinit HdaSinkAdapter g_sink = {};
constinit HdaPcmHandle g_sink_handle = kHdaPcmInvalidHandle;

// Sleeping task-context lifecycle mutexes (strictly acyclic):
//   g_pcm_sink_mutex -> g_pcm_lifecycle_mutex -> g_hda_lifecycle_mutex -> g_verb_mutex
// Per-stream spinlock PcmStream::lock sits strictly below all sleeping mutexes
// and above g_hda_dma_lock.
#if defined(DUETOS_HOST_TEST)
std::mutex g_pcm_sink_mutex;
std::mutex g_pcm_lifecycle_mutex;
struct PcmSinkLockGuard
{
    PcmSinkLockGuard() { g_pcm_sink_mutex.lock(); }
    ~PcmSinkLockGuard() { g_pcm_sink_mutex.unlock(); }
    PcmSinkLockGuard(const PcmSinkLockGuard&) = delete;
    PcmSinkLockGuard& operator=(const PcmSinkLockGuard&) = delete;
};
struct PcmLifecycleLockGuard
{
    PcmLifecycleLockGuard() { g_pcm_lifecycle_mutex.lock(); }
    ~PcmLifecycleLockGuard() { g_pcm_lifecycle_mutex.unlock(); }
    PcmLifecycleLockGuard(const PcmLifecycleLockGuard&) = delete;
    PcmLifecycleLockGuard& operator=(const PcmLifecycleLockGuard&) = delete;
};
#else
constinit sched::Mutex g_pcm_sink_mutex{};
constinit sched::Mutex g_pcm_lifecycle_mutex{};
struct PcmSinkLockGuard
{
    PcmSinkLockGuard() { sched::MutexLock(&g_pcm_sink_mutex); }
    ~PcmSinkLockGuard() { sched::MutexUnlock(&g_pcm_sink_mutex); }
    PcmSinkLockGuard(const PcmSinkLockGuard&) = delete;
    PcmSinkLockGuard& operator=(const PcmSinkLockGuard&) = delete;
};
struct PcmLifecycleLockGuard
{
    PcmLifecycleLockGuard() { sched::MutexLock(&g_pcm_lifecycle_mutex); }
    ~PcmLifecycleLockGuard() { sched::MutexUnlock(&g_pcm_lifecycle_mutex); }
    PcmLifecycleLockGuard(const PcmLifecycleLockGuard&) = delete;
    PcmLifecycleLockGuard& operator=(const PcmLifecycleLockGuard&) = delete;
};
#endif

inline HdaPcmHandle LoadSinkHandle()
{
#if defined(_MSC_VER) && !defined(__clang__)
    const HdaPcmHandle v = *reinterpret_cast<const volatile HdaPcmHandle*>(&g_sink_handle);
    _ReadWriteBarrier();
    return v;
#else
    return __atomic_load_n(&g_sink_handle, __ATOMIC_ACQUIRE);
#endif
}

inline void StoreSinkHandle(HdaPcmHandle h)
{
#if defined(_MSC_VER) && !defined(__clang__)
    _ReadWriteBarrier();
    *reinterpret_cast<volatile HdaPcmHandle*>(&g_sink_handle) = h;
    _ReadWriteBarrier();
#else
    __atomic_store_n(&g_sink_handle, h, __ATOMIC_RELEASE);
#endif
}

u32 SampleDmaPosLocked(const PcmStream& s)
{
    const AudioControllerInfo* ac = ActiveController();
    if (ac == nullptr)
        return 0u;
    return StreamPosition(*ac, s.sd_idx);
}

::duetos::core::Result<HdaPcmHandle> HdaPcmOpenLocked(const HdaPcmConfig& cfg)
{
    const AudioControllerInfo* ac = ActiveController();
    if (ac == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (cfg.channels != 2u || cfg.bits != 16u || (cfg.sample_rate != 48000u && cfg.sample_rate != 44100u))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    const u32 period_frames = cfg.period_frames == 0u ? kHdaPcmDefaultPeriodFrames : cfg.period_frames;
    const u32 periods = cfg.periods == 0u ? kHdaPcmDefaultPeriods : cfg.periods;
    const u32 frame_bytes = 4u;
    const u64 ring_bytes64 = static_cast<u64>(period_frames) * frame_bytes * periods;
    if (periods < 2u || periods > kHdaBdlEntries || ring_bytes64 > (1u << 20))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u32 ring_bytes = static_cast<u32>(ring_bytes64);
    const u32 period_bytes = period_frames * frame_bytes;
    if ((period_bytes & 0x7Fu) != 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const HdaPcmHandle h = cfg.direction == StreamDirection::Output ? 0u : 1u;
    PcmStream& s = g_streams[h];
    {
        sync::SpinLockGuard guard(s.lock);
        if (s.open)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
    }

    // Arbitrate the codec route so two clients never bind the same converter
    // to different stream descriptors.
    if (!HdaClaimRoute(cfg.direction, HdaRouteOwner::PcmLayer))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
    auto fail = [&](::duetos::core::ErrorCode e) -> ::duetos::core::Result<HdaPcmHandle>
    {
        HdaReleaseRoute(cfg.direction, HdaRouteOwner::PcmLayer);
        return ::duetos::core::Err{e};
    };

    // Resolve the codec route first so a missing path fails before any
    // allocation unless cfg.allow_unrouted requests DMA-only operation.
    bool have_path = false;
    u8 codec = 0u;
    u8 converter = 0u;
    u8 pin = 0u;
    if (cfg.direction == StreamDirection::Output)
    {
        auto p = FindFirstOutputPath();
        if (p.has_value())
        {
            have_path = true;
            codec = p.value().codec;
            converter = p.value().dac_node;
            pin = p.value().pin_node;
        }
        else if (!cfg.allow_unrouted)
        {
            return fail(p.error());
        }
    }
    else
    {
        auto p = FindFirstInputPath();
        if (p.has_value())
        {
            have_path = true;
            codec = p.value().codec;
            converter = p.value().adc_node;
            pin = p.value().pin_node;
        }
        else if (!cfg.allow_unrouted)
        {
            return fail(p.error());
        }
    }

    // The controller DMAs the BDL and the ring: both are mapped in its
    // IOMMU domain (DP-20). No DMA identity means the controller went away.
    mm::DmaDevice* const dma_dev = ControllerDmaDevice();
    if (dma_dev == nullptr)
        return fail(::duetos::core::ErrorCode::NotReady);
    auto bdl_r = mm::AllocDmaCoherent(*dma_dev, kHdaBdlBytes, mm::Zone::Dma32);
    if (!bdl_r.has_value())
        return fail(bdl_r.error());
    auto ring_r = mm::AllocDmaCoherent(*dma_dev, ring_bytes, mm::Zone::Dma32);
    if (!ring_r.has_value())
    {
        mm::FreeDmaCoherent(bdl_r.value());
        return fail(ring_r.error());
    }
    mm::DmaBuffer bdl_buf = bdl_r.value();
    mm::DmaBuffer ring_buf = ring_r.value();
    auto free_locals = [&]()
    {
        if (ring_buf.virt != nullptr)
            mm::FreeDmaCoherent(ring_buf);
        if (bdl_buf.virt != nullptr)
            mm::FreeDmaCoherent(bdl_buf);
        ring_buf = {};
        bdl_buf = {};
    };

    BdlEntry entries[kHdaBdlEntries] = {};
    u32 entry_count = 0u;
    if (!HdaPlanBdl(ring_buf.phys, ring_bytes, periods, /*ioc=*/true, entries, kHdaBdlEntries, &entry_count) ||
        !StreamFillBdl(bdl_buf.virt, entries, entry_count).has_value())
    {
        free_locals();
        return fail(::duetos::core::ErrorCode::InvalidArgument);
    }
    mm::DmaSyncForDevice(bdl_buf, 0, kHdaBdlBytes);

    StreamFormat fmt{};
    fmt.channels = cfg.channels;
    fmt.bits_per_sample = cfg.bits;
    fmt.sample_rate = cfg.sample_rate;
    auto arm = StreamArm(*ac, cfg.direction, fmt, bdl_buf.phys, ring_bytes, static_cast<u8>(entry_count - 1u));
    if (!arm.has_value())
    {
        free_locals();
        return fail(arm.error());
    }
    const u8 sd_idx = arm.value();
    const u8 stream_tag = StreamTagForSd(sd_idx);
    const bool irq_driven = StreamSetInterrupts(*ac, sd_idx, true).has_value();
    const u64 ioc_base = StreamIocCount(sd_idx);

    bool routed = false;
    if (have_path)
    {
        const u16 fmt_word = StreamFormatWord(fmt);
        auto route = cfg.direction == StreamDirection::Output
                         ? ConfigureOutputPath(*ac, codec, converter, pin, stream_tag, fmt_word)
                         : ConfigureInputPath(*ac, codec, converter, pin, stream_tag, fmt_word);
        routed = route.has_value();
    }

    const u32 watched_jacks = cfg.direction == StreamDirection::Output ? HdaEnableJackEvents(*ac) : 0u;

    HdaPcmRingState init_st{};
    (void)HdaPcmRingInit(&init_st, ring_bytes, period_bytes, frame_bytes);

    {
        sync::SpinLockGuard guard(s.lock);
        s.bdl = bdl_buf;
        s.ring = ring_buf;
        s.sd_idx = sd_idx;
        s.stream_tag = stream_tag;
        s.dir = cfg.direction;
        s.codec = codec;
        s.converter = converter;
        s.pin = pin;
        s.sample_rate = cfg.sample_rate;
        s.st = init_st;
        s.irq_driven = irq_driven;
        s.raw_ring_mode = cfg.raw_ring_mode;
        s.ioc_base = ioc_base;
        s.routed = routed;
        s.watched_jacks = watched_jacks;
        s.jack = {};
        s.running = false;
        s.open = true;
    }

    arch::SerialWrite("[hda-pcm] open ");
    arch::SerialWrite(cfg.direction == StreamDirection::Output ? "playback" : "capture");
    arch::SerialWrite(" sd=");
    arch::SerialWriteHex(sd_idx);
    arch::SerialWrite(" tag=");
    arch::SerialWriteHex(stream_tag);
    arch::SerialWrite(" ring=");
    arch::SerialWriteHex(ring_bytes);
    arch::SerialWrite(" periods=");
    arch::SerialWriteHex(periods);
    arch::SerialWrite(" codec=");
    arch::SerialWriteHex(codec);
    arch::SerialWrite(" conv=");
    arch::SerialWriteHex(converter);
    arch::SerialWrite(" pin=");
    arch::SerialWriteHex(pin);
    arch::SerialWrite(routed ? " routed" : " UNROUTED");
    arch::SerialWrite(irq_driven ? " irq=msi\n" : " irq=poll\n");
    return h;
}

::duetos::core::Result<void> HdaPcmStartLocked(HdaPcmHandle h)
{
    if (h >= kHdaPcmMaxStreams)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    const AudioControllerInfo* ac = ActiveController();
    if (ac == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    PcmStream& s = g_streams[h];
    u8 sd_idx = 0u;
    {
        sync::SpinLockGuard guard(s.lock);
        if (!s.open || s.ring.virt == nullptr || s.st.ring_bytes == 0u)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
        if (s.running)
            return {};
        // Re-sample the position so the first Service delta starts at zero.
        s.st.hw_last_pos = SampleDmaPosLocked(s) % s.st.ring_bytes;
        if (s.dir == StreamDirection::Output)
        {
            if (!s.raw_ring_mode)
                (void)HdaPcmPlaybackService(&s.st, static_cast<u8*>(s.ring.virt));
            mm::DmaSyncForDevice(s.ring, 0, s.st.ring_bytes);
        }
        sd_idx = s.sd_idx;
    }
    auto r = StreamRun(*ac, sd_idx, true);
    if (!r.has_value())
        return r;
    {
        sync::SpinLockGuard guard(s.lock);
        if (s.open)
            s.running = true;
    }
    return {};
}

::duetos::core::Result<void> HdaPcmStopLocked(HdaPcmHandle h)
{
    if (h >= kHdaPcmMaxStreams)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    const AudioControllerInfo* ac = ActiveController();
    if (ac == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    PcmStream& s = g_streams[h];
    u8 sd_idx = 0u;
    {
        sync::SpinLockGuard guard(s.lock);
        if (!s.open)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
        if (!s.running)
            return {};
        sd_idx = s.sd_idx;
    }
    auto r = StreamRun(*ac, sd_idx, false);
    {
        sync::SpinLockGuard guard(s.lock);
        s.running = false;
    }
    return r;
}

::duetos::core::Result<void> HdaPcmCloseLocked(HdaPcmHandle h)
{
    if (h >= kHdaPcmMaxStreams)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    PcmStream& s = g_streams[h];
    u8 sd_idx = 0u;
    StreamDirection dir = StreamDirection::Output;
    {
        sync::SpinLockGuard guard(s.lock);
        if (!s.open)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        sd_idx = s.sd_idx;
        dir = s.dir;
    }

    const AudioControllerInfo* ac = ActiveController();
    if (ac != nullptr)
    {
        (void)HdaPcmStopLocked(h);
        auto r = StreamDisarm(*ac, sd_idx);
        if (!r.has_value())
        {
            // DMA engine did not stop: keep the memory (the controller may
            // still read it) and leave the slot open so nothing reuses it.
            KLOG_WARN_V("drivers/audio/hda-pcm", "close: stream did not quiesce; retaining DMA memory sd", sd_idx);
            return r;
        }
    }

    mm::DmaBuffer old_ring{};
    mm::DmaBuffer old_bdl{};
    {
        // Mark closed and detach buffers under s.lock BEFORE freeing so no
        // concurrent Write/Read/Service/GetStats/WithRingLocked can observe a
        // freed ring pointer.
        sync::SpinLockGuard guard(s.lock);
        s.open = false;
        s.running = false;
        s.routed = false;
        s.irq_driven = false;
        s.raw_ring_mode = false;
        old_ring = s.ring;
        old_bdl = s.bdl;
        s.ring = {};
        s.bdl = {};
        s.st = {};
    }

    if (old_ring.virt != nullptr)
        mm::FreeDmaCoherent(old_ring);
    if (old_bdl.virt != nullptr)
        mm::FreeDmaCoherent(old_bdl);
    HdaReleaseRoute(dir, HdaRouteOwner::PcmLayer);
    if (LoadSinkHandle() == h)
        StoreSinkHandle(kHdaPcmInvalidHandle);
    return {};
}

bool SamePath(const OutputPath& a, const OutputPath& b)
{
    return a.codec == b.codec && a.dac_node == b.dac_node && a.pin_node == b.pin_node;
}

// Move an open playback stream to `next`. The new route is programmed first:
// if a verb times out the old one is put back and the user still has sound.
bool RerouteLocked(const AudioControllerInfo& ac, PcmStream& s, const OutputPath& cur, const OutputPath& next)
{
    StreamFormat fmt{};
    fmt.channels = 2u; // the only layout HdaPcmOpenLocked accepts
    fmt.bits_per_sample = 16u;
    fmt.sample_rate = s.sample_rate;
    const u16 fmt_word = StreamFormatWord(fmt);
    if (!ConfigureOutputPath(ac, next.codec, next.dac_node, next.pin_node, s.stream_tag, fmt_word).has_value())
    {
        SilenceOutputPin(ac, next.codec, next.pin_node);
        if (s.routed)
            (void)ConfigureOutputPath(ac, cur.codec, cur.dac_node, cur.pin_node, s.stream_tag, fmt_word);
        KLOG_WARN_V("drivers/audio/hda-pcm", "jack switch failed; output stays on pin", cur.pin_node);
        return false;
    }
    if (s.routed)
    {
        SilenceOutputPin(ac, cur.codec, cur.pin_node);
        if (cur.codec != next.codec || cur.dac_node != next.dac_node)
            (void)CodecSetConverterStream(ac, cur.codec, cur.dac_node, /*stream_tag=*/0u, /*channel=*/0u);
    }
    {
        sync::SpinLockGuard guard(s.lock);
        s.codec = next.codec;
        s.converter = next.dac_node;
        s.pin = next.pin_node;
        s.routed = true;
    }
    arch::SerialWrite("[hda-pcm] output moved from pin=");
    arch::SerialWriteHex(cur.pin_node);
    arch::SerialWrite(" to pin=");
    arch::SerialWriteHex(next.pin_node);
    arch::SerialWrite("\n");
    return true;
}

bool HdaPcmJackServiceLocked(HdaPcmHandle h, u64 now_ns)
{
    const AudioControllerInfo* ac = ActiveController();
    if (h >= kHdaPcmMaxStreams || ac == nullptr)
        return false;
    PcmStream& s = g_streams[h];
    // open / codec / pin / routed only change under the lifecycle mutex, which
    // this caller holds.
    if (!s.open || s.dir != StreamDirection::Output || s.watched_jacks == 0u)
        return false;

    JackFollow& j = s.jack;
    (void)HdaDrainUnsolicited();
    const bool settle = j.pending && now_ns - j.pending_since_ns >= kHdaJackDebounceNs;
    if (HdaTakeJackEvent() || settle || now_ns - j.last_sense_ns >= kHdaJackResenseNs)
    {
        RefreshJackSense(*ac);
        j.last_sense_ns = now_ns;
    }
    else if (!j.pending)
    {
        return false; // nothing was read, so nothing can have changed
    }

    auto best = FindFirstOutputPath();
    if (!best.has_value())
        return false;
    const OutputPath next = best.value();
    OutputPath cur{};
    cur.codec = s.codec;
    cur.dac_node = s.converter;
    cur.pin_node = s.pin;
    if (s.routed && SamePath(cur, next))
    {
        j.pending = false;
        return false;
    }
    if (!j.pending || !SamePath(j.want, next))
    {
        j.pending = true;
        j.want = next;
        j.pending_since_ns = now_ns;
        j.retry_at_ns = 0u;
        return false;
    }
    if (!settle || now_ns < j.retry_at_ns)
        return false;
    if (!RerouteLocked(*ac, s, cur, next))
    {
        j.retry_at_ns = now_ns + kHdaJackRetryNs;
        return false;
    }
    j.pending = false;
    return true;
}

} // namespace

bool HdaPcmJackService(HdaPcmHandle h, u64 now_ns)
{
    PcmLifecycleLockGuard guard;
    return HdaPcmJackServiceLocked(h, now_ns);
}

u32 HdaPcmJackPollMs(HdaPcmHandle h)
{
    PcmLifecycleLockGuard guard;
    if (h >= kHdaPcmMaxStreams || !g_streams[h].open)
        return kHdaJackIdlePollMs;
    const PcmStream& s = g_streams[h];
    const bool settling = s.jack.pending && s.jack.retry_at_ns == 0u;
    return s.running || settling ? kHdaJackPollMs : kHdaJackIdlePollMs;
}

::duetos::core::Result<HdaPcmHandle> HdaPcmOpen(const HdaPcmConfig& cfg)
{
    PcmLifecycleLockGuard guard;
    return HdaPcmOpenLocked(cfg);
}

::duetos::core::Result<void> HdaPcmStart(HdaPcmHandle h)
{
    PcmLifecycleLockGuard guard;
    return HdaPcmStartLocked(h);
}

::duetos::core::Result<void> HdaPcmStop(HdaPcmHandle h)
{
    PcmLifecycleLockGuard guard;
    return HdaPcmStopLocked(h);
}

::duetos::core::Result<void> HdaPcmClose(HdaPcmHandle h)
{
    PcmLifecycleLockGuard guard;
    return HdaPcmCloseLocked(h);
}

void HdaPcmService(HdaPcmHandle h)
{
    (void)HdaDrainUnsolicited();
    if (h >= kHdaPcmMaxStreams)
        return;
    PcmStream& s = g_streams[h];
    // klog may take its own locks / block on the sink: never log under the
    // stream spinlock. Snapshot the underrun count and report after release.
    bool underrun = false;
    u64 xruns = 0;
    {
        sync::SpinLockGuard guard(s.lock);
        if (!s.open || !s.running || s.ring.virt == nullptr || s.st.ring_bytes == 0u)
            return;
        // Sample under the lock (MMIO / posbuf read only, no sleeping): two
        // tasks servicing the same stream must fold positions in order.
        const u32 pos = SampleDmaPosLocked(s);
        HdaPcmRingAdvanceHw(&s.st, pos);
        if (s.dir == StreamDirection::Output)
        {
            if (!s.raw_ring_mode)
            {
                underrun = HdaPcmPlaybackService(&s.st, static_cast<u8*>(s.ring.virt));
                xruns = s.st.xruns;
                mm::DmaSyncForDevice(s.ring, 0, s.st.ring_bytes);
            }
        }
        else
        {
            (void)HdaPcmCaptureAvail(&s.st);
        }
    }
    if (underrun)
        KLOG_DEBUG_V("drivers/audio/hda-pcm", "playback underrun; episodes", xruns);
}

::duetos::core::Result<u32> HdaPcmWrite(HdaPcmHandle h, const i16* frames, u32 count)
{
    if (h >= kHdaPcmMaxStreams || frames == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    PcmStream& s = g_streams[h];
    sync::SpinLockGuard guard(s.lock);
    if (!s.open || s.dir != StreamDirection::Output || s.ring.virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const u32 n = HdaPcmPlaybackWrite(&s.st, static_cast<u8*>(s.ring.virt), frames, count);
    mm::DmaSyncForDevice(s.ring, 0, s.st.ring_bytes);
    return n;
}

::duetos::core::Result<u32> HdaPcmRead(HdaPcmHandle h, i16* frames, u32 count)
{
    if (h >= kHdaPcmMaxStreams || frames == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    PcmStream& s = g_streams[h];
    sync::SpinLockGuard guard(s.lock);
    if (!s.open || s.dir != StreamDirection::Input || s.ring.virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    mm::DmaSyncForCpu(s.ring, 0, s.st.ring_bytes);
    return HdaPcmCaptureRead(&s.st, static_cast<const u8*>(s.ring.virt), frames, count);
}

::duetos::core::Result<void> HdaPcmSetVolume(HdaPcmHandle h, u8 percent)
{
    if (h >= kHdaPcmMaxStreams)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    PcmStream& s = g_streams[h];
    sync::SpinLockGuard guard(s.lock);
    if (!s.open)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    s.st.volume_q15 = HdaPcmVolumeFromPercent(percent);
    return {};
}

::duetos::core::Result<void> HdaPcmSetMute(HdaPcmHandle h, bool muted)
{
    if (h >= kHdaPcmMaxStreams)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    PcmStream& s = g_streams[h];
    sync::SpinLockGuard guard(s.lock);
    if (!s.open)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    s.st.muted = muted;
    return {};
}

::duetos::core::Result<HdaPcmStats> HdaPcmGetStats(HdaPcmHandle h)
{
    if (h >= kHdaPcmMaxStreams)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    PcmStream& s = g_streams[h];
    HdaPcmStats out{};
    u64 ioc_base = 0u;
    {
        sync::SpinLockGuard guard(s.lock);
        if (!s.open)
            return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
        out.hw_bytes = s.st.hw_total;
        out.appl_bytes = s.st.appl_total;
        out.xruns = s.st.xruns;
        out.dma_pos = s.st.hw_last_pos;
        out.sd_idx = s.sd_idx;
        out.stream_tag = s.stream_tag;
        out.codec = s.codec;
        out.converter_nid = s.converter;
        out.pin_nid = s.pin;
        out.routed = s.routed;
        out.irq_driven = s.irq_driven;
        out.running = s.running;
        out.watched_jacks = s.watched_jacks;
        ioc_base = s.ioc_base;
    }
    out.ioc_irqs = StreamIocCount(out.sd_idx) - ioc_base;
    return out;
}

bool HdaPcmWithRingLocked(HdaPcmHandle h, bool sync_for_cpu, bool sync_for_device, HdaPcmRingAccessFn fn, void* ctx)
{
    if (h >= kHdaPcmMaxStreams || fn == nullptr)
        return false;
    PcmStream& s = g_streams[h];
    sync::SpinLockGuard guard(s.lock);
    if (!s.open || s.ring.virt == nullptr || s.st.ring_bytes == 0u)
        return false;
    if (sync_for_cpu)
        mm::DmaSyncForCpu(s.ring, 0, s.st.ring_bytes);
    fn(ctx, static_cast<u8*>(s.ring.virt), s.st.ring_bytes);
    if (sync_for_device)
        mm::DmaSyncForDevice(s.ring, 0, s.st.ring_bytes);
    return true;
}

u32 HdaPcmStreamPos(HdaPcmHandle h)
{
    if (h >= kHdaPcmMaxStreams)
        return 0u;
    PcmStream& s = g_streams[h];
    sync::SpinLockGuard guard(s.lock);
    if (!s.open)
        return 0u;
    return SampleDmaPosLocked(s);
}

::duetos::core::Result<void> HdaPcmSinkOpen(u32 rate_hz, u8 channels)
{
    PcmSinkLockGuard sink_guard;
    if (LoadSinkHandle() != kHdaPcmInvalidHandle)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
    HdaSinkAdapter adapter{};
    if (!HdaSinkAdapterInit(&adapter, rate_hz, channels))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    HdaPcmConfig cfg{};
    cfg.direction = StreamDirection::Output;
    cfg.sample_rate = 48000u;
    cfg.channels = 2u;
    cfg.bits = 16u;
    auto h = HdaPcmOpen(cfg);
    if (!h.has_value())
        return ::duetos::core::Err{h.error()};
    auto st = HdaPcmStart(h.value());
    if (!st.has_value())
    {
        (void)HdaPcmClose(h.value());
        return st;
    }
    g_sink = adapter;
    StoreSinkHandle(h.value());
    return {};
}

::duetos::core::Result<u32> HdaPcmSinkWrite(const i16* frames, u32 count)
{
    PcmSinkLockGuard sink_guard;
    const HdaPcmHandle h = LoadSinkHandle();
    if (h == kHdaPcmInvalidHandle || h >= kHdaPcmMaxStreams)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (frames == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    HdaPcmService(h);
    PcmStream& s = g_streams[h];

    constexpr u32 kChunkOut = 256u; // stereo frames per adapt pass
    i16 buf[kChunkOut * 2u] = {};
    u32 consumed_total = 0u;
    while (consumed_total < count)
    {
        u32 space_frames = 0u;
        {
            sync::SpinLockGuard guard(s.lock);
            if (!s.open || s.st.frame_bytes == 0u)
                return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
            space_frames = HdaPcmPlaybackSpace(&s.st) / s.st.frame_bytes;
        }
        const u32 cap = space_frames < kChunkOut ? space_frames : kChunkOut;
        if (cap < g_sink.ratio)
            break;
        // Adapt into a scratch copy so a short ring write cannot desync the
        // interpolation state.
        HdaSinkAdapter trial = g_sink;
        u32 produced = 0u;
        const u32 used = HdaSinkAdapt(&trial, frames + static_cast<u64>(consumed_total) * g_sink.channels,
                                      count - consumed_total, buf, cap, &produced);
        if (used == 0u)
            break;
        auto w = HdaPcmWrite(h, buf, produced);
        if (!w.has_value() || w.value() != produced)
            break;
        g_sink = trial;
        consumed_total += used;
    }
    return consumed_total;
}

::duetos::core::Result<void> HdaPcmSinkClose()
{
    PcmSinkLockGuard sink_guard;
    const HdaPcmHandle h = LoadSinkHandle();
    if (h == kHdaPcmInvalidHandle)
        return {};
    auto r = HdaPcmClose(h);
    if (r.has_value())
        StoreSinkHandle(kHdaPcmInvalidHandle);
    return r;
}

::duetos::core::Result<HdaToneReport> HdaPlayTestTone(u32 freq_hz, u32 duration_ms, u8 amplitude_pct)
{
    if (freq_hz == 0u || freq_hz >= 24000u || duration_ms == 0u || duration_ms > 10000u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    HdaPcmConfig cfg{};
    cfg.direction = StreamDirection::Output;
    cfg.sample_rate = 48000u;
    cfg.channels = 2u;
    cfg.bits = 16u;
    auto hr = HdaPcmOpen(cfg);
    if (!hr.has_value())
        return ::duetos::core::Err{hr.error()};
    const HdaPcmHandle h = hr.value();

    const u32 pct = amplitude_pct > 100u ? 100u : amplitude_pct;
    HdaToneGen tone = HdaToneInit(freq_hz, cfg.sample_rate, static_cast<i16>((32767u * pct) / 100u));
    const u64 total_frames = (static_cast<u64>(cfg.sample_rate) * duration_ms) / 1000u;
    const u64 total_bytes = total_frames * 4u;
    u64 written = 0u;
    constexpr u32 kChunk = 256u;
    i16 buf[kChunk * 2u] = {};

    auto fill = [&]()
    {
        while (written < total_frames)
        {
            const u64 left = total_frames - written;
            const u32 want = left < kChunk ? static_cast<u32>(left) : kChunk;
            HdaToneGen probe = tone;
            HdaToneFill(&probe, buf, want, 2u);
            auto w = HdaPcmWrite(h, buf, want);
            if (!w.has_value() || w.value() == 0u)
                return;
            // Advance the generator phase by exactly the frames accepted.
            tone.phase += tone.increment * w.value();
            written += w.value();
            if (w.value() < want)
                return;
        }
    };

    fill(); // pre-roll: the whole ring holds tone before RUN
    auto st = HdaPcmStart(h);
    if (!st.has_value())
    {
        (void)HdaPcmClose(h);
        return ::duetos::core::Err{st.error()};
    }

    // Poll until the DMA engine has moved every tone byte (plus one period
    // so the tail clears the FIFO), with a wall-clock guard.
    // Underruns are only counted while tone data was still owed; the drain
    // into silence after the last frame is the expected end of stream.
    // SpinDeadline: the guard holds even if the clocksource froze.
    const time::SpinDeadline deadline = time::SpinDeadlineAfterNs((static_cast<u64>(duration_ms) + 3000u) * 1000000ull);
    u64 underruns_in_tone = 0u;
    for (;;)
    {
        HdaPcmService(h);
        fill();
        auto stats = HdaPcmGetStats(h);
        if (stats.has_value() && stats.value().hw_bytes < total_bytes)
            underruns_in_tone = stats.value().xruns;
        if (stats.has_value() && stats.value().hw_bytes >= total_bytes + 4096u)
            break;
        if (time::SpinDeadlineExpired(deadline))
            break;
        for (u32 i = 0u; i < 64u; ++i)
            arch::Inb(0x80); // ~64 us of I/O delay; lets QEMU's clock run
    }

    HdaToneReport rep{};
    auto stats = HdaPcmGetStats(h);
    (void)HdaPcmStop(h);
    if (stats.has_value())
    {
        const HdaPcmStats& sv = stats.value();
        rep.hw_bytes = sv.hw_bytes;
        rep.ioc_irqs = sv.ioc_irqs;
        rep.underruns = underruns_in_tone;
        rep.sd_idx = sv.sd_idx;
        rep.codec = sv.codec;
        rep.dac_nid = sv.converter_nid;
        rep.pin_nid = sv.pin_nid;
        rep.routed = sv.routed;
    }
    rep.freq_hz = freq_hz;
    rep.duration_ms = duration_ms;
    rep.frames_written = written;
    (void)HdaPcmClose(h);
    if (rep.hw_bytes < total_bytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    return rep;
}

#if defined(DUETOS_HOST_TEST)
void HdaPcmHostTestReset()
{
    PcmSinkLockGuard sink_guard;
    PcmLifecycleLockGuard life_guard;
    for (u32 i = 0u; i < kHdaPcmMaxStreams; ++i)
    {
        mm::DmaBuffer old_ring{};
        mm::DmaBuffer old_bdl{};
        {
            sync::SpinLockGuard guard(g_streams[i].lock);
            old_ring = g_streams[i].ring;
            old_bdl = g_streams[i].bdl;
            g_streams[i].ring = {};
            g_streams[i].bdl = {};
            g_streams[i].open = false;
            g_streams[i].running = false;
            g_streams[i].routed = false;
            g_streams[i].irq_driven = false;
            g_streams[i].raw_ring_mode = false;
            g_streams[i].sd_idx = 0u;
            g_streams[i].stream_tag = 0u;
            g_streams[i].codec = 0u;
            g_streams[i].converter = 0u;
            g_streams[i].pin = 0u;
            g_streams[i].sample_rate = 0u;
            g_streams[i].st = {};
            g_streams[i].ioc_base = 0u;
        }
        if (old_ring.virt != nullptr)
            mm::FreeDmaCoherent(old_ring);
        if (old_bdl.virt != nullptr)
            mm::FreeDmaCoherent(old_bdl);
    }
    g_sink = {};
    StoreSinkHandle(kHdaPcmInvalidHandle);
}
#endif

} // namespace duetos::drivers::audio::hda
