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

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

namespace duetos::drivers::audio::hda
{

namespace
{

struct PcmStream
{
    bool open;
    bool running;
    bool routed;
    bool irq_driven;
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
    sync::SpinLock lock;
};

constinit PcmStream g_streams[kHdaPcmMaxStreams] = {};

// Sink adapter state (single producer).
constinit HdaSinkAdapter g_sink = {};
constinit HdaPcmHandle g_sink_handle = kHdaPcmInvalidHandle;

PcmStream* Lookup(HdaPcmHandle h)
{
    if (h >= kHdaPcmMaxStreams || !g_streams[h].open)
        return nullptr;
    return &g_streams[h];
}

void FreeStreamMemory(PcmStream& s)
{
    if (s.ring.virt != nullptr)
        mm::FreeDmaCoherent(s.ring);
    if (s.bdl.virt != nullptr)
        mm::FreeDmaCoherent(s.bdl);
    s.ring = {};
    s.bdl = {};
}

u32 SampleDmaPos(const PcmStream& s)
{
    const AudioControllerInfo* ac = ActiveController();
    if (ac == nullptr)
        return 0u;
    return StreamPosition(*ac, s.sd_idx);
}

} // namespace

::duetos::core::Result<HdaPcmHandle> HdaPcmOpen(const HdaPcmConfig& cfg)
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
    if (s.open)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};

    // Arbitrate the codec route with subsystems/audio/audio_backend before
    // touching anything: the two must never bind the same converter to
    // different stream descriptors.
    if (!HdaClaimRoute(cfg.direction, HdaRouteOwner::PcmLayer))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};
    auto fail = [&](::duetos::core::ErrorCode e) -> ::duetos::core::Result<HdaPcmHandle>
    {
        HdaReleaseRoute(cfg.direction, HdaRouteOwner::PcmLayer);
        return ::duetos::core::Err{e};
    };

    // Resolve the codec route first so a missing path fails before any
    // allocation.
    u8 codec = 0u;
    u8 converter = 0u;
    u8 pin = 0u;
    if (cfg.direction == StreamDirection::Output)
    {
        auto p = FindFirstOutputPath();
        if (!p.has_value())
            return fail(p.error());
        codec = p.value().codec;
        converter = p.value().dac_node;
        pin = p.value().pin_node;
    }
    else
    {
        auto p = FindFirstInputPath();
        if (!p.has_value())
            return fail(p.error());
        codec = p.value().codec;
        converter = p.value().adc_node;
        pin = p.value().pin_node;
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
    s.bdl = bdl_r.value();
    s.ring = ring_r.value();

    BdlEntry entries[kHdaBdlEntries] = {};
    u32 entry_count = 0u;
    if (!HdaPlanBdl(s.ring.phys, ring_bytes, periods, /*ioc=*/true, entries, kHdaBdlEntries, &entry_count) ||
        !StreamFillBdl(s.bdl.virt, entries, entry_count).has_value())
    {
        FreeStreamMemory(s);
        return fail(::duetos::core::ErrorCode::InvalidArgument);
    }
    mm::DmaSyncForDevice(s.bdl, 0, kHdaBdlBytes);

    StreamFormat fmt{};
    fmt.channels = cfg.channels;
    fmt.bits_per_sample = cfg.bits;
    fmt.sample_rate = cfg.sample_rate;
    auto arm = StreamArm(*ac, cfg.direction, fmt, s.bdl.phys, ring_bytes, static_cast<u8>(entry_count - 1u));
    if (!arm.has_value())
    {
        FreeStreamMemory(s);
        return fail(arm.error());
    }
    s.sd_idx = arm.value();
    s.stream_tag = StreamTagForSd(s.sd_idx);
    s.dir = cfg.direction;
    s.codec = codec;
    s.converter = converter;
    s.pin = pin;
    s.sample_rate = cfg.sample_rate;
    (void)HdaPcmRingInit(&s.st, ring_bytes, period_bytes, frame_bytes);
    s.irq_driven = StreamSetInterrupts(*ac, s.sd_idx, true).has_value();
    s.ioc_base = StreamIocCount(s.sd_idx);

    const u16 fmt_word = StreamFormatWord(fmt);
    auto route = cfg.direction == StreamDirection::Output
                     ? ConfigureOutputPath(*ac, codec, converter, pin, s.stream_tag, fmt_word)
                     : ConfigureInputPath(*ac, codec, converter, pin, s.stream_tag, fmt_word);
    s.routed = route.has_value();
    s.running = false;
    s.open = true;

    arch::SerialWrite("[hda-pcm] open ");
    arch::SerialWrite(cfg.direction == StreamDirection::Output ? "playback" : "capture");
    arch::SerialWrite(" sd=");
    arch::SerialWriteHex(s.sd_idx);
    arch::SerialWrite(" tag=");
    arch::SerialWriteHex(s.stream_tag);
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
    arch::SerialWrite(s.routed ? " routed" : " UNROUTED");
    arch::SerialWrite(s.irq_driven ? " irq=msi\n" : " irq=poll\n");
    return h;
}

::duetos::core::Result<void> HdaPcmStart(HdaPcmHandle h)
{
    PcmStream* s = Lookup(h);
    const AudioControllerInfo* ac = ActiveController();
    if (s == nullptr || ac == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (s->running)
        return {};
    {
        sync::SpinLockGuard guard(s->lock);
        // Re-sample the position so the first Service delta starts at zero.
        s->st.hw_last_pos = SampleDmaPos(*s) % s->st.ring_bytes;
        if (s->dir == StreamDirection::Output)
        {
            (void)HdaPcmPlaybackService(&s->st, static_cast<u8*>(s->ring.virt));
            mm::DmaSyncForDevice(s->ring, 0, s->st.ring_bytes);
        }
    }
    auto r = StreamRun(*ac, s->sd_idx, true);
    if (!r.has_value())
        return r;
    s->running = true;
    return {};
}

::duetos::core::Result<void> HdaPcmStop(HdaPcmHandle h)
{
    PcmStream* s = Lookup(h);
    const AudioControllerInfo* ac = ActiveController();
    if (s == nullptr || ac == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (!s->running)
        return {};
    auto r = StreamRun(*ac, s->sd_idx, false);
    s->running = false;
    return r;
}

::duetos::core::Result<void> HdaPcmClose(HdaPcmHandle h)
{
    PcmStream* s = Lookup(h);
    if (s == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    const AudioControllerInfo* ac = ActiveController();
    if (ac != nullptr)
    {
        (void)HdaPcmStop(h);
        auto r = StreamDisarm(*ac, s->sd_idx);
        if (!r.has_value())
        {
            // DMA engine did not stop: keep the memory (the controller may
            // still read it) and leave the slot open so nothing reuses it.
            KLOG_WARN_V("drivers/audio/hda-pcm", "close: stream did not quiesce; retaining DMA memory sd", s->sd_idx);
            return r;
        }
    }
    FreeStreamMemory(*s);
    HdaReleaseRoute(s->dir, HdaRouteOwner::PcmLayer);
    s->open = false;
    s->running = false;
    if (g_sink_handle == h)
        g_sink_handle = kHdaPcmInvalidHandle;
    return {};
}

void HdaPcmService(HdaPcmHandle h)
{
    (void)HdaDrainUnsolicited();
    PcmStream* s = Lookup(h);
    if (s == nullptr || !s->running)
        return;
    // klog may take its own locks / block on the sink: never log under the
    // stream spinlock. Snapshot the underrun count and report after release.
    bool underrun = false;
    u64 xruns = 0;
    {
        sync::SpinLockGuard guard(s->lock);
        // Sample under the lock (MMIO / posbuf read only, no sleeping): two
        // tasks servicing the same stream must fold positions in order.
        const u32 pos = SampleDmaPos(*s);
        HdaPcmRingAdvanceHw(&s->st, pos);
        if (s->dir == StreamDirection::Output)
        {
            underrun = HdaPcmPlaybackService(&s->st, static_cast<u8*>(s->ring.virt));
            xruns = s->st.xruns;
            mm::DmaSyncForDevice(s->ring, 0, s->st.ring_bytes);
        }
        else
        {
            (void)HdaPcmCaptureAvail(&s->st);
        }
    }
    if (underrun)
        KLOG_DEBUG_V("drivers/audio/hda-pcm", "playback underrun; episodes", xruns);
}

::duetos::core::Result<u32> HdaPcmWrite(HdaPcmHandle h, const i16* frames, u32 count)
{
    PcmStream* s = Lookup(h);
    if (s == nullptr || s->dir != StreamDirection::Output || frames == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    sync::SpinLockGuard guard(s->lock);
    const u32 n = HdaPcmPlaybackWrite(&s->st, static_cast<u8*>(s->ring.virt), frames, count);
    mm::DmaSyncForDevice(s->ring, 0, s->st.ring_bytes);
    return n;
}

::duetos::core::Result<u32> HdaPcmRead(HdaPcmHandle h, i16* frames, u32 count)
{
    PcmStream* s = Lookup(h);
    if (s == nullptr || s->dir != StreamDirection::Input || frames == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    sync::SpinLockGuard guard(s->lock);
    mm::DmaSyncForCpu(s->ring, 0, s->st.ring_bytes);
    return HdaPcmCaptureRead(&s->st, static_cast<const u8*>(s->ring.virt), frames, count);
}

::duetos::core::Result<void> HdaPcmSetVolume(HdaPcmHandle h, u8 percent)
{
    PcmStream* s = Lookup(h);
    if (s == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    sync::SpinLockGuard guard(s->lock);
    s->st.volume_q15 = HdaPcmVolumeFromPercent(percent);
    return {};
}

::duetos::core::Result<void> HdaPcmSetMute(HdaPcmHandle h, bool muted)
{
    PcmStream* s = Lookup(h);
    if (s == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    sync::SpinLockGuard guard(s->lock);
    s->st.muted = muted;
    return {};
}

::duetos::core::Result<HdaPcmStats> HdaPcmGetStats(HdaPcmHandle h)
{
    PcmStream* s = Lookup(h);
    if (s == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    HdaPcmStats out{};
    {
        sync::SpinLockGuard guard(s->lock);
        out.hw_bytes = s->st.hw_total;
        out.appl_bytes = s->st.appl_total;
        out.xruns = s->st.xruns;
        out.dma_pos = s->st.hw_last_pos;
    }
    out.ioc_irqs = StreamIocCount(s->sd_idx) - s->ioc_base;
    out.sd_idx = s->sd_idx;
    out.stream_tag = s->stream_tag;
    out.codec = s->codec;
    out.converter_nid = s->converter;
    out.pin_nid = s->pin;
    out.routed = s->routed;
    out.irq_driven = s->irq_driven;
    out.running = s->running;
    return out;
}

::duetos::core::Result<void> HdaPcmSinkOpen(u32 rate_hz, u8 channels)
{
    if (g_sink_handle != kHdaPcmInvalidHandle)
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
    g_sink_handle = h.value();
    return {};
}

::duetos::core::Result<u32> HdaPcmSinkWrite(const i16* frames, u32 count)
{
    if (g_sink_handle == kHdaPcmInvalidHandle)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (frames == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    HdaPcmService(g_sink_handle);
    PcmStream* s = Lookup(g_sink_handle);
    if (s == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    constexpr u32 kChunkOut = 256u; // stereo frames per adapt pass
    i16 buf[kChunkOut * 2u] = {};
    u32 consumed_total = 0u;
    while (consumed_total < count)
    {
        u32 space_frames = 0u;
        {
            sync::SpinLockGuard guard(s->lock);
            space_frames = HdaPcmPlaybackSpace(&s->st) / s->st.frame_bytes;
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
        auto w = HdaPcmWrite(g_sink_handle, buf, produced);
        if (!w.has_value() || w.value() != produced)
            break;
        g_sink = trial;
        consumed_total += used;
    }
    return consumed_total;
}

::duetos::core::Result<void> HdaPcmSinkClose()
{
    if (g_sink_handle == kHdaPcmInvalidHandle)
        return {};
    const HdaPcmHandle h = g_sink_handle;
    auto r = HdaPcmClose(h);
    if (r.has_value())
        g_sink_handle = kHdaPcmInvalidHandle;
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

} // namespace duetos::drivers::audio::hda
