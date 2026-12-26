#pragma once

#include "drivers/audio/hda.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS - HDA PCM stream layer (driver level).
 *
 * Sits directly on the HDA driver (StreamArm / StreamFillBdl / StreamRun /
 * ConfigureOutputPath / ConfigureInputPath) and gives a producer or consumer
 * a byte ring with:
 *   - a period-structured BDL (one BDL entry per period, IOC on every entry
 *     so the controller raises a stream interrupt per period when MSI is
 *     bound),
 *   - playback underrun handling: everything past the producer's write head
 *     is kept zeroed ahead of the DMA engine, so a starved stream plays
 *     silence instead of looping stale audio; each starvation episode is
 *     counted once and the write head is re-anchored one period ahead of
 *     the hardware,
 *   - capture overrun handling: when the reader falls more than a ring
 *     behind, the oldest data is dropped and the episode is counted,
 *   - software volume (Q15) and mute applied on the playback write path.
 *
 * The pure pieces (ring accounting, BDL layout, sine generator, sink
 * up-sampler) are header-only constexpr code shared verbatim with the hosted
 * unit tests. The kernel-only entry points are implemented in hda_pcm.cpp.
 *
 * Relationship to kernel/subsystems/audio/audio_backend: the audio backend
 * runs directly on HdaPcm handles (HdaPcmOpen / HdaPcmStart / HdaPcmStop /
 * HdaPcmClose / HdaPcmWithRingLocked / HdaPcmStreamPos) using the same
 * period-structured BDL and IOMMU-scoped DMA ring. Route arbitration
 * (HdaClaimRoute / HdaReleaseRoute in hda.h) plus HdaPcm's lifecycle mutex
 * ensure at most one playback and one capture stream own each direction at
 * a time: the boot-time tone runs before audio_backend::Init() and releases
 * its handle on close.
 *
 * PCM sink API for other drivers (e.g. a Bluetooth SCO/HFP audio path):
 *   - HdaPcmSinkOpen(rate_hz, channels) opens the playback stream at 48 kHz
 *     S16LE stereo and records the producer's native format. Supported
 *     producer formats: 8000, 16000, 24000 or 48000 Hz, 1 or 2 channels,
 *     signed 16-bit little-endian interleaved.
 *   - HdaPcmSinkWrite(frames, count) up-samples (linear interpolation, integer
 *     ratio) and duplicates mono to stereo, then queues into the ring. It is
 *     non-blocking and returns the number of producer frames accepted; the
 *     caller retries the remainder after HdaPcmService has drained space.
 *   - HdaPcmSinkClose() stops and frees the stream.
 *   Context: task context only (not IRQ), single producer. The caller must
 *   call HdaPcmService() at least once per ring period (default ring = 4
 *   periods of 1024 frames = 85 ms) while the stream runs.
 */

namespace duetos::drivers::audio::hda
{

// ---------------------------------------------------------------------------
// Pure: BDL layout.
// ---------------------------------------------------------------------------

/// Split a contiguous ring of `ring_bytes` at `ring_phys` into `periods`
/// equal BDL entries. Requirements (HDA 1.0a section 3.6.3 / 4.5.1): at
/// least 2 entries, at most kHdaBdlEntries, every entry 128-byte aligned
/// and a multiple of 128 bytes, ring_bytes a multiple of 128. `ioc` sets the
/// Interrupt-On-Completion flag on every entry. Returns false on any
/// violation (and leaves `*out_count = 0`).
inline constexpr bool HdaPlanBdl(u64 ring_phys, u32 ring_bytes, u32 periods, bool ioc, BdlEntry* out, u32 cap,
                                 u32* out_count)
{
    if (out_count != nullptr)
        *out_count = 0u;
    if (out == nullptr || out_count == nullptr || periods < 2u || periods > kHdaBdlEntries || periods > cap)
        return false;
    if (ring_bytes == 0u || (ring_bytes % periods) != 0u || (ring_phys & 0x7Fu) != 0u)
        return false;
    const u32 period_bytes = ring_bytes / periods;
    if ((period_bytes & 0x7Fu) != 0u)
        return false;
    for (u32 i = 0u; i < periods; ++i)
    {
        out[i].phys = ring_phys + static_cast<u64>(i) * period_bytes;
        out[i].length = period_bytes;
        out[i].flags = ioc ? 1u : 0u;
    }
    *out_count = periods;
    return true;
}

// ---------------------------------------------------------------------------
// Pure: ring accounting.
// ---------------------------------------------------------------------------

struct HdaPcmRingState
{
    u32 ring_bytes;
    u32 period_bytes;
    u32 frame_bytes;
    u32 hw_last_pos; // last sampled DMA position, [0, ring_bytes)
    u64 hw_total;    // absolute bytes the DMA engine has moved
    u64 appl_total;  // absolute bytes the application has written (playback) / read (capture)
    u64 zero_end;    // playback: absolute end of the zero-filled region ahead of appl_total
    u64 xruns;       // underrun (playback) / overrun (capture) episodes
    bool in_xrun;
    u16 volume_q15; // 0..32768 (32768 = unity)
    bool muted;
};

inline constexpr u16 kHdaPcmUnityQ15 = 32768u;

inline constexpr bool HdaPcmRingInit(HdaPcmRingState* st, u32 ring_bytes, u32 period_bytes, u32 frame_bytes)
{
    if (st == nullptr || ring_bytes == 0u || period_bytes == 0u || frame_bytes == 0u ||
        (ring_bytes % period_bytes) != 0u || (period_bytes % frame_bytes) != 0u)
        return false;
    *st = HdaPcmRingState{};
    st->ring_bytes = ring_bytes;
    st->period_bytes = period_bytes;
    st->frame_bytes = frame_bytes;
    st->volume_q15 = kHdaPcmUnityQ15;
    return true;
}

/// Fold a fresh DMA position sample into the absolute hardware counter.
/// Must be called at least once per ring period or wraps are lost.
inline constexpr void HdaPcmRingAdvanceHw(HdaPcmRingState* st, u32 dma_pos)
{
    if (st == nullptr || st->ring_bytes == 0u)
        return;
    const u32 pos = dma_pos % st->ring_bytes;
    const u32 delta = (pos + st->ring_bytes - st->hw_last_pos) % st->ring_bytes;
    st->hw_last_pos = pos;
    st->hw_total += delta;
}

/// Playback: bytes the producer may write without overtaking the DMA engine.
inline constexpr u32 HdaPcmPlaybackSpace(const HdaPcmRingState* st)
{
    if (st == nullptr)
        return 0u;
    if (st->appl_total <= st->hw_total)
        return st->ring_bytes;
    const u64 queued = st->appl_total - st->hw_total;
    return queued >= st->ring_bytes ? 0u : static_cast<u32>(st->ring_bytes - queued);
}

/// Playback: queued (not yet played) bytes.
inline constexpr u32 HdaPcmPlaybackQueued(const HdaPcmRingState* st)
{
    if (st == nullptr || st->appl_total <= st->hw_total)
        return 0u;
    const u64 q = st->appl_total - st->hw_total;
    return q > st->ring_bytes ? st->ring_bytes : static_cast<u32>(q);
}

inline constexpr i16 HdaPcmScaleSample(i16 s, u16 volume_q15, bool muted)
{
    if (muted)
        return 0;
    const i32 v = (static_cast<i32>(s) * static_cast<i32>(volume_q15)) / 32768;
    return static_cast<i16>(v);
}

inline constexpr u16 HdaPcmVolumeFromPercent(u8 percent)
{
    const u32 p = percent > 100u ? 100u : percent;
    return static_cast<u16>((p * kHdaPcmUnityQ15) / 100u);
}

/// Playback: copy up to `frames` interleaved S16 frames into the ring at the
/// write head (volume/mute applied). Returns frames written.
inline constexpr u32 HdaPcmPlaybackWrite(HdaPcmRingState* st, u8* ring, const i16* samples, u32 frames)
{
    if (st == nullptr || ring == nullptr || samples == nullptr || st->frame_bytes == 0u)
        return 0u;
    const u32 space_frames = HdaPcmPlaybackSpace(st) / st->frame_bytes;
    const u32 n = frames < space_frames ? frames : space_frames;
    const u32 samples_per_frame = st->frame_bytes / 2u;
    for (u32 f = 0u; f < n; ++f)
    {
        const u32 off = static_cast<u32>((st->appl_total + static_cast<u64>(f) * st->frame_bytes) % st->ring_bytes);
        for (u32 c = 0u; c < samples_per_frame; ++c)
        {
            const i16 v = HdaPcmScaleSample(samples[f * samples_per_frame + c], st->volume_q15, st->muted);
            const u16 u = static_cast<u16>(v);
            ring[off + c * 2u] = static_cast<u8>(u & 0xFFu);
            ring[off + c * 2u + 1u] = static_cast<u8>(u >> 8);
        }
    }
    st->appl_total += static_cast<u64>(n) * st->frame_bytes;
    if (n != 0u)
        st->in_xrun = false;
    return n;
}

/// Playback service step, run after HdaPcmRingAdvanceHw:
///   1. Underrun: if the DMA engine has consumed past the write head, count
///      one episode (once until the producer writes again) and re-anchor the
///      write head one period ahead of the hardware.
///   2. Keep [max(appl_total, zero_end), hw_total + ring_bytes) zeroed so the
///      engine plays silence, never stale audio, once it passes the head.
/// Returns true if a new underrun episode began.
inline constexpr bool HdaPcmPlaybackService(HdaPcmRingState* st, u8* ring)
{
    if (st == nullptr || ring == nullptr || st->ring_bytes == 0u)
        return false;
    bool new_xrun = false;
    if (st->hw_total > st->appl_total)
    {
        if (!st->in_xrun)
        {
            ++st->xruns;
            new_xrun = true;
        }
        st->in_xrun = true;
        st->appl_total = st->hw_total + st->period_bytes;
    }
    const u64 limit = st->hw_total + st->ring_bytes;
    u64 start = st->appl_total > st->zero_end ? st->appl_total : st->zero_end;
    // Never zero further back than one ring behind the limit (the region
    // between hw_total and appl_total is live audio).
    if (start < st->hw_total)
        start = st->hw_total;
    for (u64 b = start; b < limit; ++b)
        ring[b % st->ring_bytes] = 0u;
    if (limit > st->zero_end)
        st->zero_end = limit;
    return new_xrun;
}

/// Capture: bytes available to read. Counts an overrun (and drops the oldest
/// data, keeping one period of headroom) when the reader is more than a ring
/// behind.
inline constexpr u32 HdaPcmCaptureAvail(HdaPcmRingState* st)
{
    if (st == nullptr || st->hw_total <= st->appl_total)
        return 0u;
    u64 avail = st->hw_total - st->appl_total;
    if (avail > st->ring_bytes)
    {
        if (!st->in_xrun)
            ++st->xruns;
        st->in_xrun = true;
        st->appl_total = st->hw_total - (st->ring_bytes - st->period_bytes);
        avail = st->hw_total - st->appl_total;
    }
    return static_cast<u32>(avail);
}

/// Capture: copy up to `frames` frames out of the ring. Returns frames read.
inline constexpr u32 HdaPcmCaptureRead(HdaPcmRingState* st, const u8* ring, i16* out, u32 frames)
{
    if (st == nullptr || ring == nullptr || out == nullptr || st->frame_bytes == 0u)
        return 0u;
    const u32 avail_frames = HdaPcmCaptureAvail(st) / st->frame_bytes;
    const u32 n = frames < avail_frames ? frames : avail_frames;
    const u32 spf = st->frame_bytes / 2u;
    for (u32 f = 0u; f < n; ++f)
    {
        const u32 off = static_cast<u32>((st->appl_total + static_cast<u64>(f) * st->frame_bytes) % st->ring_bytes);
        for (u32 c = 0u; c < spf; ++c)
        {
            const u16 u = static_cast<u16>(static_cast<u16>(ring[off + c * 2u]) |
                                           static_cast<u16>(static_cast<u16>(ring[off + c * 2u + 1u]) << 8));
            out[f * spf + c] = static_cast<i16>(u);
        }
    }
    st->appl_total += static_cast<u64>(n) * st->frame_bytes;
    if (n != 0u)
        st->in_xrun = false;
    return n;
}

// ---------------------------------------------------------------------------
// Pure: integer sine generator (no FPU in the kernel).
// ---------------------------------------------------------------------------

/// sin(2*pi*phase/65536) in Q15, Bhaskara I rational approximation
/// (max abs error ~0.0016 of full scale, harmonics below -55 dBc).
inline constexpr i16 HdaSineQ15(u16 phase)
{
    const u32 half = phase & 0x7FFFu; // [0, pi) in units of pi/32768
    const u64 a = static_cast<u64>(half) * (32768u - half);
    const u64 num = 16u * a;
    const u64 den = 5ull * (1ull << 30) - 4u * a;
    const u64 mag = (num * 32767u) / den;
    const i32 v = static_cast<i32>(mag > 32767u ? 32767u : mag);
    return static_cast<i16>((phase & 0x8000u) != 0u ? -v : v);
}

struct HdaToneGen
{
    u32 phase;     // Q32 phase accumulator
    u32 increment; // freq * 2^32 / rate
    i16 amplitude; // peak, 0..32767
};

inline constexpr HdaToneGen HdaToneInit(u32 freq_hz, u32 rate_hz, i16 amplitude)
{
    HdaToneGen t{};
    if (rate_hz != 0u)
        t.increment = static_cast<u32>((static_cast<u64>(freq_hz) << 32) / rate_hz);
    t.amplitude = amplitude;
    return t;
}

/// Produce `frames` interleaved frames of `channels` identical samples.
inline constexpr void HdaToneFill(HdaToneGen* t, i16* out, u32 frames, u32 channels)
{
    if (t == nullptr || out == nullptr)
        return;
    for (u32 f = 0u; f < frames; ++f)
    {
        const i16 s = HdaSineQ15(static_cast<u16>(t->phase >> 16));
        const i16 v = static_cast<i16>((static_cast<i32>(s) * t->amplitude) / 32767);
        for (u32 c = 0u; c < channels; ++c)
            out[f * channels + c] = v;
        t->phase += t->increment;
    }
}

// ---------------------------------------------------------------------------
// Pure: sink format adapter (integer-ratio linear up-sampler, mono->stereo).
// ---------------------------------------------------------------------------

struct HdaSinkAdapter
{
    u32 ratio;   // output frames per input frame (48000 / producer rate)
    u8 channels; // producer channels (1 or 2)
    i16 last[2]; // previous input frame, for interpolation
    bool primed;
};

inline constexpr bool HdaSinkAdapterInit(HdaSinkAdapter* a, u32 rate_hz, u8 channels)
{
    if (a == nullptr || rate_hz == 0u || (48000u % rate_hz) != 0u || (channels != 1u && channels != 2u))
        return false;
    *a = HdaSinkAdapter{};
    a->ratio = 48000u / rate_hz;
    a->channels = channels;
    return a->ratio >= 1u && a->ratio <= 6u;
}

/// Convert up to `in_frames` producer frames into 48 kHz stereo frames in
/// `out` (capacity `out_cap` stereo frames). Only whole input frames are
/// consumed. Returns input frames consumed; `*out_frames` receives the
/// stereo frames produced.
inline constexpr u32 HdaSinkAdapt(HdaSinkAdapter* a, const i16* in, u32 in_frames, i16* out, u32 out_cap,
                                  u32* out_frames)
{
    if (out_frames != nullptr)
        *out_frames = 0u;
    if (a == nullptr || in == nullptr || out == nullptr || out_frames == nullptr || a->ratio == 0u)
        return 0u;
    u32 produced = 0u;
    u32 consumed = 0u;
    while (consumed < in_frames && produced + a->ratio <= out_cap)
    {
        i16 cur[2] = {};
        cur[0] = in[consumed * a->channels];
        cur[1] = a->channels == 2u ? in[consumed * a->channels + 1u] : cur[0];
        if (!a->primed)
        {
            a->last[0] = cur[0];
            a->last[1] = cur[1];
            a->primed = true;
        }
        for (u32 k = 1u; k <= a->ratio; ++k)
        {
            for (u32 c = 0u; c < 2u; ++c)
            {
                const i32 l = a->last[c];
                const i32 d = static_cast<i32>(cur[c]) - l;
                out[(produced + k - 1u) * 2u + c] =
                    static_cast<i16>(l + (d * static_cast<i32>(k)) / static_cast<i32>(a->ratio));
            }
        }
        a->last[0] = cur[0];
        a->last[1] = cur[1];
        produced += a->ratio;
        ++consumed;
    }
    *out_frames = produced;
    return consumed;
}

// ---------------------------------------------------------------------------
// Kernel API (hda_pcm.cpp). Not available in hosted tests.
// ---------------------------------------------------------------------------

inline constexpr u32 kHdaPcmDefaultPeriodFrames = 1024u;
inline constexpr u32 kHdaPcmDefaultPeriods = 4u;
inline constexpr u32 kHdaPcmMaxStreams = 2u; // one playback + one capture

using HdaPcmHandle = u32;
inline constexpr HdaPcmHandle kHdaPcmInvalidHandle = 0xFFFFFFFFu;

struct HdaPcmConfig
{
    StreamDirection direction;
    u32 sample_rate; // 44100 or 48000
    u8 channels;     // 2
    u8 bits;         // 16
    u32 period_frames;
    u32 periods;
    bool allow_unrouted = false; // keep DMA ring + SD armed when no codec route exists
    bool raw_ring_mode = false;  // caller manages ring contents directly (no zero-clobber on Start)
};

struct HdaPcmStats
{
    u64 hw_bytes;   // bytes moved by the DMA engine
    u64 appl_bytes; // bytes written (playback) / read (capture)
    u64 xruns;      // underrun / overrun episodes
    u64 ioc_irqs;   // stream IOC interrupts observed (0 when polling)
    u32 dma_pos;    // last DMA position (posbuf or LPIB)
    u8 sd_idx;
    u8 stream_tag;
    u8 codec;
    u8 converter_nid;
    u8 pin_nid;
    bool routed;     // codec route programmed successfully
    bool irq_driven; // IOC interrupts enabled on this stream
    bool running;
    u32 watched_jacks; // playback: analog jacks that report plug changes
};

/// Open a stream: allocate ring + BDL, arm a stream descriptor, enable IOC
/// interrupts when MSI is bound, and program the codec route found by the
/// graph walker (FindFirstOutputPath / FindFirstInputPath). RUN stays clear.
::duetos::core::Result<HdaPcmHandle> HdaPcmOpen(const HdaPcmConfig& cfg);
::duetos::core::Result<void> HdaPcmStart(HdaPcmHandle h);
::duetos::core::Result<void> HdaPcmStop(HdaPcmHandle h);
::duetos::core::Result<void> HdaPcmClose(HdaPcmHandle h);

/// Sample the DMA position, fold it into the ring counters, zero-fill ahead
/// of the playback head / detect overruns. Call from task context at least
/// once per ring period while running. Also drains queued codec
/// unsolicited responses.
void HdaPcmService(HdaPcmHandle h);

/// Follow the headphone jack: when the best output pin changed and stayed
/// changed for kHdaJackDebounceNs, program the new route, then silence the old
/// pin. Jacks are re-read on an unsolicited response and every
/// kHdaJackResenseNs, for codecs that send none. A route that times out leaves
/// the sound where it was and is not tried again for kHdaJackRetryNs. Returns
/// true when the output moved. Task context, playback streams only; call it a
/// few times a second with a monotonic clock.
bool HdaPcmJackService(HdaPcmHandle h, u64 now_ns);

/// Milliseconds to wait before the next HdaPcmJackService call: short while the
/// stream plays or a switch waits out its debounce, long otherwise.
u32 HdaPcmJackPollMs(HdaPcmHandle h);
inline constexpr u32 kHdaJackPollMs = 250u;
inline constexpr u32 kHdaJackIdlePollMs = 1000u;
inline constexpr u64 kHdaJackDebounceNs = 200ULL * 1000 * 1000;
inline constexpr u64 kHdaJackResenseNs = 2000ULL * 1000 * 1000;
inline constexpr u64 kHdaJackRetryNs = 10000ULL * 1000 * 1000;

/// Non-blocking playback write of interleaved S16 frames; returns frames
/// accepted (bounded by ring space).
::duetos::core::Result<u32> HdaPcmWrite(HdaPcmHandle h, const i16* frames, u32 count);

/// Non-blocking capture read; returns frames copied.
::duetos::core::Result<u32> HdaPcmRead(HdaPcmHandle h, i16* frames, u32 count);

::duetos::core::Result<void> HdaPcmSetVolume(HdaPcmHandle h, u8 percent);
::duetos::core::Result<void> HdaPcmSetMute(HdaPcmHandle h, bool muted);
::duetos::core::Result<HdaPcmStats> HdaPcmGetStats(HdaPcmHandle h);

/// Callback invoked under the stream spinlock with the live DMA ring pointer.
/// Must not sleep or call back into HdaPcm lifecycle functions.
using HdaPcmRingAccessFn = void (*)(void* ctx, u8* ring_virt, u32 ring_bytes);

/// Run `fn(ctx, ring_virt, ring_bytes)` while holding the stream spinlock and
/// verifying the stream is open. Optionally syncs DMA for CPU before `fn` and
/// for device after `fn`. Returns true iff the stream was open and `fn` ran.
bool HdaPcmWithRingLocked(HdaPcmHandle h, bool sync_for_cpu, bool sync_for_device, HdaPcmRingAccessFn fn, void* ctx);

/// Sample the current DMA position (DPIB with LPIB fallback) for an open stream
/// under its stream spinlock, or 0 if closed.
u32 HdaPcmStreamPos(HdaPcmHandle h);

/// PCM sink API (see header comment).
::duetos::core::Result<void> HdaPcmSinkOpen(u32 rate_hz, u8 channels);
::duetos::core::Result<u32> HdaPcmSinkWrite(const i16* frames, u32 count);
::duetos::core::Result<void> HdaPcmSinkClose();

struct HdaToneReport
{
    u32 freq_hz;
    u32 duration_ms;
    u64 frames_written;
    u64 hw_bytes;
    u64 ioc_irqs;
    u64 underruns;
    u8 sd_idx;
    u8 codec;
    u8 dac_nid;
    u8 pin_nid;
    bool routed;
};

/// Play a sine tone of `freq_hz` for `duration_ms` at `amplitude_pct` of full
/// scale through the PCM layer, blocking the caller (polls HdaPcmService
/// with I/O-port delays). Boot/selftest use only; task context.
::duetos::core::Result<HdaToneReport> HdaPlayTestTone(u32 freq_hz, u32 duration_ms, u8 amplitude_pct);

#if defined(DUETOS_HOST_TEST)
/// Reset host-test PCM stream table cleanly between test cases.
void HdaPcmHostTestReset();
#endif

} // namespace duetos::drivers::audio::hda
