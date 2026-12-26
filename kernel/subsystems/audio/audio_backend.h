#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — In-kernel audio backend (slice 2 of the ToaruOS clean-
 * room port).
 *
 * Sits above the HDA driver (`kernel/drivers/audio/hda*`) and below
 * any future producer of PCM data (`winmm!waveOutWrite` thunks, the
 * `xaudio2` translation layer, native apps that want a system beep).
 *
 * What this layer owns:
 *   - One DMA-coherent BDL (Buffer Descriptor List) and a small ring
 *     of audio buffer pages (`kBufferPages × kPageSize`).
 *   - The HDA stream descriptor armed against that BDL.
 *   - The codec output path (DAC → pin → speaker / headphone /
 *     line-out, selected by `hda::FindFirstOutputPath`).
 *   - The Start/Stop bit on the stream descriptor.
 *   - Per-producer write cursors (`AudioCursorTable`): each producer
 *     mixes at its own cursor anchored ahead of LPIB, summed via
 *     saturating-add.
 *   - The capture/input stream and its ring, read through one cursor
 *     per recording process (`audio_capture_readers.h`).
 *
 * What this layer does NOT own (yet — recorded for future slices):
 *   - Format conversion or sample-rate conversion. v0 is fixed at
 *     S16LE / 48 kHz / stereo — the HDA consumer default.
 *   - IRQ-driven buffer refill (IOC bits stay clear; the HDA DMA
 *     just loops the BDL forever). A future slice that wants to
 *     stream a longer track than the ring fits adds the IRQ path
 *     and a per-buffer refill callback.
 *
 * Studied ToaruOS modules/hda.c for the BDL-loop pattern (one
 * audio buffer broken into N descriptors, looping forever via
 * LVI). No code copied; this implementation drives the
 * DuetOS-side HDA API (`hda::StreamArm`, `StreamFillBdl`,
 * `StreamRun`, `ConfigureOutputPath`) which is itself in-tree.
 *
 * Context: kernel. `Init` runs once at boot after `AudioInit` +
 * `hda::BringUp` have populated the controller table. Not safe
 * from IRQ context (BDL writes go through `mm::AllocDmaCoherent`
 * helpers that are not IRQ-locked).
 */

namespace duetos::subsystems::audio
{

/// Audio stream format hard-coded for v0. Every consumer is
/// responsible for converting to this shape before calling
/// `WritePcmS16Stereo`. The constants exist as plain `inline
/// constexpr` so producers can pre-allocate buffers correctly
/// sized without referring to HDA internals.
inline constexpr duetos::u32 kSampleRateHz = 48000;
inline constexpr duetos::u32 kBitsPerSample = 16;
inline constexpr duetos::u32 kChannels = 2;
inline constexpr duetos::u32 kBytesPerFrame = (kBitsPerSample / 8) * kChannels;

/// Audio buffer ring. Four 4 KiB pages = 16 KiB = ~85 ms of
/// 48 kHz stereo S16LE PCM. Enough to hold a complete tone for a
/// boot-beep without IRQ-driven refills. Producers that need
/// longer playback will land in a follow-up slice that adds the
/// IOC + refill path.
inline constexpr duetos::u32 kBufferPages = 4;
inline constexpr duetos::u32 kBufferBytes = kBufferPages * 4096u;
inline constexpr duetos::u32 kBufferFrames = kBufferBytes / kBytesPerFrame;

/// Per-producer write-cursor table geometry.
inline constexpr duetos::u32 kMaxAudioProducers = 32;
/// Streams one process can play at once through SYS_AUDIO_WRITE, each with a
/// write cursor of its own: one per audio DLL (duet_audio_engine.h), 0 for
/// programs that make the call themselves.
inline constexpr duetos::u32 kMaxStreamsPerOwner = 8;
inline constexpr duetos::u32 kDefaultLeadFrames = 128; // ~2.67 ms at 48 kHz ahead of HDA LPIB
inline constexpr duetos::u32 kInvalidProducerId = 0xFFFFFFFFu;

/// S16 saturating add used by the software mixer so concurrent streams sum
/// cleanly and clamp at [-32768, +32767] instead of wrapping around.
constexpr duetos::i16 SatAddS16(duetos::i16 a, duetos::i16 b)
{
    duetos::i32 s = static_cast<duetos::i32>(a) + static_cast<duetos::i32>(b);
    if (s > 32767)
        s = 32767;
    if (s < -32768)
        s = -32768;
    return static_cast<duetos::i16>(s);
}

/// Master output gain + mute scale applied per sample before mixing.
constexpr duetos::i16 ApplyGainS16(duetos::i16 sample, duetos::u8 master_volume, bool muted)
{
    const duetos::u32 vol = muted ? 0u : static_cast<duetos::u32>(master_volume);
    if (vol >= 100u)
        return sample;
    return static_cast<duetos::i16>((static_cast<duetos::i32>(sample) * static_cast<duetos::i32>(vol)) / 100);
}

/// Convert HDA SD_LPIB byte offset to a cyclic frame index in [0, buffer_frames).
constexpr duetos::u32 LpibBytesToFrame(duetos::u32 lpib_bytes, duetos::u32 buffer_frames = kBufferFrames,
                                       duetos::u32 bytes_per_frame = kBytesPerFrame)
{
    if (buffer_frames == 0 || bytes_per_frame == 0)
        return 0;
    return (lpib_bytes / bytes_per_frame) % buffer_frames;
}

/// The stream stops after this many frames (one second) without queued sound.
inline constexpr duetos::u32 kIdleStopFrames = kSampleRateHz;

struct AudioProducerCursorInfo
{
    bool active;
    bool anchored;
    duetos::u32 producer_id;
    duetos::u32 owner_tag;
    duetos::u32 write_frame;     // modular frame offset in [0, buffer_frames)
    duetos::u64 write_abs_frame; // monotonic unwrapped frame cursor
    duetos::u64 frames_written;  // cumulative frames mixed by this producer
    duetos::u32 underrun_count;  // times LPIB + lead_frames overtook this cursor
};

struct AudioProducerSlot
{
    bool active;
    bool anchored;
    bool owner_bound; // true for per-PID slots; false for explicit AcquireProducer slots
    duetos::u32 owner_tag;
    duetos::u64 owner_pid;
    duetos::u32 owner_stream;  // which of the owner's streams, < kMaxStreamsPerOwner
    duetos::u64 usb_abs_frame; // write cursor in the USB output's ring (UsbAudioPrimaryMixPcmS16Stereo)
    duetos::u64 write_abs_frame;
    duetos::u64 frames_written;
    duetos::u32 underrun_count;
    duetos::u64 last_activity_seq;
};

struct AudioCursorTable
{
    duetos::u32 buffer_frames;
    duetos::u32 lead_frames;
    duetos::u32 last_lpib_frame;
    duetos::u64 play_abs_frame;
    duetos::u64 clear_abs_frame;
    duetos::u64 busy_abs_frame; // position when a producer last had something queued
    duetos::u64 activity_clock;
    AudioProducerSlot slots[kMaxAudioProducers];
};

constexpr void CursorTableInit(AudioCursorTable* table, duetos::u32 buffer_frames = kBufferFrames,
                               duetos::u32 lead_frames = kDefaultLeadFrames)
{
    if (table == nullptr)
        return;
    const duetos::u32 bf = (buffer_frames == 0) ? kBufferFrames : buffer_frames;
    const duetos::u32 lf = (lead_frames >= bf) ? (bf / 4u) : lead_frames;
    table->buffer_frames = bf;
    table->lead_frames = lf;
    table->last_lpib_frame = 0;
    table->play_abs_frame = 0;
    table->clear_abs_frame = bf;
    table->busy_abs_frame = 0;
    table->activity_clock = 0;
    for (duetos::u32 i = 0; i < kMaxAudioProducers; ++i)
        table->slots[i] = {};
}

constexpr void CursorTableSyncLpib(AudioCursorTable* table, duetos::u32 lpib_bytes,
                                   duetos::u32 bytes_per_frame = kBytesPerFrame)
{
    if (table == nullptr || table->buffer_frames == 0)
        return;
    const duetos::u32 lpib_frame = LpibBytesToFrame(lpib_bytes, table->buffer_frames, bytes_per_frame);
    const duetos::u32 delta = (lpib_frame >= table->last_lpib_frame)
                                  ? (lpib_frame - table->last_lpib_frame)
                                  : (table->buffer_frames - table->last_lpib_frame + lpib_frame);
    table->play_abs_frame += delta;
    table->last_lpib_frame = lpib_frame;
    if (table->clear_abs_frame < table->play_abs_frame)
        table->clear_abs_frame = table->play_abs_frame;
}

constexpr duetos::u32 CursorTableAcquire(AudioCursorTable* table, duetos::u32 owner_tag = 0)
{
    if (table == nullptr)
        return kInvalidProducerId;
    if (table->buffer_frames == 0)
        CursorTableInit(table);
    for (duetos::u32 i = 0; i < kMaxAudioProducers; ++i)
    {
        if (!table->slots[i].active)
        {
            table->slots[i] = {
                .active = true,
                .anchored = false,
                .owner_bound = false,
                .owner_tag = owner_tag,
                .owner_pid = 0,
                .owner_stream = 0,
                .usb_abs_frame = 0,
                .write_abs_frame = 0,
                .frames_written = 0,
                .underrun_count = 0,
                .last_activity_seq = ++table->activity_clock,
            };
            return i;
        }
    }
    return kInvalidProducerId;
}

/// Look up the active owner-bound producer slot of `owner_pid`'s `stream`, acquire a
/// free slot, or evict the least-recently-used owner-bound slot (preferring
/// slots already behind or idle relative to `play_abs_frame`) when all
/// `kMaxAudioProducers` slots are occupied. Explicit non-owner-bound slots
/// acquired via `CursorTableAcquire` are never matched, evicted, or released
/// by owner-PID operations (even when `owner_pid == 0`).
constexpr duetos::u32 CursorTableFindOrAcquireOwner(AudioCursorTable* table, duetos::u64 owner_pid,
                                                    duetos::u32 stream = 0)
{
    if (table == nullptr)
        return kInvalidProducerId;
    if (table->buffer_frames == 0)
        CursorTableInit(table);

    duetos::u32 free_slot = kInvalidProducerId;
    for (duetos::u32 i = 0; i < kMaxAudioProducers; ++i)
    {
        if (table->slots[i].active)
        {
            if (table->slots[i].owner_bound && table->slots[i].owner_pid == owner_pid &&
                table->slots[i].owner_stream == stream)
            {
                table->slots[i].last_activity_seq = ++table->activity_clock;
                return i;
            }
        }
        else if (free_slot == kInvalidProducerId)
        {
            free_slot = i;
        }
    }

    duetos::u32 chosen = free_slot;
    if (chosen == kInvalidProducerId)
    {
        // Table full: evict only among owner-bound slots (preferring idle/
        // caught-up slots with oldest activity_seq, falling back to oldest
        // owner-bound activity_seq). Never evict explicit kernel slots.
        duetos::u32 stale_victim = kInvalidProducerId;
        duetos::u64 stale_seq = 0xFFFFFFFFFFFFFFFFULL;
        duetos::u32 oldest_victim = kInvalidProducerId;
        duetos::u64 oldest_seq = 0xFFFFFFFFFFFFFFFFULL;
        for (duetos::u32 i = 0; i < kMaxAudioProducers; ++i)
        {
            const AudioProducerSlot& s = table->slots[i];
            if (!s.owner_bound)
                continue;
            if (s.last_activity_seq < oldest_seq)
            {
                oldest_seq = s.last_activity_seq;
                oldest_victim = i;
            }
            const bool is_stale = (!s.anchored || s.write_abs_frame <= table->play_abs_frame);
            if (is_stale && s.last_activity_seq < stale_seq)
            {
                stale_seq = s.last_activity_seq;
                stale_victim = i;
            }
        }
        chosen = (stale_victim != kInvalidProducerId) ? stale_victim : oldest_victim;
        if (chosen == kInvalidProducerId)
            return kInvalidProducerId;
    }

    table->slots[chosen] = {
        .active = true,
        .anchored = false,
        .owner_bound = true,
        .owner_tag = static_cast<duetos::u32>(owner_pid & 0xFFFFFFFFu),
        .owner_pid = owner_pid,
        .owner_stream = stream,
        .usb_abs_frame = 0,
        .write_abs_frame = 0,
        .frames_written = 0,
        .underrun_count = 0,
        .last_activity_seq = ++table->activity_clock,
    };
    return chosen;
}

/// Release every active owner-bound producer slot belonging to `owner_pid`.
/// Leaves explicit non-owner-bound slots acquired via `CursorTableAcquire`
/// untouched. Returns the number of slots freed.
constexpr duetos::u32 CursorTableReleaseForOwner(AudioCursorTable* table, duetos::u64 owner_pid)
{
    if (table == nullptr)
        return 0;
    duetos::u32 released = 0;
    for (duetos::u32 i = 0; i < kMaxAudioProducers; ++i)
    {
        if (table->slots[i].active && table->slots[i].owner_bound && table->slots[i].owner_pid == owner_pid)
        {
            table->slots[i] = {};
            ++released;
        }
    }
    return released;
}

constexpr bool CursorTableRelease(AudioCursorTable* table, duetos::u32 producer_id)
{
    if (table == nullptr || producer_id >= kMaxAudioProducers || !table->slots[producer_id].active)
        return false;
    table->slots[producer_id] = {};
    return true;
}

constexpr bool CursorTableResetProducer(AudioCursorTable* table, duetos::u32 producer_id)
{
    if (table == nullptr || producer_id >= kMaxAudioProducers || !table->slots[producer_id].active)
        return false;
    table->slots[producer_id].anchored = false;
    table->slots[producer_id].write_abs_frame = 0;
    return true;
}

constexpr void CursorTableOnSilence(AudioCursorTable* table)
{
    if (table == nullptr || table->buffer_frames == 0)
        return;
    table->clear_abs_frame = table->play_abs_frame + table->buffer_frames;
    for (duetos::u32 i = 0; i < kMaxAudioProducers; ++i)
    {
        if (table->slots[i].active)
        {
            table->slots[i].anchored = false;
            table->slots[i].write_abs_frame = 0;
        }
    }
}

constexpr bool CursorTableQuery(const AudioCursorTable* table, duetos::u32 producer_id, AudioProducerCursorInfo* out)
{
    if (table == nullptr || out == nullptr || producer_id >= kMaxAudioProducers || !table->slots[producer_id].active ||
        table->buffer_frames == 0)
        return false;
    const AudioProducerSlot& s = table->slots[producer_id];
    const duetos::u64 anchor_abs = table->play_abs_frame + table->lead_frames;
    const duetos::u64 eff_abs = s.anchored ? s.write_abs_frame : anchor_abs;
    *out = {
        .active = s.active,
        .anchored = s.anchored,
        .producer_id = producer_id,
        .owner_tag = s.owner_tag,
        .write_frame = static_cast<duetos::u32>(eff_abs % table->buffer_frames),
        .write_abs_frame = eff_abs,
        .frames_written = s.frames_written,
        .underrun_count = s.underrun_count,
    };
    return true;
}

constexpr duetos::u32 CursorTableWritePcm(AudioCursorTable* table, duetos::i16* ring_samples, duetos::u32 producer_id,
                                          const duetos::i16* samples, duetos::u32 frame_count, duetos::u32 lpib_bytes,
                                          duetos::u8 master_volume = 100, bool muted = false,
                                          duetos::u32 bytes_per_frame = kBytesPerFrame)
{
    if (table == nullptr || ring_samples == nullptr || samples == nullptr || frame_count == 0 ||
        producer_id >= kMaxAudioProducers || !table->slots[producer_id].active || table->buffer_frames == 0)
        return 0;

    CursorTableSyncLpib(table, lpib_bytes, bytes_per_frame);
    const duetos::u64 anchor_abs = table->play_abs_frame + table->lead_frames;
    AudioProducerSlot& slot = table->slots[producer_id];

    if (!slot.anchored)
    {
        slot.write_abs_frame = anchor_abs;
        slot.anchored = true;
    }
    else if (slot.write_abs_frame < anchor_abs)
    {
        slot.write_abs_frame = anchor_abs;
        ++slot.underrun_count;
    }
    else if (slot.write_abs_frame > table->play_abs_frame + table->buffer_frames)
    {
        slot.write_abs_frame = anchor_abs;
    }

    const duetos::u64 ring_limit_abs = table->play_abs_frame + table->buffer_frames;
    const duetos::u64 max_avail =
        (ring_limit_abs > slot.write_abs_frame) ? (ring_limit_abs - slot.write_abs_frame) : 0ULL;
    const duetos::u32 to_write =
        (static_cast<duetos::u64>(frame_count) <= max_avail) ? frame_count : static_cast<duetos::u32>(max_avail);
    if (to_write == 0)
        return 0;

    const duetos::u64 write_end = slot.write_abs_frame + to_write;
    if (write_end > table->clear_abs_frame)
    {
        duetos::u64 clear_pos =
            (table->clear_abs_frame > table->play_abs_frame) ? table->clear_abs_frame : table->play_abs_frame;
        if (write_end - clear_pos > table->buffer_frames)
            clear_pos = write_end - table->buffer_frames;
        for (duetos::u64 f = clear_pos; f < write_end; ++f)
        {
            const duetos::u32 ring_idx = static_cast<duetos::u32>(f % table->buffer_frames) * kChannels;
            ring_samples[ring_idx + 0] = 0;
            ring_samples[ring_idx + 1] = 0;
        }
        table->clear_abs_frame = write_end;
    }

    for (duetos::u32 f = 0; f < to_write; ++f)
    {
        const duetos::u32 ring_frame = static_cast<duetos::u32>((slot.write_abs_frame + f) % table->buffer_frames);
        const duetos::u32 dst_idx = ring_frame * kChannels;
        const duetos::u32 src_idx = f * kChannels;
        ring_samples[dst_idx + 0] =
            SatAddS16(ring_samples[dst_idx + 0], ApplyGainS16(samples[src_idx + 0], master_volume, muted));
        ring_samples[dst_idx + 1] =
            SatAddS16(ring_samples[dst_idx + 1], ApplyGainS16(samples[src_idx + 1], master_volume, muted));
    }

    slot.write_abs_frame += to_write;
    slot.frames_written += to_write;
    slot.last_activity_seq = ++table->activity_clock;
    return to_write;
}

/// One pass of the playback service: move `table` to the DMA position and take the
/// frames that were played out of the ring. Returns the frames played since a
/// producer last had something queued.
constexpr duetos::u32 CursorTableRetirePlayed(AudioCursorTable* table, duetos::i16* ring_samples,
                                              duetos::u32 lpib_bytes, duetos::u32 bytes_per_frame = kBytesPerFrame)
{
    if (table == nullptr || ring_samples == nullptr || table->buffer_frames == 0)
        return 0;
    CursorTableSyncLpib(table, lpib_bytes, bytes_per_frame);
    // The ring holds [play, play + buffer). Of that, [play, clear) is silence or
    // queued sound; the rest is what was played and would be heard again.
    const duetos::u64 end = table->play_abs_frame + table->buffer_frames;
    for (duetos::u64 f = table->clear_abs_frame; f < end; ++f)
    {
        const duetos::u32 ring_idx = static_cast<duetos::u32>(f % table->buffer_frames) * kChannels;
        ring_samples[ring_idx + 0] = 0;
        ring_samples[ring_idx + 1] = 0;
    }
    if (table->clear_abs_frame < end)
        table->clear_abs_frame = end;

    for (const AudioProducerSlot& s : table->slots)
    {
        if (s.active && s.anchored && s.write_abs_frame > table->play_abs_frame)
            table->busy_abs_frame = table->play_abs_frame;
    }
    const duetos::u64 idle = table->play_abs_frame - table->busy_abs_frame;
    return idle > 0xFFFFFFFFULL ? 0xFFFFFFFFu : static_cast<duetos::u32>(idle);
}

/// Frames `owner_pid` has written to `stream` that the DMA engine has not read
/// yet (the lead ahead of LPIB included). 0 when it has no slot or ran dry. The
/// caller has synced `table` to the current LPIB.
constexpr duetos::u32 CursorTableQueuedForOwner(const AudioCursorTable* table, duetos::u64 owner_pid,
                                                duetos::u32 stream = 0)
{
    if (table == nullptr)
        return 0;
    for (duetos::u32 i = 0; i < kMaxAudioProducers; ++i)
    {
        const AudioProducerSlot& s = table->slots[i];
        if (s.active && s.owner_bound && s.owner_pid == owner_pid && s.owner_stream == stream)
            return (s.anchored && s.write_abs_frame > table->play_abs_frame)
                       ? static_cast<duetos::u32>(s.write_abs_frame - table->play_abs_frame)
                       : 0u;
    }
    return 0;
}

/// Mix `frame_count` stereo S16LE frames for `owner_pid`'s `stream`,
/// automatically reusing its cursor slot (or acquiring / LRU-evicting one when full).
constexpr duetos::u32 CursorTableWriteForOwner(AudioCursorTable* table, duetos::i16* ring_samples,
                                               duetos::u64 owner_pid, const duetos::i16* samples,
                                               duetos::u32 frame_count, duetos::u32 lpib_bytes,
                                               duetos::u8 master_volume = 100, bool muted = false,
                                               duetos::u32 bytes_per_frame = kBytesPerFrame, duetos::u32 stream = 0)
{
    if (table == nullptr || ring_samples == nullptr || samples == nullptr || frame_count == 0)
        return 0;
    const duetos::u32 id = CursorTableFindOrAcquireOwner(table, owner_pid, stream);
    if (id == kInvalidProducerId)
        return 0;
    return CursorTableWritePcm(table, ring_samples, id, samples, frame_count, lpib_bytes, master_volume, muted,
                               bytes_per_frame);
}

// ---------------------------------------------------------------------------
// Capture / input DMA ring state machine (pure constexpr, host-testable)
// ---------------------------------------------------------------------------

inline constexpr duetos::u32 kCaptureBufferPages = 4;
inline constexpr duetos::u32 kCaptureBufferBytes = kCaptureBufferPages * 4096u;
inline constexpr duetos::u32 kCaptureBufferFrames = kCaptureBufferBytes / kBytesPerFrame;

struct AudioCaptureRingState
{
    duetos::u32 buffer_frames;
    duetos::u32 last_dma_frame;
    duetos::u64 write_abs_frame;
    duetos::u64 read_abs_frame;
    duetos::u32 overrun_count;
};

constexpr void CaptureRingInit(AudioCaptureRingState* st, duetos::u32 buffer_frames = kCaptureBufferFrames)
{
    if (st == nullptr)
        return;
    st->buffer_frames = (buffer_frames == 0) ? kCaptureBufferFrames : buffer_frames;
    st->last_dma_frame = 0;
    st->write_abs_frame = 0;
    st->read_abs_frame = 0;
    st->overrun_count = 0;
}

constexpr void CaptureRingSyncDmaPos(AudioCaptureRingState* st, duetos::u32 dma_pos_bytes,
                                     duetos::u32 bytes_per_frame = kBytesPerFrame)
{
    if (st == nullptr || st->buffer_frames == 0 || bytes_per_frame == 0)
        return;
    const duetos::u32 dma_frame = LpibBytesToFrame(dma_pos_bytes, st->buffer_frames, bytes_per_frame);
    const duetos::u32 delta = (dma_frame >= st->last_dma_frame) ? (dma_frame - st->last_dma_frame)
                                                                : (st->buffer_frames - st->last_dma_frame + dma_frame);
    st->write_abs_frame += delta;
    st->last_dma_frame = dma_frame;
    if (st->write_abs_frame - st->read_abs_frame > st->buffer_frames)
    {
        st->read_abs_frame = st->write_abs_frame - st->buffer_frames;
        ++st->overrun_count;
    }
}

constexpr duetos::u32 CaptureRingAvailableFrames(const AudioCaptureRingState* st)
{
    if (st == nullptr || st->buffer_frames == 0 || st->write_abs_frame <= st->read_abs_frame)
        return 0;
    const duetos::u64 avail = st->write_abs_frame - st->read_abs_frame;
    return (avail > st->buffer_frames) ? st->buffer_frames : static_cast<duetos::u32>(avail);
}

constexpr duetos::u32 CaptureRingWriteInject(AudioCaptureRingState* st, duetos::i16* ring_samples,
                                             const duetos::i16* src_samples, duetos::u32 frame_count)
{
    if (st == nullptr || ring_samples == nullptr || src_samples == nullptr || frame_count == 0 ||
        st->buffer_frames == 0)
        return 0;
    for (duetos::u32 f = 0; f < frame_count; ++f)
    {
        const duetos::u32 dst_frame = static_cast<duetos::u32>((st->write_abs_frame + f) % st->buffer_frames);
        const duetos::u32 dst_idx = dst_frame * kChannels;
        const duetos::u32 src_idx = f * kChannels;
        ring_samples[dst_idx + 0] = src_samples[src_idx + 0];
        ring_samples[dst_idx + 1] = src_samples[src_idx + 1];
    }
    st->write_abs_frame += frame_count;
    st->last_dma_frame = static_cast<duetos::u32>(st->write_abs_frame % st->buffer_frames);
    if (st->write_abs_frame - st->read_abs_frame > st->buffer_frames)
    {
        st->read_abs_frame = st->write_abs_frame - st->buffer_frames;
        ++st->overrun_count;
    }
    return frame_count;
}

constexpr duetos::u32 CaptureRingRead(AudioCaptureRingState* st, const duetos::i16* ring_samples,
                                      duetos::i16* dst_samples, duetos::u32 max_frames)
{
    if (st == nullptr || ring_samples == nullptr || dst_samples == nullptr || max_frames == 0 ||
        st->buffer_frames == 0 || st->write_abs_frame <= st->read_abs_frame)
        return 0;
    if (st->write_abs_frame - st->read_abs_frame > st->buffer_frames)
    {
        st->read_abs_frame = st->write_abs_frame - st->buffer_frames;
        ++st->overrun_count;
    }
    const duetos::u64 avail = st->write_abs_frame - st->read_abs_frame;
    const duetos::u32 to_read =
        (static_cast<duetos::u64>(max_frames) <= avail) ? max_frames : static_cast<duetos::u32>(avail);
    for (duetos::u32 f = 0; f < to_read; ++f)
    {
        const duetos::u32 src_frame = static_cast<duetos::u32>((st->read_abs_frame + f) % st->buffer_frames);
        const duetos::u32 src_idx = src_frame * kChannels;
        const duetos::u32 dst_idx = f * kChannels;
        dst_samples[dst_idx + 0] = ring_samples[src_idx + 0];
        dst_samples[dst_idx + 1] = ring_samples[src_idx + 1];
    }
    st->read_abs_frame += to_read;
    return to_read;
}

/// Bring the backend up: open a playback `HdaPcm` stream (period-structured
/// BDL with IOC interrupts and IOMMU-scoped DMA ring, `allow_unrouted=true`),
/// register the HDMI hotplug device-change callback, and bring up capture
/// best-effort. Idempotent (re-init tears down and re-runs). Stream RUN stays
/// 0 until `Start()` is called.
///
/// Returns `NotReady` if the HDA driver hasn't been brought up; `Busy` if
/// another HdaPcm client currently owns the playback stream; `OutOfMemory` if
/// DMA allocation fails; `NoDevice` if the controller has no output SDs.
::duetos::core::Result<void> Init();

/// True iff Init configured an audible DAC→pin codec path. When
/// false the stream/DMA byte path is still armed and usable (a
/// producer's samples are DMA'd) but nothing reaches a speaker —
/// the pre-existing HDA codec-walker limitation on QEMU virtual
/// codecs. Real hardware with a working codec walk returns true.
bool CodecRouted();

/// Current HDA stream Link Position In Buffer (bytes consumed by
/// the DMA engine, wrapping at the buffer size). Advancing while
/// the stream is running proves the controller is pulling samples.
duetos::u32 StreamPos();

/// True iff `Init` succeeded since the last `Shutdown`. Consumers
/// check this before submitting samples; submitting to an inactive
/// backend is a silent no-op (the caller's contract is "if active,
/// you got audio; if inactive, the device wasn't there").
bool IsActive();

/// Total frames the active buffer ring holds. Same as
/// `kBufferFrames` — exposed as a function so the caller's code
/// reads as "ask the backend" rather than referring to the
/// kBufferFrames constant directly (the caller doesn't care
/// about the page-count factorisation).
duetos::u32 BufferFrames();

/// Set / clear the stream descriptor's RUN bit. Once RUN=1 the HDA
/// DMA engine reads the buffer ring continuously, looping back to
/// the first entry after the last (LVI). Stopping is graceful: the
/// DMA finishes its current burst, then halts.
///
/// Returns `NotReady` if `Init` hasn't succeeded yet; underlying
/// HDA errors are propagated unchanged.
::duetos::core::Result<void> Start();
::duetos::core::Result<void> Stop();

/// Zero the entire buffer ring. Useful between consumers to avoid
/// leaking the previous producer's audio into the new one's
/// stream.
void WriteSilence();

/// Mix `frame_count` frames of S16LE-stereo PCM into the buffer
/// ring at frame offset `frame_offset`, **saturating-adding** each
/// sample onto whatever is already there. Wraps modulo
/// `BufferFrames()`. `samples` is interpreted as
/// `[L0, R0, L1, R1, ...]` — the same interleaving HDA expects on
/// the wire.
///
/// Two producers writing at the same offset (e.g. two PEs both
/// calling `SYS_AUDIO_WRITE` with frame_offset 0) compose by sum
/// instead of overwriting each other — that's the v0 mixer. To
/// replace ring contents instead of mixing onto them, use
/// `WritePcmS16StereoOverwrite`.
///
/// Returns the number of frames actually written (always equal
/// to `frame_count` for v0; future flow-control variants may
/// return less).
duetos::u32 WritePcmS16Stereo(const duetos::i16* samples, duetos::u32 frame_count, duetos::u32 frame_offset);

/// Replace `frame_count` frames in the buffer ring at frame
/// offset `frame_offset` with the supplied S16LE-stereo PCM. This
/// is the legacy "single-producer overwrite" path retained for
/// fill-the-entire-buffer producers like `WriteSine` and the boot
/// tone generators. Producer code that wants to coexist with
/// other producers should use `WritePcmS16Stereo` (additive).
///
/// Returns the number of frames actually written.
duetos::u32 WritePcmS16StereoOverwrite(const duetos::i16* samples, duetos::u32 frame_count, duetos::u32 frame_offset);

/// Allocate a per-producer write cursor slot in the kernel audio mixer table.
/// Returns a producer ID in `[0, kMaxAudioProducers)` or `kInvalidProducerId`
/// when all slots are active. Safe under concurrent SMP callers (guarded by
/// the backend's IRQ-safe mixer spinlock).
duetos::u32 AcquireProducer(duetos::u32 owner_tag = 0);

/// Release a previously acquired producer cursor slot.
bool ReleaseProducer(duetos::u32 producer_id);

/// Reset a producer's cursor so its next write re-anchors ahead of current
/// HDA LPIB without incrementing its underrun counter.
bool ResetProducerCursor(duetos::u32 producer_id);

/// Read a snapshot of a live producer cursor slot.
bool GetProducerCursorInfo(duetos::u32 producer_id, AudioProducerCursorInfo* out);

/// Mix `frame_count` frames of S16LE-stereo PCM for `producer_id` at its
/// per-producer write cursor (anchored `kDefaultLeadFrames` ahead of HDA LPIB,
/// with automatic underrun catch-up, stale-horizon clearing, wrap-around,
/// master gain, and saturating-add composition across concurrent producers).
/// Returns the frames taken; fewer than asked when the ring is full, on a USB
/// device too. The caller sleeps and writes the rest later.
duetos::u32 WritePcmProducer(duetos::u32 producer_id, const duetos::i16* samples, duetos::u32 frame_count);

/// Mix `frame_count` frames of S16LE-stereo PCM on behalf of `owner_pid`,
/// reusing the producer cursor slot of its `stream` (or acquiring /
/// LRU-evicting one when the table is full), whichever output is active. Takes
/// what fits and returns that count; 0 for a stream id out of range. Used by
/// `SYS_AUDIO_WRITE`.
duetos::u32 WritePcmForOwner(duetos::u64 owner_pid, const duetos::i16* samples, duetos::u32 frame_count,
                             duetos::u32 stream = 0);

/// Frames `owner_pid` has written to `stream` and the active output has not
/// played yet. Any task context; takes the mixer lock.
duetos::u32 QueuedFramesForOwner(duetos::u64 owner_pid, duetos::u32 stream = 0);

/// Frames `producer_id` has in the USB device's ring and the device has not
/// taken yet; 0 for a free slot or when USB is not the output (on HD Audio
/// compare GetProducerCursorInfo with StreamPos). Any task context; takes the
/// mixer lock.
duetos::u32 UsbQueuedFramesForProducer(duetos::u32 producer_id);

/// Release every per-process audio resource owned by `owner_pid`: its mixer
/// producer cursor slots, its owner-mixer entry and its capture read cursor
/// (`ReleaseCaptureReaderForOwner`). Called on process teardown
/// (`kernel/proc/process.cpp`) so exiting processes leave no stale slots and
/// the microphone stops with its last recorder. Returns the number of
/// producer slots released.
duetos::u32 ReleaseProducersForOwner(duetos::u64 owner_pid);

// ---------------------------------------------------------------------------
// HDA capture / input stream surface
// ---------------------------------------------------------------------------

/// Bring up the HDA capture/input DMA stream (`StreamDirection::Input`),
/// BDL + ring buffer, and best-effort codec ADC input path. Idempotent.
::duetos::core::Result<void> CaptureInit();

/// Tear down the HDA capture stream and free its DMA buffers. Idempotent.
::duetos::core::Result<void> CaptureShutdown();

/// Start / stop the HDA input stream descriptor (RUN=1 / RUN=0).
::duetos::core::Result<void> CaptureStart();
::duetos::core::Result<void> CaptureStop();

/// True iff `CaptureInit` succeeded and the input stream DMA ring is armed.
bool CaptureIsActive();

/// True iff `CaptureInit` configured a codec ADC→pin input path.
bool CaptureCodecRouted();

/// Current HDA input stream DMA position in bytes (DPIB with LPIB fallback).
duetos::u32 CaptureStreamPos();

/// Total frames the capture buffer ring holds (`kCaptureBufferFrames`).
duetos::u32 CaptureBufferFrames();

/// Zero the capture ring and reset read/write cursors.
void CaptureWriteSilence();

/// Read up to `max_frames` of captured S16LE-stereo PCM for `owner_pid`
/// (syncing live HDA input DMA position first when running). Every owner
/// reads the shared capture ring through its own cursor
/// (`audio_capture_readers.h`), acquired on its first read at the current
/// write position, so concurrent recorders each get the full stream. Returns
/// 0 when capture is inactive or all reader slots are taken.
duetos::u32 ReadCapturePcmS16Stereo(duetos::u64 owner_pid, duetos::i16* out_samples, duetos::u32 max_frames);

/// Release `owner_pid`'s capture read cursor; stops the input stream when it
/// was the last recorder. Returns true iff a cursor was released.
// GAP: a recorder that stops reading but stays alive keeps its cursor and the
// microphone running until it exits (no capture-close syscall) — revisit when
// the audio ABI grows an explicit capture open/close pair.
bool ReleaseCaptureReaderForOwner(duetos::u64 owner_pid);

/// Inject synthetic/loopback S16LE-stereo PCM frames into the capture ring
/// (used by boot self-test and loopback verification when no physical mic
/// codec is present).
duetos::u32 WriteCaptureTestPattern(const duetos::i16* samples, duetos::u32 frame_count);

/// Fill the entire buffer with a `freq_hz` sine wave at amplitude
/// `amplitude_q15` (peak absolute value out of 32767). Convenience
/// for system-tone producers and the self-test. amplitude_q15 = 0
/// is equivalent to WriteSilence(). Frequency is rounded to the
/// nearest integer cycle that fits the buffer to avoid clicks at
/// the loop boundary.
void WriteSine(duetos::u32 freq_hz, duetos::u16 amplitude_q15);

/// Master output volume, 0..100 percent (clamped). Applied as a gain to
/// every producer sample written via the WritePcm* paths; the stored
/// level survives mute/un-mute. Default 80. GAP: applied at write time
/// (no kernel hook on the HDA DMA read), and the audible result is
/// unverified on this host (DuetOS audio is QEMU-smoke-only, never heard)
/// — revisit on real HDA hardware.
void AudioSetMasterVolume(duetos::u8 pct);
duetos::u8 AudioGetMasterVolume();

/// Mute / un-mute. While muted the applied gain is 0 regardless of the
/// stored master volume.
void AudioSetMuted(bool muted);
bool AudioIsMuted();

/// Snapshot of an active audio producer stream for the Control Center
/// per-PID mixer.
struct AudioOwnerMixerEntry
{
    duetos::u64 pid;
    char name[24];
    duetos::u8 volume_pct; // 0..100
    bool muted;
    duetos::u8 abi_kind; // 0=Duet, 1=Pe64, 2=Elf
};

/// Optional label/ABI hint recorded for `owner_pid` (e.g. from window creation).
void AudioRegisterOwnerLabel(duetos::u64 owner_pid, const char* name, duetos::u8 abi_kind);

/// Populate `out[0..min(written, max_entries))` with active audio streams.
duetos::u32 AudioListOwnerMixers(AudioOwnerMixerEntry* out, duetos::u32 max_entries);

/// Set per-PID stream volume (`0..100`) combined multiplicatively with master volume.
bool AudioSetOwnerVolume(duetos::u64 owner_pid, duetos::u8 volume_pct);

/// Set or toggle per-PID stream mute flag.
bool AudioSetOwnerMute(duetos::u64 owner_pid, bool muted);
bool AudioToggleOwnerMute(duetos::u64 owner_pid);

/// Query effective per-PID volume scaling `[0..100]` and mute state.
duetos::u8 AudioEffectiveOwnerVolume(duetos::u64 owner_pid, bool* out_muted);

/// Output device backend selector (Intel HDA analog, USB Audio Class 1.0/2.0,
/// or Intel HDA HDMI/DisplayPort digital audio).
enum class AudioOutputBackend : duetos::u8
{
    Hda = 0,
    UsbAudio = 1,
    HdaHdmi = 2,
};

/// Resolve the effective output backend given the operator preference and
/// live hardware availability. Automatically falls back to `Hda` if the
/// active USB Audio or HDA HDMI/DP sink is hot-unplugged, or uses `UsbAudio`
/// when HDA is absent and USB Audio is attached.
constexpr AudioOutputBackend AudioResolveEffectiveBackend(AudioOutputBackend preferred, bool hda_active,
                                                          bool usb_audio_active, bool hda_hdmi_active = false)
{
    if (preferred == AudioOutputBackend::UsbAudio)
        return usb_audio_active ? AudioOutputBackend::UsbAudio : AudioOutputBackend::Hda;
    if (preferred == AudioOutputBackend::HdaHdmi)
    {
        if (hda_hdmi_active)
            return AudioOutputBackend::HdaHdmi;
        if (hda_active)
            return AudioOutputBackend::Hda;
        return usb_audio_active ? AudioOutputBackend::UsbAudio : AudioOutputBackend::Hda;
    }
    if (!hda_active && usb_audio_active)
        return AudioOutputBackend::UsbAudio;
    return AudioOutputBackend::Hda;
}

/// Live capability snapshot for the active output endpoint (`Hda`, `HdaHdmi`,
/// or `UsbAudio`).
struct AudioEndpointCaps
{
    bool valid;
    AudioOutputBackend backend;
    duetos::u32 active_sample_rate_hz;
    duetos::u32 preferred_sample_rate_hz;
    duetos::u8 max_channels;
    duetos::u8 active_channels;
    duetos::u8 bits_per_sample;
    bool supports_volume_control;
    bool supports_mute_control;
    bool supports_uac2_clock;
    bool hdmi_eld_valid;
    bool hdmi_hdcp;
    duetos::u8 volume_pct;
    bool muted;
    char name[24];
};

/// Select the preferred audio output backend (`Hda`, `UsbAudio`, or `HdaHdmi`).
/// Selecting `UsbAudio` fails (returns false) if no playback-capable USB Audio
/// device is currently attached; selecting `HdaHdmi` fails if no HDMI/DP pin
/// has valid PD+ELDV.
bool AudioSetOutputBackend(AudioOutputBackend backend);

/// Re-evaluate the active output backend after a hotplug or unplug event
/// (registered with `hda::HdaSetHdmiHotplugCallback` during `Init()`).
/// Invokes `AudioSetOutputBackend()` to fall back when the selected backend
/// becomes unavailable or to select HDMI/DP / USB Audio when analog HDA is
/// unrouted.
void AudioOnOutputDeviceChange();

/// Effective currently-active output backend (reflects automatic fallback
/// to `Hda` if a selected USB Audio or HDMI/DP sink is hot-unplugged).
AudioOutputBackend AudioGetOutputBackend();

/// True iff a playback-capable USB Audio Class 1.0/2.0 device is attached.
bool AudioIsUsbAudioAvailable();

/// True iff a connected HDA HDMI/DP digital audio sink with valid PD+ELDV is
/// available.
bool AudioIsHdaHdmiAvailable();

/// Populate `*out` with live capabilities of the currently active output
/// endpoint. Returns false if `out == nullptr` or no backend is active.
bool AudioGetActiveEndpointCapabilities(AudioEndpointCaps* out);

/// Request a live output sample rate on the active endpoint:
///   - `UsbAudio`: clamps/validates against parsed UAC 2.0 clock ranges,
///     stages `CS_SAM_FREQ_CONTROL` `SET CUR`, and updates `UsbAudioIsochPacer`.
///   - `HdaHdmi`: validates against cached ELD v2 LPCM SADs (falling back to
///     `HdaEldBestLpcmRate`) and re-dispatches HDA HDMI codec verbs.
///   - `Hda`: returns the fixed 48 kHz analog mixer rate when active.
/// Returns the applied sample rate in Hz, or 0 on failure / inactive backend.
duetos::u32 AudioRequestSampleRate(duetos::u32 sample_rate_hz);

/// Current active output sample rate in Hz (`kSampleRateHz` by default).
duetos::u32 AudioGetActiveSampleRate();

/// Convert arbitrary interleaved S16LE input PCM (`src_channels` in 1..8,
/// `src_rate_hz` in [8000, 384000] Hz) using `hda_hdmi`'s fixed-point
/// ITU-R BS.775 downmixer and 4-point Hermite resampler, and mix the resulting
/// stereo frames into the active mixer ring (at `frame_offset`) or active UAC
/// 2.0 playback ring. Returns output stereo frames written.
duetos::u32 AudioWritePcmConverted(const duetos::i16* samples, duetos::u32 frame_count, duetos::u32 src_rate_hz,
                                   duetos::u8 src_channels, duetos::u32 frame_offset = 0u);

#if defined(DUETOS_HOST_TEST)
/// Reset audio backend state for hosted tests, optionally activating a host
/// backing buffer for the 48 kHz stereo S16LE mixer ring and/or an armed,
/// stopped capture ring (zero real HDA MMIO).
void AudioHostTestReset(bool activate_hda_ring = true, bool activate_capture_ring = false);

/// Read-only view of the host-test 48 kHz stereo S16LE mixer ring
/// (`kBufferFrames * kChannels` samples), or nullptr if not activated.
const duetos::i16* AudioHostTestMixerRing();
#endif

/// Tear down: stop the stream, free DMA, clear state. Idempotent.
::duetos::core::Result<void> Shutdown();

/// Boot self-test. Runs after `Init` would have been called. Pure
/// state-machine exercise — does not call Start (which would play
/// audio that's unwanted on a headless CI boot). Verifies:
///   - WriteSilence zeros the buffer (read-back through the
///     direct-map alias).
///   - WriteSine yields non-zero samples at the expected period.
///   - BufferFrames is consistent with kBufferFrames.
/// Emits `[audio-selftest] PASS` on success.
void SelfTest();

/// One pass of the playback service, at least every kBufferFrames / 2 frames
/// while the stream runs: played frames become silence, and the stream stops
/// after kIdleStopFrames without queued sound. Returns whether it still runs.
/// Task context.
bool AudioServicePlayback();

} // namespace duetos::subsystems::audio
