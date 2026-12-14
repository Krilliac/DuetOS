#pragma once

#include "subsystems/audio/audio_backend.h"
#include "util/types.h"

/*
 * DuetOS — per-owner capture read cursors (pure constexpr, host-testable).
 *
 * The HDA input DMA fills ONE capture ring (`AudioCaptureRingState` tracks
 * its unwrapped write position). Every recording process reads that ring
 * through its OWN read cursor here, so two recorders each receive the whole
 * stream: one reader cannot drain, skip or starve another reader's audio.
 *
 * Rules:
 *   - A reader slot is acquired on the owner's first read and starts at the
 *     ring's current write position: a new recorder gets no backlog captured
 *     before it asked.
 *   - A reader that falls more than one ring behind snaps forward to the
 *     oldest frame still in the ring and counts an overrun (its own counter).
 *   - The table never evicts: when all `kMaxCaptureReaders` slots are taken a
 *     new owner reads 0 frames until a recorder exits. An authorized recorder
 *     must not lose its stream because another process started recording.
 *   - When the ring is re-initialised (write position back to 0), every
 *     reader cursor is reset with it (`CaptureReadersResetCursors`).
 *
 * Context: the backend calls every helper here with `g_capture_lock` held;
 * the helpers themselves take no locks and do not allocate.
 */

namespace duetos::subsystems::audio
{

// GAP: fixed 8 concurrent recorders and no eviction; a ninth recorder reads
// 0 frames until one exits — revisit if a workload needs more recorders.
inline constexpr duetos::u32 kMaxCaptureReaders = 8;
inline constexpr duetos::u32 kInvalidCaptureReader = 0xFFFFFFFFu;

struct AudioCaptureReader
{
    bool used;
    duetos::u64 owner_pid;
    duetos::u64 read_abs_frame;
    duetos::u32 overrun_count;
};

struct AudioCaptureReaderTable
{
    AudioCaptureReader slots[kMaxCaptureReaders];
};

/// Find `owner_pid`'s reader slot, or acquire a free one whose cursor starts
/// at the ring's current write position. Returns `kInvalidCaptureReader` when
/// the table is full (no eviction) or an argument is null.
constexpr duetos::u32 CaptureReaderFindOrAcquire(AudioCaptureReaderTable* table, const AudioCaptureRingState* ring,
                                                 duetos::u64 owner_pid)
{
    if (table == nullptr || ring == nullptr)
        return kInvalidCaptureReader;
    duetos::u32 free_slot = kInvalidCaptureReader;
    for (duetos::u32 i = 0; i < kMaxCaptureReaders; ++i)
    {
        if (table->slots[i].used)
        {
            if (table->slots[i].owner_pid == owner_pid)
                return i;
        }
        else if (free_slot == kInvalidCaptureReader)
        {
            free_slot = i;
        }
    }
    if (free_slot == kInvalidCaptureReader)
        return kInvalidCaptureReader;
    table->slots[free_slot] = {
        .used = true,
        .owner_pid = owner_pid,
        .read_abs_frame = ring->write_abs_frame,
        .overrun_count = 0,
    };
    return free_slot;
}

/// Copy up to `max_frames` frames the reader has not seen yet from the shared
/// ring into `dst_samples`, advancing only this reader's cursor. The shared
/// ring state is read, never written.
constexpr duetos::u32 CaptureReaderRead(AudioCaptureReader* reader, const AudioCaptureRingState* ring,
                                        const duetos::i16* ring_samples, duetos::i16* dst_samples,
                                        duetos::u32 max_frames)
{
    if (reader == nullptr || !reader->used || ring == nullptr || ring_samples == nullptr || dst_samples == nullptr ||
        max_frames == 0 || ring->buffer_frames == 0 || ring->write_abs_frame <= reader->read_abs_frame)
        return 0;
    if (ring->write_abs_frame - reader->read_abs_frame > ring->buffer_frames)
    {
        reader->read_abs_frame = ring->write_abs_frame - ring->buffer_frames;
        ++reader->overrun_count;
    }
    const duetos::u64 avail = ring->write_abs_frame - reader->read_abs_frame;
    const duetos::u32 to_read =
        (static_cast<duetos::u64>(max_frames) <= avail) ? max_frames : static_cast<duetos::u32>(avail);
    for (duetos::u32 f = 0; f < to_read; ++f)
    {
        const duetos::u32 src_frame = static_cast<duetos::u32>((reader->read_abs_frame + f) % ring->buffer_frames);
        const duetos::u32 src_idx = src_frame * kChannels;
        const duetos::u32 dst_idx = f * kChannels;
        dst_samples[dst_idx + 0] = ring_samples[src_idx + 0];
        dst_samples[dst_idx + 1] = ring_samples[src_idx + 1];
    }
    reader->read_abs_frame += to_read;
    return to_read;
}

/// Release `owner_pid`'s reader slot. Returns true iff a slot was freed.
constexpr bool CaptureReaderRelease(AudioCaptureReaderTable* table, duetos::u64 owner_pid)
{
    if (table == nullptr)
        return false;
    for (duetos::u32 i = 0; i < kMaxCaptureReaders; ++i)
    {
        if (table->slots[i].used && table->slots[i].owner_pid == owner_pid)
        {
            table->slots[i] = {};
            return true;
        }
    }
    return false;
}

/// Number of live reader slots.
constexpr duetos::u32 CaptureReaderCount(const AudioCaptureReaderTable* table)
{
    if (table == nullptr)
        return 0;
    duetos::u32 count = 0;
    for (duetos::u32 i = 0; i < kMaxCaptureReaders; ++i)
    {
        if (table->slots[i].used)
            ++count;
    }
    return count;
}

/// Re-align every live reader with a re-initialised ring (write position
/// `write_abs_frame`, normally 0). Keeps the slots; drops unread frames.
constexpr void CaptureReadersResetCursors(AudioCaptureReaderTable* table, duetos::u64 write_abs_frame)
{
    if (table == nullptr)
        return;
    for (duetos::u32 i = 0; i < kMaxCaptureReaders; ++i)
    {
        if (table->slots[i].used)
            table->slots[i].read_abs_frame = write_abs_frame;
    }
}

} // namespace duetos::subsystems::audio
