#pragma once

#include "accessibility/speech_synth.h"
#include "util/types.h"

/*
 * DuetOS - Narrator speech output: which line is spoken, and the task that
 * speaks it.
 *
 * The narrator drain (i18n/live_ui_hooks.cpp) posts text with `SpeechSay`,
 * which copies it into a small queue and returns; it never waits, so it is
 * safe under CompositorLock and from the keyboard reader. One worker task
 * synthesises 10 ms at a time and mixes it into the audio backend.
 *
 * A new line cuts off the one being spoken: what the user does now matters
 * more than what is still being read. One exception: a line that is not
 * urgent waits until an urgent (assertive) one has been spoken.
 *
 * While the login gate is up nothing is spoken or queued, whoever posts it:
 * the session behind the gate must not be read out to whoever stands in front
 * of it.
 *
 * Cost: nothing until the first line is posted (no task, no memory beyond
 * the static buffers). After that the worker sleeps on a wait queue, and it
 * gives its mixer slot and the audio stream back shortly after the last line.
 *
 * Locking: one leaf spinlock guards the queue and the settings. It is never
 * held while synthesising, writing audio, waking or creating the task.
 */

namespace duetos::accessibility::speech
{

inline constexpr u32 kSpeechLineCap = 128u;
inline constexpr u32 kSpeechQueueLines = 8u;

/// Queue `text` (copied, cut to `kSpeechLineCap`). `starts_line` marks the
/// first utterance of a new narration and cuts off older speech; the
/// utterances that belong to the same narration follow with it false. Task
/// context; does not block.
void SpeechSay(const char* text, bool assertive, bool starts_line);

/// Be quiet now: cut off the current line and wipe everything queued. Used
/// when the narrator is turned off and when the session is locked or ended.
/// Task context; does not block.
void SpeechStop();

/// Speaking rate in percent of normal, clamped to
/// kSpeechRateMinPct..kSpeechRateMaxPct. Applies from the next line.
void SpeechSetRate(u32 pct);
[[nodiscard]] u32 SpeechRate();

/// Narrator loudness 0..100, on top of the system volume. 0 turns speech off
/// and leaves the captions. Applies from the next line.
void SpeechSetVolume(u32 pct);
[[nodiscard]] u32 SpeechVolume();

/// The worker's side of the queue; also what the host tests drive. Plain
/// data, owned by one task.
struct SpeechPlayer
{
    SpeechSynth synth;
    u64 cut_seen;
    bool speaking;
};

/// Write the next samples to speak: finishes a cut-off line with a short
/// fade, then goes on with the next queued one. Returns the sample count,
/// 0 when there is nothing to say.
u32 SpeechPull(SpeechPlayer* player, i16* out, u32 frames);

/// Utterances waiting to be spoken (not counting the current one).
[[nodiscard]] u32 SpeechPending();

} // namespace duetos::accessibility::speech
