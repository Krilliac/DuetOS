#pragma once

#include "util/types.h"

/*
 * UI sound cues — v0.
 *
 * Thin convenience layer over PcSpeakerBeep that maps named
 * UI events to their canonical tone+duration. Centralises the
 * decision so an alarm or error sound is consistent across
 * every consumer (Notes, Files, Clock alarm, dialog reject).
 *
 * A cue never waits for its own tone: the call gates the speaker
 * on and returns, and a scheduler-tick timer ends each note. It is
 * safe under the compositor lock. A cue raised while another is
 * sounding is dropped, so a burst of toasts is one beep. Before
 * `SoundCueInit` there is no timer and cues are silent.
 *
 * The g_enabled flag (default true) gates every cue so a
 * future Settings toggle can mute system sounds without
 * touching every call site. Toggling it doesn't affect any
 * tone already in flight — it just suppresses future calls.
 *
 * Context: kernel. Callable from any context; the internal spinlock
 * is IRQ-safe.
 */

namespace duetos::drivers::video
{

/// Register the timer that ends each cue's notes. Call once, after
/// `time::CyclicInstall`.
void SoundCueInit();

/// Soft "click" — register a UI commit (button press, menu
/// pick, scrollbar release). 80 ms, 1 kHz.
void SoundCueClick();

/// Reject buzz — fired on rejected operations (dialog cancel
/// on invalid input, "rename failed", "no FAT32 volume").
/// 150 ms, 220 Hz — distinctively low so it reads as "no".
void SoundCueError();

/// Alarm trigger — repeated short tones. Fired by Clock when
/// the alarm matches RTC. 200 ms total, 880 Hz.
void SoundCueAlarm();

/// Notification chime — fired alongside NotifyShow for
/// non-error toasts (boot welcome, screenshot saved). 100 ms
/// + 100 ms two-tone (440 Hz, 660 Hz).
void SoundCueChime();

/// Master mute. Toggled by the Settings Sound panel. Default
/// is true (sounds enabled).
void SoundCueSetEnabled(bool enabled);

/// Read the master mute state.
bool SoundCueIsEnabled();

} // namespace duetos::drivers::video
