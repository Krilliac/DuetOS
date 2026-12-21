#include "drivers/video/sound_cue.h"

#include "drivers/audio/pcspk.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/cyclic.h"

namespace duetos::drivers::video
{

namespace
{
constinit bool g_enabled = true;

struct CueNote
{
    u16 freq_hz;
    u16 duration_ms;
};

constexpr u32 kMaxCueNotes = 2;

struct Cue
{
    CueNote notes[kMaxCueNotes];
    u32 count;
};

constexpr u32 kMsPerTick = 10; // scheduler runs at 100 Hz

// The cue being played. Guarded by g_cue_lock, which callers take from
// task context and the cue timer takes from the timer IRQ.
constinit sync::SpinLock g_cue_lock{};
constinit time::CyclicId g_cue_timer = time::kInvalidCyclicId;
constinit Cue g_cue = {};
constinit u32 g_note = 0;
constinit u64 g_note_end_tick = 0;
constinit bool g_playing = false;

void StartNoteLocked(u64 now)
{
    const CueNote& note = g_cue.notes[g_note];
    duetos::drivers::audio::PcSpeakerStart(note.freq_hz);
    g_note_end_tick = now + note.duration_ms / kMsPerTick;
}

// Every scheduler tick, from the timer IRQ: end the note that is due and
// start the next one, or gate the speaker off.
void CueTick(void*)
{
    sync::SpinLockGuard guard(g_cue_lock);
    if (!g_playing)
        return;
    const u64 now = sched::SchedNowTicks();
    if (now < g_note_end_tick)
        return;
    ++g_note;
    if (g_note < g_cue.count)
    {
        StartNoteLocked(now);
        return;
    }
    duetos::drivers::audio::PcSpeakerStop();
    g_playing = false;
}

void Play(const Cue& cue)
{
    if (!g_enabled)
        return;
    sync::SpinLockGuard guard(g_cue_lock);
    // Without the timer nothing would ever end the tone, so stay silent.
    // While a cue sounds, later ones are dropped: a burst is one cue.
    if (g_cue_timer == time::kInvalidCyclicId || g_playing)
        return;
    g_cue = cue;
    g_note = 0;
    g_playing = true;
    StartNoteLocked(sched::SchedNowTicks());
}

} // namespace

void SoundCueInit()
{
    if (g_cue_timer != time::kInvalidCyclicId)
        return;
    g_cue_timer = time::CyclicRegister(time::CyclicLevel::Lock, 1, &CueTick, nullptr, "sound-cue");
}

void SoundCueClick()
{
    Play({{{1000, 80}}, 1});
}

void SoundCueError()
{
    Play({{{220, 150}}, 1});
}

void SoundCueAlarm()
{
    Play({{{880, 200}}, 1});
}

void SoundCueChime()
{
    Play({{{440, 100}, {660, 100}}, 2});
}

void SoundCueSetEnabled(bool enabled)
{
    g_enabled = enabled;
}

bool SoundCueIsEnabled()
{
    return g_enabled;
}

} // namespace duetos::drivers::video
