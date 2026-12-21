// Covers kernel/drivers/video/sound_cue.cpp.
//
// A UI sound cue is raised from inside the compositor lock (every warning,
// error and success toast), so it must never wait out its own tone. The
// fake speaker below records how long a caller would have been held by the
// blocking beep, and the gate on/off edges made by the cue timer.

#include "drivers/audio/pcspk.h"
#include "drivers/video/sound_cue.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/cyclic.h"

#include "host_test_helper.h"

#include <vector>

using duetos::u32;
using duetos::u64;

namespace
{
u32 g_blocking_beeps = 0;
u32 g_blocked_ms = 0;
u64 g_tick = 1000;
u32 g_tone_hz = 0; // 0 = speaker gated off
std::vector<u32> g_tones;
duetos::time::CyclicFn g_timer_fn = nullptr;
void* g_timer_arg = nullptr;
u32 g_registrations = 0;
int g_locks_held = 0;
} // namespace

namespace duetos::drivers::audio
{
bool PcSpeakerBeep(u32, u32 duration_ms)
{
    ++g_blocking_beeps;
    g_blocked_ms += duration_ms;
    return true;
}
bool PcSpeakerStart(u32 freq_hz)
{
    g_tone_hz = freq_hz;
    g_tones.push_back(freq_hz);
    return true;
}
void PcSpeakerStop()
{
    g_tone_hz = 0;
}
} // namespace duetos::drivers::audio

namespace duetos::sched
{
u64 SchedNowTicks()
{
    return g_tick;
}
} // namespace duetos::sched

namespace duetos::time
{
CyclicId CyclicRegister(CyclicLevel level, u64 interval_ticks, CyclicFn fn, void* arg, const char*)
{
    // The tick callback takes a spinlock and must run every tick.
    EXPECT_TRUE(level == CyclicLevel::Lock);
    EXPECT_EQ(interval_ticks, 1ull);
    g_timer_fn = fn;
    g_timer_arg = arg;
    ++g_registrations;
    return 1;
}
} // namespace duetos::time

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    ++g_locks_held;
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    --g_locks_held;
}
} // namespace duetos::sync

namespace
{

// One scheduler tick (10 ms) elapses and the timer IRQ runs.
void Tick(u32 count)
{
    for (u32 i = 0; i < count; ++i)
    {
        ++g_tick;
        if (g_timer_fn != nullptr)
            g_timer_fn(g_timer_arg);
    }
}

void CuesAreSilentBeforeTheTimerExists()
{
    using namespace duetos::drivers::video;
    SoundCueError();
    EXPECT_EQ(g_tone_hz, 0u);
    EXPECT_EQ(g_tones.size(), 0u);
}

void CuesNeverHoldTheCaller()
{
    using namespace duetos::drivers::video;
    SoundCueError();
    SoundCueChime();
    SoundCueAlarm();
    SoundCueClick();
    EXPECT_EQ(g_blocking_beeps, 0u);
    EXPECT_EQ(g_blocked_ms, 0u);
    Tick(100);
}

void TimerEndsTheTone()
{
    using namespace duetos::drivers::video;
    g_tones.clear();
    SoundCueError(); // 220 Hz, 150 ms
    EXPECT_EQ(g_tone_hz, 220u);
    Tick(14);
    EXPECT_EQ(g_tone_hz, 220u);
    Tick(1);
    EXPECT_EQ(g_tone_hz, 0u);
    Tick(50);
    EXPECT_EQ(g_tones.size(), 1u);
}

void ChimePlaysBothNotesFromTheTimer()
{
    using namespace duetos::drivers::video;
    g_tones.clear();
    SoundCueChime(); // 440 Hz then 660 Hz, 100 ms each
    EXPECT_EQ(g_tone_hz, 440u);
    Tick(10);
    EXPECT_EQ(g_tone_hz, 660u);
    Tick(10);
    EXPECT_EQ(g_tone_hz, 0u);
    EXPECT_EQ(g_tones.size(), 2u);
}

void BurstIsOneCue()
{
    using namespace duetos::drivers::video;
    g_tones.clear();
    SoundCueError();
    SoundCueError();
    SoundCueAlarm();
    Tick(100);
    EXPECT_EQ(g_tones.size(), 1u);
    EXPECT_EQ(g_tone_hz, 0u);
    SoundCueAlarm(); // the speaker is free again
    EXPECT_EQ(g_tone_hz, 880u);
    Tick(20);
    EXPECT_EQ(g_tone_hz, 0u);
}

void MuteStartsNothingButLetsAToneEnd()
{
    using namespace duetos::drivers::video;
    g_tones.clear();
    SoundCueError();
    SoundCueSetEnabled(false);
    Tick(20);
    EXPECT_EQ(g_tone_hz, 0u);
    SoundCueChime();
    EXPECT_EQ(g_tones.size(), 1u);
    SoundCueSetEnabled(true);
}

} // namespace

int main()
{
    CuesAreSilentBeforeTheTimerExists();
    duetos::drivers::video::SoundCueInit();
    duetos::drivers::video::SoundCueInit();
    EXPECT_EQ(g_registrations, 1u);
    CuesNeverHoldTheCaller();
    TimerEndsTheTone();
    ChimePlaysBothNotesFromTheTimer();
    BurstIsOneCue();
    MuteStartsNothingButLetsAToneEnd();
    EXPECT_EQ(g_locks_held, 0);
    return ::duetos_host_test::finish_main("sound_cue");
}
