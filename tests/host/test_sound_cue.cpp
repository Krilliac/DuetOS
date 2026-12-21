// Covers kernel/drivers/video/sound_cue.cpp.
//
// A UI sound cue is raised from inside the compositor lock (every warning,
// error and success toast), so it must never wait out its own tone. The
// fake speaker below records how long a caller would have been held by the
// blocking beep.

#include "drivers/audio/pcspk.h"
#include "drivers/video/sound_cue.h"

#include "host_test_helper.h"

using duetos::u32;

namespace
{
u32 g_blocking_beeps = 0;
u32 g_blocked_ms = 0;
} // namespace

namespace duetos::drivers::audio
{
bool PcSpeakerBeep(u32, u32 duration_ms)
{
    ++g_blocking_beeps;
    g_blocked_ms += duration_ms;
    return true;
}
} // namespace duetos::drivers::audio

namespace
{

void CuesNeverHoldTheCaller()
{
    using namespace duetos::drivers::video;
    SoundCueError();
    SoundCueChime();
    SoundCueAlarm();
    SoundCueClick();
    EXPECT_EQ(g_blocking_beeps, 0u);
    EXPECT_EQ(g_blocked_ms, 0u);
}

} // namespace

int main()
{
    CuesNeverHoldTheCaller();
    return ::duetos_host_test::finish_main("sound_cue");
}
