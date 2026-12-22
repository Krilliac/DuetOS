#include "accessibility/speech_output.h"

namespace duetos::accessibility::speech
{

void SpeechSay(const char*, bool, bool) {}
void SpeechStop() {}
void SpeechSetRate(u32) {}
void SpeechSetVolume(u32) {}

u32 SpeechRate()
{
    return 100u;
}

u32 SpeechVolume()
{
    return 100u;
}

u32 SpeechPull(SpeechPlayer*, i16*, u32)
{
    return 0u;
}

u32 SpeechPending()
{
    return 0u;
}

} // namespace duetos::accessibility::speech
