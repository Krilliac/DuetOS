#include "accessibility/speech_synth.h"

namespace duetos::accessibility::speech
{

const char* SpeechPhonemeName(Phoneme) noexcept
{
    return "";
}

u32 SpeechTextToUnits(const char*, SpeechUnit*, u32) noexcept
{
    return 0u;
}

} // namespace duetos::accessibility::speech
