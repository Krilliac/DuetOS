#include "accessibility/speech_synth.h"

namespace duetos::accessibility::speech
{

bool SpeechSynthBegin(SpeechSynth*, const char*, const SpeechVoice&) noexcept
{
    return false;
}

u32 SpeechSynthRender(SpeechSynth*, i16*, u32) noexcept
{
    return 0u;
}

void SpeechSynthCut(SpeechSynth*) noexcept {}

bool SpeechSynthSelfTest(SpeechSynth*) noexcept
{
    return false;
}

} // namespace duetos::accessibility::speech
