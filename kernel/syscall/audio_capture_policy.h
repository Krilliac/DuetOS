#pragma once

#include "proc/process.h"
#include "util/types.h"

namespace duetos::core
{

/// Pure capability predicate for microphone capture (SYS_AUDIO_READ and the
/// capture ops 4..7, 9 of SYS_AUDIO_DEVICE_INFO). Split out of kCapInput so
/// callers that poll global input cannot implicitly record from the mic.
inline constexpr bool AudioCaptureAllowedForCaps(u64 effective_caps)
{
    return CapSetHas(CapSet{effective_caps}, kCapAudioCapture);
}

} // namespace duetos::core
