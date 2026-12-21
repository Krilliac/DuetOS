#include "host_test_helper.h"

#include "proc/process.h"
#include "syscall/audio_capture_policy.h"

namespace
{

using namespace duetos::core;
using namespace duetos_host_test;

void TestAudioCapturePolicyAndProfiles()
{
    EXPECT_EQ(static_cast<duetos::u32>(kCapAudioCapture), 14u);
    EXPECT_EQ(static_cast<duetos::u32>(kCapCount), 15u);

    // Microphone capture must NOT ride on kCapInput.
    EXPECT_FALSE(AudioCaptureAllowedForCaps(0ULL));
    EXPECT_FALSE(AudioCaptureAllowedForCaps(1ULL << static_cast<duetos::u32>(kCapInput)));
    EXPECT_TRUE(AudioCaptureAllowedForCaps(1ULL << static_cast<duetos::u32>(kCapAudioCapture)));

    // Trusted profile includes kCapAudioCapture; empty and user-launch do not.
    EXPECT_TRUE(CapSetHas(CapSetTrusted(), kCapAudioCapture));
    EXPECT_FALSE(CapSetHas(CapSetEmpty(), kCapAudioCapture));
    EXPECT_FALSE(CapSetHas(CapSetUserLaunch(), kCapAudioCapture));
    EXPECT_TRUE(AudioCaptureAllowedForCaps(CapSetTrusted().bits));
    EXPECT_FALSE(AudioCaptureAllowedForCaps(CapSetUserLaunch().bits));
}

} // namespace

int main()
{
    TestAudioCapturePolicyAndProfiles();
    return finish_main("audio_capture_cap");
}
