// Deep-pass A-S7 / B-S4: SYS_AUDIO_READ (microphone capture) must be
// capability-gated. Compiles DoAudioRead verbatim from
// kernel/syscall/audio_syscall.cpp via host_kernel_function.
//
// SYS_AUDIO_READ is Dynamic with a zero gate mask, so SyscallGate admits every
// process and the handler is the only policy point. Before the fix any process
// could call it: DoAudioRead called CaptureStart (switching the microphone on)
// and drained the shared capture ring. The handler now requires kCapInput (the
// cap for keylogger-class global input polling) and checks it before
// CaptureStart; a denial returns 0 frames and is counted as a sandbox denial.
//
// The audio backend, the current process and the uaccess copy are recording
// fakes.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/audio/audio_backend.h"
#include "syscall/audio_syscall.h"

#include <cstring>

namespace
{
using duetos::i16;
using duetos::u32;
using duetos::u64;

duetos::core::Process g_proc{};
duetos::core::Process* g_current = nullptr;
duetos::core::CapSet g_caps{};
u32 g_capture_start_calls = 0;
u32 g_capture_reads = 0;
u64 g_denials = 0;
duetos::core::Cap g_last_denied = duetos::core::kCapNone;
bool g_capture_active = true;
} // namespace

namespace duetos::core
{
Process* CurrentProcess()
{
    return g_current;
}
bool ProcessHasCap(const Process* process, Cap cap)
{
    return process != nullptr && CapSetHas(g_caps, cap);
}
u64 RecordSandboxDenial(Cap cap)
{
    g_last_denied = cap;
    return ++g_denials;
}
} // namespace duetos::core

namespace duetos::mm
{
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || kernel_src == nullptr)
        return false;
    std::memcpy(user_dst, kernel_src, static_cast<std::size_t>(len));
    return true;
}
} // namespace duetos::mm

namespace duetos::subsystems::audio
{
bool CaptureIsActive()
{
    return g_capture_active;
}
::duetos::core::Result<void> CaptureStart()
{
    ++g_capture_start_calls;
    return {};
}
u32 ReadCapturePcmS16Stereo(i16* out_samples, u32 max_frames)
{
    ++g_capture_reads;
    // Pretend the microphone holds a recognisable 4-frame burst.
    const u32 frames = (max_frames < 4) ? max_frames : 4;
    for (u32 i = 0; i < frames * kChannels; ++i)
        out_samples[i] = static_cast<i16>(0x5A5A);
    return frames;
}
} // namespace duetos::subsystems::audio

namespace duetos::core
{
#include "audio_read_handler.inc"
} // namespace duetos::core

namespace
{
using namespace duetos;

void Reset(core::CapSet caps, bool with_process = true)
{
    g_caps = caps;
    g_current = with_process ? &g_proc : nullptr;
    g_capture_start_calls = 0;
    g_capture_reads = 0;
    g_denials = 0;
    g_last_denied = core::kCapNone;
    g_capture_active = true;
}

u64 CallRead(void* dst, u64 len)
{
    arch::TrapFrame frame{};
    frame.rdi = reinterpret_cast<u64>(dst);
    frame.rsi = len;
    frame.rax = 0xFFFFFFFFull;
    core::DoAudioRead(&frame);
    return frame.rax;
}

void TestCaplessCallerDenied()
{
    Reset(core::CapSetEmpty());
    alignas(4) unsigned char buf[64];
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(CallRead(buf, sizeof(buf)), 0ull);
    // The microphone must never be switched on for a denied caller...
    EXPECT_EQ(g_capture_start_calls, 0u);
    // ...nor the shared capture ring drained.
    EXPECT_EQ(g_capture_reads, 0u);
    EXPECT_EQ(buf[0], 0u);
    EXPECT_EQ(g_denials, 1ull);
    EXPECT_EQ(g_last_denied, core::kCapInput);
}

void TestUserLaunchProfileDenied()
{
    // SEC-008 user-launch profile (Files double-click): no kCapInput.
    Reset(core::CapSetUserLaunch());
    alignas(4) unsigned char buf[64] = {};
    EXPECT_EQ(CallRead(buf, sizeof(buf)), 0ull);
    EXPECT_EQ(g_capture_start_calls, 0u);
    EXPECT_EQ(g_capture_reads, 0u);
    EXPECT_EQ(g_denials, 1ull);
}

void TestNoProcessDenied()
{
    Reset(core::CapSetTrusted(), /*with_process=*/false);
    alignas(4) unsigned char buf[64] = {};
    EXPECT_EQ(CallRead(buf, sizeof(buf)), 0ull);
    EXPECT_EQ(g_capture_start_calls, 0u);
    EXPECT_EQ(g_capture_reads, 0u);
}

void TestInputCapAllowed()
{
    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapInput);
    Reset(caps);
    alignas(4) unsigned char buf[64] = {};
    EXPECT_EQ(CallRead(buf, sizeof(buf)), 4ull);
    EXPECT_EQ(g_capture_start_calls, 1u);
    EXPECT_EQ(buf[0], 0x5Au);
    EXPECT_EQ(g_denials, 0ull);

    Reset(core::CapSetTrusted());
    EXPECT_EQ(CallRead(buf, sizeof(buf)), 4ull);
    EXPECT_EQ(g_denials, 0ull);
}

} // namespace

int main()
{
    TestCaplessCallerDenied();
    TestUserLaunchProfileDenied();
    TestNoProcessDenied();
    TestInputCapAllowed();
    return duetos_host_test::finish_main("audio_capture_cap_deep");
}
