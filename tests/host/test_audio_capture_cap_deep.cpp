// Deep-pass A-S7 / B-S4 (+ review follow-up): microphone capture is
// capability-gated without killing ordinary capless apps. Compiles
// kernel/syscall/audio_syscall.cpp verbatim.
//
// Before the fix any process could call SYS_AUDIO_READ (Dynamic, zero gate
// mask): DoAudioRead called CaptureStart (switching the microphone on) and
// drained the shared capture ring. Now:
//   - capture requires kCapInput, checked before CaptureStart;
//   - a capless caller sees "no capture device" consistently: SYS_AUDIO_READ
//     returns 0 frames and SYS_AUDIO_DEVICE_INFO ops 4..7 and 9 report 0;
//   - the refusal is not counted toward the 100-denial kill threshold (and
//     the syscall stays Dynamic, so SyscallGate does not count it either),
//     because capture APIs poll: a per-call count killed winmm / WASAPI
//     capture loops in a capless app within seconds.
//
// The audio backend, the HDA controller table, the current process and the
// uaccess copies are recording fakes.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "drivers/audio/audio.h"
#include "log/klog.h"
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
u64 g_capture_read_owner = 0;
u64 g_denials = 0;
bool g_capture_active = true;
duetos::drivers::audio::AudioControllerInfo g_hda{};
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
u64 RecordSandboxDenial(Cap)
{
    return ++g_denials;
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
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
bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (kernel_dst == nullptr || user_src == nullptr)
        return false;
    std::memcpy(kernel_dst, user_src, static_cast<std::size_t>(len));
    return true;
}
} // namespace duetos::mm

namespace duetos::drivers::audio
{
u64 AudioControllerCount()
{
    return 1;
}
const AudioControllerInfo& AudioController(u64)
{
    g_hda.kind = AudioKind::Hda;
    return g_hda;
}
} // namespace duetos::drivers::audio

bool g_playback_active = false;
u64 g_write_owner = 0;
u32 g_write_stream = 0;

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
u32 ReadCapturePcmS16Stereo(u64 owner_pid, i16* out_samples, u32 max_frames)
{
    ++g_capture_reads;
    g_capture_read_owner = owner_pid;
    // Pretend the microphone holds a recognisable 4-frame burst.
    const u32 frames = (max_frames < 4) ? max_frames : 4;
    for (u32 i = 0; i < frames * kChannels; ++i)
        out_samples[i] = static_cast<i16>(0x5A5A);
    return frames;
}
u32 StreamPos()
{
    return 0x111;
}
u32 CaptureStreamPos()
{
    return 0x222;
}
u32 QueuedFramesForOwner(u64 owner_pid, u32 stream)
{
    return static_cast<u32>(owner_pid) * 10u + stream;
}
bool IsActive()
{
    return g_playback_active;
}
u32 WritePcmForOwner(u64 owner_pid, const i16*, u32 frame_count, u32 stream)
{
    g_write_owner = owner_pid;
    g_write_stream = stream;
    return frame_count;
}
::duetos::core::Result<void> Start()
{
    return {};
}
} // namespace duetos::subsystems::audio

namespace
{
using namespace duetos;

void Reset(core::CapSet caps, bool with_process = true)
{
    g_caps = caps;
    g_current = with_process ? &g_proc : nullptr;
    g_capture_start_calls = 0;
    g_capture_reads = 0;
    g_capture_read_owner = 0;
    g_denials = 0;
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

u64 CallInfo(u64 op)
{
    arch::TrapFrame frame{};
    frame.rdi = op;
    frame.rax = 0xFFFFFFFFull;
    core::DoAudioDeviceInfo(&frame);
    return frame.rax;
}

// Playback: the third argument of SYS_AUDIO_WRITE and the second of op 10 name
// one of the caller's own streams.
void TestPlaybackStreams()
{
    Reset(core::CapSetUserLaunch());
    g_proc.pid = 3;
    g_playback_active = true;
    alignas(4) unsigned char pcm[64] = {};
    arch::TrapFrame frame{};
    frame.rdi = reinterpret_cast<u64>(pcm);
    frame.rsi = sizeof(pcm);
    frame.rdx = 4;
    core::DoAudioWrite(&frame);
    EXPECT_EQ(frame.rax, 16ull);
    EXPECT_EQ(g_write_owner, 3ull);
    EXPECT_EQ(g_write_stream, 4u);
    frame.rdi = 10;
    frame.rsi = 4;
    core::DoAudioDeviceInfo(&frame);
    EXPECT_EQ(frame.rax, 1ull + 34ull);

    // No such stream: nothing is written, not even to stream 0.
    constexpr u64 kBad[] = {8, 1ull << 32};
    for (const u64 bad : kBad)
    {
        g_write_stream = 99;
        frame.rdi = reinterpret_cast<u64>(pcm);
        frame.rsi = sizeof(pcm);
        frame.rdx = bad;
        core::DoAudioWrite(&frame);
        EXPECT_EQ(frame.rax, 0ull);
        EXPECT_EQ(g_write_stream, 99u);
        frame.rdi = 10;
        frame.rsi = bad;
        core::DoAudioDeviceInfo(&frame);
        EXPECT_EQ(frame.rax, 0ull);
    }
    g_playback_active = false;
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
}

void TestCaplessSeesNoCaptureDevice()
{
    // SEC-008 user-launch profile (Files double-click): no kCapInput.
    Reset(core::CapSetUserLaunch());
    EXPECT_EQ(CallInfo(4), 0ull); // capture present?
    EXPECT_EQ(CallInfo(5), 0ull); // rate
    EXPECT_EQ(CallInfo(6), 0ull); // channels
    EXPECT_EQ(CallInfo(7), 0ull); // bits
    EXPECT_EQ(CallInfo(9), 0ull); // capture DMA position
    // Playback stays visible (playback is not gated).
    EXPECT_EQ(CallInfo(0), 1ull);
    EXPECT_EQ(CallInfo(8), 0x111ull);
}

void TestCaplessPollLoopIsNotKilled()
{
    // A winmm waveInAddBuffer / WASAPI pull loop polls SYS_AUDIO_READ. 200
    // polls must not push the process toward the 100-denial kill threshold.
    Reset(core::CapSetUserLaunch());
    alignas(4) unsigned char buf[64] = {};
    u64 total = 0;
    for (int i = 0; i < 200; ++i)
        total += CallRead(buf, sizeof(buf));
    EXPECT_EQ(total, 0ull);
    EXPECT_TRUE(g_denials < 2ull);
    EXPECT_EQ(g_capture_start_calls, 0u);
    EXPECT_EQ(g_capture_reads, 0u);
}

void TestNoProcessDenied()
{
    Reset(core::CapSetTrusted(), /*with_process=*/false);
    alignas(4) unsigned char buf[64] = {};
    EXPECT_EQ(CallRead(buf, sizeof(buf)), 0ull);
    EXPECT_EQ(g_capture_start_calls, 0u);
    EXPECT_EQ(g_capture_reads, 0u);
    EXPECT_EQ(CallInfo(4), 0ull);
}

void TestInputCapAllowed()
{
    // L20 (mic-shares-kcapinput): kCapInput alone must NOT grant mic capture.
    core::CapSet input_only = core::CapSetEmpty();
    core::CapSetAdd(input_only, core::kCapInput);
    Reset(input_only);
    g_proc.pid = 0x4242;
    alignas(4) unsigned char buf[64] = {};
    EXPECT_EQ(CallRead(buf, sizeof(buf)), 0ull);
    EXPECT_EQ(g_capture_start_calls, 0u);
    EXPECT_EQ(CallInfo(4), 0ull);

    core::CapSet caps = core::CapSetEmpty();
    core::CapSetAdd(caps, core::kCapAudioCapture);
    Reset(caps);
    g_proc.pid = 0x4242;
    EXPECT_EQ(CallRead(buf, sizeof(buf)), 4ull);
    EXPECT_EQ(g_capture_start_calls, 1u);
    // Capture is read through the calling process's own cursor.
    EXPECT_EQ(g_capture_read_owner, 0x4242ull);
    EXPECT_EQ(buf[0], 0x5Au);
    EXPECT_EQ(CallInfo(4), 1ull);
    EXPECT_EQ(CallInfo(5), static_cast<u64>(subsystems::audio::kSampleRateHz));
    EXPECT_EQ(CallInfo(9), 0x222ull);
    EXPECT_EQ(g_denials, 0ull);

    Reset(core::CapSetTrusted());
    EXPECT_EQ(CallRead(buf, sizeof(buf)), 4ull);
    EXPECT_EQ(g_denials, 0ull);
}

} // namespace

// The generated tables (from abi/native_syscalls.json) must keep
// SYS_AUDIO_READ Dynamic and out of the static SyscallGate table: a static
// row would make SyscallGate count every capless poll as a sandbox denial.
namespace w2c_gen
{
enum NativeSyscallId : duetos::u32
{
#define X(name, num) name = (num),
#include "syscall/syscall_names.def"
#undef X
};

struct CapRow
{
    NativeSyscallId id;
    duetos::u64 mask;
};
constexpr CapRow kCapRows[] = {
#define X(name, mask) {name, (mask)},
#include "syscall/cap_table.def"
#undef X
};

enum class Auth : duetos::u8
{
    Dynamic,
    Static,
};
struct IdlRow
{
    NativeSyscallId id;
    Auth auth;
    duetos::u64 mask;
};
#define Dynamic Auth::Dynamic
#define Static Auth::Static
#define DUETOS_NATIVE_SYSCALL(name, num, auth, cap_mask, object_rights, trace, fuzz) {name, auth, (cap_mask)},
constexpr IdlRow kIdlRows[] = {
#include "syscall/syscall_idl_generated.def"
};
#undef DUETOS_NATIVE_SYSCALL
#undef Dynamic
#undef Static

void TestGeneratedTablesKeepHandlerGate()
{
    for (const CapRow& row : kCapRows)
        EXPECT_TRUE(row.id != SYS_AUDIO_READ);
    duetos::u32 idl_rows = 0;
    for (const IdlRow& row : kIdlRows)
    {
        if (row.id == SYS_AUDIO_READ)
        {
            ++idl_rows;
            EXPECT_TRUE(row.auth == Auth::Dynamic);
            EXPECT_EQ(row.mask, 0ull);
        }
    }
    EXPECT_EQ(idl_rows, 1u);
}
} // namespace w2c_gen

int main()
{
    TestPlaybackStreams();
    TestCaplessCallerDenied();
    TestCaplessSeesNoCaptureDevice();
    TestCaplessPollLoopIsNotKilled();
    TestNoProcessDenied();
    TestInputCapAllowed();
    w2c_gen::TestGeneratedTablesKeepHandlerGate();
    return duetos_host_test::finish_main("audio_capture_cap_deep");
}
