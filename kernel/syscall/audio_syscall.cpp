#include "syscall/audio_syscall.h"

#include "arch/x86_64/traps.h"
#include "drivers/audio/audio.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/audio/audio_backend.h"
#include "syscall/audio_capture_policy.h"

namespace duetos::core
{

// Microphone capture policy, shared by SYS_AUDIO_READ and the capture half
// of SYS_AUDIO_DEVICE_INFO. Requires the dedicated kCapAudioCapture bit so
// global key/cursor polling (kCapInput) does not implicitly grant recording.
bool CallerMayCaptureAudio()
{
    const Process* proc = CurrentProcess();
    return proc != nullptr && ProcessHasCap(proc, kCapAudioCapture);
}

void DoAudioDeviceInfo(arch::TrapFrame* frame)
{
    namespace ab = ::duetos::subsystems::audio;
    // Count HDA-class controllers only — winmm waveOut has
    // no AC'97 / legacy backend wired today, so reporting
    // those would mislead the caller into opening a path
    // that returns ENODEV downstream. Ops 0..3 report playback
    // device presence and canonical 48 kHz / stereo / 16-bit
    // format; ops 4..7 report capture presence and format;
    // ops 8..9 report live playback / capture DMA positions; op 10 how much
    // of one of the caller's own streams (rsi) is still queued.
    u64 hda_count = 0;
    const u64 total = ::duetos::drivers::audio::AudioControllerCount();
    for (u64 i = 0; i < total; ++i)
    {
        if (::duetos::drivers::audio::AudioController(i).kind == ::duetos::drivers::audio::AudioKind::Hda)
            ++hda_count;
    }
    // Capture presence, format and position (ops 4..7, 9) are reported only
    // to callers that may record (CallerMayCaptureAudio). A capless caller sees
    // the same "no capture device" shape it gets from SYS_AUDIO_READ, so a
    // well-behaved app (winmm waveInOpen, WASAPI capture) never starts a
    // read loop it will be refused on.
    const bool may_capture = CallerMayCaptureAudio();
    const bool cap_active = may_capture && ab::CaptureIsActive();
    switch (frame->rdi)
    {
    case 0:
        frame->rax = hda_count;
        return;
    case 1:
        frame->rax = hda_count > 0 ? static_cast<u64>(ab::kSampleRateHz) : 0ULL;
        return;
    case 2:
        frame->rax = hda_count > 0 ? static_cast<u64>(ab::kChannels) : 0ULL;
        return;
    case 3:
        frame->rax = hda_count > 0 ? static_cast<u64>(ab::kBitsPerSample) : 0ULL;
        return;
    case 4:
        frame->rax = cap_active ? 1ULL : 0ULL;
        return;
    case 5:
        frame->rax = cap_active ? static_cast<u64>(ab::kSampleRateHz) : 0ULL;
        return;
    case 6:
        frame->rax = cap_active ? static_cast<u64>(ab::kChannels) : 0ULL;
        return;
    case 7:
        frame->rax = cap_active ? static_cast<u64>(ab::kBitsPerSample) : 0ULL;
        return;
    case 8:
        frame->rax = static_cast<u64>(ab::StreamPos());
        return;
    case 9:
        frame->rax = may_capture ? static_cast<u64>(ab::CaptureStreamPos()) : 0ULL;
        return;
    case 10:
    {
        const Process* proc = CurrentProcess();
        frame->rax =
            ab::IsActive() && frame->rsi < ab::kMaxStreamsPerOwner
                ? 1ULL + ab::QueuedFramesForOwner(proc != nullptr ? proc->pid : 0ULL, static_cast<u32>(frame->rsi))
                : 0ULL;
        return;
    }
    default:
        frame->rax = 0;
        return;
    }
}

void DoAudioWrite(arch::TrapFrame* frame)
{
    namespace ab = ::duetos::subsystems::audio;
    const auto user_ptr = reinterpret_cast<const void*>(frame->rdi);
    u64 len = frame->rsi;
    const u64 stream = frame->rdx; // each stream of a process has a write cursor of its own
    if (user_ptr == nullptr || len < ab::kBytesPerFrame || stream >= ab::kMaxStreamsPerOwner || !ab::IsActive())
    {
        frame->rax = 0;
        return;
    }
    const u64 cap = static_cast<u64>(ab::kBufferBytes);
    if (len > cap)
        len = cap;
    len -= len % ab::kBytesPerFrame; // whole frames only

    const Process* proc = CurrentProcess();
    const u64 owner_pid = (proc != nullptr) ? proc->pid : 0ULL;

    // Stream user PCM into the multi-producer backend mixer ring in
    // stack-sized chunks (no big kernel allocation): CopyFromUser bounces
    // each chunk, WritePcmForOwner mixes through this stream's cursor slot.
    alignas(2) unsigned char bounce[2048];
    u64 moved = 0;
    u64 frames_accepted = 0;
    bool copy_ok = true;
    while (moved < len)
    {
        u64 step = len - moved;
        if (step > sizeof(bounce))
            step = sizeof(bounce);
        if (!mm::CopyFromUser(bounce, static_cast<const u8*>(user_ptr) + moved, step))
        {
            copy_ok = false;
            break;
        }
        const u32 frames = static_cast<u32>(step / ab::kBytesPerFrame);
        const u32 written =
            ab::WritePcmForOwner(owner_pid, reinterpret_cast<const i16*>(bounce), frames, static_cast<u32>(stream));
        frames_accepted += written;
        moved += step;
        if (written < frames)
            break;
    }
    if (!copy_ok && frames_accepted == 0)
    {
        frame->rax = 0;
        return;
    }
    if (frames_accepted > 0)
        (void)ab::Start();
    frame->rax = frames_accepted; // frames accepted
}

// SYS_AUDIO_READ is a Dynamic syscall (no generated gate row), so this
// handler is the policy point: capture requires kCapAudioCapture
// (CallerMayCaptureAudio), checked before CaptureStart so a capless caller
// never switches the microphone on or reads the capture ring. The refusal
// returns 0 frames, the same "no capture device" shape SYS_AUDIO_DEVICE_INFO
// ops 4..7 report to that caller. It is deliberately NOT counted with
// RecordSandboxDenial (and the row is not a static SyscallGate row, which
// would count every call): capture APIs poll, so a per-call count would let
// the 100-denial threshold kill an ordinary capless app within seconds.
void DoAudioRead(arch::TrapFrame* frame)
{
    namespace ab = ::duetos::subsystems::audio;
    if (!CallerMayCaptureAudio())
    {
        KLOG_ONCE_WARN("syscall/audio",
                       "SYS_AUDIO_READ refused: caller lacks kCapAudioCapture (reported as no device)");
        frame->rax = 0;
        return;
    }
    const auto user_dst = reinterpret_cast<void*>(frame->rdi);
    u64 len = frame->rsi;
    if (user_dst == nullptr || len < ab::kBytesPerFrame || !ab::CaptureIsActive())
    {
        frame->rax = 0;
        return;
    }
    const u64 cap = static_cast<u64>(ab::kCaptureBufferBytes);
    if (len > cap)
        len = cap;
    len -= len % ab::kBytesPerFrame; // whole frames only

    // Capture is read through this process's own cursor; the cursor (and,
    // with the last recorder, the microphone) is released at process exit
    // (ReleaseProducersForOwner -> ReleaseCaptureReaderForOwner).
    const u64 owner_pid = CurrentProcess()->pid;
    (void)ab::CaptureStart();

    alignas(2) unsigned char bounce[2048];
    u64 moved = 0;
    u64 frames_out = 0;
    bool copy_ok = true;
    while (moved < len)
    {
        u64 step = len - moved;
        if (step > sizeof(bounce))
            step = sizeof(bounce);
        const u32 want_frames = static_cast<u32>(step / ab::kBytesPerFrame);
        const u32 got_frames = ab::ReadCapturePcmS16Stereo(owner_pid, reinterpret_cast<i16*>(bounce), want_frames);
        if (got_frames == 0)
            break;
        const u64 got_bytes = static_cast<u64>(got_frames) * ab::kBytesPerFrame;
        if (!mm::CopyToUser(static_cast<u8*>(user_dst) + moved, bounce, got_bytes))
        {
            copy_ok = false;
            break;
        }
        moved += got_bytes;
        frames_out += got_frames;
        if (got_frames < want_frames)
            break;
    }
    if (!copy_ok)
    {
        frame->rax = 0;
        return;
    }
    frame->rax = frames_out; // frames read
}

} // namespace duetos::core
