#include "syscall/audio_syscall.h"

#include "arch/x86_64/traps.h"
#include "drivers/audio/audio.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "subsystems/audio/audio_backend.h"

namespace duetos::core
{

void DoAudioDeviceInfo(arch::TrapFrame* frame)
{
    namespace ab = ::duetos::subsystems::audio;
    // Count HDA-class controllers only — winmm waveOut has
    // no AC'97 / legacy backend wired today, so reporting
    // those would mislead the caller into opening a path
    // that returns ENODEV downstream. Ops 0..3 report playback
    // device presence and canonical 48 kHz / stereo / 16-bit
    // format; ops 4..7 report capture presence and format;
    // ops 8..9 report live playback / capture DMA positions.
    u64 hda_count = 0;
    const u64 total = ::duetos::drivers::audio::AudioControllerCount();
    for (u64 i = 0; i < total; ++i)
    {
        if (::duetos::drivers::audio::AudioController(i).kind == ::duetos::drivers::audio::AudioKind::Hda)
            ++hda_count;
    }
    const bool cap_active = ab::CaptureIsActive();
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
        frame->rax = static_cast<u64>(ab::CaptureStreamPos());
        return;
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
    if (user_ptr == nullptr || len < ab::kBytesPerFrame || !ab::IsActive())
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
    // each chunk, WritePcmForOwner mixes through this PID's cursor slot.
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
        const u32 written = ab::WritePcmForOwner(owner_pid, reinterpret_cast<const i16*>(bounce), frames);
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

// SYS_AUDIO_READ is a Dynamic syscall with a zero gate mask, so this handler
// is the only policy point. Microphone capture is the audio twin of global
// keyboard/mouse polling (an eavesdropping surface), so it requires
// kCapInput, the cap that already gates the keylogger-class input syscalls.
// The check runs before CaptureStart: a capless caller must never switch the
// microphone on or drain the shared capture ring. The denial returns 0 frames,
// the same shape as "no capture device", and is counted toward the sandbox
// denial threshold.
void DoAudioRead(arch::TrapFrame* frame)
{
    namespace ab = ::duetos::subsystems::audio;
    const Process* proc = CurrentProcess();
    if (proc == nullptr || !ProcessHasCap(proc, kCapInput))
    {
        (void)RecordSandboxDenial(kCapInput);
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
        const u32 got_frames = ab::ReadCapturePcmS16Stereo(reinterpret_cast<i16*>(bounce), want_frames);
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
