// The narrator's worker task on a USB audio device and on HD Audio.
//
// The shipped worker, audio backend and output drivers are compiled as they
// are. The test plays the scheduler and the device: time only passes when the
// worker sleeps. A USB device then takes sound from its ring in 10 ms batches,
// as the drain task in usb_audio_isoch.cpp does; an HD Audio controller plays
// 10 ms of its ring, for ever in a loop, while its RUN bit is set.

#include "host_test_helper.h"

#include "accessibility/speech_output.h"
#include "drivers/audio/hda.h"
#include "drivers/audio/hda_pcm.h"
#include "drivers/usb/usb_audio.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/login.h"
#include "subsystems/audio/audio_backend.h"
#include "sync/spinlock.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <functional>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::accessibility::speech;
namespace audio = duetos::subsystems::audio;
namespace hda = duetos::drivers::audio::hda;
namespace usb = duetos::drivers::usb;

using Pcm = std::vector<i16>; // interleaved stereo at 48 kHz

constexpr u8 kSlot = 5u;
constexpr u32 kFramesPerMs = 48u;
constexpr u32 kFramesPerTick = 10u * kFramesPerMs;

struct TaskParked
{
};

int g_locks_held = 0;
sched::TaskEntry g_worker = nullptr;
u32 g_warnings = 0u;

Pcm g_heard;                          // what the device has played
std::vector<u32> g_batches{1u};       // batches taken per tick, repeated
u32 g_ticks = 0u;                     // ticks since StartDevice
std::function<void(u32)> g_on_tick{}; // what else happens in that tick

// Registers of the simulated HD Audio controller: one output stream, number 0.
constexpr u32 kHdaSdCtl = 0x80u;
constexpr u32 kHdaSdLpib = 0x84u;
constexpr u8 kHdaRun = 0x02u;
alignas(8) u8 g_hda_regs[4096] = {};
bool g_hda_online = false;

/// Play 10 ms of the HD Audio ring, as long as the stream runs.
void HdaPlayTick()
{
    if (!g_hda_online || (g_hda_regs[kHdaSdCtl] & kHdaRun) == 0u)
    {
        return;
    }
    const auto play = [](void*, u8* ring, u32 ring_bytes)
    {
        u32 pos = 0u;
        std::memcpy(&pos, g_hda_regs + kHdaSdLpib, sizeof(pos));
        for (u32 i = 0; i < kFramesPerTick * 2u; ++i)
        {
            i16 sample = 0;
            std::memcpy(&sample, ring + pos, sizeof(sample));
            g_heard.push_back(sample);
            pos = (pos + 2u) % ring_bytes;
        }
        std::memcpy(g_hda_regs + kHdaSdLpib, &pos, sizeof(pos));
    };
    EXPECT_TRUE(hda::HdaPcmWithRingLocked(0u, true, false, play, nullptr));
}

/// Let `ticks` timer ticks pass.
void PassTicks(u64 ticks)
{
    EXPECT_EQ(g_locks_held, 0);
    for (u64 t = 0; t < ticks; ++t)
    {
        HdaPlayTick();
        const u32 packets = g_batches[g_ticks % g_batches.size()] * 10u;
        for (u32 p = 0; p < packets; ++p)
        {
            u8 packet[kFramesPerMs * 4u];
            const u32 bytes = usb::UsbAudioIsochFillPacket(kSlot, packet, sizeof(packet), 1000u);
            for (u32 b = 0; b + 1u < bytes; b += 2u)
            {
                g_heard.push_back(static_cast<i16>(static_cast<u16>(packet[b] | (packet[b + 1u] << 8u))));
            }
        }
        ++g_ticks;
        if (g_on_tick)
        {
            g_on_tick(g_ticks);
        }
    }
}

} // namespace

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    EXPECT_EQ(g_locks_held, 0);
    ++g_locks_held;
    return IrqFlags{0u};
}

void SpinLockRelease(SpinLock&, IrqFlags)
{
    --g_locks_held;
}

} // namespace duetos::sync

namespace duetos::core
{

bool LoginIsActive()
{
    return false;
}

void Log(LogLevel, const char*, const char* message, const char*, u32)
{
    std::printf("log: %s\n", message);
    ++g_warnings;
}

void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}

} // namespace duetos::core

namespace duetos::sched
{

Task* CurrentTask()
{
    static char task;
    return reinterpret_cast<Task*>(&task);
}

TaskCreateResult SchedCreate(TaskEntry entry, void*, const char*, TaskPriority)
{
    g_worker = entry;
    return TaskCreateResult{true, 1u};
}

void SchedExemptCurrentFromHungTask() {}

void SchedSleepTicks(u64 ticks)
{
    PassTicks(ticks);
}

WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64* sequence, u64 seen,
                                                                         u64 ticks)
{
    for (; ticks != 0u; --ticks)
    {
        if (*sequence != seen)
        {
            return WaitQueueBlockResult::SequenceChanged;
        }
        PassTicks(1u);
    }
    return WaitQueueBlockResult::TimedOut;
}

bool WaitQueueBlockIfSequenceUnchanged(WaitQueue*, const u64* sequence, u64 seen)
{
    if (*sequence == seen)
    {
        throw TaskParked{}; // nothing left to do: the test goes on
    }
    return false;
}

Task* WaitQueueWakeOne(WaitQueue*)
{
    return nullptr;
}

} // namespace duetos::sched

namespace
{

// UAC1 speaker: AC header + IT (USB streaming) + OT (speaker); AS alt 1 = PCM,
// 2 ch, 16-bit, 48 kHz, isoch OUT 0x01, MPS 192.
constexpr u8 kUac1Speaker[] = {
    9,  2,    100,  0,    2,    1,    0,    0x80, 50,               // configuration (100 B)
    9,  4,    0,    0,    0,    1,    1,    0,    0,                // AC interface
    9,  0x24, 0x01, 0x00, 0x01, 30,   0,    1,    1,                // AC header, AS iface 1
    12, 0x24, 0x02, 1,    0x01, 0x01, 0,    2,    0x03, 0,    0, 0, // IT USB streaming
    9,  0x24, 0x03, 2,    0x01, 0x03, 0,    1,    0,                // OT speaker
    9,  4,    1,    0,    0,    1,    2,    0,    0,                // AS alt 0 (zero bandwidth)
    9,  4,    1,    1,    1,    1,    2,    0,    0,                // AS alt 1
    7,  0x24, 0x01, 1,    1,    0x01, 0x00,                         // AS general, PCM
    11, 0x24, 0x02, 1,    2,    2,    16,   1,    0x80, 0xBB, 0,    // format type I: 48000 Hz
    9,  5,    0x01, 0x09, 0xC0, 0x00, 1,    0,    0,                // isoch OUT EP 0x01, MPS 192
    7,  0x25, 0x01, 0x00, 0,    0,    0,                            // CS endpoint
};
static_assert(sizeof(kUac1Speaker) == 100u);

/// A USB headset is the only output of this machine.
void StartDevice(std::vector<u32> batches)
{
    usb::UsbAudioResetAll();
    audio::AudioHostTestReset(/*activate_hda_ring=*/false);
    EXPECT_TRUE(usb::UsbAudioAttachFromConfig(kSlot, kUac1Speaker, sizeof(kUac1Speaker)));
    EXPECT_TRUE(usb::UsbAudioSetIsochDrainOnline(kSlot, true));
    EXPECT_TRUE(audio::AudioGetOutputBackend() == audio::AudioOutputBackend::UsbAudio);
    g_batches = std::move(batches);
    g_ticks = 0u;
    g_on_tick = nullptr;
    g_heard.clear();
}

/// HD Audio is the only output of this machine.
void StartHda()
{
    usb::UsbAudioResetAll();
    hda::HdaPcmHostTestReset();
    hda::HdaHostTestReset();
    audio::AudioHostTestReset(/*activate_hda_ring=*/false);
    std::memset(g_hda_regs, 0, sizeof(g_hda_regs));
    g_hda_regs[1] = 0x10u; // GCAP: no input stream, one output stream
    drivers::audio::AudioControllerInfo ctrl{};
    ctrl.vendor_id = 0x8086u;
    ctrl.device_id = 0x2668u;
    ctrl.device = 0x1Bu;
    ctrl.kind = drivers::audio::AudioKind::Hda;
    ctrl.mmio_phys = 0xFEBF0000ULL;
    ctrl.mmio_size = sizeof(g_hda_regs);
    ctrl.mmio_virt = g_hda_regs;
    hda::HdaHostTestEnableMockDma(true);
    EXPECT_TRUE(hda::BringUp(ctrl).has_value());
    EXPECT_TRUE(audio::Init().has_value());
    EXPECT_TRUE(audio::AudioGetOutputBackend() == audio::AudioOutputBackend::Hda);
    g_hda_online = true;
    g_ticks = 0u;
    g_on_tick = nullptr;
    g_heard.clear();
}

void StopHda()
{
    g_hda_online = false;
    EXPECT_TRUE(audio::Shutdown().has_value());
    hda::Teardown();
}

/// Run the worker until it has nothing left to do.
void RunWorker()
{
    EXPECT_TRUE(g_worker != nullptr);
    if (g_worker == nullptr)
    {
        return;
    }
    try
    {
        g_worker(nullptr);
    }
    catch (const TaskParked&)
    {
    }
    EXPECT_EQ(SpeechPending(), 0u);
}

/// The sound of one line, as the worker has to put it out.
Pcm Reference(const char* text)
{
    static SpeechSynth synth;
    hda::HdaSinkAdapter up{};
    EXPECT_TRUE(hda::HdaSinkAdapterInit(&up, kSpeechRateHz, 1u));
    SpeechSynthBegin(&synth, text, SpeechVoice{});
    Pcm out;
    i16 mono[160];
    for (u32 n = 0; (n = SpeechSynthRender(&synth, mono, 160u)) != 0u;)
    {
        i16 stereo[480u * 2u];
        u32 frames = 0u;
        (void)hda::HdaSinkAdapt(&up, mono, n, stereo, 480u, &frames);
        out.insert(out.end(), stereo, stereo + frames * 2u);
    }
    return out;
}

bool Silent(const Pcm& pcm, size_t from)
{
    return std::all_of(pcm.begin() + static_cast<std::ptrdiff_t>(std::min(from, pcm.size())), pcm.end(),
                       [](i16 v) { return v == 0; });
}

// Every sample of the line is played once, in order and without a gap, also
// when the device takes its batches unevenly.
void TestWholeLineIsHeard()
{
    const char* const text = "This is the narrator speaking.";
    const Pcm want = Reference(text);
    EXPECT_TRUE(want.size() > 48000u); // more than half a second
    EXPECT_FALSE(Silent(want, 0u));

    for (const std::vector<u32>& batches : {std::vector<u32>{1u}, std::vector<u32>{1u, 0u, 2u}})
    {
        StartDevice(batches);
        SpeechSay(text, false, true);
        RunWorker();
        EXPECT_EQ(usb::UsbAudioPrimaryDevice()->overrun_count, 0u);
        EXPECT_TRUE(g_heard.size() > want.size());
        const bool same = g_heard.size() >= want.size() && std::equal(want.begin(), want.end(), g_heard.begin());
        if (!same)
        {
            std::printf("line lost: %zu frames spoken, %zu played, %u overruns\n", want.size() / 2u,
                        g_heard.size() / 2u, usb::UsbAudioPrimaryDevice()->overrun_count);
        }
        EXPECT_TRUE(same);
        EXPECT_TRUE(Silent(g_heard, want.size()));
    }
}

// A new line replaces the old one after at most the lead in the ring, 40 ms.
// The ring itself is twice as long.
void TestNewLineCutsIn()
{
    // Without its first sample, which is blended with the end of the old line.
    Pcm next = Reference("Files, window");
    next.erase(next.begin(), next.begin() + 6);
    StartDevice({1u});
    g_on_tick = [](u32 tick)
    {
        if (tick == 20u)
        {
            SpeechSay("Files, window", false, true);
        }
    };
    SpeechSay("A long line that nobody wants to hear to its end.", false, true);
    RunWorker();
    EXPECT_EQ(usb::UsbAudioPrimaryDevice()->overrun_count, 0u);

    const auto at = std::search(g_heard.begin(), g_heard.end(), next.begin(), next.end());
    EXPECT_TRUE(at != g_heard.end());
    const size_t start = static_cast<size_t>(at - g_heard.begin()) / 2u;
    // The lead, the chunk being written, and the fade of the old line.
    EXPECT_TRUE(start <= 20u * kFramesPerTick + 40u * kFramesPerMs + kFramesPerTick + 3u * kSpeechCutFrames);
    EXPECT_TRUE(Silent(g_heard, start * 2u + next.size()));
}

// A device that takes nothing must not hold the worker for ever.
void TestStuckDevice()
{
    StartDevice({0u});
    SpeechSay("Nobody hears this.", false, true);
    const u32 warnings = g_warnings;
    RunWorker();
    EXPECT_EQ(g_warnings, warnings + 1u);
    EXPECT_TRUE(g_ticks > 10u && g_ticks < 60u); // once half a second, not again for the fade
    EXPECT_TRUE(g_heard.empty());
    audio::AudioOwnerMixerEntry left{};
    EXPECT_EQ(audio::AudioListOwnerMixers(&left, 1u), 0u); // the mixer slot is given back
}

// The backend takes what fits and says so, instead of throwing away sound that
// it has already accepted: from an application as from the narrator. Each has
// its own place in the ring, so one's full ring does not silence the other.
void TestFullRingRefuses()
{
    StartDevice({1u});
    constexpr u32 kRing = usb::kUsbAudioRingFrames;
    static i16 pcm[kRing * 2u];
    for (u32 i = 0; i < kRing; ++i)
    {
        pcm[i * 2u] = static_cast<i16>(i + 1u);
        pcm[i * 2u + 1u] = static_cast<i16>(i + 1u);
    }
    EXPECT_EQ(audio::WritePcmForOwner(7u, pcm, 1000u), 1000u);
    EXPECT_EQ(audio::WritePcmForOwner(7u, pcm, kRing), kRing - 1000u);
    EXPECT_EQ(audio::WritePcmForOwner(7u, pcm, 1000u), 0u);
    const u32 producer = audio::AcquireProducer(9u);
    EXPECT_EQ(audio::UsbQueuedFramesForProducer(producer), 0u);
    EXPECT_EQ(audio::WritePcmProducer(producer, pcm, kRing), kRing);
    EXPECT_EQ(audio::UsbQueuedFramesForProducer(producer), kRing);
    EXPECT_EQ(audio::WritePcmProducer(producer, pcm, 1u), 0u);
    PassTicks(1u);
    EXPECT_EQ(g_heard.size(), static_cast<size_t>(kFramesPerTick) * 2u);
    EXPECT_EQ(g_heard.front(), 2); // the sum of two ramps that start with 1
    EXPECT_EQ(g_heard.back(), static_cast<i16>(2u * kFramesPerTick));
    EXPECT_EQ(audio::UsbQueuedFramesForProducer(producer), kRing - kFramesPerTick);
    EXPECT_EQ(audio::WritePcmProducer(producer, pcm, 1000u), kFramesPerTick);
    EXPECT_EQ(audio::WritePcmForOwner(7u, pcm, 1000u), kFramesPerTick);
    EXPECT_EQ(usb::UsbAudioPrimaryDevice()->overrun_count, 0u);
    EXPECT_TRUE(audio::ReleaseProducer(producer));
    EXPECT_EQ(audio::UsbQueuedFramesForProducer(producer), 0u);
    EXPECT_EQ(audio::UsbQueuedFramesForProducer(audio::kInvalidProducerId), 0u);
}

// HD Audio plays its ring in a loop, so all of the old speech has to be
// overwritten once the narrator falls silent. Also when a line comes in while
// that is going on and turns out to make no sound itself.
void TestHdaRingFallsSilent()
{
    constexpr u32 kStopTick = 20u;
    // What was mixed ahead, 70 ms, is heard once after a cut, and the fade.
    constexpr u32 kSilentTick = kStopTick + 10u;
    for (const u32 blank_after : {0u, 1u, 3u, 5u, 7u, 12u}) // 0: no such line
    {
        StartHda();
        g_on_tick = [blank_after](u32 tick)
        {
            if (tick == kStopTick)
            {
                SpeechStop();
            }
            if (blank_after != 0u && tick == kStopTick + blank_after)
            {
                SpeechSay(" ", false, true);
            }
        };
        SpeechSay("A long line that nobody wants to hear to its end.", false, true);
        RunWorker();
        EXPECT_TRUE(g_heard.size() > kSilentTick * kFramesPerTick * 2u);
        EXPECT_FALSE(Silent(g_heard, (kStopTick - 5u) * kFramesPerTick * 2u));
        u32 loud = 0u;
        for (size_t at = kSilentTick * kFramesPerTick * 2u; at < g_heard.size(); at += kFramesPerTick * 2u)
        {
            const auto from = g_heard.begin() + static_cast<std::ptrdiff_t>(at);
            loud += std::any_of(from, from + kFramesPerTick * 2u, [](i16 v) { return v != 0; }) ? 1u : 0u;
        }
        if (loud != 0u)
        {
            std::printf("blank line after %u ticks: old speech in %u ticks\n", blank_after, loud);
        }
        EXPECT_EQ(loud, 0u);
        EXPECT_EQ(g_hda_regs[kHdaSdCtl] & kHdaRun, 0); // an idle narrator stops the stream
        StopHda();
    }
}

// The whole line is heard once and in order, then nothing.
void TestHdaWholeLineIsHeard()
{
    const char* const text = "This is the narrator speaking.";
    const Pcm want = Reference(text);
    StartHda();
    SpeechSay(text, false, true);
    RunWorker();
    const size_t start = audio::kDefaultLeadFrames * audio::kChannels;
    EXPECT_TRUE(g_heard.size() > start + want.size());
    EXPECT_TRUE(g_heard.size() > start + want.size() &&
                std::equal(want.begin(), want.end(), g_heard.begin() + static_cast<std::ptrdiff_t>(start)));
    EXPECT_TRUE(Silent(g_heard, start + want.size()));
    StopHda();
}

} // namespace

int main()
{
    TestWholeLineIsHeard();
    TestNewLineCutsIn();
    TestStuckDevice();
    TestFullRingRefuses();
    TestHdaWholeLineIsHeard();
    TestHdaRingFallsSilent();
    return duetos_host_test::finish_main("speech_usb_output");
}
