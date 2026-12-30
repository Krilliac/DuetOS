#include "accessibility/speech_output.h"

#include "security/login.h"
#include "sync/spinlock.h"
#include "util/utf8.h"

// The worker is built for the kernel and for the host test that plays the
// scheduler and the audio device around it.
#if !defined(DUETOS_HOST_TEST) || defined(DUETOS_SPEECH_WORKER_HOST_TEST)
#define DUETOS_SPEECH_WORKER 1
#endif

#if defined(DUETOS_SPEECH_WORKER)
#include "drivers/audio/hda_pcm.h"
#include "drivers/usb/usb_audio.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "subsystems/audio/audio_backend.h"
#endif

namespace duetos::accessibility::speech
{

namespace
{

struct SpeechLine
{
    char text[kSpeechLineCap];
    bool assertive;
};

// Leaf lock for everything below; see the header.
constinit sync::SpinLock g_lock{};
constinit SpeechLine g_queue[kSpeechQueueLines] = {}; // [0, g_queued), oldest first
constinit u32 g_queued = 0u;
constinit bool g_urgent_playing = false; // the line being spoken is assertive
constinit u64 g_cut = 0u;                // counts cut-offs; the player compares
constinit u64 g_events = 0u;             // changes whenever the worker has to look again
constinit u16 g_rate_pct = 100u;
constinit u8 g_volume_pct = 100u;

// Lines can hold file names and typed text: a used slot is wiped, not left
// for the next reader of this memory.
void Wipe(SpeechLine& line) noexcept
{
    for (char& c : line.text)
    {
        c = '\0';
    }
    line.assertive = false;
}

void RemoveAtLocked(u32 index) noexcept
{
    for (u32 i = index; i + 1u < g_queued; ++i)
    {
        g_queue[i] = g_queue[i + 1u];
    }
    --g_queued;
    Wipe(g_queue[g_queued]);
}

void ClearQueueLocked() noexcept
{
    while (g_queued != 0u)
    {
        RemoveAtLocked(g_queued - 1u);
    }
}

void BumpEventsLocked() noexcept
{
    __atomic_store_n(&g_events, g_events + 1u, __ATOMIC_RELEASE);
}

/// Move the oldest line into the player. False when the queue is empty.
bool TakeNext(SpeechPlayer& player)
{
    SpeechLine line{};
    SpeechVoice voice{};
    {
        sync::SpinLockGuard guard(g_lock);
        g_urgent_playing = false;
        player.cut_seen = g_cut;
        if (g_queued == 0u)
        {
            return false;
        }
        line = g_queue[0];
        RemoveAtLocked(0u);
        g_urgent_playing = line.assertive;
        voice.rate_pct = g_rate_pct;
        voice.volume_pct = g_volume_pct;
    }
    player.speaking = SpeechSynthBegin(&player.synth, line.text, voice);
    Wipe(line);
    return true;
}

bool CutSince(u64 seen)
{
    sync::SpinLockGuard guard(g_lock);
    return g_cut != seen;
}

} // namespace

u32 SpeechPull(SpeechPlayer* player, i16* out, u32 frames)
{
    if (player == nullptr || out == nullptr || frames == 0u)
    {
        return 0u;
    }
    // The gate goes up on several paths, and not all of them clear the caption.
    // Nothing to stop must not count as an event, or the worker never sleeps.
    if (core::LoginIsActive() && (player->speaking || SpeechPending() != 0u))
    {
        SpeechStop();
    }
    u32 written = 0u;
    while (written < frames)
    {
        if (player->speaking && CutSince(player->cut_seen))
        {
            SpeechSynthCut(&player->synth);
        }
        if (player->speaking)
        {
            const u32 n = SpeechSynthRender(&player->synth, out + written, frames - written);
            written += n;
            if (n != 0u)
            {
                continue;
            }
            player->speaking = false;
            for (SpeechUnit& unit : player->synth.units)
            {
                unit = SpeechUnit{}; // the sounds spell the text
            }
        }
        if (!TakeNext(*player))
        {
            break;
        }
    }
    return written;
}

u32 SpeechPending()
{
    sync::SpinLockGuard guard(g_lock);
    return g_queued;
}

void SpeechSetRate(u32 pct)
{
    sync::SpinLockGuard guard(g_lock);
    g_rate_pct = static_cast<u16>(pct < kSpeechRateMinPct ? kSpeechRateMinPct
                                                          : (pct > kSpeechRateMaxPct ? kSpeechRateMaxPct : pct));
}

u32 SpeechRate()
{
    sync::SpinLockGuard guard(g_lock);
    return g_rate_pct;
}

void SpeechSetVolume(u32 pct)
{
    sync::SpinLockGuard guard(g_lock);
    g_volume_pct = static_cast<u8>(pct > 100u ? 100u : pct);
}

u32 SpeechVolume()
{
    sync::SpinLockGuard guard(g_lock);
    return g_volume_pct;
}

// ---------------------------------------------------------------------------
// The worker.
// ---------------------------------------------------------------------------

#if defined(DUETOS_SPEECH_WORKER)

namespace
{

namespace audio = subsystems::audio;
namespace hda = drivers::audio::hda;

constexpr u32 kChunk = kSpeechRateHz / 100u; // 10 ms of speech
constexpr u32 kUpsample = audio::kSampleRateHz / kSpeechRateHz;
constexpr u32 kChunkOut = kChunk * kUpsample;
static_assert(audio::kSampleRateHz % kSpeechRateHz == 0u);

// Another 10 ms chunk is mixed while the lead over the hardware is at most
// this, so the lead reaches 70 ms. That is also how long the old line is still
// heard after a cut, so it is as short as a task woken by a 10 ms tick can keep
// up with. The ring itself holds 85 ms.
constexpr u32 kAheadFrames = audio::kSampleRateHz * 60u / 1000u;
static_assert(kAheadFrames + kChunkOut + audio::kDefaultLeadFrames < audio::kBufferFrames);

// A USB device has up to 30 ms on the bus besides what is in its ring, so the
// lead in the ring reaches only 40 ms: 70 ms together, as on HD Audio.
constexpr u32 kAheadUsbFrames = audio::kSampleRateHz * 30u / 1000u;
static_assert(kAheadUsbFrames + kChunkOut < drivers::usb::kUsbAudioRingFrames);

constexpr u32 kStallTicks = 50u;   // half a second without progress: the device is stuck
constexpr u64 kLingerTicks = 200u; // keep the stream for 2 s after the last line

// Owner number of the narrator's mixer slot. Process ids count up from 1 and
// never get here.
constexpr u32 kMixerOwner = 0xFFFF5A5Au;

constinit sched::WaitQueue g_wait{};
constinit bool g_worker_started = false; // guarded by g_lock

// The worker's own state; too large for its stack.
constinit SpeechPlayer g_player{};
constinit hda::HdaSinkAdapter g_upsampler{};
constinit u32 g_producer = audio::kInvalidProducerId;

bool UsbOutput()
{
    return audio::AudioGetOutputBackend() == audio::AudioOutputBackend::UsbAudio;
}

/// True when the ring still holds enough speech. A producer the hardware has
/// overtaken reads as a nearly full ring; that means write, not wait.
bool AheadEnough()
{
    if (UsbOutput())
    {
        return audio::UsbQueuedFramesForProducer(g_producer) > kAheadUsbFrames;
    }
    audio::AudioProducerCursorInfo info{};
    if (!audio::GetProducerCursorInfo(g_producer, &info) || !info.anchored)
    {
        return false;
    }
    const u32 play = audio::LpibBytesToFrame(audio::StreamPos());
    const u32 ahead = (info.write_frame + audio::kBufferFrames - play) % audio::kBufferFrames;
    return ahead > kAheadFrames && ahead <= kAheadFrames + kChunkOut + audio::kDefaultLeadFrames;
}

/// Mix `frames` stereo frames, sleeping while the ring is full enough.
/// Returns false when the device takes nothing for half a second.
bool WriteOut(const i16* samples, u32 frames)
{
    u32 idle_ticks = 0u;
    u32 done = 0u;
    while (done < frames)
    {
        const u32 n =
            AheadEnough() ? 0u : audio::WritePcmProducer(g_producer, samples + done * audio::kChannels, frames - done);
        done += n;
        if (n != 0u)
        {
            (void)audio::Start(); // no-op while the stream runs
            idle_ticks = 0u;
            continue;
        }
        if (++idle_ticks > kStallTicks)
        {
            return false;
        }
        sched::SchedSleepTicks(1u);
    }
    return true;
}

bool OpenOutput()
{
    if (g_producer != audio::kInvalidProducerId)
    {
        return true;
    }
    if (!audio::IsActive() && !UsbOutput())
    {
        return false;
    }
    g_producer = audio::AcquireProducer(kMixerOwner);
    if (g_producer == audio::kInvalidProducerId)
    {
        return false;
    }
    audio::AudioRegisterOwnerLabel(kMixerOwner, "Narrator", 0u);
    (void)hda::HdaSinkAdapterInit(&g_upsampler, kSpeechRateHz, 1u);
    return true;
}

/// Give the mixer slot back, and stop the stream when nobody else has one, so
/// an idle narrator causes no DMA and no interrupts. An application that
/// takes its first slot in this very moment starts the stream again with its
/// next write.
void CloseOutput()
{
    if (g_producer == audio::kInvalidProducerId)
    {
        return;
    }
    audio::AudioProducerCursorInfo info{};
    if (audio::GetProducerCursorInfo(g_producer, &info) && info.underrun_count != 0u)
    {
        // Heard as a stutter: the worker did not run for longer than it mixes
        // ahead (kAheadFrames).
        KLOG_DEBUG_V("a11y/speech", "speech fell behind the hardware, times", info.underrun_count);
    }
    (void)audio::ReleaseProducer(g_producer);
    g_producer = audio::kInvalidProducerId;
    audio::AudioOwnerMixerEntry other{};
    if (audio::AudioListOwnerMixers(&other, 1u) == 0u)
    {
        (void)audio::Stop();
    }
}

enum class SilenceResult : u8
{
    Written,
    Interrupted, // a line came in; old speech may be left in the ring
    DeviceStuck,
};

/// HD Audio loops over its ring. The playback service silences what was played,
/// but the stream is stopped right after the line, so a full ring of silence is
/// written to know that the line was heard and that nothing of it stays. A USB
/// device gets silence by itself once its ring is empty.
SilenceResult WriteSilentRing()
{
    if (UsbOutput())
    {
        return SilenceResult::Written;
    }
    static constexpr i16 kSilence[kChunkOut * audio::kChannels] = {};
    for (u32 done = 0u; done < audio::kBufferFrames + kAheadFrames; done += kChunkOut)
    {
        if (!WriteOut(kSilence, kChunkOut))
        {
            return SilenceResult::DeviceStuck;
        }
        if (SpeechPending() != 0u)
        {
            return SilenceResult::Interrupted;
        }
    }
    return SilenceResult::Written;
}

[[noreturn]] void SpeechTask(void*)
{
    // Parked for as long as nobody is told anything, which is not a hang.
    sched::SchedExemptCurrentFromHungTask();
    bool ring_dirty = false;
    for (;;)
    {
        const u64 seen = __atomic_load_n(&g_events, __ATOMIC_ACQUIRE);
        i16 mono[kChunk];
        const u32 n = SpeechPull(&g_player, mono, kChunk);
        if (n != 0u)
        {
            i16 stereo[kChunkOut * audio::kChannels];
            u32 out_frames = 0u;
            bool ok = OpenOutput();
            if (ok)
            {
                (void)hda::HdaSinkAdapt(&g_upsampler, mono, n, stereo, kChunkOut, &out_frames);
                ok = WriteOut(stereo, out_frames);
                ring_dirty = true;
            }
            if (!ok)
            {
                // No device, or it stopped: this text is lost for speech (the
                // caption shows it). Drop it instead of reading it out late.
                KLOG_ONCE_WARN("a11y/speech", "no audio output for the narrator; captions only");
                SpeechStop();
                // The fade of the cut line; it would wait for the device again.
                static_assert(kSpeechCutFrames <= kChunk);
                (void)SpeechPull(&g_player, mono, kChunk);
                CloseOutput();
                ring_dirty = false;
            }
            continue;
        }
        if (ring_dirty)
        {
            const SilenceResult silence = WriteSilentRing();
            // The line that came in may make no sound, and then nothing else
            // would overwrite the rest of the old speech.
            ring_dirty = silence == SilenceResult::Interrupted;
            if (silence == SilenceResult::Written && SpeechPending() == 0u)
            {
                // The next line starts fresh; the pause is not an underrun.
                (void)audio::ResetProducerCursor(g_producer);
            }
            continue;
        }
        if (g_producer != audio::kInvalidProducerId)
        {
            const auto result =
                sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(&g_wait, &g_events, seen, kLingerTicks);
            if (result == sched::WaitQueueBlockResult::TimedOut || result == sched::WaitQueueBlockResult::Cancelled)
            {
                CloseOutput();
            }
            continue;
        }
        (void)sched::WaitQueueBlockIfSequenceUnchanged(&g_wait, &g_events, seen);
    }
}

/// Create the worker on first use. Early in boot there is no scheduler yet;
/// then the next line tries again.
void EnsureWorker()
{
    if (sched::CurrentTask() == nullptr)
    {
        return;
    }
    {
        sync::SpinLockGuard guard(g_lock);
        if (g_worker_started)
        {
            return;
        }
        g_worker_started = true;
    }
    if (sched::SchedCreate(SpeechTask, nullptr, "narrator-speech") == nullptr)
    {
        KLOG_ONCE_WARN("a11y/speech", "cannot create the narrator's speech task");
        sync::SpinLockGuard guard(g_lock);
        g_worker_started = false;
    }
}

void WakeWorker()
{
    {
        // Also keeps SpeechStop away from the scheduler early in boot.
        sync::SpinLockGuard guard(g_lock);
        if (!g_worker_started)
        {
            return;
        }
    }
    (void)sched::WaitQueueWakeOne(&g_wait);
}

} // namespace

#else

namespace
{

// The other host tests play the worker themselves with SpeechPull.
void EnsureWorker() {}
void WakeWorker() {}

} // namespace

#endif

void SpeechSay(const char* text, bool assertive, bool starts_line)
{
    if (text == nullptr || text[0] == '\0' || core::LoginIsActive())
    {
        return;
    }
    {
        sync::SpinLockGuard guard(g_lock);
        if (g_volume_pct == 0u)
        {
            return;
        }
        if (starts_line)
        {
            // Older polite lines give way to any new one, urgent ones only to
            // another urgent one.
            bool urgent_left = g_urgent_playing && !assertive;
            for (u32 i = g_queued; i != 0u;)
            {
                --i;
                if (assertive || !g_queue[i].assertive)
                {
                    RemoveAtLocked(i);
                }
                else
                {
                    urgent_left = true;
                }
            }
            if (!urgent_left)
            {
                ++g_cut;
            }
        }
        if (g_queued == kSpeechQueueLines)
        {
            // Make room: the oldest line that is not urgent, else the oldest.
            u32 victim = 0u;
            while (victim < g_queued && g_queue[victim].assertive)
            {
                ++victim;
            }
            RemoveAtLocked(victim < g_queued ? victim : 0u);
        }
        SpeechLine& slot = g_queue[g_queued++];
        u32 n = 0u;
        while (n + 1u < kSpeechLineCap && text[n] != '\0')
        {
            slot.text[n] = text[n];
            ++n;
        }
        n = util::Utf8BackOffToBoundary(text, n);
        slot.text[n] = '\0';
        slot.assertive = assertive;
        BumpEventsLocked();
    }
    EnsureWorker();
    WakeWorker();
}

void SpeechStop()
{
    {
        sync::SpinLockGuard guard(g_lock);
        ClearQueueLocked();
        g_urgent_playing = false;
        ++g_cut;
        BumpEventsLocked();
    }
    WakeWorker();
}

} // namespace duetos::accessibility::speech
