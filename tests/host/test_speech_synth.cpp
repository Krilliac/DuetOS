// The narrator's speech: text to phonemes, phonemes to sound, and which line
// is spoken when.
//
// The shipped sources are compiled as they are; the test plays the part of
// the audio worker by pulling samples. Floating point is used only here, to
// look at the generated sound.

#include "host_test_helper.h"

#include "accessibility/a11y_compositor.h"
#include "accessibility/speech_output.h"
#include "accessibility/speech_synth.h"
#include "crypto_host_shims.h"
#include "i18n/live_ui_hooks.h"
#include "security/login.h"
#include "sync/spinlock.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <numbers>
#include <random>
#include <string>
#include <vector>

namespace duetos::sync
{

// The kernel lock is not recursive, and the locks used here are leaf locks:
// taking a second one while holding any would be a bug.
int g_locks_held = 0;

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

// The login gate, as kernel/security/login.cpp reports it.
bool g_test_login_gate = false;

bool LoginIsActive()
{
    return g_test_login_gate;
}

} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::accessibility::speech;
using Pcm = std::vector<i16>;

SpeechSynth g_synth;
SpeechPlayer g_player;

std::string Units(const char* text)
{
    SpeechUnit units[kSpeechMaxUnits];
    const u32 n = SpeechTextToUnits(text, units, kSpeechMaxUnits);
    std::string out;
    for (u32 i = 0; i < n; ++i)
    {
        out += (out.empty() ? "" : " ");
        out += SpeechPhonemeName(units[i].phoneme);
        out += units[i].stressed ? "1" : "";
    }
    return out;
}

void ExpectUnits(const char* text, const std::string& want)
{
    const std::string got = Units(text);
    if (got != want)
    {
        std::printf("\"%s\" reads\n  %s\nnot\n  %s\n", text, got.c_str(), want.c_str());
    }
    EXPECT_TRUE(got == want);
}

Pcm Say(const char* text, SpeechVoice voice = {}, u32 chunk = 160)
{
    Pcm pcm;
    SpeechSynthBegin(&g_synth, text, voice);
    std::vector<i16> buf(chunk);
    for (u32 n = 0; (n = SpeechSynthRender(&g_synth, buf.data(), chunk)) != 0u;)
    {
        pcm.insert(pcm.end(), buf.begin(), buf.begin() + n);
        if (pcm.size() > 16000u * 600u)
        {
            std::printf("speech does not end\n");
            EXPECT_TRUE(false);
            break;
        }
    }
    return pcm;
}

int Peak(const Pcm& pcm)
{
    int peak = 0;
    for (const i16 v : pcm)
    {
        peak = std::max(peak, std::abs(static_cast<int>(v)));
    }
    return peak;
}

unsigned long long Hash(const Pcm& pcm)
{
    unsigned long long h = 0xCBF29CE484222325ull;
    for (const i16 v : pcm)
    {
        h = (h ^ static_cast<u16>(v)) * 0x100000001B3ull;
    }
    return h;
}

/// The samples spoken while `phoneme` is the current unit.
Pcm SoundOfPhoneme(const char* text, Phoneme phoneme)
{
    Pcm pcm;
    SpeechSynthBegin(&g_synth, text, SpeechVoice{});
    i16 buf[80];
    for (u32 n = 0; (n = SpeechSynthRender(&g_synth, buf, 80u)) != 0u;)
    {
        if (g_synth.unit_pos < g_synth.unit_count && g_synth.units[g_synth.unit_pos].phoneme == phoneme)
        {
            pcm.insert(pcm.end(), buf, buf + n);
        }
    }
    EXPECT_TRUE(pcm.size() >= 320u);
    return pcm;
}

/// Energy between `lo` and `hi` Hz (Hann window, DFT in 25 Hz steps).
double Band(const Pcm& pcm, double lo, double hi)
{
    double sum = 0;
    const auto n = static_cast<double>(pcm.size());
    for (double f = lo; f < hi; f += 25.0)
    {
        double re = 0;
        double im = 0;
        for (size_t i = 0; i < pcm.size(); ++i)
        {
            const double t = static_cast<double>(i);
            const double w = 0.5 - 0.5 * std::cos(2 * std::numbers::pi * t / n);
            const double a = 2 * std::numbers::pi * f * t / kSpeechRateHz;
            re += w * pcm[i] * std::cos(a);
            im += w * pcm[i] * std::sin(a);
        }
        sum += re * re + im * im;
    }
    return sum;
}

double Centroid(const Pcm& pcm)
{
    double weighted = 0;
    double total = 0;
    for (double f = 100; f < 7900; f += 100)
    {
        const double e = Band(pcm, f, f + 100);
        weighted += e * (f + 50);
        total += e;
    }
    return total == 0 ? 0 : weighted / total;
}

/// Strongest self-similarity at a lag that a voice can have (80..200 Hz).
double Periodicity(const Pcm& pcm)
{
    double best = 0;
    for (size_t lag = 80; lag <= 200; ++lag)
    {
        double xy = 0;
        double xx = 0;
        double yy = 0;
        for (size_t i = 0; i + lag < pcm.size(); ++i)
        {
            const double a = pcm[i];
            const double b = pcm[i + lag];
            xy += a * b;
            xx += a * a;
            yy += b * b;
        }
        best = std::max(best, xy / std::sqrt(xx * yy + 1));
    }
    return best;
}

void TestPronunciation()
{
    // Listed words and their regular endings.
    ExpectUnits("Settings, window", "S EH1 T IH NG Z , W IH1 N D OW .");
    ExpectUnits("Screen reader", "S K R IY1 N | R IY1 D ER .");
    ExpectUnits("buttons selecting", "B AH1 T AX N Z | S AX L EH1 K T IH NG .");
    // From the rules.
    ExpectUnits("notes", "N OW1 T S .");
    ExpectUnits("file", "F AY1 L .");
    ExpectUnits("connection", "K AX N EH1 K SH AX N .");
    ExpectUnits("bright paste", "B R AY1 T | P EY1 S T .");
    ExpectUnits("storage", "S T AO1 R IH JH .");
    // Numbers, and what stands between digits.
    ExpectUnits("42", "F AO1 R T IY | T UW1 .");
    ExpectUnits("0", "Z IH1 R OW .");
    ExpectUnits("1,000", Units("one thousand"));
    ExpectUnits("1234567", Units("one million two hundred thirty four thousand five hundred sixty seven"));
    ExpectUnits("3.14", Units("three point one four"));
    ExpectUnits("10:30", Units("ten thirty"));
    ExpectUnits("-7", Units("minus seven"));
    ExpectUnits("007", Units("zero zero seven"));
    // Spelling: no vowel, an abbreviation in capitals, letters beside digits.
    ExpectUnits("xkcd", "EH1 K S | K EY1 | S IY1 | D IY1 .");
    ExpectUnits("PDF", "P IY1 | D IY1 | EH1 F .");
    ExpectUnits("F5", "EH1 F | F AY1 V .");
    // Files and symbols.
    ExpectUnits("README.TXT", "R IY1 D M IY | D AA1 T | T IY1 | EH1 K S | T IY1 .");
    ExpectUnits("50%", Units("fifty percent"));
    ExpectUnits(",", "K AA1 M AX .");
    ExpectUnits("saved?", "S EY1 V D ?");
    // Accents are read as the plain letter; other scripts are announced once.
    ExpectUnits("caf\xC3\xA9", Units("cafe"));
    ExpectUnits("\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E", Units("unreadable text"));
    // Nothing to say.
    ExpectUnits("", "");
    ExpectUnits("  \t ", "");
    EXPECT_EQ(SpeechTextToUnits(nullptr, g_synth.units, 8u), 0u);
}

void TestUnitsStopAtAWord()
{
    // 12 units: "notes" (4 + a gap) twice, and no half of the third.
    SpeechUnit units[12];
    const u32 n = SpeechTextToUnits("notes notes notes", units, 12u);
    EXPECT_EQ(n, 10u);
    for (u32 cap = 1; cap < 40; ++cap)
    {
        std::vector<SpeechUnit> exact(cap); // ASan sees one unit too many
        EXPECT_TRUE(SpeechTextToUnits("Files, 1234 README.TXT %%", exact.data(), cap) <= cap);
    }
}

void TestNotesWindow()
{
    const Pcm pcm = Say("Notes, window");
    const auto ms = pcm.size() * 1000u / kSpeechRateHz;
    std::printf("Notes, window: %zu ms, peak %d, hash 0x%016llX\n", static_cast<size_t>(ms), Peak(pcm), Hash(pcm));
    EXPECT_TRUE(ms >= 400u && ms <= 2000u);
    EXPECT_TRUE(Peak(pcm) > 6000);
    EXPECT_EQ(Hash(pcm), static_cast<unsigned long long>(kSpeechSelfTestHash));
    // The samples do not depend on how they are fetched.
    EXPECT_TRUE(Say("Notes, window", {}, 7) == pcm);
    EXPECT_TRUE(SpeechSynthSelfTest(&g_synth));

    EXPECT_TRUE(Say("").empty());
    EXPECT_FALSE(SpeechSynthBegin(&g_synth, "", SpeechVoice{}));
    EXPECT_EQ(SpeechSynthRender(&g_synth, nullptr, 4u), 0u);
}

void TestNoClippingAndNoSilentWord()
{
    static const char* const kTexts[] = {
        "Settings, window",
        "Screen reader, checkbox, checked",
        "password field, 5 characters",
        "Calculator, 42",
        "vision treasure measure",
        "the thing they judge",
        "young yellow yoyo",
        "boy oil",
        "good book",
        "zoo zebra",
        "how now brown cow",
        "singing king",
        "which church",
        "five fat fish",
        "aaah",
        "eeee",
        "mmmm",
    };
    for (const char* text : kTexts)
    {
        for (const u16 rate : {u16{50}, u16{100}, u16{300}})
        {
            const Pcm pcm = Say(text, SpeechVoice{rate, 100u});
            const int peak = Peak(pcm);
            if (peak <= 4000 || peak > 30000)
            {
                std::printf("%s at %u%%: peak %d\n", text, rate, peak);
            }
            EXPECT_TRUE(peak > 4000 && peak <= 30000);
            // It ends in silence, so what follows does not click.
            EXPECT_TRUE(!pcm.empty() && std::abs(static_cast<int>(pcm.back())) < 64);
        }
    }
}

void TestSpectrumPerSoundClass()
{
    const Pcm s = SoundOfPhoneme("see", Phoneme::S);
    const Pcm sh = SoundOfPhoneme("she", Phoneme::SH);
    const Pcm iy = SoundOfPhoneme("see", Phoneme::IY);
    const Pcm aa = SoundOfPhoneme("stop", Phoneme::AA);
    const Pcm uw = SoundOfPhoneme("zoo", Phoneme::UW);
    const Pcm m = SoundOfPhoneme("mammal", Phoneme::M);
    std::printf("centroid Hz: s %.0f sh %.0f iy %.0f aa %.0f uw %.0f m %.0f\n", Centroid(s), Centroid(sh), Centroid(iy),
                Centroid(aa), Centroid(uw), Centroid(m));
    // Friction: s is higher than sh, both above every vowel.
    EXPECT_TRUE(Centroid(s) > 4000);
    EXPECT_TRUE(Centroid(sh) > 2200 && Centroid(sh) < 3800);
    EXPECT_TRUE(Centroid(iy) < 1800 && Centroid(aa) < 1800 && Centroid(uw) < 1200);
    // Vowels: where the first two formants are.
    EXPECT_TRUE(Band(iy, 1900, 2500) > 3 * Band(iy, 900, 1500));
    EXPECT_TRUE(Band(aa, 900, 1300) > 3 * Band(aa, 1900, 2500));
    EXPECT_TRUE(Band(aa, 600, 900) > Band(aa, 150, 450));
    EXPECT_TRUE(Band(iy, 150, 450) > 3 * Band(iy, 600, 900));
    // Nasals hum: nearly everything is low.
    EXPECT_TRUE(Band(m, 100, 600) > 5 * Band(m, 600, 4000));
    // Voice repeats with the pitch, noise does not.
    std::printf("periodicity: iy %.2f aa %.2f m %.2f s %.2f sh %.2f\n", Periodicity(iy), Periodicity(aa),
                Periodicity(m), Periodicity(s), Periodicity(sh));
    EXPECT_TRUE(Periodicity(iy) > 0.6 && Periodicity(aa) > 0.6 && Periodicity(m) > 0.6);
    EXPECT_TRUE(Periodicity(s) < 0.4 && Periodicity(sh) < 0.4);
    // A stop shuts the mouth: some 20 ms inside the p are nearly silent.
    const Pcm p = SoundOfPhoneme("copy", Phoneme::P);
    int quietest = 32767;
    for (size_t i = 0; i + 320u <= p.size(); i += 80u)
    {
        quietest =
            std::min(quietest, Peak(Pcm(p.begin() + static_cast<long>(i), p.begin() + static_cast<long>(i) + 320)));
    }
    EXPECT_TRUE(quietest < Peak(aa) / 20);
}

void TestVoiceSettings()
{
    const char* text = "Files, window";
    const Pcm normal = Say(text);
    EXPECT_TRUE(Say(text, SpeechVoice{200u, 100u}).size() * 10u < normal.size() * 6u);
    EXPECT_TRUE(Say(text, SpeechVoice{50u, 100u}).size() * 10u > normal.size() * 18u);
    // Out of range is clamped, not divided by.
    EXPECT_TRUE(Say(text, SpeechVoice{0u, 100u}) == Say(text, SpeechVoice{kSpeechRateMinPct, 100u}));
    EXPECT_TRUE(Say(text, SpeechVoice{65535u, 255u}) == Say(text, SpeechVoice{kSpeechRateMaxPct, 100u}));
    const Pcm half = Say(text, SpeechVoice{100u, 50u});
    EXPECT_EQ(half.size(), normal.size());
    EXPECT_TRUE(std::abs(Peak(half) * 2 - Peak(normal)) <= 2);
    EXPECT_EQ(Peak(Say(text, SpeechVoice{100u, 0u})), 0);
}

void TestCutFades()
{
    SpeechSynthBegin(&g_synth, "window", SpeechVoice{});
    i16 buf[1600];
    EXPECT_EQ(SpeechSynthRender(&g_synth, buf, 1600u), 1600u);
    SpeechSynthCut(&g_synth);
    SpeechSynthCut(&g_synth); // twice does not start the fade again
    EXPECT_EQ(SpeechSynthRender(&g_synth, buf, 1600u), kSpeechCutFrames);
    EXPECT_EQ(static_cast<int>(buf[kSpeechCutFrames - 1u]), 0);
    EXPECT_EQ(SpeechSynthRender(&g_synth, buf, 1600u), 0u);
}

void TestAnyBytes()
{
    std::mt19937 rng(20261221u);
    for (int round = 0; round < 3000; ++round)
    {
        std::string text(rng() % 128u, ' ');
        for (char& c : text)
        {
            c = static_cast<char>((round % 2) != 0 ? 1u + rng() % 255u : ' ' + rng() % 95u);
        }
        SpeechUnit units[kSpeechMaxUnits];
        EXPECT_TRUE(SpeechTextToUnits(text.c_str(), units, kSpeechMaxUnits) <= kSpeechMaxUnits);
        if (round % 100 == 0)
        {
            EXPECT_TRUE(Peak(Say(text.c_str(), SpeechVoice{300u, 100u})) <= 30000);
        }
    }
}

// --- which line is spoken ------------------------------------------------

Pcm Pull(u32 frames)
{
    Pcm pcm(frames);
    pcm.resize(SpeechPull(&g_player, pcm.data(), frames));
    return pcm;
}

Pcm PullAll()
{
    Pcm all;
    for (Pcm part = Pull(160); !part.empty(); part = Pull(160))
    {
        all.insert(all.end(), part.begin(), part.end());
    }
    return all;
}

Pcm Joined(Pcm a, const Pcm& b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

void ResetSpeech()
{
    SpeechStop();
    (void)PullAll();
    SpeechSetRate(100u);
    SpeechSetVolume(100u);
    EXPECT_EQ(SpeechPending(), 0u);
}

/// After `spoken` was cut: the rest is its fade and then `next` from the start.
void ExpectCutThen(const Pcm& rest, const Pcm& next)
{
    EXPECT_EQ(rest.size(), kSpeechCutFrames + next.size());
    EXPECT_TRUE(rest.size() >= next.size() && std::equal(next.rbegin(), next.rend(), rest.rbegin()));
}

void TestLineOrder()
{
    const Pcm files = Say("Files, window");
    const Pcm alert = Say("Battery low");
    const Pcm item = Say("a list item");

    // One line, then nothing.
    ResetSpeech();
    SpeechSay("Files, window", false, true);
    EXPECT_TRUE(PullAll() == files);
    EXPECT_TRUE(Pull(160).empty());

    // An assertive line cuts off the current one.
    SpeechSay("Files, window", false, true);
    EXPECT_EQ(Pull(3200).size(), size_t{3200});
    SpeechSay("Battery low", true, true);
    ExpectCutThen(PullAll(), alert);

    // So does the next ordinary one ...
    SpeechSay("Files, window", false, true);
    (void)Pull(3200);
    SpeechSay("a list item", false, true);
    ExpectCutThen(PullAll(), item);

    // ... but not while an alert is spoken: it waits, and only the newest.
    SpeechSay("Battery low", true, true);
    const Pcm head = Pull(3200);
    SpeechSay("Files, window", false, true);
    SpeechSay("a list item", false, true);
    EXPECT_TRUE(Joined(head, PullAll()) == Joined(alert, item));

    // An alert that has not started yet is not lost either.
    SpeechSay("Battery low", true, true);
    SpeechSay("a list item", false, true);
    EXPECT_TRUE(PullAll() == Joined(alert, item));

    // The utterances of one narration follow each other.
    SpeechSay("Files, window", false, true);
    SpeechSay("a list item", false, false);
    EXPECT_TRUE(PullAll() == Joined(files, item));

    // Stop: only the fade is left, and the text is gone.
    SpeechSay("Files, window", false, true);
    SpeechSay("a list item", false, false);
    (void)Pull(3200);
    SpeechStop();
    EXPECT_EQ(PullAll().size(), size_t{kSpeechCutFrames});
    EXPECT_EQ(SpeechPending(), 0u);
    for (const SpeechUnit& unit : g_player.synth.units)
    {
        EXPECT_TRUE(unit.phoneme == Phoneme::Pause && !unit.stressed);
    }
}

void TestQueueKeepsAlerts()
{
    ResetSpeech();
    SpeechSay("Battery low", true, true);
    for (u32 i = 0; i < 3u * kSpeechQueueLines; ++i)
    {
        SpeechSay("a list item", false, false);
    }
    EXPECT_EQ(SpeechPending(), kSpeechQueueLines);
    const Pcm alert = Say("Battery low");
    const Pcm got = Pull(static_cast<u32>(alert.size()));
    EXPECT_TRUE(got == alert);
    ResetSpeech();
}

void TestOutputSettings()
{
    ResetSpeech();
    SpeechSetRate(1u);
    EXPECT_EQ(SpeechRate(), u32{kSpeechRateMinPct});
    SpeechSetRate(100000u);
    EXPECT_EQ(SpeechRate(), u32{kSpeechRateMaxPct});
    SpeechSetVolume(101u);
    EXPECT_EQ(SpeechVolume(), 100u);
    SpeechSetVolume(40u);
    SpeechSay("Notes", false, true);
    EXPECT_TRUE(PullAll() == Say("Notes", SpeechVoice{kSpeechRateMaxPct, 40u}));
    // Volume 0 is captions only: nothing is queued, nothing is synthesised.
    SpeechSetVolume(0u);
    SpeechSay("Notes", false, true);
    EXPECT_EQ(SpeechPending(), 0u);
    ResetSpeech();
}

// Whoever stands in front of a locked screen must not hear the session behind
// it. The gate goes up on several paths (menu, idle lock, Quick Launch), and
// programs go on running behind it.
void TestLockedScreenIsSilent()
{
    ResetSpeech();
    const Pcm item = Say("a list item");

    // The gate goes up in the middle of a line: only the fade is left.
    SpeechSay("Files, window", false, true);
    SpeechSay("a list item", false, false);
    EXPECT_EQ(Pull(3200).size(), size_t{3200});
    core::g_test_login_gate = true;
    EXPECT_EQ(PullAll().size(), size_t{kSpeechCutFrames});
    EXPECT_EQ(SpeechPending(), 0u);
    for (const SpeechUnit& unit : g_player.synth.units)
    {
        EXPECT_TRUE(unit.phoneme == Phoneme::Pause && !unit.stressed);
    }

    // Queued just before, and not started: never heard, alert or not.
    core::g_test_login_gate = false;
    SpeechSay("Battery low", true, true);
    core::g_test_login_gate = true;
    EXPECT_TRUE(PullAll().empty());
    EXPECT_EQ(SpeechPending(), 0u);

    // Behind the gate nothing is queued, so nothing comes out after sign-in.
    SpeechSay("Files, window", false, true);
    SpeechSay("Battery low", true, true);
    EXPECT_EQ(SpeechPending(), 0u);
    core::g_test_login_gate = false;
    EXPECT_TRUE(PullAll().empty());

    // The next line after sign-in is spoken as usual.
    SpeechSay("a list item", false, true);
    EXPECT_TRUE(PullAll() == item);
    ResetSpeech();
}

// --- what the narrator says ------------------------------------------------

void TestNarratorSpeaks()
{
    auto& a11y = accessibility::GlobalA11yCompositor();
    i18n::UiResetLiveHooks(true, true);
    ResetSpeech();
    const u32 win = 77u;
    (void)a11y.RegisterWindow(win, "Notes");
    (void)i18n::UiDrainNarrationsToCue(true);
    EXPECT_EQ(SpeechPending(), 0u); // off by default

    const auto focus = [](u32 id, const char* name)
    { return i18n::UiNotifyWidgetFocused(77u, id, accessibility::A11yRole::Button, name); };
    EXPECT_FALSE(focus(1u, "Save"));
    EXPECT_EQ(SpeechPending(), 0u);

    // On: a focus change is spoken, in the words of the caption.
    i18n::UiSetNarratorOutputEnabled(true);
    EXPECT_TRUE(focus(2u, "Open"));
    char caption[accessibility::kUtteranceTextCap] = {};
    EXPECT_TRUE(i18n::UiGetNarrationCaption(caption, sizeof(caption)));
    EXPECT_EQ(SpeechPending(), 1u);
    EXPECT_TRUE(PullAll() == Say(caption));

    // A drain without a cue is not news and is not spoken.
    (void)a11y.Announce("quiet", accessibility::LivePoliteness::Polite);
    (void)i18n::UiDrainNarrationsToCue(false);
    EXPECT_EQ(SpeechPending(), 0u);
    // One with a cue is, and an alert cuts in.
    EXPECT_TRUE(focus(3u, "Close"));
    (void)Pull(1600);
    (void)a11y.Announce("Battery low", accessibility::LivePoliteness::Assertive);
    (void)i18n::UiDrainNarrationsToCue(true);
    ExpectCutThen(PullAll(), Say("Battery low"));

    // Lock and logout clear the caption; the voice must stop with it.
    EXPECT_TRUE(focus(4u, "Secret file name"));
    (void)Pull(1600);
    EXPECT_TRUE(focus(5u, "Another"));
    i18n::UiClearNarrationCaption();
    EXPECT_EQ(SpeechPending(), 0u);
    EXPECT_TRUE(PullAll().size() <= kSpeechCutFrames);

    // Turning the narrator off stops it too.
    EXPECT_TRUE(focus(6u, "Last"));
    i18n::UiSetNarratorOutputEnabled(false);
    EXPECT_EQ(SpeechPending(), 0u);
    EXPECT_TRUE(PullAll().empty());
    i18n::UiResetLiveHooks(true, true);
}

// A native window becomes active by being raised, closed over or restored; the
// compositor reports the result once per frame.
void TestActiveWindowIsAnnounced()
{
    auto& a11y = accessibility::GlobalA11yCompositor();
    i18n::UiResetLiveHooks(true, true);
    ResetSpeech();
    (void)a11y.RegisterWindow(81u, "Terminal");
    (void)a11y.RegisterWindow(82u, "Files");
    (void)i18n::UiDrainNarrationsToCue(false);

    // Off: nothing is said, neither now nor when the narrator comes on.
    i18n::UiNoteActiveWindow(82u);
    i18n::UiSetNarratorOutputEnabled(true);
    i18n::UiNoteActiveWindow(82u);
    EXPECT_EQ(SpeechPending(), 0u);

    // A change is announced once, however many frames follow.
    i18n::UiNoteActiveWindow(81u);
    EXPECT_EQ(SpeechPending(), 1u);
    EXPECT_TRUE(PullAll() == Say("Terminal, window"));
    i18n::UiNoteActiveWindow(81u);
    EXPECT_EQ(SpeechPending(), 0u);

    // The application has already announced something more exact.
    EXPECT_TRUE(i18n::UiNotifyWidgetFocused(82u, 5u, accessibility::A11yRole::ListItem, "BOOT.LOG"));
    (void)PullAll();
    const u32 row = accessibility::GetFocusedNode();
    i18n::UiNoteActiveWindow(82u);
    EXPECT_EQ(SpeechPending(), 0u);
    EXPECT_EQ(accessibility::GetFocusedNode(), row);

    // Minimised to the desktop and brought back.
    i18n::UiNoteActiveWindow(0u);
    EXPECT_EQ(SpeechPending(), 0u);
    i18n::UiNoteActiveWindow(82u);
    EXPECT_TRUE(PullAll() == Say("Files, window"));
    i18n::UiResetLiveHooks(true, true);
}

} // namespace

int main()
{
    TestPronunciation();
    TestUnitsStopAtAWord();
    TestNotesWindow();
    TestNoClippingAndNoSilentWord();
    TestSpectrumPerSoundClass();
    TestVoiceSettings();
    TestCutFades();
    TestAnyBytes();
    TestLineOrder();
    TestQueueKeepsAlerts();
    TestOutputSettings();
    TestLockedScreenIsSilent();
    TestNarratorSpeaks();
    TestActiveWindowIsAnnounced();
    return duetos_host_test::finish_main("speech_synth");
}
