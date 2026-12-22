#include "accessibility/speech_synth.h"

#include "util/compiler.h"

/*
 * DuetOS - Speech units to sound (see speech_synth.h, stage 2).
 *
 * Classic source-filter synthesis. Voice (a glottal pulse train) and breath
 * (noise) run through five resonators in a row, the formants; friction (noise
 * made at the teeth or lips) runs through one resonator of its own. Every
 * sound is one to three parts with target positions, and the formants glide
 * between them, which is what makes consonants audible.
 *
 * Every 5 ms the resonators are re-tuned; per sample there are six 64-bit
 * multiply-add filters and no division, so one second of speech costs a few
 * million instructions.
 */

namespace duetos::accessibility::speech
{

namespace
{

constexpr u32 kFrameSamples = kSpeechRateHz / 200u; // 5 ms
constexpr u32 kFrameMs = 5u;
constexpr u32 kNoFade = 0xFFFFFFFFu;
constexpr i64 kOneQ28 = 1ll << 28;
constexpr i64 kPiQ28 = 843314857ll;
constexpr i32 kExtraBits = 6;
constexpr i32 kBasePitch = 112 * 256;

constexpr i64 MulQ28(i64 a, i64 b) noexcept
{
    return (a * b) >> 28;
}

/// cos(theta), theta in [0, pi], Q28. Taylor series on [0, pi/2].
constexpr i64 CosQ28(i64 theta) noexcept
{
    const bool far = theta > kPiQ28 / 2;
    const i64 t = far ? kPiQ28 - theta : theta;
    const i64 t2 = MulQ28(t, t);
    i64 term = kOneQ28;
    i64 sum = kOneQ28;
    for (i64 k = 1; k <= 11; k += 2)
    {
        term = -MulQ28(term, t2) / (k * (k + 1));
        sum += term;
    }
    return far ? -sum : sum;
}

/// exp(-x), x in [0, 1], Q28.
constexpr i64 ExpNegQ28(i64 x) noexcept
{
    i64 term = kOneQ28;
    i64 sum = kOneQ28;
    for (i64 k = 1; k <= 8; ++k)
    {
        term = -MulQ28(term, x) / k;
        sum += term;
    }
    return sum;
}
static_assert(CosQ28(0) == kOneQ28);
static_assert(CosQ28(kPiQ28 / 3) > kOneQ28 / 2 - 64 && CosQ28(kPiQ28 / 3) < kOneQ28 / 2 + 64);
static_assert(ExpNegQ28(kOneQ28) > 98751690 && ExpNegQ28(kOneQ28) < 98753690, "1/e");

/// Tune to centre `f` and bandwidth `bw` (Hz), gain 1 at 0 Hz.
void Tune(SpeechResonator& r, i32 f, i32 bw) noexcept
{
    const i64 radius = ExpNegQ28(kPiQ28 * bw / static_cast<i64>(kSpeechRateHz));
    const i64 c = -MulQ28(radius, radius);
    const i64 b = 2 * MulQ28(radius, CosQ28(2 * kPiQ28 * f / static_cast<i64>(kSpeechRateHz)));
    r.b = static_cast<i32>(b);
    r.c = static_cast<i32>(c);
    r.a = static_cast<i32>(kOneQ28 - b - c);
}

i32 Resonate(SpeechResonator& r, i32 x) noexcept
{
    const i64 y = (static_cast<i64>(r.a) * x + static_cast<i64>(r.b) * r.y1 + static_cast<i64>(r.c) * r.y2) >> 28;
    // The states stay far below this with the levels used here; the bound
    // keeps the arithmetic defined whatever the input.
    constexpr i64 kBound = 1 << 28;
    const i32 out = static_cast<i32>(y > kBound ? kBound : (y < -kBound ? -kBound : y));
    r.y2 = r.y1;
    r.y1 = out;
    return out;
}

enum class SoundKind : u8
{
    Silence,
    Vowel,
    Glide,  // l r w y
    Nasal,  // m n ng
    Stop,   // p b t d k g
    Affric, // ch jh
    Fric,   // f v th dh s z sh zh
    Breath, // hh
};

struct Sound
{
    SoundKind kind;
    bool voiced;
    u16 ms;         // length at normal rate, unstressed
    u16 f1, f2, f3; // formants; for consonants the position they pull to
    u16 e1, e2, e3; // where a diphthong ends (0: it does not move)
    u16 fric_hz;    // centre of the friction noise
    u16 fric_bw;
    u16 fric_level; // 0..256
};

constexpr Sound kSounds[static_cast<u32>(Phoneme::Count)] = {
    /* .  */ {SoundKind::Silence, false, 260, 500, 1500, 2500, 0, 0, 0, 0, 0, 0},
    /* ?  */ {SoundKind::Silence, false, 260, 500, 1500, 2500, 0, 0, 0, 0, 0, 0},
    /* ,  */ {SoundKind::Silence, false, 150, 500, 1500, 2500, 0, 0, 0, 0, 0, 0},
    /* |  */ {SoundKind::Silence, false, 0, 500, 1500, 2500, 0, 0, 0, 0, 0, 0},
    /* AA */ {SoundKind::Vowel, true, 120, 730, 1090, 2440, 0, 0, 0, 0, 0, 0},
    /* AE */ {SoundKind::Vowel, true, 125, 660, 1720, 2410, 0, 0, 0, 0, 0, 0},
    /* AH */ {SoundKind::Vowel, true, 90, 640, 1190, 2390, 0, 0, 0, 0, 0, 0},
    /* AO */ {SoundKind::Vowel, true, 130, 570, 840, 2410, 0, 0, 0, 0, 0, 0},
    /* AW */ {SoundKind::Vowel, true, 160, 720, 1240, 2450, 430, 900, 2300, 0, 0, 0},
    /* AX */ {SoundKind::Vowel, true, 60, 500, 1400, 2450, 0, 0, 0, 0, 0, 0},
    /* AY */ {SoundKind::Vowel, true, 155, 740, 1300, 2450, 430, 1950, 2550, 0, 0, 0},
    /* EH */ {SoundKind::Vowel, true, 95, 530, 1840, 2480, 0, 0, 0, 0, 0, 0},
    /* ER */ {SoundKind::Vowel, true, 110, 490, 1350, 1690, 0, 0, 0, 0, 0, 0},
    /* EY */ {SoundKind::Vowel, true, 135, 490, 1900, 2500, 330, 2200, 2750, 0, 0, 0},
    /* IH */ {SoundKind::Vowel, true, 80, 420, 1960, 2550, 0, 0, 0, 0, 0, 0},
    /* IY */ {SoundKind::Vowel, true, 115, 280, 2250, 2950, 0, 0, 0, 0, 0, 0},
    /* OW */ {SoundKind::Vowel, true, 140, 540, 1000, 2380, 380, 820, 2300, 0, 0, 0},
    /* OY */ {SoundKind::Vowel, true, 175, 550, 870, 2400, 380, 1950, 2550, 0, 0, 0},
    /* UH */ {SoundKind::Vowel, true, 85, 440, 1020, 2240, 0, 0, 0, 0, 0, 0},
    /* UW */ {SoundKind::Vowel, true, 120, 320, 1200, 2280, 0, 0, 0, 0, 0, 0},
    /* P  */ {SoundKind::Stop, false, 70, 250, 900, 2250, 0, 0, 0, 1100, 1400, 150},
    /* B  */ {SoundKind::Stop, true, 65, 250, 900, 2250, 0, 0, 0, 1000, 1200, 90},
    /* T  */ {SoundKind::Stop, false, 60, 250, 1750, 2650, 0, 0, 0, 4500, 900, 130},
    /* D  */ {SoundKind::Stop, true, 50, 250, 1750, 2650, 0, 0, 0, 4200, 900, 85},
    /* K  */ {SoundKind::Stop, false, 65, 250, 2050, 2500, 0, 0, 0, 2300, 600, 200},
    /* G  */ {SoundKind::Stop, true, 55, 250, 2050, 2500, 0, 0, 0, 2200, 600, 120},
    /* CH */ {SoundKind::Affric, false, 60, 280, 1850, 2700, 0, 0, 0, 2900, 600, 170},
    /* JH */ {SoundKind::Affric, true, 50, 280, 1850, 2700, 0, 0, 0, 2850, 600, 115},
    /* F  */ {SoundKind::Fric, false, 90, 280, 1100, 2150, 0, 0, 0, 1400, 6000, 70},
    /* V  */ {SoundKind::Fric, true, 60, 280, 1100, 2150, 0, 0, 0, 1400, 6000, 30},
    /* TH */ {SoundKind::Fric, false, 85, 290, 1350, 2550, 0, 0, 0, 1600, 6000, 50},
    /* DH */ {SoundKind::Fric, true, 45, 290, 1350, 2550, 0, 0, 0, 1600, 6000, 20},
    /* S  */ {SoundKind::Fric, false, 105, 290, 1500, 2600, 0, 0, 0, 4800, 550, 130},
    /* Z  */ {SoundKind::Fric, true, 75, 290, 1500, 2600, 0, 0, 0, 4800, 550, 85},
    /* SH */ {SoundKind::Fric, false, 110, 290, 1850, 2700, 0, 0, 0, 2800, 500, 170},
    /* ZH */ {SoundKind::Fric, true, 75, 290, 1850, 2700, 0, 0, 0, 2750, 500, 100},
    /* HH */ {SoundKind::Breath, false, 60, 500, 1500, 2500, 0, 0, 0, 0, 0, 0},
    /* M  */ {SoundKind::Nasal, true, 70, 270, 1000, 2200, 0, 0, 0, 0, 0, 0},
    /* N  */ {SoundKind::Nasal, true, 65, 270, 1650, 2550, 0, 0, 0, 0, 0, 0},
    /* NG */ {SoundKind::Nasal, true, 80, 270, 2100, 2650, 0, 0, 0, 0, 0, 0},
    /* L  */ {SoundKind::Glide, true, 65, 350, 1050, 2800, 0, 0, 0, 0, 0, 0},
    /* R  */ {SoundKind::Glide, true, 65, 330, 1150, 1500, 0, 0, 0, 0, 0, 0},
    /* W  */ {SoundKind::Glide, true, 65, 300, 650, 2200, 0, 0, 0, 0, 0, 0},
    /* Y  */ {SoundKind::Glide, true, 60, 280, 2200, 2950, 0, 0, 0, 0, 0, 0},
};

const Sound& SoundOf(Phoneme p) noexcept
{
    const u32 i = static_cast<u32>(p);
    return kSounds[i < static_cast<u32>(Phoneme::Count) ? i : 0u];
}

constexpr bool IsLinePause(Phoneme p) noexcept
{
    return p < Phoneme::Gap;
}

constexpr i32 Lerp(i32 a, i32 b, u32 num, u32 den) noexcept
{
    if (num >= den)
    {
        return b;
    }
    return a + (b - a) * static_cast<i32>(num) / static_cast<i32>(den);
}

/// The nearest unit after (`step` 1) or before (`step` -1) `pos` that makes a
/// sound, looking across word gaps but not across pauses. Null when none.
const SpeechUnit* Neighbour(const SpeechSynth& s, u32 pos, bool forward) noexcept
{
    for (u32 i = pos;;)
    {
        if (forward ? (i + 1u >= s.unit_count) : (i == 0u))
        {
            return nullptr;
        }
        i = forward ? i + 1u : i - 1u;
        if (s.units[i].phoneme != Phoneme::Gap)
        {
            return IsLinePause(s.units[i].phoneme) ? nullptr : &s.units[i];
        }
    }
}

void SetFormants(SpeechFrame& f, i32 f1, i32 f2, i32 f3) noexcept
{
    f.f[0] = f1;
    f.f[1] = f2;
    f.f[2] = f3;
}

/// Where the mouth is for `unit`. The tongue makes k and g further back
/// before and after back vowels.
void PlaceOf(const SpeechSynth& s, u32 pos, SpeechFrame& out) noexcept
{
    const Phoneme p = s.units[pos].phoneme;
    const Sound& snd = SoundOf(p);
    SetFormants(out, snd.f1, snd.f2, snd.f3);
    const bool velar = p == Phoneme::K || p == Phoneme::G;
    if (!velar && snd.kind != SoundKind::Breath)
    {
        return;
    }
    const SpeechUnit* near = Neighbour(s, pos, true);
    if (near == nullptr || !SoundOf(near->phoneme).voiced)
    {
        near = velar ? Neighbour(s, pos, false) : near;
    }
    if (near == nullptr)
    {
        return;
    }
    const Sound& v = SoundOf(near->phoneme);
    if (velar)
    {
        out.f[1] = v.f2 < 1450u ? 1450 : 2050;
        out.f[2] = v.f2 < 1450u ? 2250 : 2500;
    }
    else
    {
        SetFormants(out, v.f1, v.f2, v.f3);
    }
}

u32 FramesFor(const SpeechSynth& s, u32 ms) noexcept
{
    const u32 frames = (ms * 100u / s.voice.rate_pct + kFrameMs / 2u) / kFrameMs;
    return frames;
}

/// Pitch of the current unit: falls slowly over the line, rises on stressed
/// vowels, drops at the end of a statement and climbs at the end of a
/// question.
i32 PitchFor(const SpeechSynth& s) noexcept
{
    u32 begin = s.unit_pos;
    while (begin > 0u && !IsLinePause(s.units[begin - 1u].phoneme))
    {
        --begin;
    }
    u32 end = s.unit_pos;
    while (end < s.unit_count && !IsLinePause(s.units[end].phoneme))
    {
        ++end;
    }
    u32 last_vowel = end;
    for (u32 i = s.unit_pos + 1u; i < end; ++i)
    {
        if (SoundOf(s.units[i].phoneme).kind == SoundKind::Vowel)
        {
            last_vowel = i;
        }
    }
    const u32 len = end - begin;
    i32 pct = Lerp(112, 94, s.unit_pos - begin, len == 0u ? 1u : len);
    if (s.units[s.unit_pos].stressed)
    {
        pct += 12;
    }
    if (last_vowel == end) // nothing voiced follows: this is the tail
    {
        const Phoneme mark = end < s.unit_count ? s.units[end].phoneme : Phoneme::Pause;
        pct += mark == Phoneme::PauseAsk ? 32 : (mark == Phoneme::Comma ? 2 : -16);
    }
    return kBasePitch * pct / 100;
}

/// Set up part `s.part` of unit `s.unit_pos`. Returns false when the unit has
/// no such part.
bool BeginPart(SpeechSynth& s) noexcept
{
    const SpeechUnit unit = s.units[s.unit_pos];
    const Sound& snd = SoundOf(unit.phoneme);
    const SpeechUnit* next = Neighbour(s, s.unit_pos, true);
    const SpeechUnit* prev = Neighbour(s, s.unit_pos, false);
    const bool next_voiced_open = next != nullptr && (SoundOf(next->phoneme).kind == SoundKind::Vowel ||
                                                      SoundOf(next->phoneme).kind == SoundKind::Glide);

    s.from = s.now;
    SpeechFrame to{};
    PlaceOf(s, s.unit_pos, to);
    to.bw[0] = 95;
    to.bw[1] = 140;
    to.bw[2] = 190;
    s.glide_pct = 0u;
    s.glide_start = 0u;
    s.glide_frames = 0u;
    u32 ms = snd.ms;
    u32 onset_ms = 30u;
    u32 level_ms = 10u;

    switch (snd.kind)
    {
    case SoundKind::Silence:
        if (s.part != 0u || ms == 0u)
        {
            return false;
        }
        SetFormants(to, s.now.f[0], s.now.f[1], s.now.f[2]);
        level_ms = 25u;
        break;

    case SoundKind::Vowel:
        if (s.part != 0u)
        {
            return false;
        }
        to.voice = unit.stressed ? 256 : 215;
        to.breath = 12;
        ms = unit.stressed ? ms * 125u / 100u : ms;
        if (next == nullptr)
        {
            ms = ms * 145u / 100u; // the last syllable before a pause is long
        }
        else if (!SoundOf(next->phoneme).voiced && SoundOf(next->phoneme).kind != SoundKind::Breath)
        {
            ms = ms * 85u / 100u;
        }
        onset_ms = 45u;
        break;

    case SoundKind::Glide:
        if (s.part != 0u)
        {
            return false;
        }
        to.voice = 190;
        to.bw[1] = 120;
        onset_ms = 35u;
        break;

    case SoundKind::Nasal:
        if (s.part != 0u)
        {
            return false;
        }
        to.voice = 150;
        to.bw[0] = 90;
        to.bw[1] = 350;
        to.bw[2] = 350;
        onset_ms = 15u;
        break;

    case SoundKind::Breath:
        if (s.part != 0u)
        {
            return false;
        }
        to.breath = 150;
        to.bw[0] = 250;
        break;

    case SoundKind::Fric:
        if (s.part != 0u)
        {
            return false;
        }
        to.friction = snd.fric_level;
        to.breath = snd.voiced ? 15 : 30; // some of the noise comes through the mouth
        to.voice = snd.voiced ? 90 : 0;
        level_ms = 15u;
        break;

    case SoundKind::Stop:
    case SoundKind::Affric:
        if (s.part == 0u)
        {
            // Closure: silent, or a low hum for voiced stops.
            to.voice = (snd.voiced && prev != nullptr) ? 45 : 0;
            to.bw[1] = 400;
            to.bw[2] = 400;
            onset_ms = 20u;
            if (prev == nullptr)
            {
                ms = 15u; // after a pause the closure is not heard
            }
        }
        else if (next != nullptr &&
                 (SoundOf(next->phoneme).kind == SoundKind::Stop || SoundOf(next->phoneme).kind == SoundKind::Affric))
        {
            return false; // held into the next closure, not released ("picture")
        }
        else if (s.part == 1u)
        {
            to.friction = snd.fric_level;
            if (snd.kind == SoundKind::Affric)
            {
                ms = snd.voiced ? 50u : 80u;
                to.voice = snd.voiced ? 60 : 0;
            }
            else
            {
                ms = snd.voiced ? 10u : 15u;
            }
            level_ms = 0u;
        }
        else if (s.part == 2u && snd.kind == SoundKind::Stop && !snd.voiced)
        {
            // Breath until the voice sets in; short after s ("speak").
            const bool after_s = prev != nullptr && prev->phoneme == Phoneme::S;
            to.breath = next_voiced_open ? 130 : 45;
            to.bw[0] = 250;
            ms = after_s ? 10u : (next_voiced_open ? 40u : 20u);
            level_ms = 5u;
        }
        else
        {
            return false;
        }
        break;
    }

    if (snd.fric_hz != 0u && to.friction != 0)
    {
        i32 hz = snd.fric_hz;
        if (unit.phoneme == Phoneme::K || unit.phoneme == Phoneme::G)
        {
            hz = to.f[1] + 250;
        }
        Tune(s.friction, hz, snd.fric_bw);
    }

    s.to = to;
    s.part_frame = 0u;
    s.part_frames = FramesFor(s, ms);
    if (s.part_frames == 0u)
    {
        s.part_frames = 1u;
    }
    s.onset_frames = FramesFor(s, onset_ms);
    s.level_frames = level_ms / kFrameMs;
    s.pitch_target = PitchFor(s);

    // Second half of a vowel: a diphthong moves to its end position, any
    // other vowel leans towards the consonant that follows.
    if (snd.kind == SoundKind::Vowel)
    {
        s.glide_to = to;
        if (snd.e1 != 0u)
        {
            SetFormants(s.glide_to, snd.e1, snd.e2, snd.e3);
            // Arrive before the end: the end position has to be heard.
            s.glide_start = s.part_frames / 5u;
            s.glide_frames = s.part_frames * 7u / 10u;
            s.glide_pct = 100u;
        }
        else if (next != nullptr)
        {
            PlaceOf(s, static_cast<u32>(next - s.units), s.glide_to);
            const u32 lean = FramesFor(s, 45u);
            s.glide_start = s.part_frames > lean ? s.part_frames - lean : 0u;
            s.glide_frames = s.part_frames - s.glide_start;
            s.glide_pct = 55u;
        }
    }
    return true;
}

/// Move to the next part that exists. Returns false at the end of the text.
bool NextPart(SpeechSynth& s) noexcept
{
    ++s.part;
    while (s.unit_pos < s.unit_count)
    {
        if (BeginPart(s))
        {
            return true;
        }
        ++s.unit_pos;
        s.part = 0u;
    }
    return false;
}

/// Compute the next 5 ms: formants, levels and pitch.
void NextFrame(SpeechSynth& s) noexcept
{
    ++s.part_frame;
    for (u32 i = 0u; i < 3u; ++i)
    {
        i32 f = Lerp(s.from.f[i], s.to.f[i], s.part_frame, s.onset_frames);
        if (s.glide_pct != 0u && s.part_frame > s.glide_start)
        {
            const i32 end = Lerp(s.to.f[i], s.glide_to.f[i], s.glide_pct, 100u);
            f = Lerp(f, end, s.part_frame - s.glide_start, s.glide_frames);
        }
        s.now.f[i] = f;
        s.now.bw[i] = Lerp(s.from.bw[i], s.to.bw[i], s.part_frame, s.onset_frames);
        Tune(s.formant[i], s.now.f[i], s.now.bw[i]);
    }
    s.now.voice = Lerp(s.from.voice, s.to.voice, s.part_frame, s.level_frames);
    s.now.breath = Lerp(s.from.breath, s.to.breath, s.part_frame, s.level_frames);
    s.now.friction = Lerp(s.from.friction, s.to.friction, s.part_frame, s.level_frames);
    s.pitch += (s.pitch_target - s.pitch) / 8;
    s.phase_step = static_cast<u32>((static_cast<u64>(static_cast<u32>(s.pitch)) << 24) / kSpeechRateHz);
}

/// Glottal pulse: 2x - 3x^2 while the glottis is open, 0 while it is closed.
/// Q15, from +1/3 down to -1; its mean is 0.
i32 GlottalPulse(u32 phase) noexcept
{
    constexpr u32 kOpen = 39322u; // 60 % of the period, Q16
    const u32 p = phase >> 16;
    if (p >= kOpen)
    {
        return 0;
    }
    const i32 x = static_cast<i32>((p * 54613u) >> 16); // p / kOpen, Q15
    return 2 * x - ((3 * ((x * x) >> 15)));
}

/// Keep loud passages below full scale without a hard edge.
i32 SoftLimit(i32 x) noexcept
{
    constexpr i32 kKnee = 20000;
    constexpr i32 kTop = 30000;
    const i32 mag = x < 0 ? -x : x;
    if (mag <= kKnee)
    {
        return x;
    }
    const i64 over = mag - kKnee;
    const i32 out = kKnee + static_cast<i32>(over * (kTop - kKnee) / (over + (kTop - kKnee)));
    return x < 0 ? -out : out;
}

// These three wrap around on purpose.
DUETOS_NO_SANITIZE_UWRAP constexpr u32 NextNoise(u32 noise)
{
    return noise * 1664525u + 1013904223u;
}

DUETOS_NO_SANITIZE_UWRAP constexpr u32 AdvancePhase(u32 phase, u32 step)
{
    return phase + step;
}

DUETOS_NO_SANITIZE_UWRAP constexpr u64 HashSample(u64 hash, i16 sample)
{
    return (hash ^ static_cast<u16>(sample)) * 0x100000001B3ull;
}

i16 NextSample(SpeechSynth& s) noexcept
{
    // Source levels follow the frame values over about 2 ms, so a step in a
    // level is not heard as a click.
    s.level_voice += ((s.now.voice << 8) - s.level_voice) >> 5;
    s.level_breath += ((s.now.breath << 8) - s.level_breath) >> 5;
    s.level_friction += ((s.now.friction << 8) - s.level_friction) >> 4;

    s.noise = NextNoise(s.noise);
    const i32 noise = static_cast<i32>(s.noise >> 17) - 16384; // Q15, +-0.5

    s.phase = AdvancePhase(s.phase, s.phase_step);
    const i32 pulse = GlottalPulse(s.phase);

    // The filters run with kExtraBits more bits than the output, so rounding
    // inside them stays below one output step and silence is silent.
    i32 x = static_cast<i32>((static_cast<i64>(pulse) * s.level_voice) >> (16 - kExtraBits));
    x += static_cast<i32>((static_cast<i64>(noise) * s.level_breath) >> (18 - kExtraBits));
    // Lift the upper formants, which carry most of the difference between
    // sounds.
    const i32 bright = x - s.last_source * 7 / 8;
    s.last_source = x;
    x = bright;
    for (SpeechResonator& r : s.formant)
    {
        x = Resonate(r, x);
    }
    x += Resonate(s.friction, static_cast<i32>((static_cast<i64>(noise) * s.level_friction) >> (19 - kExtraBits)));

    return static_cast<i16>(SoftLimit(x / (1 << kExtraBits)) * static_cast<i32>(s.voice.volume_pct) / 100);
}

} // namespace

bool SpeechSynthBegin(SpeechSynth* s, const char* text, const SpeechVoice& voice) noexcept
{
    if (s == nullptr)
    {
        return false;
    }
    s->unit_count = SpeechTextToUnits(text, s->units, kSpeechMaxUnits);
    s->unit_pos = 0u;
    s->part = 0u;
    s->voice = voice;
    s->voice.rate_pct = voice.rate_pct < kSpeechRateMinPct
                            ? kSpeechRateMinPct
                            : (voice.rate_pct > kSpeechRateMaxPct ? kSpeechRateMaxPct : voice.rate_pct);
    s->voice.volume_pct = voice.volume_pct > 100u ? 100u : voice.volume_pct;
    s->now = SpeechFrame{{500, 1500, 2500}, {70, 100, 140}, 0, 0, 0};
    s->pitch = kBasePitch;
    s->pitch_target = kBasePitch;
    for (SpeechResonator& r : s->formant)
    {
        r = SpeechResonator{};
    }
    s->friction = SpeechResonator{};
    Tune(s->formant[3], 3500, 280);
    Tune(s->formant[4], 4600, 400);
    Tune(s->friction, 4000, 2000);
    s->level_voice = 0;
    s->level_breath = 0;
    s->level_friction = 0;
    s->phase = 0u;
    s->phase_step = 0u;
    s->noise = 0x2545F491u;
    s->last_source = 0;
    s->frame_left = 0u;
    s->fade_left = kNoFade;
    s->active = s->unit_count != 0u && BeginPart(*s);
    return s->active;
}

u32 SpeechSynthRender(SpeechSynth* s, i16* out, u32 frames) noexcept
{
    if (s == nullptr || out == nullptr || !s->active)
    {
        return 0u;
    }
    u32 n = 0u;
    while (n < frames)
    {
        if (s->fade_left == 0u)
        {
            s->active = false;
            break;
        }
        if (s->frame_left == 0u)
        {
            if (s->part_frame >= s->part_frames && !NextPart(*s))
            {
                s->active = false;
                break;
            }
            NextFrame(*s);
            s->frame_left = kFrameSamples;
        }
        i32 v = NextSample(*s);
        --s->frame_left;
        if (s->fade_left != kNoFade)
        {
            --s->fade_left;
            v = v * static_cast<i32>(s->fade_left) / static_cast<i32>(kSpeechCutFrames);
        }
        out[n++] = static_cast<i16>(v);
    }
    return n;
}

void SpeechSynthCut(SpeechSynth* s) noexcept
{
    if (s != nullptr && s->active && s->fade_left == kNoFade)
    {
        s->fade_left = kSpeechCutFrames;
    }
}

bool SpeechSynthSelfTest(SpeechSynth* scratch) noexcept
{
    if (!SpeechSynthBegin(scratch, "Notes, window", SpeechVoice{}))
    {
        return false;
    }
    u64 hash = 0xCBF29CE484222325ull;
    i16 pcm[64];
    for (u32 n = SpeechSynthRender(scratch, pcm, 64u); n != 0u; n = SpeechSynthRender(scratch, pcm, 64u))
    {
        for (u32 i = 0u; i < n; ++i)
        {
            hash = HashSample(hash, pcm[i]);
        }
    }
    return hash == kSpeechSelfTestHash;
}

} // namespace duetos::accessibility::speech
