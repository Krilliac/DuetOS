#pragma once

#include "util/types.h"

/*
 * DuetOS - Built-in speech synthesiser for the screen reader.
 *
 * Text goes in, 16 kHz mono signed 16-bit PCM comes out, in two stages:
 *   1. speech_text.cpp turns text into speech units (phonemes with stress):
 *      a small word list for interface words, then letter-to-sound rules,
 *      then spelling for what neither can say. Numbers and symbols are read.
 *   2. speech_synth.cpp turns units into sound: a formant synthesiser (a
 *      glottal pulse and noise through resonators), integer arithmetic only.
 * The rules, the word list and the engine are written for DuetOS; nothing is
 * taken from another speech engine.
 *
 * Everything here is pure: no global state, no allocation, no locks, no
 * kernel services, so the host tests run the shipped code. The same text and
 * voice give the same samples on every build.
 *
 * GAP: English only - other languages are read with English rules and text
 * outside the Latin alphabet is announced as "unreadable text" - revisit with
 * per-locale rule tables.
 *
 * Context: any. `SpeechSynth` is about 1 KiB; keep it off small stacks. An
 * instance belongs to one caller at a time.
 */

namespace duetos::accessibility::speech
{

inline constexpr u32 kSpeechRateHz = 16000u;
inline constexpr u32 kSpeechMaxUnits = 768u;

enum class Phoneme : u8
{
    Pause = 0, // end of a statement
    PauseAsk,  // end of a question
    Comma,     // short pause inside a line
    Gap,       // word boundary (no sound of its own)
    AA,        // f_a_ther
    AE,        // c_a_t
    AH,        // c_u_t
    AO,        // l_aw_
    AW,        // d_ow_n
    AX,        // _a_bout
    AY,        // f_i_le
    EH,        // s_e_t
    ER,        // us_er_
    EY,        // p_a_ge
    IH,        // l_i_st
    IY,        // k_ey_
    OW,        // n_o_te
    OY,        // p_oi_nt
    UH,        // b_oo_k
    UW,        // f_oo_d
    P,
    B,
    T,
    D,
    K,
    G,
    CH,
    JH,
    F,
    V,
    TH, // _th_in
    DH, // _th_is
    S,
    Z,
    SH,
    ZH, // u_s_ual
    HH,
    M,
    N,
    NG,
    L,
    R,
    W,
    Y,
    Count,
};

/// One speech unit: a phoneme, and whether it carries the word's stress.
struct SpeechUnit
{
    Phoneme phoneme = Phoneme::Pause;
    bool stressed = false;
};

inline constexpr u16 kSpeechRateMinPct = 50u;
inline constexpr u16 kSpeechRateMaxPct = 300u;

struct SpeechVoice
{
    u16 rate_pct = 100u;  // speaking rate, clamped to kSpeechRateMinPct..kSpeechRateMaxPct
    u8 volume_pct = 100u; // 0 (silent) .. 100
};

/// ARPAbet-style name of `p` ("IY"); "." "?" "," and "|" for the pauses and
/// the word boundary. Never null.
[[nodiscard]] const char* SpeechPhonemeName(Phoneme p) noexcept;

/// Convert NUL-terminated UTF-8 `text` to at most `cap` units. Returns the
/// number written; text without anything to say gives 0. Text that does not
/// fit is cut at a word boundary.
u32 SpeechTextToUnits(const char* text, SpeechUnit* out, u32 cap) noexcept;

/// Two-pole resonator. `a`, `b`, `c` are Q28.
struct SpeechResonator
{
    i32 a = 0;
    i32 b = 0;
    i32 c = 0;
    i32 y1 = 0;
    i32 y2 = 0;
};

/// What the vocal tract does at one moment: formant centres and bandwidths
/// (Hz), source levels (0..256) and the friction band.
struct SpeechFrame
{
    i32 f[3] = {};
    i32 bw[3] = {};
    i32 voice = 0;
    i32 breath = 0;
    i32 friction = 0;
};

/// Synthesiser state. Plain data; owned by the caller.
struct SpeechSynth
{
    SpeechUnit units[kSpeechMaxUnits];
    u32 unit_count;
    u32 unit_pos; // unit being spoken
    u32 part;     // part of that unit (a stop has closure, burst and breath)
    SpeechVoice voice;

    // Current part.
    SpeechFrame from;
    SpeechFrame to;
    SpeechFrame glide_to; // end of a diphthong, or the next sound's position
    SpeechFrame now;
    u32 part_frames;
    u32 part_frame;
    u32 onset_frames;
    u32 level_frames;
    u32 glide_start;
    u32 glide_frames;
    u32 glide_pct;
    i32 pitch;        // Hz * 256
    i32 pitch_target; // Hz * 256

    // Signal state.
    SpeechResonator formant[5];
    SpeechResonator friction;
    i32 level_voice; // per-sample smoothed source levels, Q8 of 0..256
    i32 level_breath;
    i32 level_friction;
    u32 phase;
    u32 phase_step;
    u32 noise;
    i32 last_source;
    u32 frame_left; // samples left in the current 5 ms frame
    u32 fade_left;  // samples left of a cut-off's fade, kNoFade when not cut
    bool active;
};

/// Start speaking `text`. Returns false (and an inactive synth) when there is
/// nothing to say.
bool SpeechSynthBegin(SpeechSynth* s, const char* text, const SpeechVoice& voice) noexcept;

/// Write up to `frames` samples; returns how many were written, 0 once the
/// text has been spoken. One call costs O(frames).
u32 SpeechSynthRender(SpeechSynth* s, i16* out, u32 frames) noexcept;

/// Cut the text off: the next Render calls give a 5 ms fade and then 0, so
/// the cut does not click.
void SpeechSynthCut(SpeechSynth* s) noexcept;

/// Samples of the fade after `SpeechSynthCut`.
inline constexpr u32 kSpeechCutFrames = kSpeechRateHz / 200u;

/// FNV-1a over the samples of "Notes, window" with the default voice. A
/// deliberate change to the rules or the engine changes it; the host test
/// prints the new value.
inline constexpr u64 kSpeechSelfTestHash = 0xCCFA7F33B0B8DCD2ull;

/// Render that text and compare the hash, so a kernel build that computes
/// other samples than the host test is noticed. `*scratch` is overwritten.
bool SpeechSynthSelfTest(SpeechSynth* scratch) noexcept;

} // namespace duetos::accessibility::speech
