#pragma once

#include "util/types.h"

/*
 * DuetOS - Non-Latin & Dead-Key Input Method Editor (IME) State Machine (Wave 20 Track 15).
 *
 * Pure freestanding C++23 IME engine supporting:
 *   1. DirectAscii  : pass-through ASCII text commit.
 *   2. DeadKeyLatin : combining dead keys (', `, ^, ~, ") + base Latin vowels/n/c/y
 *                     emitting UTF-8 precomposed characters, literal dead+char on
 *                     non-combining pairs, literal dead key on Space/Enter, and Esc cancel.
 *   3. RomajiKana   : deterministic Romaji-to-Hiragana trie/table with sokuon (small tsu),
 *                     moraic n/nn, live preedit buffer, bounded candidate list
 *                     (Hiragana, Katakana, dictionary Kanji/word, raw Latin),
 *                     Space/1..8/Enter commit, Tab/Arrow candidate navigation,
 *                     Esc cancel, and UTF-8-aware Backspace preedit editing.
 *
 * Depends only on `util/types.h` in this header so both bare-metal kernel TUs and
 * hosted tests compile identically with zero heap allocations and small stack frames.
 */

namespace duetos::drivers::input::ime
{

inline constexpr u32 kMaxCandidates = 8u;
inline constexpr u32 kMaxPreeditBytes = 64u;
inline constexpr u32 kMaxCommitBytes = 64u;
inline constexpr u32 kMaxCandidateBytes = kMaxPreeditBytes;
inline constexpr u32 kMaxRomajiPending = 16u;
inline constexpr u32 kMaxRawRomaji = 32u;

// Logical keycodes matching `drivers/input/ps2kbd.h::KeyCode`.
inline constexpr u16 kImeKeyNone = 0u;
inline constexpr u16 kImeKeyBackspace = 0x08u;
inline constexpr u16 kImeKeyTab = 0x09u;
inline constexpr u16 kImeKeyEnter = 0x0Au;
inline constexpr u16 kImeKeyEsc = 0x1Bu;
inline constexpr u16 kImeKeySpace = 0x20u;
inline constexpr u16 kImeKeyArrowUp = 0x100u;
inline constexpr u16 kImeKeyArrowDown = 0x101u;
inline constexpr u16 kImeKeyArrowLeft = 0x102u;
inline constexpr u16 kImeKeyArrowRight = 0x103u;

enum class ImeMode : u8
{
    DirectAscii = 0,
    DeadKeyLatin = 1,
    RomajiKana = 2,
};

enum class ImeOutcome : u8
{
    PassThrough = 0, // Key not handled by IME; caller processes normally
    Composing = 1,   // Key consumed; preedit / candidates updated
    Committed = 2,   // Key consumed; `committed` holds UTF-8 bytes to insert
    Cancelled = 3,   // Active dead-key or preedit composition cancelled
};

struct ImeCandidate
{
    char text[kMaxCandidateBytes] = {};
    u32 len = 0u;
};

struct ImeResult
{
    ImeOutcome outcome = ImeOutcome::PassThrough;
    char committed[kMaxCommitBytes] = {};
    u32 committed_len = 0u;
    bool consumed = false;
};

struct ImeContext
{
    ImeMode mode = ImeMode::DirectAscii;
    char pending_dead_key = '\0';

    // Romaji-to-Kana composition buffers.
    char kana_preedit[kMaxPreeditBytes] = {};
    u32 kana_preedit_len = 0u;
    char pending_romaji[kMaxRomajiPending] = {};
    u32 pending_romaji_len = 0u;
    char raw_romaji[kMaxRawRomaji] = {};
    u32 raw_romaji_len = 0u;

    // Combined preedit string exposed to UI (`kana_preedit` + `pending_romaji`,
    // or the pending dead-key character in DeadKeyLatin mode).
    char preedit[kMaxPreeditBytes] = {};
    u32 preedit_len = 0u;

    // Candidate list for active RomajiKana composition.
    ImeCandidate candidates[kMaxCandidates] = {};
    u32 candidate_count = 0u;
    u32 selected_candidate = 0u;

    [[nodiscard]] constexpr bool IsComposing() const noexcept { return pending_dead_key != '\0' || preedit_len > 0u; }
};

/// Reset `ctx` to an idle state while preserving its current `mode` (or setting a new mode).
void ImeReset(ImeContext& ctx) noexcept;
void ImeSetMode(ImeContext& ctx, ImeMode mode) noexcept;
[[nodiscard]] ImeMode ImeGetMode(const ImeContext& ctx) noexcept;

/// Feed one logical key event (`keycode` = printable ASCII 0x20..0x7E or `kImeKey*`).
/// Release events (`is_release == true`) are ignored (PassThrough, not consumed).
[[nodiscard]] ImeResult ImeFeedKey(ImeContext& ctx, u16 keycode, bool is_release = false) noexcept;

/// Convenience wrapper for feeding a printable ASCII character or control key press.
[[nodiscard]] ImeResult ImeFeedChar(ImeContext& ctx, char ch) noexcept;

/// Programmatically select candidate `index` (`< candidate_count`).
bool ImeSelectCandidate(ImeContext& ctx, u32 index) noexcept;

/// Look up a combining dead-key pair (`dead` in {', `, ^, ~, "} + `base`).
/// Returns the precomposed UTF-8 byte string, or `nullptr` if non-combining.
[[nodiscard]] const char* ImeLookupDeadKey(char dead, char base) noexcept;

/// True iff `ch` is one of the supported Latin combining dead keys (', `, ^, ~, ").
[[nodiscard]] constexpr bool ImeIsDeadKey(char ch) noexcept
{
    return ch == '\'' || ch == '`' || ch == '^' || ch == '~' || ch == '"';
}

// ---------------------------------------------------------------------------
// Global spinlock-guarded IME context for the kernel input pipeline.
// ---------------------------------------------------------------------------

void ImeGlobalReset();
void ImeGlobalSetMode(ImeMode mode);
[[nodiscard]] ImeMode ImeGlobalGetMode();
[[nodiscard]] ImeResult ImeGlobalFeedKey(u16 keycode, bool is_release = false);
[[nodiscard]] bool ImeGlobalIsComposing();

} // namespace duetos::drivers::input::ime
