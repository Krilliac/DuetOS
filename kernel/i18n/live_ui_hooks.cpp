#include "i18n/live_ui_hooks.h"

#include "accessibility/screen_reader.h"
#include "accessibility/speech_output.h"
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/widget.h"
#include "sync/spinlock.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/timer.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/sound_cue.h"
#include "drivers/video/ttf_raster.h"
#include "log/klog.h"
#endif

namespace duetos::i18n
{

// Every desktop window-registry slot must be bindable to an a11y root node,
// otherwise windows past the bridge capacity are invisible to the screen
// reader (UiNotifyWindowOpened is the only path from WindowRegister in).
static_assert(accessibility::kMaxCompositorWindows == drivers::video::kMaxWindows,
              "a11y compositor window table must match the desktop window registry");

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define IME_LIVE_NOINLINE __declspec(noinline)
#else
#define IME_LIVE_NOINLINE __attribute__((noinline))
#endif

constexpr u32 kOverlayPadX = 6u;
constexpr u32 kOverlayPadY = 4u;
constexpr u32 kOverlayHeaderH = 14u;
constexpr u32 kOverlayRowH = 12u;
constexpr u32 kOverlayGapY = 2u;
constexpr u32 kOverlayMinW = 96u;
constexpr u32 kOverlayMaxW = 280u;
constexpr u32 kOverlayGlyphW = 8u;

#if !defined(DUETOS_HOST_TEST)
constexpr u32 kOverlayBgRgb = 0x00161E2Bu;
constexpr u32 kOverlayHeaderBgRgb = 0x001E293Bu;
constexpr u32 kOverlayBorderRgb = 0x0038BDF8u;
constexpr u32 kOverlaySelBgRgb = 0x001E3A5Fu;
constexpr u32 kOverlayFgRgb = 0x00E8EDF2u;
constexpr u32 kOverlaySelFgRgb = 0x00FFFFFFu;
constexpr u32 kOverlayMutedRgb = 0x0094A3B8u;
#endif

enum class HwAudioCueArmMode : u8
{
    Auto = 0,     // auto-armed once TimerTicks() > 0 (kernel) or always (host test)
    Armed = 1,    // explicitly armed (e.g. desktop / KbdReaderTask live)
    Disarmed = 2, // explicitly disarmed
};

// Leaf spinlock guarding only this TU's cached overlay, narration diagnostics,
// deferred audio-cue latch, and counters. Never held across calls to
// GlobalImeInputBridge(), GlobalA11yCompositor(), framebuffer draws, sound
// cues, or serial writes.
constinit sync::SpinLock g_live_hooks_lock{};
constinit ImeOverlayState g_cached_overlay{};
constinit char g_last_narration[accessibility::kUtteranceTextCap] = {};
constinit bool g_last_narration_assertive = false;
constinit UiLiveHookStats g_stats{};
constinit bool g_suppress_hw_audio_cues = false;
constinit HwAudioCueArmMode g_hw_audio_arm_mode = HwAudioCueArmMode::Auto;
constinit u32 g_audio_cue_defer_depth = 0u;
constinit bool g_pending_audio_cue = false;
constinit bool g_pending_audio_cue_assertive = false;

// Narrator caption (guarded by g_live_hooks_lock).
constexpr u32 kCaptionPadX = 8u;
constexpr u32 kCaptionPadY = 6u;
constexpr u32 kCaptionMargin = 12u;
constexpr u32 kCaptionGlyph = 8u;
constexpr u32 kCaptionH = kCaptionGlyph + 2u * kCaptionPadY; // 20 px
constexpr u32 kCaptionMinFbW = 160u;
#if !defined(DUETOS_HOST_TEST)
// Fixed high-contrast colours, independent of the theme: black strip,
// yellow border, white text.
constexpr u32 kCaptionBgRgb = 0x00000000u;
constexpr u32 kCaptionBorderRgb = 0x00FFD400u;
constexpr u32 kCaptionFgRgb = 0x00FFFFFFu;
#endif
constinit bool g_narrator_output_enabled = false;
constinit u32 g_noted_active_window = accessibility::kInvalidWindowId;
// IME narration may quote the composed text only while the focused text
// target has been declared non-secret (see UiSetImeTextNarrationAllowed).
constinit bool g_ime_text_narration_allowed = false;
constinit char g_caption_text[accessibility::kUtteranceTextCap] = {};
constinit u64 g_caption_deadline = 0u;
constinit u32 g_caption_seq = 0u;
// Sequence number of the caption in the last composed frame, 0 for none. It
// describes the screen, so UiResetLiveHooks leaves it alone.
constinit u32 g_caption_composed_seq = 0u;
#if defined(DUETOS_HOST_TEST)
constinit u64 g_host_narration_clock = 0u;
#endif

u64 NarrationNowTicks() noexcept
{
#if defined(DUETOS_HOST_TEST)
    return g_host_narration_clock;
#else
    return arch::TimerTicks();
#endif
}

bool IsHardwareAudioCueArmedLocked() noexcept
{
    if (g_hw_audio_arm_mode == HwAudioCueArmMode::Armed)
    {
        return true;
    }
    if (g_hw_audio_arm_mode == HwAudioCueArmMode::Disarmed)
    {
        return false;
    }
#if defined(DUETOS_HOST_TEST)
    return true;
#else
    return arch::TimerTicks() > 0u;
#endif
}

bool EmitAudioCueUnlocked(bool assertive)
{
#if defined(DUETOS_HOST_TEST)
    sync::SpinLockGuard guard(g_live_hooks_lock);
    if (g_audio_cue_defer_depth > 0u)
    {
        g_pending_audio_cue = true;
        if (assertive)
        {
            g_pending_audio_cue_assertive = true;
        }
        return false;
    }
    if (g_suppress_hw_audio_cues || !IsHardwareAudioCueArmedLocked())
    {
        ++g_stats.audio_cues_suppressed;
        return false;
    }
    ++g_stats.audio_cues_emitted;
    return true;
#else
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        if (g_audio_cue_defer_depth > 0u)
        {
            g_pending_audio_cue = true;
            if (assertive)
            {
                g_pending_audio_cue_assertive = true;
            }
            return false;
        }
        if (g_suppress_hw_audio_cues || !IsHardwareAudioCueArmedLocked())
        {
            ++g_stats.audio_cues_suppressed;
            return false;
        }
    }

    if (!drivers::video::SoundCueIsEnabled())
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        ++g_stats.audio_cues_suppressed;
        return false;
    }
    if (assertive)
    {
        drivers::video::SoundCueChime();
    }
    else
    {
        drivers::video::SoundCueClick();
    }
    sync::SpinLockGuard guard(g_live_hooks_lock);
    ++g_stats.audio_cues_emitted;
    return true;
#endif
}

void CopyStrBounded(char* dst, u32 cap, const char* src) noexcept;
void AppendStrBounded(char* dst, u32 cap, u32& pos, const char* src) noexcept;

u32 DrainNarrationsCore(bool emit_audio_cue, bool force_defer)
{
    auto& comp = accessibility::GlobalA11yCompositor();
    char buf[accessibility::kUtteranceTextCap] = {};
    char last_buf[accessibility::kUtteranceTextCap] = {};
    // Every utterance of this drain, in order, for the caption strip.
    char joined[accessibility::kUtteranceTextCap] = {};
    u32 joined_pos = 0u;
    u32 drained = 0u;
    bool any_assertive = false;
    bool last_assertive = false;
    // Speak what the caption shows. A drain without a cue is one whose text
    // is not news to the user (toggles, self-tests), so it stays silent.
    bool speak = emit_audio_cue || force_defer;
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        speak = speak && g_narrator_output_enabled && !g_suppress_hw_audio_cues;
    }

    for (u32 step = 0u; step < accessibility::kMaxUtterances; ++step)
    {
        bool is_assertive = false;
        if (!comp.DrainNextNarration(buf, accessibility::kUtteranceTextCap, &is_assertive))
        {
            break;
        }
        ++drained;
        CopyStrBounded(last_buf, accessibility::kUtteranceTextCap, buf);
        if (joined_pos != 0u)
        {
            AppendStrBounded(joined, accessibility::kUtteranceTextCap, joined_pos, "; ");
        }
        AppendStrBounded(joined, accessibility::kUtteranceTextCap, joined_pos, buf);
        if (speak)
        {
            // Copies into the speech queue; never waits for the audio.
            accessibility::speech::SpeechSay(buf, is_assertive, drained == 1u);
        }
#if !defined(DUETOS_HOST_TEST)
        // Log the size only, never the text: narration carries file names
        // and typed text, and the klog ring is readable by other sessions
        // (dmesg, COM1) once the level is lowered to Debug.
        {
            u32 utterance_bytes = 0u;
            while (utterance_bytes < accessibility::kUtteranceTextCap && buf[utterance_bytes] != '\0')
            {
                ++utterance_bytes;
            }
            KLOG_DEBUG_V("a11y/narrator", "utterance bytes", utterance_bytes);
        }
#endif
        if (is_assertive)
        {
            any_assertive = true;
        }
        last_assertive = is_assertive;
    }

    if (drained == 0u)
    {
        return 0u;
    }

    bool deferred = false;
    const u64 now_ticks = NarrationNowTicks();
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        CopyStrBounded(g_last_narration, accessibility::kUtteranceTextCap, last_buf);
        g_last_narration_assertive = last_assertive;
        g_stats.narrations_drained += drained;
        if (g_narrator_output_enabled && joined[0] != '\0')
        {
            CopyStrBounded(g_caption_text, accessibility::kUtteranceTextCap, joined);
            g_caption_deadline = now_ticks + kNarrationCaptionHoldTicks;
            ++g_caption_seq;
            ++g_stats.captions_posted;
        }
        if (force_defer || (emit_audio_cue && g_audio_cue_defer_depth > 0u))
        {
            g_pending_audio_cue = true;
            if (any_assertive)
            {
                g_pending_audio_cue_assertive = true;
            }
            deferred = true;
        }
    }

    if (emit_audio_cue && !deferred)
    {
        (void)EmitAudioCueUnlocked(any_assertive);
    }

    return drained;
}

// Static scratch buffer for the boot self-test to keep stack frames < 2 KiB.
constinit ImeOverlayState g_selftest_overlay{};
constinit accessibility::speech::SpeechSynth g_selftest_speech{};

void CopyStrBounded(char* dst, u32 cap, const char* src) noexcept
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    u32 i = 0u;
    if (src != nullptr)
    {
        while (i + 1u < cap && src[i] != '\0')
        {
            dst[i] = src[i];
            ++i;
        }
        // Cut by the cap: do not leave half a UTF-8 sequence behind.
        i = util::Utf8BackOffToBoundary(src, i);
    }
    dst[i] = '\0';
}

void AppendStrBounded(char* dst, u32 cap, u32& pos, const char* src) noexcept
{
    if (dst == nullptr || src == nullptr || cap == 0u)
    {
        return;
    }
    u32 i = 0u;
    while (pos + 1u < cap && src[i] != '\0')
    {
        dst[pos++] = src[i++];
    }
    // Cut by the cap: do not leave half a UTF-8 sequence behind.
    pos -= i - util::Utf8BackOffToBoundary(src, i);
    dst[pos] = '\0';
}

void AppendDecBounded(char* dst, u32 cap, u32& pos, u32 val) noexcept
{
    char tmp[12] = {};
    u32 n = 0u;
    if (val == 0u)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (val > 0u && n < static_cast<u32>(sizeof(tmp)))
        {
            tmp[n++] = static_cast<char>('0' + (val % 10u));
            val /= 10u;
        }
    }
    while (n > 0u && pos + 1u < cap)
    {
        dst[pos++] = tmp[--n];
    }
    if (cap > 0u)
    {
        dst[pos] = '\0';
    }
}

u32 Utf8DisplayCells(const char* s) noexcept
{
    if (s == nullptr)
    {
        return 0u;
    }
    // Code points up to U+07FF (ASCII, Latin-1, dead-key accents) are one
    // 8-px cell, matching the 8x8 string walk. Longer sequences (kana,
    // kanji) reserve two cells for double-width CJK glyphs even though the
    // 8x8 font currently draws each as a single box.
    u32 cells = 0u;
    for (u32 i = 0u; s[i] != '\0' && i < 128u;)
    {
        u32 used = 1u;
        const u32 cp = util::Utf8DecodeNext(s + i, util::kUtf8NulTerminated, &used);
        cells += (cp < 0x800u) ? 1u : 2u;
        i += used;
    }
    return cells;
}

// IME narration body: the composed text itself when the focused target is
// declared non-secret, otherwise only how many characters it holds. The
// hidden form is what a password or masked field must get.
void AppendImeTextOrCount(char* dst, u32 cap, u32& pos, const char* text, bool speak_text) noexcept
{
    if (speak_text)
    {
        AppendStrBounded(dst, cap, pos, text);
        return;
    }
    u32 chars = 0u;
    for (u32 i = 0u; text != nullptr && text[i] != '\0' && i < 128u;)
    {
        u32 used = 1u;
        (void)util::Utf8DecodeNext(text + i, util::kUtf8NulTerminated, &used);
        i += used;
        ++chars;
    }
    AppendDecBounded(dst, cap, pos, chars);
    AppendStrBounded(dst, cap, pos, chars == 1u ? " character hidden" : " characters hidden");
}

#if !defined(DUETOS_HOST_TEST)
// Draw `text` on the 8-px cell grid, first cell at (x, y), using the cell
// widths `Utf8DisplayCells` reserves. A code point below U+0800 is one cell
// and goes through the 8x8 string draw (ROM glyph, or a fallback-font glyph
// for Greek / Cyrillic). Anything above is two cells wide: kana and kanji
// are drawn from the TTF fallback fonts across both cells, as tall as the
// band [band_y, band_y + band_h) allows up to 16 px, because an 8-px kanji
// cannot be read. A code point no font has keeps the placeholder box.
// Paint path only (CompositorLock held), like every TTF draw.
void DrawCellText(u32 x, u32 y, const char* text, u32 fg, u32 bg, u32 band_y, u32 band_h)
{
    using namespace drivers::video;
    const u32 wide_w = 2u * kOverlayGlyphW;
    const u32 wide_px = (band_h < 16u) ? band_h : 16u;
    const u32 wide_y = band_y + (band_h - wide_px) / 2u;
    while (*text != '\0')
    {
        u32 used = 1u;
        const u32 cp = util::Utf8DecodeNext(text, util::kUtf8NulTerminated, &used);
        if (cp >= 0x800u)
        {
            if (wide_px >= 8u && TtfAnyFontCanDraw(cp))
            {
                FramebufferFillRect(x, wide_y, wide_w, wide_px, bg);
                (void)TtfDrawGlyphInCell(x, wide_y, wide_w, wide_px, cp, fg);
            }
            else
            {
                FramebufferDrawChar(x, y, Font8x8CellChar(cp), fg, bg);
            }
            x += wide_w;
        }
        else
        {
            char one[5] = {};
            for (u32 i = 0u; i < used && i < 4u; ++i)
            {
                one[i] = text[i];
            }
            FramebufferDrawString(x, y, one, fg, bg);
            x += kOverlayGlyphW;
        }
        text += used;
    }
}
#endif

const char* ModeBadgeText(drivers::input::ime::ImeMode mode) noexcept
{
    using drivers::input::ime::ImeMode;
    switch (mode)
    {
    case ImeMode::RomajiKana:
        return "[JP] ";
    case ImeMode::DeadKeyLatin:
        return "[DK] ";
    case ImeMode::DirectAscii:
    default:
        return "[IME] ";
    }
}

bool StrContainsLocal(const char* haystack, const char* needle) noexcept
{
    if (haystack == nullptr || needle == nullptr)
    {
        return false;
    }
    if (needle[0] == '\0')
    {
        return true;
    }
    for (u32 h = 0u; haystack[h] != '\0'; ++h)
    {
        u32 i = 0u;
        while (needle[i] != '\0' && haystack[h + i] == needle[i])
        {
            ++i;
        }
        if (needle[i] == '\0')
        {
            return true;
        }
    }
    return false;
}

bool StrEqLocal(const char* a, const char* b) noexcept
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    u32 i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
        {
            return false;
        }
        ++i;
    }
    return a[i] == '\0' && b[i] == '\0';
}

void EmitLiveHooksSelfTestFail(const char* stage)
{
    arch::SerialWrite("[ime-a11y-hooks-selftest] FAIL (");
    arch::SerialWrite(stage);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2208u);
}

IME_LIVE_NOINLINE bool SelfTestWindowA11yLifecycle()
{
    using namespace duetos::accessibility;

    UiResetLiveHooks(true, true);

    UiNotifyWindowOpened(301u, "Notes", 40, 50, 480, 320, 0u);
    if (GlobalA11yCompositor().WindowCount() != 1u || NodeCount() != 1u)
    {
        return false;
    }

    UiNotifyWindowFocused(301u, 110, 140, 18u, 0u);
    const u32 root_node = GlobalA11yCompositor().ResolveNode(301u);
    if (root_node == kInvalidNodeId || GetFocusedNode() != root_node)
    {
        return false;
    }

    ImeFocusTarget target{};
    if (!GlobalImeInputBridge().GetFocusTarget(0u, &target) || target.window_id != 301u || target.anchor_x != 110 ||
        target.anchor_y != 140 || target.cursor_height != 18u)
    {
        return false;
    }

    // Focusing an enabled screen-reader window must have drained the focus utterance.
    char nar[kUtteranceTextCap] = {};
    bool assertive = true;
    if (!UiGetLastDrainedNarration(nar, kUtteranceTextCap, &assertive) || assertive || !StrContainsLocal(nar, "Notes"))
    {
        return false;
    }

    UiNotifyWindowClosed(301u);
    if (GlobalA11yCompositor().WindowCount() != 0u || NodeCount() != 0u)
    {
        return false;
    }
    if (!GlobalImeInputBridge().GetFocusTarget(0u, &target) || target.window_id != 0u)
    {
        return false;
    }
    return true;
}

IME_LIVE_NOINLINE bool SelfTestImeKeyHookAndOverlayLayout()
{
    using namespace duetos::accessibility;
    using namespace duetos::drivers::input::ime;

    UiResetLiveHooks(true, true);
    // The commit narration checked below quotes the kana, which is only
    // spoken for a target declared non-secret. The reset that follows this
    // sub-test puts the flag back to hidden.
    UiSetImeTextNarrationAllowed(true);
    UiNotifyWindowOpened(401u, "Editor", 20, 20, 600, 400, 0u);
    UiNotifyWindowFocused(401u, 120, 200, 16u, 0u);

    if (!ApplySettingsLocaleSelection(0u, "ja-JP", true))
    {
        return false;
    }
    (void)UiDrainNarrationsToCue(false);

    (void)UiProcessKeyThroughIme(0u, static_cast<u16>('k'), false, &g_selftest_overlay);
    const ImeResult r_ka = UiProcessKeyThroughIme(0u, static_cast<u16>('a'), false, &g_selftest_overlay);
    if (r_ka.outcome != ImeOutcome::Composing || !r_ka.consumed || !g_selftest_overlay.visible ||
        g_selftest_overlay.candidate_count < 3u || !StrEqLocal(g_selftest_overlay.preedit, "\xE3\x81\x8B"))
    {
        return false;
    }

    // Cached overlay snapshot must mirror the live composing overlay.
    ImeOverlayState cached{};
    if (!UiGetCachedImeOverlay(&cached) || !cached.visible || cached.window_id != 401u ||
        cached.candidate_count != g_selftest_overlay.candidate_count)
    {
        return false;
    }

    // Candidate announcement must have been posted and drained cleanly.
    const u32 drained_comp = UiDrainNarrationsToCue(false);
    char nar[kUtteranceTextCap] = {};
    if (drained_comp == 0u || !UiGetLastDrainedNarration(nar, kUtteranceTextCap) || !StrContainsLocal(nar, "IME"))
    {
        return false;
    }

    // Verify overlay rect computation (normal placement + bottom-right clamping/flip).
    const ImeOverlayRect normal_rect = ComputeImeOverlayRect(1024u, 768u, g_selftest_overlay);
    if (!normal_rect.valid || normal_rect.x != 120u || normal_rect.y != 220u || normal_rect.x + normal_rect.w > 1024u ||
        normal_rect.y + normal_rect.h > 768u || normal_rect.visible_candidates != g_selftest_overlay.candidate_count)
    {
        return false;
    }

    ImeOverlayState corner_ov = g_selftest_overlay;
    corner_ov.anchor_x = 1000;
    corner_ov.anchor_y = 750;
    const ImeOverlayRect corner_rect = ComputeImeOverlayRect(1024u, 768u, corner_ov);
    if (!corner_rect.valid || corner_rect.x + corner_rect.w > 1024u || corner_rect.y + corner_rect.h > 768u ||
        corner_rect.y + corner_rect.h > 750u)
    {
        return false;
    }

    // Commit via Enter clears the cached overlay and queues a commit announcement.
    const ImeResult r_commit = UiProcessKeyThroughIme(0u, kImeKeyEnter, false, &g_selftest_overlay);
    if (r_commit.outcome != ImeOutcome::Committed || !r_commit.consumed || g_selftest_overlay.visible ||
        !StrEqLocal(r_commit.committed, "\xE3\x81\x8B"))
    {
        return false;
    }
    if (UiGetCachedImeOverlay(&cached))
    {
        return false;
    }

    const u32 drained_commit = UiDrainNarrationsToCue(false);
    if (drained_commit == 0u || !UiGetLastDrainedNarration(nar, kUtteranceTextCap) ||
        !StrContainsLocal(nar, "\xE3\x81\x8B"))
    {
        return false;
    }

    UiNotifyWindowClosed(401u);
    return NodeCount() == 0u;
}

} // namespace

drivers::input::ime::ImeResult UiProcessKeyThroughIme(u32 session_id, u16 keycode, bool is_release,
                                                      ImeOverlayState* out_overlay)
{
    using drivers::input::ime::ImeOutcome;
    using drivers::input::ime::ImeResult;

    auto& bridge = GlobalImeInputBridge();
    const bool was_composing = bridge.IsSessionComposing(session_id);

    ImeOverlayState snap{};
    const ImeResult res = bridge.RouteKey(session_id, keycode, is_release, &snap);

    if (out_overlay != nullptr)
    {
        *out_overlay = snap;
    }

    bool speak_text = false;
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        speak_text = g_ime_text_narration_allowed;
        ++g_stats.keys_routed;
        if (session_id < kMaxLocaleSessions)
        {
            g_cached_overlay = snap;
        }
        if (res.outcome == ImeOutcome::Composing)
        {
            ++g_stats.ime_composing;
        }
        else if (res.outcome == ImeOutcome::Committed && was_composing)
        {
            ++g_stats.ime_commits;
        }
        else if (res.outcome == ImeOutcome::Cancelled)
        {
            ++g_stats.ime_cancels;
        }
    }

    // Notify screen reader on composition/candidate/commit/cancel transitions
    // without spamming on idle DirectAscii/DeadKeyLatin pass-through characters.
    auto& comp = accessibility::GlobalA11yCompositor();
    if (comp.IsScreenReaderEnabled())
    {
        char msg[accessibility::kUtteranceTextCap] = {};
        u32 pos = 0u;
        bool should_announce = false;

        if (res.outcome == ImeOutcome::Composing)
        {
            if (snap.candidate_count > 0u && snap.selected_candidate < snap.candidate_count)
            {
                AppendStrBounded(msg, accessibility::kUtteranceTextCap, pos, "IME candidate ");
                AppendDecBounded(msg, accessibility::kUtteranceTextCap, pos, snap.selected_candidate + 1u);
                AppendStrBounded(msg, accessibility::kUtteranceTextCap, pos, "/");
                AppendDecBounded(msg, accessibility::kUtteranceTextCap, pos, snap.candidate_count);
                if (speak_text)
                {
                    AppendStrBounded(msg, accessibility::kUtteranceTextCap, pos, ": ");
                    AppendStrBounded(msg, accessibility::kUtteranceTextCap, pos,
                                     snap.candidates[snap.selected_candidate]);
                }
                should_announce = true;
            }
            else if (snap.preedit_len > 0u)
            {
                AppendStrBounded(msg, accessibility::kUtteranceTextCap, pos, "IME preedit: ");
                AppendImeTextOrCount(msg, accessibility::kUtteranceTextCap, pos, snap.preedit, speak_text);
                should_announce = true;
            }
        }
        else if (res.outcome == ImeOutcome::Committed && was_composing && res.committed_len > 0u)
        {
            AppendStrBounded(msg, accessibility::kUtteranceTextCap, pos, "IME commit: ");
            AppendImeTextOrCount(msg, accessibility::kUtteranceTextCap, pos, res.committed, speak_text);
            should_announce = true;
        }
        else if (res.outcome == ImeOutcome::Cancelled)
        {
            AppendStrBounded(msg, accessibility::kUtteranceTextCap, pos, "IME cancelled");
            should_announce = true;
        }

        if (should_announce)
        {
            (void)comp.Announce(msg, accessibility::LivePoliteness::Polite);
        }
    }

    return res;
}

void UiNotifyWindowOpened(u32 window_id, const char* title, i32 x, i32 y, i32 w, i32 h, u32 session_id)
{
    if (window_id == accessibility::kInvalidWindowId)
    {
        return;
    }

    const u32 uw = (w > 0) ? static_cast<u32>(w) : 0u;
    const u32 uh = (h > 0) ? static_cast<u32>(h) : 0u;
    const accessibility::A11yRect bounds{x, y, uw, uh};

    auto& comp = accessibility::GlobalA11yCompositor();
    if (comp.ResolveNode(window_id) != accessibility::kInvalidNodeId)
    {
        (void)comp.SetWindowBounds(window_id, bounds);
    }
    else if (comp.RegisterWindow(window_id, (title != nullptr) ? title : "", bounds, session_id) ==
                 accessibility::kInvalidNodeId &&
             comp.ResolveNode(window_id) == accessibility::kInvalidNodeId)
    {
        // Lost a duplicate-registration race is fine (the re-resolve finds
        // the winner's node); anything else means a full binding table or
        // node pool and a window the screen reader cannot see.
        {
            sync::SpinLockGuard guard(g_live_hooks_lock);
            ++g_stats.windows_untracked;
        }
#if !defined(DUETOS_HOST_TEST)
        KLOG_WARN_V("a11y", "window not bound to a11y tree (table/node pool full)", window_id);
#endif
    }

    sync::SpinLockGuard guard(g_live_hooks_lock);
    ++g_stats.windows_opened;
}

void UiNotifyWindowTitleChanged(u32 window_id, const char* title)
{
    if (window_id == accessibility::kInvalidWindowId)
    {
        return;
    }
    if (!accessibility::GlobalA11yCompositor().SetWidgetName(window_id, accessibility::kInvalidWidgetId,
                                                             (title != nullptr) ? title : ""))
    {
        return;
    }
    sync::SpinLockGuard guard(g_live_hooks_lock);
    ++g_stats.titles_changed;
}

void UiNotifyWindowFocused(u32 window_id, i32 anchor_x, i32 anchor_y, u32 cursor_h, u32 session_id,
                           bool emit_audio_cue_now)
{
    auto& comp = accessibility::GlobalA11yCompositor();
    auto& ime = GlobalImeInputBridge();

    if (window_id == accessibility::kInvalidWindowId)
    {
        (void)comp.ClearFocus();
        (void)ime.ClearFocusTarget(session_id);
    }
    else
    {
        (void)comp.FocusWindow(window_id);
        (void)ime.SetFocusTarget(session_id, window_id, anchor_x, anchor_y, cursor_h);
    }

    ImeOverlayState snap{};
    const bool have_snap = ime.GetOverlayState(session_id, &snap);
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        if (have_snap)
        {
            g_cached_overlay = snap;
        }
        ++g_stats.windows_focused;
    }

    if (emit_audio_cue_now)
    {
        (void)UiDrainNarrationsToCue(true);
    }
    else
    {
        (void)UiDrainNarrationsDeferred();
    }
}

void UiNoteActiveWindow(u32 window_id)
{
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        if (g_noted_active_window == window_id)
        {
            return;
        }
        g_noted_active_window = window_id;
        if (!g_narrator_output_enabled)
        {
            return;
        }
    }
    auto& comp = accessibility::GlobalA11yCompositor();
    if (window_id == accessibility::kInvalidWindowId)
    {
        (void)comp.ClearFocus();
        return;
    }
    if (comp.FocusIsInWindow(window_id) || !comp.FocusWindow(window_id))
    {
        return;
    }
    (void)UiDrainNarrationsDeferred();
}

void UiNotifyWindowClosed(u32 window_id)
{
    if (window_id == accessibility::kInvalidWindowId)
    {
        return;
    }

    (void)accessibility::GlobalA11yCompositor().CloseWindow(window_id);

    auto& ime = GlobalImeInputBridge();
    for (u32 s = 0u; s < kMaxLocaleSessions; ++s)
    {
        ImeFocusTarget target{};
        if (ime.GetFocusTarget(s, &target) && target.window_id == window_id)
        {
            (void)ime.ClearFocusTarget(s);
        }
    }

    sync::SpinLockGuard guard(g_live_hooks_lock);
    if (g_cached_overlay.window_id == window_id)
    {
        g_cached_overlay = ImeOverlayState{};
    }
    ++g_stats.windows_closed;
}

ImeOverlayRect ComputeImeOverlayRect(u32 fb_w, u32 fb_h, const ImeOverlayState& overlay) noexcept
{
    ImeOverlayRect out{};
    if (!overlay.visible || fb_w < 64u || fb_h < 32u)
    {
        return out;
    }

    u32 vis_cands = (overlay.candidate_count <= drivers::input::ime::kMaxCandidates)
                        ? overlay.candidate_count
                        : drivers::input::ime::kMaxCandidates;

    const u32 badge_cells = Utf8DisplayCells(ModeBadgeText(overlay.mode));
    u32 max_cells = badge_cells + Utf8DisplayCells(overlay.preedit);
    for (u32 i = 0u; i < vis_cands; ++i)
    {
        // "N. " prefix (3 ASCII cells) + candidate text cells.
        const u32 row_cells = 3u + Utf8DisplayCells(overlay.candidates[i]);
        if (row_cells > max_cells)
        {
            max_cells = row_cells;
        }
    }

    u32 box_w = max_cells * kOverlayGlyphW + 2u * kOverlayPadX;
    if (box_w < kOverlayMinW)
    {
        box_w = kOverlayMinW;
    }
    if (box_w > kOverlayMaxW)
    {
        box_w = kOverlayMaxW;
    }
    if (box_w > fb_w)
    {
        box_w = fb_w;
    }

    auto compute_height = [](u32 cands) noexcept -> u32 {
        return kOverlayPadY + kOverlayHeaderH + ((cands > 0u) ? (kOverlayGapY + cands * kOverlayRowH) : 0u) +
               kOverlayPadY;
    };

    u32 box_h = compute_height(vis_cands);
    while (box_h > fb_h && vis_cands > 0u)
    {
        --vis_cands;
        box_h = compute_height(vis_cands);
    }
    if (box_h > fb_h)
    {
        box_h = fb_h;
    }

    const i64 max_x = static_cast<i64>(fb_w - box_w);
    i64 px = static_cast<i64>(overlay.anchor_x);
    if (px < 0)
    {
        px = 0;
    }
    else if (px > max_x)
    {
        px = max_x;
    }

    const u32 cursor_h = (overlay.cursor_height > 0u) ? overlay.cursor_height : 16u;
    const i64 max_y = static_cast<i64>(fb_h - box_h);
    const i64 below_y = static_cast<i64>(overlay.anchor_y) + static_cast<i64>(cursor_h) + 4;
    i64 py = 0;
    if (below_y >= 0 && below_y <= max_y)
    {
        py = below_y;
    }
    else if (below_y > max_y)
    {
        const i64 above_y = static_cast<i64>(overlay.anchor_y) - static_cast<i64>(box_h) - 4;
        if (above_y >= 0 && above_y <= max_y)
        {
            py = above_y;
        }
        else
        {
            py = (above_y < 0) ? 0 : max_y;
        }
    }
    else
    {
        py = 0;
    }

    out.valid = true;
    out.x = static_cast<u32>(px);
    out.y = static_cast<u32>(py);
    out.w = box_w;
    out.h = box_h;
    out.header_h = kOverlayHeaderH;
    out.row_h = kOverlayRowH;
    out.visible_candidates = vis_cands;
    return out;
}

bool UiRenderImeCandidateOverlay(u32 fb_w, u32 fb_h, const ImeOverlayState& overlay)
{
    const ImeOverlayRect r = ComputeImeOverlayRect(fb_w, fb_h, overlay);
    if (!r.valid)
    {
        return false;
    }

#if !defined(DUETOS_HOST_TEST)
    if (drivers::video::FramebufferAvailable())
    {
        using drivers::video::FramebufferDrawRect;
        using drivers::video::FramebufferDrawString;
        using drivers::video::FramebufferFillRect;

        FramebufferFillRect(r.x, r.y, r.w, r.h, kOverlayBgRgb);
        FramebufferDrawRect(r.x, r.y, r.w, r.h, kOverlayBorderRgb, 1u);

        if (r.w > 2u && r.h > 2u)
        {
            const u32 hdr_h = (r.header_h + 2u <= r.h) ? r.header_h : (r.h - 2u);
            FramebufferFillRect(r.x + 1u, r.y + 1u, r.w - 2u, hdr_h, kOverlayHeaderBgRgb);
        }

        const u32 max_chars = (r.w > 2u * kOverlayPadX) ? ((r.w - 2u * kOverlayPadX) / kOverlayGlyphW) : 0u;
        const u32 buf_cap = (max_chars + 1u < 64u) ? (max_chars + 1u) : 64u;
        if (max_chars > 0u)
        {
            char line[64] = {};
            u32 pos = 0u;
            AppendStrBounded(line, buf_cap, pos, ModeBadgeText(overlay.mode));
            AppendStrBounded(line, buf_cap, pos, overlay.preedit);
            DrawCellText(r.x + kOverlayPadX, r.y + kOverlayPadY, line, kOverlayFgRgb, kOverlayHeaderBgRgb, r.y + 1u,
                         (r.header_h + 2u <= r.h) ? r.header_h : 8u);

            for (u32 i = 0u; i < r.visible_candidates; ++i)
            {
                const u32 row_y = r.y + kOverlayPadY + r.header_h + kOverlayGapY + i * r.row_h;
                if (row_y + 8u > r.y + r.h)
                {
                    break;
                }
                const bool selected = (i == overlay.selected_candidate);
                const u32 row_bg = selected ? kOverlaySelBgRgb : kOverlayBgRgb;
                const u32 row_fg = selected ? kOverlaySelFgRgb : kOverlayMutedRgb;
                if (selected && r.w > 4u)
                {
                    FramebufferFillRect(r.x + 2u, row_y, r.w - 4u, r.row_h, row_bg);
                }

                pos = 0u;
                line[0] = '\0';
                AppendDecBounded(line, buf_cap, pos, i + 1u);
                AppendStrBounded(line, buf_cap, pos, ". ");
                AppendStrBounded(line, buf_cap, pos, overlay.candidates[i]);
                DrawCellText(r.x + kOverlayPadX, row_y + 2u, line, row_fg, row_bg, row_y,
                             (row_y + r.row_h <= r.y + r.h) ? r.row_h : 8u);
            }
        }
    }
#endif

    sync::SpinLockGuard guard(g_live_hooks_lock);
    ++g_stats.overlays_rendered;
    return true;
}

bool UiGetCachedImeOverlay(ImeOverlayState* out)
{
    if (out == nullptr)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_live_hooks_lock);
    *out = g_cached_overlay;
    return out->visible;
}

namespace
{

// Where the last compose painted the candidate box and the caption strip;
// w == 0 while they are not up. Under g_live_hooks_lock.
struct PaintedBox
{
    u32 x = 0u;
    u32 y = 0u;
    u32 w = 0u;
    u32 h = 0u;
};
PaintedBox g_ime_overlay_box{};
PaintedBox g_caption_box{};

void SetPaintedBox(PaintedBox& slot, const PaintedBox& box)
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    slot = box;
}

bool PaintedBoxContains(const PaintedBox& slot, u32 x, u32 y)
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    return x >= slot.x && x - slot.x < slot.w && y >= slot.y && y - slot.y < slot.h;
}

} // namespace

bool UiImeOverlayContains(u32 x, u32 y)
{
    return PaintedBoxContains(g_ime_overlay_box, x, y);
}

bool UiNarrationCaptionContains(u32 x, u32 y)
{
    return PaintedBoxContains(g_caption_box, x, y);
}

bool UiRenderCachedImeOverlay(u32 fb_w, u32 fb_h)
{
    ImeOverlayState snap{};
    const bool cached = UiGetCachedImeOverlay(&snap);
    const ImeOverlayRect r = cached ? ComputeImeOverlayRect(fb_w, fb_h, snap) : ImeOverlayRect{};
    SetPaintedBox(g_ime_overlay_box, r.valid ? PaintedBox{r.x, r.y, r.w, r.h} : PaintedBox{});
    return cached && UiRenderImeCandidateOverlay(fb_w, fb_h, snap);
}

u32 UiDrainNarrationsToCue(bool emit_audio_cue)
{
    return DrainNarrationsCore(emit_audio_cue, false);
}

u32 UiDrainNarrationsDeferred()
{
    return DrainNarrationsCore(false, true);
}

void UiSetNarratorOutputEnabled(bool enabled)
{
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        g_narrator_output_enabled = enabled;
        if (!enabled)
        {
            g_caption_text[0] = '\0';
            g_caption_deadline = 0u;
        }
    }
    if (!enabled)
    {
        accessibility::speech::SpeechStop();
    }
}

bool UiNarratorOutputEnabled()
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    return g_narrator_output_enabled;
}

bool UiNarrationCaptionNeedsCompose()
{
    const u64 now_ticks = NarrationNowTicks();
    sync::SpinLockGuard guard(g_live_hooks_lock);
    const bool live = g_narrator_output_enabled && g_caption_text[0] != '\0' && now_ticks < g_caption_deadline;
    return (live ? g_caption_seq : 0u) != g_caption_composed_seq;
}

bool UiGetNarrationCaption(char* out, u32 cap, u32* out_seq)
{
    if (out == nullptr || cap == 0u)
    {
        return false;
    }
    out[0] = '\0';
    const u64 now_ticks = NarrationNowTicks();
    sync::SpinLockGuard guard(g_live_hooks_lock);
    if (!g_narrator_output_enabled || g_caption_text[0] == '\0' || now_ticks >= g_caption_deadline)
    {
        return false;
    }
    CopyStrBounded(out, cap, g_caption_text);
    if (out_seq != nullptr)
    {
        *out_seq = g_caption_seq;
    }
    return out[0] != '\0';
}

void UiClearNarrationCaption()
{
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        g_caption_text[0] = '\0';
        g_caption_deadline = 0u;
    }
    accessibility::speech::SpeechStop();
}

NarrationCaptionRect ComputeNarrationCaptionRect(u32 fb_w, u32 fb_h, u32 bottom_reserve, u32 text_cells) noexcept
{
    NarrationCaptionRect r{};
    if (text_cells == 0u || fb_w < kCaptionMinFbW || bottom_reserve >= fb_h ||
        fb_h - bottom_reserve < kCaptionH + 2u * kCaptionMargin)
    {
        return r;
    }
    const u32 max_cells = (fb_w - 2u * kCaptionMargin - 2u * kCaptionPadX) / kCaptionGlyph;
    r.cells = (text_cells < max_cells) ? text_cells : max_cells;
    r.w = r.cells * kCaptionGlyph + 2u * kCaptionPadX;
    r.h = kCaptionH;
    r.x = (fb_w - r.w) / 2u;
    r.y = fb_h - bottom_reserve - kCaptionMargin - kCaptionH;
    r.valid = true;
    return r;
}

u32 UiNarrationCaptionCells(const char* text) noexcept
{
    return Utf8DisplayCells(text);
}

u32 UiNarrationCaptionFitBytes(const char* text, u32 max_cells) noexcept
{
    if (text == nullptr)
    {
        return 0u;
    }
    u32 bytes = 0u;
    u32 cells = 0u;
    while (text[bytes] != '\0')
    {
        u32 used = 1u;
        const u32 cp = util::Utf8DecodeNext(text + bytes, util::kUtf8NulTerminated, &used);
        const u32 width = (cp < 0x800u) ? 1u : 2u;
        if (cells + width > max_cells)
        {
            break;
        }
        cells += width;
        bytes += used;
    }
    return bytes;
}

bool UiRenderNarrationCaption(u32 fb_w, u32 fb_h, u32 bottom_reserve)
{
    SetPaintedBox(g_caption_box, {});
    char text[accessibility::kUtteranceTextCap] = {};
    u32 seq = 0u;
    const bool live = UiGetNarrationCaption(text, accessibility::kUtteranceTextCap, &seq);
    {
        // Also for a caption that does not fit below: composing again would
        // not change that.
        sync::SpinLockGuard guard(g_live_hooks_lock);
        g_caption_composed_seq = live ? seq : 0u;
    }
    if (!live)
    {
        return false;
    }
    const NarrationCaptionRect r =
        ComputeNarrationCaptionRect(fb_w, fb_h, bottom_reserve, UiNarrationCaptionCells(text));
    if (!r.valid)
    {
        return false;
    }
    SetPaintedBox(g_caption_box, {r.x, r.y, r.w, r.h});
    // Cut the text to the cells that fit, on a code-point boundary.
    text[UiNarrationCaptionFitBytes(text, r.cells)] = '\0';
#if !defined(DUETOS_HOST_TEST)
    if (drivers::video::FramebufferAvailable())
    {
        drivers::video::FramebufferFillRect(r.x, r.y, r.w, r.h, kCaptionBgRgb);
        drivers::video::FramebufferDrawRect(r.x, r.y, r.w, r.h, kCaptionBorderRgb, 1u);
        // Wide glyphs (kana, kanji) use the 16 px between the borders.
        DrawCellText(r.x + kCaptionPadX, r.y + kCaptionPadY, text, kCaptionFgRgb, kCaptionBgRgb, r.y + 2u,
                     kCaptionH - 4u);
    }
#endif
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        ++g_stats.captions_rendered;
    }
    return true;
}

namespace
{

// Register-only: an existing widget keeps its name (and any localized label
// binding), and no rename utterance is queued.
bool EnsureWidgetRegistered(accessibility::A11yCompositorBridge& comp, u32 window_id, u32 widget_id,
                            accessibility::A11yRole role, const char* name)
{
    if (comp.ResolveNode(window_id, widget_id) != accessibility::kInvalidNodeId)
    {
        return true;
    }
    return comp.RegisterWidget(window_id, widget_id, role, name) != accessibility::kInvalidNodeId;
}

} // namespace

void UiSetImeTextNarrationAllowed(bool allowed)
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    g_ime_text_narration_allowed = allowed;
}

bool UiImeTextNarrationAllowed()
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    return g_ime_text_narration_allowed;
}

bool UiNotifyWidgetFocused(u32 window_id, u32 widget_id, accessibility::A11yRole role, const char* name)
{
    if (!UiNarratorOutputEnabled())
    {
        return false;
    }
    auto& comp = accessibility::GlobalA11yCompositor();
    if (!EnsureWidgetRegistered(comp, window_id, widget_id, role, name))
    {
        return false;
    }
    const bool ok = comp.FocusWidget(window_id, widget_id);
    (void)UiDrainNarrationsDeferred();
    return ok;
}

bool UiNotifyWidgetValueChanged(u32 window_id, u32 widget_id, accessibility::A11yRole role, const char* name,
                                const char* value)
{
    if (!UiNarratorOutputEnabled())
    {
        return false;
    }
    auto& comp = accessibility::GlobalA11yCompositor();
    if (!EnsureWidgetRegistered(comp, window_id, widget_id, role, name))
    {
        return false;
    }
    const bool ok = comp.UpdateWidgetValue(window_id, widget_id, value);
    (void)UiDrainNarrationsDeferred();
    return ok;
}

#if defined(DUETOS_HOST_TEST)
void UiTestSetNarrationClock(u64 ticks)
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    g_host_narration_clock = ticks;
}
#endif

void UiArmHardwareAudioCues(bool armed)
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    g_hw_audio_arm_mode = armed ? HwAudioCueArmMode::Armed : HwAudioCueArmMode::Disarmed;
}

bool UiHardwareAudioCuesArmed()
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    return IsHardwareAudioCueArmedLocked();
}

void UiEnterAudioCueDefer()
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    ++g_audio_cue_defer_depth;
}

void UiLeaveAudioCueDefer()
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    if (g_audio_cue_defer_depth > 0u)
    {
        --g_audio_cue_defer_depth;
    }
}

bool UiHasPendingAudioCue()
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    return g_pending_audio_cue;
}

bool UiFlushPendingAudioCues()
{
    bool assertive = false;
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        if (!g_pending_audio_cue || g_audio_cue_defer_depth > 0u)
        {
            return false;
        }
        assertive = g_pending_audio_cue_assertive;
        g_pending_audio_cue = false;
        g_pending_audio_cue_assertive = false;
    }
    return EmitAudioCueUnlocked(assertive);
}

void UiNotifyHidKeyInjected(u32 session_id, u16 keycode, u8 modifiers, bool is_release)
{
    (void)session_id;
    (void)is_release;
    sync::SpinLockGuard guard(g_live_hooks_lock);
    ++g_stats.hid_keys_injected;
    g_stats.last_hid_keycode = keycode;
    g_stats.last_hid_modifiers = modifiers;
}

bool UiGetLastDrainedNarration(char* out, u32 cap, bool* out_assertive)
{
    if (out == nullptr || cap == 0u)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_live_hooks_lock);
    CopyStrBounded(out, cap, g_last_narration);
    if (out_assertive != nullptr)
    {
        *out_assertive = g_last_narration_assertive;
    }
    return g_last_narration[0] != '\0';
}

UiLiveHookStats UiGetLiveHookStats()
{
    sync::SpinLockGuard guard(g_live_hooks_lock);
    return g_stats;
}

void UiResetLiveHooks(bool reset_bridges, bool screen_reader_enabled)
{
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        g_cached_overlay = ImeOverlayState{};
        g_last_narration[0] = '\0';
        g_last_narration_assertive = false;
        g_narrator_output_enabled = false;
        g_noted_active_window = accessibility::kInvalidWindowId;
        g_ime_text_narration_allowed = false;
        g_caption_text[0] = '\0';
        g_caption_deadline = 0u;
        g_stats = UiLiveHookStats{};
        g_hw_audio_arm_mode = HwAudioCueArmMode::Auto;
        g_audio_cue_defer_depth = 0u;
        g_pending_audio_cue = false;
        g_pending_audio_cue_assertive = false;
    }
    accessibility::speech::SpeechStop();

    if (reset_bridges)
    {
        accessibility::GlobalA11yCompositor().Reset(true, screen_reader_enabled);
        GlobalImeInputBridge().Reset();
        ResetLocaleState();
    }
}

void ImeA11yLiveHooksSelfTest()
{
    // The sub-tests below drive and then reset the GLOBAL compositor, IME
    // bridge and locale state. Run after the desktop registered its windows,
    // that reset would silently unbind every window from the screen reader
    // (and leave the reader disabled), so refuse instead of wiping live state.
    if (accessibility::GlobalA11yCompositor().WindowCount() != 0u || accessibility::NodeCount() != 0u)
    {
        EmitLiveHooksSelfTestFail("live-state-present");
        return;
    }

    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        g_suppress_hw_audio_cues = true;
    }

    const char* failed_stage = nullptr;
    if (!SelfTestWindowA11yLifecycle())
    {
        failed_stage = "window-a11y-lifecycle";
    }
    else if (!accessibility::speech::SpeechSynthSelfTest(&g_selftest_speech))
    {
        failed_stage = "speech-synth";
    }
    else if (!SelfTestImeKeyHookAndOverlayLayout())
    {
        failed_stage = "ime-key-overlay-cue";
    }

    // Restore the boot defaults a selftests-off boot starts with (the
    // constinit state of screen_reader.cpp / a11y_compositor.cpp): screen
    // reader enabled, en-US, IME idle, no bindings.
    UiResetLiveHooks(true, /*screen_reader_enabled=*/true);
    {
        sync::SpinLockGuard guard(g_live_hooks_lock);
        g_suppress_hw_audio_cues = false;
    }

    if (failed_stage != nullptr)
    {
        EmitLiveHooksSelfTestFail(failed_stage);
        return;
    }
    arch::SerialWrite("[ime-a11y-hooks-selftest] PASS (ime-key-hook+window-a11y+overlay-rect+narration-cue)\n");
}

#if !defined(DUETOS_HOST_TEST)
void UiA11yWindowCoverageSelfTest()
{
    namespace video = drivers::video;
    auto& comp = accessibility::GlobalA11yCompositor();

    // Binding, not naming, is the invariant: apps may legitimately rename a
    // root (localized title binding, Notes' locale-aware title), so only a
    // live window with no resolvable root node counts as a failure.
    u32 live = 0u;
    u32 unbound = 0u;
    u32 first_bad = 0u;
    // Boot-only and single-threaded: BootBringupDesktop runs before the boot
    // context is a scheduler task, so CompositorLock (a sched::Mutex, which
    // KASSERTs "MutexLock before scheduler task installation") must not be
    // taken here; the boot path registers its windows lock-free for the same
    // reason. The compositor bridge and node tree take their own leaf
    // spinlocks.
    const u32 reg_count = video::WindowRegistryCount();
    for (u32 h = 0u; h < reg_count && h < video::kMaxWindows; ++h)
    {
        if (!video::WindowIsAlive(h))
        {
            continue;
        }
        ++live;
        const u32 pub = video::WindowPublicHandle(h);
        const u32 node = comp.ResolveNode(pub);
        accessibility::A11yNode snap{};
        if (node == accessibility::kInvalidNodeId || !accessibility::GetNode(node, &snap))
        {
            ++unbound;
            first_bad = (first_bad == 0u) ? pub : first_bad;
        }
    }

    char line[80] = {};
    u32 pos = 0u;
    if (unbound != 0u)
    {
        KLOG_WARN_V("a11y", "coverage: live window missing from a11y tree, first handle", first_bad);
        KLOG_DEBUG_V("a11y", "coverage: unbound windows", unbound);
        AppendStrBounded(line, static_cast<u32>(sizeof(line)), pos, "[a11y-coverage-selftest] FAIL (windows=");
        AppendDecBounded(line, static_cast<u32>(sizeof(line)), pos, live);
        AppendStrBounded(line, static_cast<u32>(sizeof(line)), pos, " unbound=");
        AppendDecBounded(line, static_cast<u32>(sizeof(line)), pos, unbound);
        AppendStrBounded(line, static_cast<u32>(sizeof(line)), pos, ")\n");
        arch::SerialWrite(line);
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2218u);
        return;
    }
    AppendStrBounded(line, static_cast<u32>(sizeof(line)), pos, "[a11y-coverage-selftest] PASS (windows=");
    AppendDecBounded(line, static_cast<u32>(sizeof(line)), pos, live);
    AppendStrBounded(line, static_cast<u32>(sizeof(line)), pos, ")\n");
    arch::SerialWrite(line);
}
#endif

} // namespace duetos::i18n
