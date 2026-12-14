// tests/host/test_ime_a11y_live_hooks_wave22.cpp
//
// Wave 22 host unit tests covering:
//   - kernel/i18n/live_ui_hooks.{h,cpp} : live key-to-IME routing
//     (UiProcessKeyThroughIme), cached overlay snapshots
//     (UiGetCachedImeOverlay / UiRenderCachedImeOverlay), compositor
//     window/focus/close accessibility & IME synchronization
//     (UiNotifyWindowOpened / UiNotifyWindowFocused / UiNotifyWindowClosed),
//     testable overlay placement & edge clamping (ComputeImeOverlayRect /
//     UiRenderImeCandidateOverlay), screen-reader narration draining to speech
//     cue sink (UiDrainNarrationsToCue), HID key injection observer
//     (UiNotifyHidKeyInjected), Settings locale-cycle + screen-reader toggle
//     integration contract, and ImeA11yLiveHooksSelfTest().

#include "host_test_helper.h"

#include "accessibility/a11y_compositor.h"
#include "accessibility/screen_reader.h"
#include "crypto_host_shims.h"
#include "drivers/input/ime.h"
#include "drivers/video/widget.h"
#include "i18n/ime_input_bridge.h"
#include "i18n/live_ui_hooks.h"
#include "i18n/locale_table.h"
#include "sync/spinlock.h"

#include <cstring>
#include <string>

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0u};
}

void SpinLockRelease(SpinLock&, IrqFlags) {}

} // namespace duetos::sync

namespace
{

using namespace duetos;
using namespace duetos::i18n;
using namespace duetos::drivers::input::ime;
using namespace duetos::accessibility;

// ---------------------------------------------------------------------------
// 1. Compositor Window Open / Focus / Close A11y & IME Lifecycle Hooks
// ---------------------------------------------------------------------------

void TestWindowLifecycleAndFocusNarration()
{
    UiResetLiveHooks(true, true);

    // Invalid window_id == 0 ignored cleanly.
    UiNotifyWindowOpened(0u, "Invalid", 0, 0, 100, 100, 0u);
    EXPECT_EQ(GlobalA11yCompositor().WindowCount(), 0u);
    EXPECT_EQ(NodeCount(), 0u);

    // Negative dimensions clamp safely to zero without unsigned underflow.
    UiNotifyWindowOpened(101u, "Notes", 20, 30, -50, -10, 0u);
    EXPECT_EQ(GlobalA11yCompositor().WindowCount(), 1u);
    const u32 n1 = GlobalA11yCompositor().ResolveNode(101u);
    EXPECT_NE(n1, kInvalidNodeId);

    A11yNode snap{};
    EXPECT_TRUE(GetNode(n1, &snap));
    EXPECT_STREQ(snap.name, "Notes");
    EXPECT_EQ(snap.bounds.w, 0u);
    EXPECT_EQ(snap.bounds.h, 0u);

    // Re-notifying an already-registered window updates bounds without leaking nodes.
    UiNotifyWindowOpened(101u, "Notes", 40, 60, 640, 480, 0u);
    EXPECT_EQ(GlobalA11yCompositor().WindowCount(), 1u);
    EXPECT_EQ(NodeCount(), 1u);
    EXPECT_TRUE(GetNode(n1, &snap));
    EXPECT_EQ(snap.bounds.x, 40);
    EXPECT_EQ(snap.bounds.w, 640u);
    EXPECT_EQ(snap.bounds.h, 480u);

    // Focus updates both A11y focus and IME focus target, and drains narration to cue sink.
    UiNotifyWindowFocused(101u, 150, 210, 18u, 0u);
    EXPECT_EQ(GetFocusedNode(), n1);
    EXPECT_EQ(ScreenReaderPendingCount(), 0u);

    ImeFocusTarget target{};
    EXPECT_TRUE(GlobalImeInputBridge().GetFocusTarget(0u, &target));
    EXPECT_EQ(target.window_id, 101u);
    EXPECT_EQ(target.anchor_x, 150);
    EXPECT_EQ(target.anchor_y, 210);
    EXPECT_EQ(target.cursor_height, 18u);

    char nar[kUtteranceTextCap] = {};
    bool assertive = true;
    EXPECT_TRUE(UiGetLastDrainedNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_FALSE(assertive);
    EXPECT_NE(std::string(nar).find("Notes"), std::string::npos);

    UiLiveHookStats st = UiGetLiveHookStats();
    EXPECT_EQ(st.windows_opened, 2u);
    EXPECT_EQ(st.windows_focused, 1u);
    EXPECT_TRUE(st.narrations_drained >= 1u);
    EXPECT_EQ(st.audio_cues_emitted, 1u);

    // Start IME composition in window 101, then focus window 102 -> stale composition resets.
    EXPECT_TRUE(ApplySettingsLocaleSelection(0u, "ja-JP", true));
    (void)UiDrainNarrationsToCue(false);

    ImeOverlayState ov{};
    (void)UiProcessKeyThroughIme(0u, static_cast<u16>('k'), false, &ov);
    (void)UiProcessKeyThroughIme(0u, static_cast<u16>('a'), false, &ov);
    EXPECT_TRUE(ov.visible);
    EXPECT_TRUE(UiGetCachedImeOverlay(&ov));

    UiNotifyWindowOpened(102u, "Terminal", 100, 100, 500, 300, 0u);
    UiNotifyWindowFocused(102u, 120, 130, 16u, 0u);
    EXPECT_FALSE(GlobalImeInputBridge().IsSessionComposing(0u));
    EXPECT_FALSE(UiGetCachedImeOverlay(&ov));
    EXPECT_EQ(ov.window_id, 102u);

    // Closing window 102 clears its A11y node and clears session 0's IME focus target.
    UiNotifyWindowClosed(102u);
    EXPECT_EQ(GlobalA11yCompositor().WindowCount(), 1u);
    EXPECT_TRUE(GlobalImeInputBridge().GetFocusTarget(0u, &target));
    EXPECT_EQ(target.window_id, 0u);

    // Closing window 101 leaves zero nodes.
    UiNotifyWindowClosed(101u);
    EXPECT_EQ(GlobalA11yCompositor().WindowCount(), 0u);
    EXPECT_EQ(NodeCount(), 0u);

    // 25 open/focus/close cycles prove zero leaks.
    for (u32 cycle = 0u; cycle < 25u; ++cycle)
    {
        const u32 wid = 700u + cycle;
        UiNotifyWindowOpened(wid, "Transient", 10, 10, 320, 200, 0u);
        UiNotifyWindowFocused(wid, 30, 50, 16u, 0u);
        UiNotifyWindowClosed(wid);
        EXPECT_EQ(NodeCount(), 0u);
    }

    // Focusing window_id == 0 clears focus cleanly.
    UiNotifyWindowFocused(0u, 0, 0, 16u, 0u);
    EXPECT_EQ(GetFocusedNode(), kInvalidNodeId);

    UiResetLiveHooks(true, false);
}

// ---------------------------------------------------------------------------
// 2. Live Key-to-IME Routing, Candidate/Commit A11y Announcements & Cue Drain
// ---------------------------------------------------------------------------

void TestLiveKeyToImeAndNarrationCues()
{
    UiResetLiveHooks(true, true);
    UiNotifyWindowOpened(201u, "Editor", 0, 0, 800, 600, 0u);
    UiNotifyWindowFocused(201u, 96, 180, 16u, 0u);

    // Default en-US DirectAscii commits printable ASCII without spamming screen reader.
    ImeOverlayState ov{};
    const ImeResult r_en = UiProcessKeyThroughIme(0u, static_cast<u16>('a'), false, &ov);
    EXPECT_EQ(r_en.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r_en.committed, "a");
    EXPECT_FALSE(ov.visible);
    EXPECT_EQ(ScreenReaderPendingCount(), 0u);

    // Switch to ja-JP (RomajiKana) and drain the locale switch announcement.
    EXPECT_TRUE(ApplySettingsLocaleSelection(0u, "ja-JP", true));
    EXPECT_EQ(UiDrainNarrationsToCue(false), 1u);

    const u64 cues_before = UiGetLiveHookStats().audio_cues_emitted;

    // Type "nihon" -> Hiragana preedit + Hiragana/Katakana/Kanji candidates + A11y announcements.
    const char* word = "nihon";
    for (u32 i = 0u; word[i] != '\0'; ++i)
    {
        const ImeResult r = UiProcessKeyThroughIme(0u, static_cast<u16>(static_cast<u8>(word[i])), false, &ov);
        EXPECT_EQ(r.outcome, ImeOutcome::Composing);
        EXPECT_TRUE(r.consumed);
    }
    EXPECT_TRUE(ov.visible);
    EXPECT_EQ(ov.mode, ImeMode::RomajiKana);
    EXPECT_TRUE(ov.candidate_count >= 3u);

    // Key release must pass through untouched without disturbing active composition.
    const ImeResult r_rel = UiProcessKeyThroughIme(0u, static_cast<u16>('n'), true, &ov);
    EXPECT_EQ(r_rel.outcome, ImeOutcome::PassThrough);
    EXPECT_FALSE(r_rel.consumed);
    EXPECT_TRUE(ov.visible);

    // Drain candidate announcements with emit_audio_cue=false -> audio cue counter unchanged.
    const u32 drained_cands = UiDrainNarrationsToCue(false);
    EXPECT_TRUE(drained_cands >= 1u);
    EXPECT_EQ(UiGetLiveHookStats().audio_cues_emitted, cues_before);

    char nar[kUtteranceTextCap] = {};
    bool assertive = true;
    EXPECT_TRUE(UiGetLastDrainedNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_FALSE(assertive);
    EXPECT_NE(std::string(nar).find("IME candidate"), std::string::npos);

    // Tab advances selected candidate and posts updated candidate announcement.
    const ImeResult r_tab = UiProcessKeyThroughIme(0u, kImeKeyTab, false, &ov);
    EXPECT_EQ(r_tab.outcome, ImeOutcome::Composing);
    EXPECT_EQ(ov.selected_candidate, 1u);
    EXPECT_EQ(UiDrainNarrationsToCue(false), 1u);
    EXPECT_TRUE(UiGetLastDrainedNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_NE(std::string(nar).find("2/"), std::string::npos);

    // Enter commits selected Katakana candidate, clears cached overlay, announces commit, emits 1 cue.
    const ImeResult r_commit = UiProcessKeyThroughIme(0u, kImeKeyEnter, false, &ov);
    EXPECT_EQ(r_commit.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r_commit.committed, "\xE3\x83\x8B\xE3\x83\x9B\xE3\x83\xB3");
    EXPECT_FALSE(ov.visible);
    EXPECT_FALSE(UiGetCachedImeOverlay(&ov));

    EXPECT_EQ(UiDrainNarrationsToCue(true), 1u);
    EXPECT_EQ(UiGetLiveHookStats().audio_cues_emitted, cues_before + 1u);
    EXPECT_TRUE(UiGetLastDrainedNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_NE(std::string(nar).find("IME commit:"), std::string::npos);
    EXPECT_NE(std::string(nar).find("\xE3\x83\x8B\xE3\x83\x9B\xE3\x83\xB3"), std::string::npos);

    // DeadKeyLatin (fr-FR): compose '\'' + 'e' -> U+00E9, and '\'' + Esc -> cancelled announcement.
    EXPECT_TRUE(ApplySettingsLocaleSelection(0u, "fr-FR", true));
    (void)UiDrainNarrationsToCue(false);

    const ImeResult r_dk1 = UiProcessKeyThroughIme(0u, static_cast<u16>('\''), false, &ov);
    EXPECT_EQ(r_dk1.outcome, ImeOutcome::Composing);
    EXPECT_TRUE(ov.visible);
    EXPECT_EQ(UiDrainNarrationsToCue(false), 1u);
    EXPECT_TRUE(UiGetLastDrainedNarration(nar, static_cast<u32>(sizeof(nar))));
    EXPECT_NE(std::string(nar).find("IME preedit:"), std::string::npos);

    const ImeResult r_dk2 = UiProcessKeyThroughIme(0u, static_cast<u16>('e'), false, &ov);
    EXPECT_EQ(r_dk2.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r_dk2.committed, "\xC3\xA9");
    EXPECT_FALSE(ov.visible);
    EXPECT_EQ(UiDrainNarrationsToCue(false), 1u);

    // Dead-key cancel via Esc announces "IME cancelled".
    (void)UiProcessKeyThroughIme(0u, static_cast<u16>('^'), false, &ov);
    (void)UiDrainNarrationsToCue(false);
    const ImeResult r_cancel = UiProcessKeyThroughIme(0u, kImeKeyEsc, false, &ov);
    EXPECT_EQ(r_cancel.outcome, ImeOutcome::Cancelled);
    EXPECT_FALSE(ov.visible);
    EXPECT_EQ(UiDrainNarrationsToCue(false), 1u);
    EXPECT_TRUE(UiGetLastDrainedNarration(nar, static_cast<u32>(sizeof(nar))));
    EXPECT_STREQ(nar, "IME cancelled");

    // Assertive live-region utterance drains with assertive == true.
    EXPECT_TRUE(GlobalA11yCompositor().Announce("High priority alert", LivePoliteness::Assertive));
    EXPECT_EQ(UiDrainNarrationsToCue(true), 1u);
    EXPECT_TRUE(UiGetLastDrainedNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_TRUE(assertive);
    EXPECT_STREQ(nar, "High priority alert");

    // With screen reader disabled: composition works, zero announcements queued or drained.
    GlobalA11yCompositor().SetScreenReaderEnabled(false);
    const u64 cues_sr_off = UiGetLiveHookStats().audio_cues_emitted;
    (void)UiProcessKeyThroughIme(0u, static_cast<u16>('~'), false, &ov);
    EXPECT_TRUE(ov.visible);
    EXPECT_EQ(ScreenReaderPendingCount(), 0u);
    EXPECT_EQ(UiDrainNarrationsToCue(true), 0u);
    EXPECT_EQ(UiGetLiveHookStats().audio_cues_emitted, cues_sr_off);

    UiNotifyWindowClosed(201u);
    UiResetLiveHooks(true, false);
}

// ---------------------------------------------------------------------------
// 3. Overlay Rect Calculation, Edge Clamping, Caret Flip & Render Helper
// ---------------------------------------------------------------------------

void TestOverlayLayoutAndRenderHelper()
{
    UiResetLiveHooks(true, false);

    ImeOverlayState ov{};
    ov.visible = false;
    EXPECT_FALSE(ComputeImeOverlayRect(1024u, 768u, ov).valid);
    EXPECT_FALSE(UiRenderImeCandidateOverlay(1024u, 768u, ov));

    // Tiny framebuffer fails closed safely.
    ov.visible = true;
    ov.mode = ImeMode::RomajiKana;
    ov.anchor_x = 100;
    ov.anchor_y = 120;
    ov.cursor_height = 16u;
    std::memcpy(ov.preedit, "\xE3\x81\x8B", 4u);
    ov.preedit_len = 3u;
    ov.candidate_count = 3u;
    std::memcpy(ov.candidates[0], "\xE3\x81\x8B", 4u);
    std::memcpy(ov.candidates[1], "\xE3\x82\xAB", 4u);
    std::memcpy(ov.candidates[2], "\xE9\xA6\x99", 4u);
    ov.selected_candidate = 0u;

    EXPECT_FALSE(ComputeImeOverlayRect(32u, 768u, ov).valid);
    EXPECT_FALSE(ComputeImeOverlayRect(1024u, 16u, ov).valid);

    // Normal placement sits 4px below caret (120 + 16 + 4 = 140).
    const ImeOverlayRect normal = ComputeImeOverlayRect(1024u, 768u, ov);
    EXPECT_TRUE(normal.valid);
    EXPECT_EQ(normal.x, 100u);
    EXPECT_EQ(normal.y, 140u);
    EXPECT_TRUE(normal.w >= 96u && normal.w <= 280u);
    EXPECT_TRUE(normal.x + normal.w <= 1024u);
    EXPECT_TRUE(normal.y + normal.h <= 768u);
    EXPECT_EQ(normal.visible_candidates, 3u);

    // Right-edge clamping keeps x + w <= fb_w.
    ov.anchor_x = 1010;
    ov.anchor_y = 200;
    const ImeOverlayRect right_edge = ComputeImeOverlayRect(1024u, 768u, ov);
    EXPECT_TRUE(right_edge.valid);
    EXPECT_EQ(right_edge.x + right_edge.w, 1024u);
    EXPECT_EQ(right_edge.y, 220u);

    // Bottom-edge flips above caret so popup does not obscure caret or overflow fb_h.
    ov.anchor_x = 200;
    ov.anchor_y = 750;
    const ImeOverlayRect bottom_flip = ComputeImeOverlayRect(1024u, 768u, ov);
    EXPECT_TRUE(bottom_flip.valid);
    EXPECT_TRUE(bottom_flip.y + bottom_flip.h <= 750u);
    EXPECT_TRUE(bottom_flip.y + bottom_flip.h <= 768u);

    // Negative anchors clamp cleanly to (0, 0) without unsigned underflow.
    ov.anchor_x = -80;
    ov.anchor_y = -40;
    const ImeOverlayRect neg = ComputeImeOverlayRect(1024u, 768u, ov);
    EXPECT_TRUE(neg.valid);
    EXPECT_EQ(neg.x, 0u);
    EXPECT_EQ(neg.y, 0u);

    // Tight vertical viewport reduces visible candidate count cleanly while staying inside fb_h.
    ov.anchor_x = 10;
    ov.anchor_y = 5;
    const ImeOverlayRect tight = ComputeImeOverlayRect(320u, 40u, ov);
    EXPECT_TRUE(tight.valid);
    EXPECT_TRUE(tight.visible_candidates < 3u);
    EXPECT_TRUE(tight.y + tight.h <= 40u);

    // UiRenderImeCandidateOverlay validates layout and increments overlays_rendered.
    const u64 renders_before = UiGetLiveHookStats().overlays_rendered;
    EXPECT_TRUE(UiRenderImeCandidateOverlay(1024u, 768u, ov));
    EXPECT_EQ(UiGetLiveHookStats().overlays_rendered, renders_before + 1u);

    // Cached overlay render returns false when idle, true when composing.
    EXPECT_FALSE(UiRenderCachedImeOverlay(1024u, 768u));
    EXPECT_TRUE(ApplySettingsLocaleSelection(0u, "ja-JP", true));
    (void)UiProcessKeyThroughIme(0u, static_cast<u16>('k'), false);
    EXPECT_TRUE(UiRenderCachedImeOverlay(1024u, 768u));
    EXPECT_EQ(UiGetLiveHookStats().overlays_rendered, renders_before + 2u);

    UiResetLiveHooks(true, false);
}

// ---------------------------------------------------------------------------
// 4. HID Key Injection Observer & Settings Locale/Screen-Reader Wiring Contract
// ---------------------------------------------------------------------------

void TestHidObserverAndSettingsContract()
{
    UiResetLiveHooks(true, false);

    UiNotifyHidKeyInjected(0u, static_cast<u16>('A'), 0x01u, false);
    UiNotifyHidKeyInjected(0u, static_cast<u16>('A'), 0x01u, true);
    const UiLiveHookStats st = UiGetLiveHookStats();
    EXPECT_EQ(st.hid_keys_injected, 2u);
    EXPECT_EQ(st.last_hid_keycode, static_cast<u16>('A'));
    EXPECT_EQ(st.last_hid_modifiers, 0x01u);

    // Mirror Settings Display's 5-locale cycle + localized chrome labels + SyncScreenReaderToggle.
    constexpr const char* kTags[kLocaleCount] = {"en-US", "es-ES", "fr-FR", "de-DE", "ja-JP"};
    constexpr ImeMode kExpectedModes[kLocaleCount] = {
        ImeMode::DirectAscii, ImeMode::DeadKeyLatin, ImeMode::DeadKeyLatin, ImeMode::DeadKeyLatin, ImeMode::RomajiKana,
    };

    const u32 win_node = GlobalA11yCompositor().RegisterWindowLocalized(0x5E77u, 0u, MsgId::Settings);
    const u32 chk_node = GlobalA11yCompositor().RegisterWidget(0x5E77u, 0x2090u, A11yRole::CheckBox, "Screen Reader");
    EXPECT_NE(win_node, kInvalidNodeId);
    EXPECT_NE(chk_node, kInvalidNodeId);
    EXPECT_TRUE(GlobalA11yCompositor().BindLocalizedLabel(0x5E77u, 0x2090u, 0u, MsgId::AccessScreenReader));

    // Toggle screen reader ON via SyncScreenReaderToggle.
    EXPECT_TRUE(GlobalA11yCompositor().SyncScreenReaderToggle(0x5E77u, 0x2090u, true));
    EXPECT_TRUE(GlobalA11yCompositor().IsScreenReaderEnabled());
    A11yNode chk_snap{};
    EXPECT_TRUE(GetNode(chk_node, &chk_snap));
    EXPECT_NE(chk_snap.states & kA11yStateChecked, 0u);
    EXPECT_TRUE(UiDrainNarrationsToCue(false) >= 1u);

    // Cycle all 5 locales and verify LookupString + IME sync + localized A11y node refresh.
    for (u32 i = 0u; i < kLocaleCount; ++i)
    {
        EXPECT_TRUE(ApplySettingsLocaleSelection(0u, kTags[i], true));
        const LocaleId loc = GetSessionLocale(0u);
        EXPECT_STREQ(LocaleTag(loc), kTags[i]);
        EXPECT_EQ(GlobalImeInputBridge().GetSessionImeMode(0u), kExpectedModes[i]);
        EXPECT_TRUE(LookupString(loc, MsgId::Settings)[0] != '\0');
        EXPECT_TRUE(LookupString(loc, MsgId::InputMethod)[0] != '\0');
        EXPECT_TRUE(LookupString(loc, MsgId::AccessScreenReader)[0] != '\0');

        EXPECT_TRUE(GetNode(chk_node, &chk_snap));
        EXPECT_STREQ(chk_snap.name, LookupString(loc, MsgId::AccessScreenReader));
        EXPECT_EQ(UiDrainNarrationsToCue(false), 1u);
    }

    // Toggle screen reader OFF clears checkbox checked bit and suppresses further utterances.
    EXPECT_TRUE(GlobalA11yCompositor().SyncScreenReaderToggle(0x5E77u, 0x2090u, false));
    EXPECT_FALSE(GlobalA11yCompositor().IsScreenReaderEnabled());
    EXPECT_TRUE(GetNode(chk_node, &chk_snap));
    EXPECT_EQ(chk_snap.states & kA11yStateChecked, 0u);

    UiResetLiveHooks(true, false);
}

// ---------------------------------------------------------------------------
// 5. DirectAscii Non-Consuming Window Fallthrough & IME Consumption Rules
// ---------------------------------------------------------------------------

void TestDirectAsciiShellFallthroughAndImeConsumption()
{
    UiResetLiveHooks(true, false);

    // Default DirectAscii mode: printable ASCII in a non-consuming window
    // (Kernel Log, About, Device Manager, Network Status, Firewall, or an
    // unbound Settings key) MUST NOT set app_consumed=true so shell stdin wins.
    const char* shell_chars = "ls -la /";
    for (u32 i = 0u; shell_chars[i] != '\0'; ++i)
    {
        const u16 code = static_cast<u16>(static_cast<u8>(shell_chars[i]));
        const ImeMode mode_before = GlobalImeInputBridge().GetSessionImeMode(0u);
        const ImeResult res = UiProcessKeyThroughIme(0u, code, false);
        EXPECT_EQ(res.outcome, ImeOutcome::Committed);
        EXPECT_TRUE(res.consumed);
        EXPECT_FALSE(UiShouldConsumeAppKeyAfterIme(mode_before, false, code, res, false));
        // When an active text app (Notes/Terminal) DID consume the char, stay consumed.
        EXPECT_TRUE(UiShouldConsumeAppKeyAfterIme(mode_before, false, code, res, true));
    }

    // DeadKeyLatin idle non-dead-key printable char also falls through if app ignores it.
    EXPECT_TRUE(ApplySettingsLocaleSelection(0u, "fr-FR", true));
    {
        const ImeMode mode_before = GlobalImeInputBridge().GetSessionImeMode(0u);
        const ImeResult r_plain = UiProcessKeyThroughIme(0u, static_cast<u16>('h'), false);
        EXPECT_EQ(r_plain.outcome, ImeOutcome::Committed);
        EXPECT_FALSE(UiShouldConsumeAppKeyAfterIme(mode_before, false, static_cast<u16>('h'), r_plain, false));
        EXPECT_TRUE(UiShouldConsumeAppKeyAfterIme(mode_before, false, static_cast<u16>('h'), r_plain, true));

        // Dead key '\'' starts composition -> MUST consume even if window ignores raw text.
        const ImeResult r_dead = UiProcessKeyThroughIme(0u, static_cast<u16>('\''), false);
        EXPECT_EQ(r_dead.outcome, ImeOutcome::Composing);
        EXPECT_TRUE(UiShouldConsumeAppKeyAfterIme(mode_before, false, static_cast<u16>('\''), r_dead, false));

        // Completing dead key ('e' -> U+00E9) while was_composing==true -> MUST consume.
        const ImeResult r_accent = UiProcessKeyThroughIme(0u, static_cast<u16>('e'), false);
        EXPECT_EQ(r_accent.outcome, ImeOutcome::Committed);
        EXPECT_STREQ(r_accent.committed, "\xC3\xA9");
        EXPECT_TRUE(UiShouldConsumeAppKeyAfterIme(mode_before, true, static_cast<u16>('e'), r_accent, false));
    }

    // RomajiKana: composing + Enter commit + Esc cancel all consume cleanly.
    EXPECT_TRUE(ApplySettingsLocaleSelection(0u, "ja-JP", true));
    {
        const ImeMode mode_before = GlobalImeInputBridge().GetSessionImeMode(0u);
        const ImeResult r_k = UiProcessKeyThroughIme(0u, static_cast<u16>('k'), false);
        EXPECT_EQ(r_k.outcome, ImeOutcome::Composing);
        EXPECT_TRUE(UiShouldConsumeAppKeyAfterIme(mode_before, false, static_cast<u16>('k'), r_k, false));

        const ImeResult r_a = UiProcessKeyThroughIme(0u, static_cast<u16>('a'), false);
        EXPECT_EQ(r_a.outcome, ImeOutcome::Composing);
        EXPECT_TRUE(UiShouldConsumeAppKeyAfterIme(mode_before, true, static_cast<u16>('a'), r_a, false));

        // Enter commits Hiragana and MUST be consumed so shell does not spuriously submit.
        const ImeResult r_enter = UiProcessKeyThroughIme(0u, kImeKeyEnter, false);
        EXPECT_EQ(r_enter.outcome, ImeOutcome::Committed);
        EXPECT_TRUE(UiShouldConsumeAppKeyAfterIme(mode_before, true, kImeKeyEnter, r_enter, false));

        // Esc cancels active composition and consumes cleanly.
        (void)UiProcessKeyThroughIme(0u, static_cast<u16>('s'), false);
        const ImeResult r_esc = UiProcessKeyThroughIme(0u, kImeKeyEsc, false);
        EXPECT_EQ(r_esc.outcome, ImeOutcome::Cancelled);
        EXPECT_TRUE(UiShouldConsumeAppKeyAfterIme(mode_before, true, kImeKeyEsc, r_esc, false));
    }

    UiResetLiveHooks(true, false);
}

// ---------------------------------------------------------------------------
// 6. Audio Cue Arming Without Selftest, Honest Accounting & Unlocked Defer Flush
// ---------------------------------------------------------------------------

void TestAudioCueArmingHonestAccountingAndDeferFlush()
{
    // Verify cues are armed in default auto mode BEFORE ImeA11yLiveHooksSelfTest runs.
    UiResetLiveHooks(true, true);
    EXPECT_TRUE(UiHardwareAudioCuesArmed());

    EXPECT_TRUE(GlobalA11yCompositor().Announce("Ready", LivePoliteness::Polite));
    EXPECT_EQ(UiDrainNarrationsToCue(true), 1u);
    UiLiveHookStats st = UiGetLiveHookStats();
    EXPECT_EQ(st.audio_cues_emitted, 1u);
    EXPECT_EQ(st.audio_cues_suppressed, 0u);

    // Disarming hardware cues must NOT fabricate audio_cues_emitted; increments suppressed instead.
    UiArmHardwareAudioCues(false);
    EXPECT_FALSE(UiHardwareAudioCuesArmed());
    EXPECT_TRUE(GlobalA11yCompositor().Announce("Quiet window", LivePoliteness::Polite));
    EXPECT_EQ(UiDrainNarrationsToCue(true), 1u);
    st = UiGetLiveHookStats();
    EXPECT_EQ(st.audio_cues_emitted, 1u);
    EXPECT_EQ(st.audio_cues_suppressed, 1u);

    // Explicit re-arm (as done by KbdReaderTask / UiTickerTask in release / selftests=off).
    UiArmHardwareAudioCues(true);
    EXPECT_TRUE(UiHardwareAudioCuesArmed());
    EXPECT_TRUE(GlobalA11yCompositor().Announce("Resumed", LivePoliteness::Polite));
    EXPECT_EQ(UiDrainNarrationsToCue(true), 1u);
    st = UiGetLiveHookStats();
    EXPECT_EQ(st.audio_cues_emitted, 2u);
    EXPECT_EQ(st.audio_cues_suppressed, 1u);

    // Caller passing emit_audio_cue=false touches neither emitted nor suppressed counters.
    EXPECT_TRUE(GlobalA11yCompositor().Announce("Silent drain", LivePoliteness::Polite));
    EXPECT_EQ(UiDrainNarrationsToCue(false), 1u);
    st = UiGetLiveHookStats();
    EXPECT_EQ(st.audio_cues_emitted, 2u);
    EXPECT_EQ(st.audio_cues_suppressed, 1u);

    // Locked-context deferral (CompositorLock -> WindowRegister/WindowSetFocus -> CompositorUnlock):
    // NO blocking audio cue may emit while deferred; multiple utterances coalesce into 1 flush.
    UiNotifyWindowOpened(801u, "Settings", 10, 10, 480, 320, 0u);
    UiEnterAudioCueDefer();
    UiNotifyWindowFocused(801u, 18, 42, 16u, 0u, /*emit_audio_cue_now=*/false);
    EXPECT_TRUE(UiHasPendingAudioCue());
    // Calling UiDrainNarrationsToCue(true) inside a deferred scope also latches without emitting.
    EXPECT_TRUE(GlobalA11yCompositor().Announce("Second locked utterance", LivePoliteness::Assertive));
    EXPECT_EQ(UiDrainNarrationsToCue(true), 1u);
    // Flush while still deferred must refuse to emit.
    EXPECT_FALSE(UiFlushPendingAudioCues());
    st = UiGetLiveHookStats();
    EXPECT_EQ(st.audio_cues_emitted, 2u);

    char nar[kUtteranceTextCap] = {};
    bool assertive = false;
    EXPECT_TRUE(UiGetLastDrainedNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_TRUE(assertive);
    EXPECT_STREQ(nar, "Second locked utterance");

    // Releasing defer (CompositorUnlock) allows unlocked flush to emit exactly 1 coalesced cue.
    UiLeaveAudioCueDefer();
    EXPECT_TRUE(UiHasPendingAudioCue());
    EXPECT_TRUE(UiFlushPendingAudioCues());
    EXPECT_FALSE(UiHasPendingAudioCue());
    st = UiGetLiveHookStats();
    EXPECT_EQ(st.audio_cues_emitted, 3u);
    EXPECT_EQ(st.audio_cues_suppressed, 1u);
    // Second flush with nothing pending is a clean no-op.
    EXPECT_FALSE(UiFlushPendingAudioCues());

    UiNotifyWindowClosed(801u);
    UiResetLiveHooks(true, false);
}

// ---------------------------------------------------------------------------
// 7. Boot Self-Test `ImeA11yLiveHooksSelfTest()` Single-Line Serial Verdict
// ---------------------------------------------------------------------------

void TestImeA11yLiveHooksBootSelfTest()
{
    g_crypto_serial.clear();
    ImeA11yLiveHooksSelfTest();

    EXPECT_NE(g_crypto_serial.find("[ime-a11y-hooks-selftest] PASS ("), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);

    const std::string::size_type first_nl = g_crypto_serial.find('\n');
    EXPECT_NE(first_nl, std::string::npos);
    if (first_nl != std::string::npos)
    {
        EXPECT_EQ(first_nl + 1u, g_crypto_serial.size());
    }

    // Self-test must leave global state clean and restore the boot defaults
    // (screen reader ON, en-US) a selftests-off boot starts with (S20).
    EXPECT_EQ(NodeCount(), 0u);
    EXPECT_EQ(GlobalA11yCompositor().WindowCount(), 0u);
    EXPECT_TRUE(ScreenReaderIsEnabled());
    EXPECT_TRUE(GlobalA11yCompositor().IsScreenReaderEnabled());
    EXPECT_EQ(GetActiveLocale(), LocaleId::EnUs);
}

// ---------------------------------------------------------------------------
// 8. S20: the self-test must never wipe live desktop accessibility state
// ---------------------------------------------------------------------------

void TestSelfTestRefusesToWipeLiveWindows()
{
    UiResetLiveHooks(true, true);
    UiNotifyWindowOpened(6001u, "Calculator", 60, 60, 300, 330, 0u);
    UiNotifyWindowOpened(6002u, "Notepad", 400, 60, 400, 300, 0u);
    const u32 n_calc = GlobalA11yCompositor().ResolveNode(6001u);
    EXPECT_NE(n_calc, kInvalidNodeId);

    g_crypto_serial.clear();
    ImeA11yLiveHooksSelfTest();
    EXPECT_NE(g_crypto_serial.find("[ime-a11y-hooks-selftest] FAIL (live-state-present)"), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("PASS"), std::string::npos);

    // Desktop bindings, nodes, names and the reader toggle survive untouched.
    EXPECT_EQ(GlobalA11yCompositor().WindowCount(), 2u);
    EXPECT_EQ(NodeCount(), 2u);
    EXPECT_EQ(GlobalA11yCompositor().ResolveNode(6001u), n_calc);
    A11yNode snap{};
    EXPECT_TRUE(GetNode(GlobalA11yCompositor().ResolveNode(6002u), &snap));
    EXPECT_STREQ(snap.name, "Notepad");
    EXPECT_TRUE(ScreenReaderIsEnabled());

    UiResetLiveHooks(true, false);
}

// ---------------------------------------------------------------------------
// 9. S21: every desktop window-registry slot is bindable to an a11y root
// ---------------------------------------------------------------------------

void TestEveryDesktopWindowSlotIsTracked()
{
    UiResetLiveHooks(true, true);
    constexpr u32 kSlots = drivers::video::kMaxWindows;
    for (u32 i = 0u; i < kSlots; ++i)
    {
        UiNotifyWindowOpened(9000u + i, "Win", 10, 10, 200, 100, 0u);
    }
    EXPECT_EQ(GlobalA11yCompositor().WindowCount(), kSlots);
    u32 resolvable = 0u;
    for (u32 i = 0u; i < kSlots; ++i)
    {
        if (GlobalA11yCompositor().ResolveNode(9000u + i) != kInvalidNodeId)
        {
            ++resolvable;
        }
    }
    EXPECT_EQ(resolvable, kSlots);
    EXPECT_EQ(UiGetLiveHookStats().windows_untracked, 0u);

    // One past the registry capacity cannot bind: it is counted, not dropped silently.
    UiNotifyWindowOpened(9000u + kSlots, "Overflow", 0, 0, 10, 10, 0u);
    EXPECT_EQ(GlobalA11yCompositor().ResolveNode(9000u + kSlots), kInvalidNodeId);
    EXPECT_EQ(UiGetLiveHookStats().windows_untracked, 1u);

    // Re-notifying an already-bound window is a bounds refresh, never "untracked".
    UiNotifyWindowOpened(9000u, "Win", 20, 20, 200, 100, 0u);
    EXPECT_EQ(UiGetLiveHookStats().windows_untracked, 1u);

    UiResetLiveHooks(true, false);
}

// ---------------------------------------------------------------------------
// 10. S25: WindowSetTitle propagates to the a11y root name
// ---------------------------------------------------------------------------

void TestWindowTitleChangeRenamesA11yRoot()
{
    UiResetLiveHooks(true, true);
    UiNotifyWindowOpened(7001u, "Untitled", 0, 0, 640, 480, 0u);
    const u32 root = GlobalA11yCompositor().ResolveNode(7001u);
    EXPECT_NE(root, kInvalidNodeId);

    UiNotifyWindowTitleChanged(7001u, "secret.txt - Notepad");
    A11yNode snap{};
    EXPECT_TRUE(GetNode(root, &snap));
    EXPECT_STREQ(snap.name, "secret.txt - Notepad");
    EXPECT_EQ(UiGetLiveHookStats().titles_changed, 1u);

    // An explicit title overrides a localized-title binding: a later locale
    // refresh must not revert the name to the catalog string.
    EXPECT_TRUE(GlobalA11yCompositor().BindLocalizedLabel(7001u, kInvalidWidgetId, 0u, MsgId::Settings));
    UiNotifyWindowTitleChanged(7001u, "report.doc - Notepad");
    (void)GlobalA11yCompositor().RefreshAllLocalizedLabels();
    EXPECT_TRUE(GetNode(root, &snap));
    EXPECT_STREQ(snap.name, "report.doc - Notepad");

    // Null title clears; untracked / invalid windows are clean no-ops.
    UiNotifyWindowTitleChanged(7001u, nullptr);
    EXPECT_TRUE(GetNode(root, &snap));
    EXPECT_STREQ(snap.name, "");
    UiNotifyWindowTitleChanged(7999u, "ghost");
    UiNotifyWindowTitleChanged(0u, "ghost");
    EXPECT_EQ(NodeCount(), 1u);
    EXPECT_EQ(UiGetLiveHookStats().titles_changed, 3u);

    UiResetLiveHooks(true, false);
}

} // namespace

int main()
{
    TestWindowLifecycleAndFocusNarration();
    TestLiveKeyToImeAndNarrationCues();
    TestOverlayLayoutAndRenderHelper();
    TestHidObserverAndSettingsContract();
    TestDirectAsciiShellFallthroughAndImeConsumption();
    TestAudioCueArmingHonestAccountingAndDeferFlush();
    TestImeA11yLiveHooksBootSelfTest();
    TestSelfTestRefusesToWipeLiveWindows();
    TestEveryDesktopWindowSlotIsTracked();
    TestWindowTitleChangeRenamesA11yRoot();
    return ::duetos_host_test::finish_main("ime_a11y_live_hooks_wave22");
}
