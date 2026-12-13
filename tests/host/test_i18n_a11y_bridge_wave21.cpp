// tests/host/test_i18n_a11y_bridge_wave21.cpp
//
// Wave 21 Track 15 host unit tests covering:
//   - kernel/accessibility/a11y_compositor.{h,cpp} : desktop window + child
//     widget a11y bridge, focus/value/states/bounds/live-region forwarding,
//     leak-free window close teardown, localized UI label binding & refresh,
//     narrator consumer helper DrainNextNarration, and screen-reader toggle sync.
//   - kernel/i18n/ime_input_bridge.{h,cpp} : per-session (kMaxLocaleSessions=16)
//     IME routing & ImeOverlayState snapshot (Romaji->Hiragana/candidates,
//     DeadKeyLatin, focus target anchor tracking), Settings locale switcher
//     ApplySettingsLocaleSelection (locale + IME sync + stale composition reset
//     + label refresh + narrator announcement), and I18nA11yBridgeSelfTest().

#include "host_test_helper.h"

#include "accessibility/a11y_compositor.h"
#include "accessibility/screen_reader.h"
#include "crypto_host_shims.h"
#include "drivers/input/ime.h"
#include "i18n/ime_input_bridge.h"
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
// 1. Compositor Window + Widget Lifecycle, Narration, Toggle Sync & Teardown
// ---------------------------------------------------------------------------

void TestCompositorLifecycleAndTeardown()
{
    static A11yCompositorBridge bridge{};
    ResetLocaleState();
    bridge.Reset(true, true);

    EXPECT_TRUE(bridge.IsScreenReaderEnabled());
    EXPECT_EQ(bridge.WindowCount(), 0u);
    EXPECT_EQ(NodeCount(), 0u);

    // Invalid IDs rejected cleanly.
    EXPECT_EQ(bridge.RegisterWindow(kInvalidWindowId, "Bad"), kInvalidNodeId);
    EXPECT_EQ(bridge.RegisterWidget(100u, 1u, A11yRole::Button, "Orphan"), kInvalidNodeId);

    // Register a Settings window with nested menu + controls.
    const u32 win_node = bridge.RegisterWindow(100u, "Settings", A11yRect{10, 20, 800u, 600u}, 0u);
    EXPECT_NE(win_node, kInvalidNodeId);
    // Duplicate window_id rejected.
    EXPECT_EQ(bridge.RegisterWindow(100u, "Dup"), kInvalidNodeId);

    const u32 menu_node = bridge.RegisterWidget(100u, 1u, A11yRole::Menu, "File", A11yRect{10, 20, 80u, 24u});
    const u32 item_node =
        bridge.RegisterWidget(100u, 2u, A11yRole::MenuItem, "Open", A11yRect{10, 44, 120u, 22u}, kA11yStateNone, 1u);
    const u32 chk_node =
        bridge.RegisterWidget(100u, 3u, A11yRole::CheckBox, "Screen Reader", A11yRect{24, 80, 180u, 24u});
    const u32 txt_node = bridge.RegisterWidget(100u, 4u, A11yRole::TextField, "Hostname", A11yRect{24, 112, 200u, 24u});
    const u32 btn_node = bridge.RegisterWidget(100u, 5u, A11yRole::Button, "Apply", A11yRect{24, 150, 96u, 28u});

    EXPECT_NE(menu_node, kInvalidNodeId);
    EXPECT_NE(item_node, kInvalidNodeId);
    EXPECT_NE(chk_node, kInvalidNodeId);
    EXPECT_NE(txt_node, kInvalidNodeId);
    EXPECT_NE(btn_node, kInvalidNodeId);
    // Duplicate widget_id rejected.
    EXPECT_EQ(bridge.RegisterWidget(100u, 5u, A11yRole::Button, "Dup"), kInvalidNodeId);

    EXPECT_EQ(bridge.WindowCount(), 1u);
    EXPECT_EQ(bridge.WidgetCount(100u), 5u);
    EXPECT_EQ(bridge.TotalBoundNodeCount(), 6u);
    EXPECT_EQ(NodeCount(), 6u);
    EXPECT_EQ(bridge.ResolveNode(100u), win_node);
    EXPECT_EQ(bridge.ResolveNode(100u, 2u), item_node);

    // Verify nested parent link (MenuItem -> Menu -> Window).
    A11yNode snap{};
    EXPECT_TRUE(GetNode(item_node, &snap));
    EXPECT_EQ(snap.parent_id, menu_node);

    // Bounds update forwarding.
    EXPECT_TRUE(bridge.SetWindowBounds(100u, A11yRect{40, 50, 1024u, 768u}));
    EXPECT_TRUE(GetNode(win_node, &snap));
    EXPECT_EQ(snap.bounds.x, 40);
    EXPECT_EQ(snap.bounds.w, 1024u);

    EXPECT_TRUE(bridge.SetWidgetBounds(100u, 4u, A11yRect{30, 120, 260u, 28u}));
    EXPECT_TRUE(GetNode(txt_node, &snap));
    EXPECT_EQ(snap.bounds.w, 260u);

    // Focus, state, value, and live-region narration drain.
    EXPECT_TRUE(bridge.FocusWidget(100u, 3u));
    EXPECT_EQ(GetFocusedNode(), chk_node);
    EXPECT_TRUE(bridge.SetWidgetStates(100u, 3u, kA11yStateChecked));
    EXPECT_TRUE(bridge.UpdateWidgetValue(100u, 4u, "duet-station"));

    char buf[kUtteranceTextCap] = {};
    bool assertive = true;
    EXPECT_TRUE(bridge.DrainNextNarration(buf, static_cast<u32>(sizeof(buf)), &assertive));
    EXPECT_FALSE(assertive);
    EXPECT_STREQ(buf, "Screen Reader, checkbox, unchecked");

    EXPECT_TRUE(bridge.DrainNextNarration(buf, static_cast<u32>(sizeof(buf)), &assertive));
    EXPECT_FALSE(assertive);
    EXPECT_STREQ(buf, "Screen Reader, checkbox, checked");

    // Assertive live region preempts the queued ValueChange utterance.
    EXPECT_TRUE(bridge.Announce("Thermal alert", LivePoliteness::Assertive));
    EXPECT_TRUE(bridge.DrainNextNarration(buf, static_cast<u32>(sizeof(buf)), &assertive));
    EXPECT_TRUE(assertive);
    EXPECT_STREQ(buf, "Thermal alert");

    // Empty ring returns false and zeroes out[0].
    EXPECT_FALSE(bridge.DrainNextNarration(buf, static_cast<u32>(sizeof(buf)), &assertive));
    EXPECT_STREQ(buf, "");
    EXPECT_FALSE(assertive);

    // Tiny output buffer truncates safely with NUL termination.
    EXPECT_TRUE(bridge.Announce("Long notification text", false));
    char small_buf[8] = {};
    EXPECT_TRUE(bridge.DrainNextNarration(small_buf, static_cast<u32>(sizeof(small_buf)), &assertive));
    EXPECT_STREQ(small_buf, "Long no");
    EXPECT_FALSE(assertive);

    // Screen-reader toggle sync: turning OFF clears queue, suppresses speech, and unchecks checkbox.
    EXPECT_TRUE(bridge.Announce("Stale polite speech", LivePoliteness::Polite));
    EXPECT_TRUE(bridge.SyncScreenReaderToggle(100u, 3u, false));
    EXPECT_FALSE(bridge.IsScreenReaderEnabled());
    EXPECT_FALSE(ScreenReaderIsEnabled());
    EXPECT_EQ(ScreenReaderPendingCount(), 0u);
    EXPECT_TRUE(GetNode(chk_node, &snap));
    EXPECT_EQ(snap.states & kA11yStateChecked, 0u);

    // Turning ON via SyncScreenReaderToggle re-enables speech and narrates checked state.
    EXPECT_TRUE(bridge.SyncScreenReaderToggle(100u, 3u, true));
    EXPECT_TRUE(bridge.IsScreenReaderEnabled());
    EXPECT_TRUE(GetNode(chk_node, &snap));
    EXPECT_NE(snap.states & kA11yStateChecked, 0u);
    EXPECT_TRUE(bridge.DrainNextNarration(buf, static_cast<u32>(sizeof(buf)), &assertive));
    EXPECT_FALSE(assertive);
    EXPECT_STREQ(buf, "Screen Reader, checkbox, checked");

    // Destroy single widget frees its a11y node cleanly.
    EXPECT_TRUE(bridge.DestroyWidget(100u, 5u));
    EXPECT_EQ(bridge.WidgetCount(100u), 4u);
    EXPECT_EQ(NodeCount(), 5u);
    EXPECT_FALSE(GetNode(btn_node, &snap));

    // CloseWindow destroys all remaining child nodes + window root node with ZERO leaks and clears focus.
    EXPECT_TRUE(bridge.CloseWindow(100u));
    EXPECT_EQ(bridge.WindowCount(), 0u);
    EXPECT_EQ(bridge.TotalBoundNodeCount(), 0u);
    EXPECT_EQ(NodeCount(), 0u);
    EXPECT_EQ(GetFocusedNode(), kInvalidNodeId);
    EXPECT_FALSE(bridge.CloseWindow(100u));

    // Repeated open/close cycles exceeding kMaxA11yNodes (64) prove zero node leaks.
    for (u32 cycle = 0u; cycle < 25u; ++cycle)
    {
        const u32 wid = 500u + cycle;
        EXPECT_NE(bridge.RegisterWindow(wid, "Transient"), kInvalidNodeId);
        EXPECT_NE(bridge.RegisterWidget(wid, 1u, A11yRole::Button, "OK"), kInvalidNodeId);
        EXPECT_NE(bridge.RegisterWidget(wid, 2u, A11yRole::Button, "Cancel"), kInvalidNodeId);
        EXPECT_NE(bridge.RegisterWidget(wid, 3u, A11yRole::Label, "Info"), kInvalidNodeId);
        EXPECT_EQ(NodeCount(), 4u);
        EXPECT_TRUE(bridge.CloseWindow(wid));
        EXPECT_EQ(NodeCount(), 0u);
    }

    // Window binding table enforces kMaxCompositorWindows (== drivers::video::kMaxWindows).
    for (u32 i = 0u; i < kMaxCompositorWindows; ++i)
    {
        EXPECT_NE(bridge.RegisterWindow(1000u + i, "Win"), kInvalidNodeId);
    }
    EXPECT_EQ(bridge.WindowCount(), kMaxCompositorWindows);
    EXPECT_EQ(bridge.RegisterWindow(2000u, "Overflow"), kInvalidNodeId);

    // Non-screen-reader Reset destroys all bridge-owned nodes cleanly.
    bridge.Reset(false, true);
    EXPECT_EQ(bridge.WindowCount(), 0u);
    EXPECT_EQ(NodeCount(), 0u);
}

// ---------------------------------------------------------------------------
// 2. Localized UI Label Binding & Refresh Across Locale Switches
// ---------------------------------------------------------------------------

void TestLocalizedLabelBindingAndRefresh()
{
    static A11yCompositorBridge bridge{};
    ResetLocaleState();
    bridge.Reset(true, true);

    // Session 1 window + widgets; Session 2 window + widget.
    const u32 s1_win = bridge.RegisterWindowLocalized(10u, 1u, MsgId::Settings);
    const u32 s1_ok = bridge.RegisterWidget(10u, 1u, A11yRole::Button, "placeholder");
    const u32 s1_close = bridge.RegisterWidget(10u, 2u, A11yRole::Button, "placeholder");
    const u32 s1_raw = bridge.RegisterWidget(10u, 3u, A11yRole::Label, "Static Label");

    const u32 s2_win = bridge.RegisterWindowLocalized(20u, 2u, MsgId::Files);
    const u32 s2_save = bridge.RegisterWidget(20u, 1u, A11yRole::Button, "placeholder");

    EXPECT_NE(s1_win, kInvalidNodeId);
    EXPECT_NE(s2_win, kInvalidNodeId);

    EXPECT_TRUE(bridge.BindLocalizedLabel(10u, 1u, 1u, MsgId::Ok));
    EXPECT_TRUE(bridge.BindLocalizedLabel(10u, 2u, 1u, MsgId::Close));
    EXPECT_TRUE(bridge.BindLocalizedLabel(20u, 1u, 2u, MsgId::FileSave));

    // Invalid session / MsgId rejected.
    EXPECT_FALSE(bridge.BindLocalizedLabel(10u, 1u, kMaxLocaleSessions, MsgId::Ok));
    EXPECT_FALSE(bridge.BindLocalizedLabel(10u, 1u, 1u, MsgId::Count));

    // Initial EnUs labels.
    A11yNode snap{};
    EXPECT_TRUE(GetNode(s1_win, &snap));
    EXPECT_STREQ(snap.name, "Settings");
    EXPECT_TRUE(GetNode(s1_ok, &snap));
    EXPECT_STREQ(snap.name, "OK");
    EXPECT_TRUE(GetNode(s1_close, &snap));
    EXPECT_STREQ(snap.name, "Close");

    // Switch session 1 -> EsEs and refresh only session 1.
    EXPECT_TRUE(SetSessionLocale(1u, LocaleId::EsEs));
    EXPECT_EQ(bridge.RefreshLocalizedLabels(1u), 3u);

    EXPECT_TRUE(GetNode(s1_win, &snap));
    EXPECT_STREQ(snap.name, "Configuraci\xC3\xB3n");
    EXPECT_TRUE(GetNode(s1_ok, &snap));
    EXPECT_STREQ(snap.name, "Aceptar");
    EXPECT_TRUE(GetNode(s1_close, &snap));
    EXPECT_STREQ(snap.name, "Cerrar");
    EXPECT_TRUE(GetNode(s1_raw, &snap));
    EXPECT_STREQ(snap.name, "Static Label");

    // Session 2 remained in EnUs.
    EXPECT_TRUE(GetNode(s2_win, &snap));
    EXPECT_STREQ(snap.name, "Files");
    EXPECT_TRUE(GetNode(s2_save, &snap));
    EXPECT_STREQ(snap.name, "Save File");

    // Switch session 1 -> DeDe and session 2 -> JaJp independently.
    EXPECT_TRUE(SetSessionLocale(1u, LocaleId::DeDe));
    EXPECT_TRUE(SetSessionLocale(2u, LocaleId::JaJp));
    EXPECT_EQ(bridge.RefreshAllLocalizedLabels(), 5u);

    EXPECT_TRUE(GetNode(s1_win, &snap));
    EXPECT_STREQ(snap.name, "Einstellungen");
    EXPECT_TRUE(GetNode(s1_close, &snap));
    EXPECT_STREQ(snap.name, "Schlie\xC3\x9F"
                            "en");
    EXPECT_TRUE(GetNode(s2_win, &snap));
    EXPECT_STREQ(snap.name, "\xE3\x83\x95\xE3\x82\xA1\xE3\x82\xA4\xE3\x83\xAB");
    EXPECT_TRUE(GetNode(s2_save, &snap));
    EXPECT_STREQ(snap.name, "\xE3\x83\x95\xE3\x82\xA1\xE3\x82\xA4\xE3\x83\xAB\xE3\x82\x92\xE4\xBF\x9D\xE5\xAD\x98");

    // Explicit SetWidgetName detaches localized binding on that widget.
    EXPECT_TRUE(bridge.SetWidgetName(10u, 1u, "Custom OK"));
    EXPECT_TRUE(SetSessionLocale(1u, LocaleId::FrFr));
    EXPECT_EQ(bridge.RefreshLocalizedLabels(1u), 2u);
    EXPECT_TRUE(GetNode(s1_ok, &snap));
    EXPECT_STREQ(snap.name, "Custom OK");
    EXPECT_TRUE(GetNode(s1_win, &snap));
    EXPECT_STREQ(snap.name, "Param\xC3\xA8tres");

    // Localized live-region announcement.
    EXPECT_TRUE(bridge.AnnounceLocalized(1u, MsgId::BatteryLow, LivePoliteness::Polite));
    char nar[kUtteranceTextCap] = {};
    bool assertive = true;
    EXPECT_TRUE(bridge.DrainNextNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_FALSE(assertive);
    EXPECT_STREQ(nar, "Batterie faible");

    bridge.Reset(true, false);
    ResetLocaleState();
}

// ---------------------------------------------------------------------------
// 3. Per-Session IME Preedit & Candidate Overlay Generation
// ---------------------------------------------------------------------------

void TestPerSessionImeOverlayRouting()
{
    static ImeInputBridge ime{};
    static ImeOverlayState ov1{};
    static ImeOverlayState ov2{};

    ime.Reset();

    // Configure two concurrent sessions with distinct focus targets and IME modes.
    EXPECT_TRUE(ime.SetFocusTarget(1u, 101u, 150, 220, 16u));
    EXPECT_TRUE(ime.SetFocusTarget(2u, 202u, 480, 310, 20u));
    EXPECT_TRUE(ime.SetSessionImeMode(1u, ImeMode::RomajiKana));
    EXPECT_TRUE(ime.SetSessionImeMode(2u, ImeMode::DeadKeyLatin));

    // Invalid session id rejected safely.
    EXPECT_FALSE(ime.SetFocusTarget(kMaxLocaleSessions, 1u, 0, 0, 12u));
    EXPECT_FALSE(ime.GetOverlayState(kMaxLocaleSessions, &ov1));
    EXPECT_EQ(ime.RouteChar(kMaxLocaleSessions, 'a', &ov1).outcome, ImeOutcome::PassThrough);

    // Session 1: Romaji "nihon" -> Hiragana preedit + Hiragana/Katakana/Kanji candidates.
    const char* word = "nihon";
    for (u32 i = 0u; word[i] != '\0'; ++i)
    {
        const ImeResult r = ime.RouteChar(1u, word[i], &ov1);
        EXPECT_EQ(r.outcome, ImeOutcome::Composing);
        EXPECT_TRUE(r.consumed);
    }

    EXPECT_TRUE(ov1.visible);
    EXPECT_EQ(ov1.mode, ImeMode::RomajiKana);
    EXPECT_EQ(ov1.window_id, 101u);
    EXPECT_EQ(ov1.anchor_x, 150);
    EXPECT_EQ(ov1.anchor_y, 220);
    EXPECT_EQ(ov1.cursor_height, 16u);
    EXPECT_TRUE(ov1.candidate_count >= 3u);
    EXPECT_STREQ(ov1.candidates[0], "\xE3\x81\xAB\xE3\x81\xBB\xE3\x82\x93"); // Hiragana nihon
    EXPECT_STREQ(ov1.candidates[1], "\xE3\x83\x8B\xE3\x83\x9B\xE3\x83\xB3"); // Katakana nihon
    EXPECT_STREQ(ov1.candidates[2], "\xE6\x97\xA5\xE6\x9C\xAC");             // Kanji Nihon

    // Session 2: Dead-key '~' + 'n' while Session 1 is mid-composition (strict isolation!).
    ImeResult r2 = ime.RouteChar(2u, '~', &ov2);
    EXPECT_EQ(r2.outcome, ImeOutcome::Composing);
    EXPECT_TRUE(ov2.visible);
    EXPECT_EQ(ov2.mode, ImeMode::DeadKeyLatin);
    EXPECT_EQ(ov2.window_id, 202u);
    EXPECT_EQ(ov2.anchor_x, 480);
    EXPECT_EQ(ov2.anchor_y, 310);
    EXPECT_EQ(ov2.cursor_height, 20u);
    EXPECT_STREQ(ov2.preedit, "~");

    // Key release events ignored without disturbing composition.
    r2 = ime.RouteKey(2u, static_cast<u16>('n'), true, &ov2);
    EXPECT_EQ(r2.outcome, ImeOutcome::PassThrough);
    EXPECT_FALSE(r2.consumed);
    EXPECT_TRUE(ov2.visible);

    r2 = ime.RouteChar(2u, 'n', &ov2);
    EXPECT_EQ(r2.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r2.committed, "\xC3\xB1");
    EXPECT_FALSE(ov2.visible);

    // Session 1 composition is completely untouched; update caret position on same window preserves it.
    EXPECT_TRUE(ime.SetFocusTarget(1u, 101u, 175, 220, 16u));
    EXPECT_TRUE(ime.IsSessionComposing(1u));
    EXPECT_TRUE(ime.SelectCandidate(1u, 2u, &ov1));
    EXPECT_EQ(ov1.selected_candidate, 2u);
    EXPECT_EQ(ov1.anchor_x, 175);

    const ImeResult r1_commit = ime.RouteKey(1u, kImeKeyEnter, false, &ov1);
    EXPECT_EQ(r1_commit.outcome, ImeOutcome::Committed);
    EXPECT_STREQ(r1_commit.committed, "\xE6\x97\xA5\xE6\x9C\xAC");
    EXPECT_FALSE(ov1.visible);
    EXPECT_EQ(ov1.candidate_count, 0u);

    // Switching focused window_id mid-composition must reset stale composition cleanly.
    (void)ime.RouteChar(1u, 'k', &ov1);
    (void)ime.RouteChar(1u, 'a', &ov1);
    EXPECT_TRUE(ov1.visible);
    EXPECT_TRUE(ime.SetFocusTarget(1u, 999u, 10, 20, 14u));
    EXPECT_FALSE(ime.IsSessionComposing(1u));
    EXPECT_TRUE(ime.GetOverlayState(1u, &ov1));
    EXPECT_FALSE(ov1.visible);
    EXPECT_EQ(ov1.window_id, 999u);
}

// ---------------------------------------------------------------------------
// 4. Settings Locale Switcher: Locale + IME Sync + Label Refresh + Narration
// ---------------------------------------------------------------------------

void TestSettingsLocaleSwitcherIntegration()
{
    static A11yCompositorBridge comp{};
    static ImeInputBridge ime{};
    static ImeOverlayState ov{};

    ResetLocaleState();
    comp.Reset(true, true);
    ime.Reset();

    const u32 win_node = comp.RegisterWindowLocalized(50u, 3u, MsgId::Settings);
    const u32 lbl_node = comp.RegisterWidget(50u, 1u, A11yRole::Label, "Input Method");
    EXPECT_TRUE(comp.BindLocalizedLabel(50u, 1u, 3u, MsgId::InputMethod));
    EXPECT_TRUE(ime.SetFocusTarget(3u, 50u, 64, 96, 16u));

    // Start in ja-JP with sync_ime_mode = true -> RomajiKana + Japanese labels + announcement.
    EXPECT_TRUE(ime.ApplySettingsLocaleSelection(3u, "ja-JP", true, &comp));
    EXPECT_EQ(GetSessionLocale(3u), LocaleId::JaJp);
    EXPECT_EQ(ime.GetSessionImeMode(3u), ImeMode::RomajiKana);

    A11yNode snap{};
    EXPECT_TRUE(GetNode(win_node, &snap));
    EXPECT_STREQ(snap.name, "\xE8\xA8\xAD\xE5\xAE\x9A");
    EXPECT_TRUE(GetNode(lbl_node, &snap));
    EXPECT_STREQ(snap.name, "\xE5\x85\xA5\xE5\x8A\x9B\xE3\x83\xA1\xE3\x82\xBD\xE3\x83\x83\xE3\x83\x89");

    char nar[kUtteranceTextCap] = {};
    bool assertive = true;
    EXPECT_TRUE(comp.DrainNextNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_FALSE(assertive);
    EXPECT_NE(std::string(nar).find("ja-JP"), std::string::npos);
    EXPECT_NE(std::string(nar).find("\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E"), std::string::npos);

    // Start a Romaji composition, then switch locale to es-MX (regional fallback -> EsEs / DeadKeyLatin).
    (void)ime.RouteChar(3u, 'k', &ov);
    (void)ime.RouteChar(3u, 'a', &ov);
    EXPECT_TRUE(ov.visible);

    EXPECT_TRUE(ime.ApplySettingsLocaleSelection(3u, "es-MX", true, &comp));
    EXPECT_EQ(GetSessionLocale(3u), LocaleId::EsEs);
    EXPECT_EQ(ime.GetSessionImeMode(3u), ImeMode::DeadKeyLatin);
    // Stale composition must be cleared safely.
    EXPECT_FALSE(ime.IsSessionComposing(3u));
    EXPECT_TRUE(ime.GetOverlayState(3u, &ov));
    EXPECT_FALSE(ov.visible);

    EXPECT_TRUE(GetNode(win_node, &snap));
    EXPECT_STREQ(snap.name, "Configuraci\xC3\xB3n");
    EXPECT_TRUE(comp.DrainNextNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_FALSE(assertive);
    EXPECT_NE(std::string(nar).find("es-ES"), std::string::npos);

    // Switch to de-DE -> DeadKeyLatin; then en-US -> DirectAscii.
    EXPECT_TRUE(ime.ApplySettingsLocaleSelection(3u, "de-DE", true, &comp));
    EXPECT_EQ(GetSessionLocale(3u), LocaleId::DeDe);
    EXPECT_EQ(ime.GetSessionImeMode(3u), ImeMode::DeadKeyLatin);
    EXPECT_TRUE(comp.DrainNextNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_NE(std::string(nar).find("de-DE"), std::string::npos);

    EXPECT_TRUE(ime.ApplySettingsLocaleSelection(3u, "en-US", true, &comp));
    EXPECT_EQ(GetSessionLocale(3u), LocaleId::EnUs);
    EXPECT_EQ(ime.GetSessionImeMode(3u), ImeMode::DirectAscii);
    EXPECT_TRUE(comp.DrainNextNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_NE(std::string(nar).find("en-US"), std::string::npos);

    // With sync_ime_mode = false: locale changes & stale composition resets, IME mode preserved.
    EXPECT_TRUE(ime.SetSessionImeMode(3u, ImeMode::RomajiKana));
    (void)ime.RouteChar(3u, 's', &ov);
    EXPECT_TRUE(ov.visible);
    EXPECT_TRUE(ime.ApplySettingsLocaleSelection(3u, "fr-FR", false, &comp));
    EXPECT_EQ(GetSessionLocale(3u), LocaleId::FrFr);
    EXPECT_EQ(ime.GetSessionImeMode(3u), ImeMode::RomajiKana);
    EXPECT_FALSE(ime.IsSessionComposing(3u));
    EXPECT_TRUE(comp.DrainNextNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_NE(std::string(nar).find("fr-FR"), std::string::npos);

    // Locale switching still succeeds when screen reader is disabled (no utterance queued).
    comp.SetScreenReaderEnabled(false);
    EXPECT_TRUE(ime.ApplySettingsLocaleSelection(3u, "en-US", true, &comp));
    EXPECT_EQ(ScreenReaderPendingCount(), 0u);

    // Invalid session rejected.
    EXPECT_FALSE(ime.ApplySettingsLocaleSelection(kMaxLocaleSessions, "ja-JP", true, &comp));

    // Global free-function wrapper sanity check.
    comp.Reset(true, true);
    GlobalA11yCompositor().Reset(true, true);
    GlobalImeInputBridge().Reset();
    const u32 gwin = GlobalA11yCompositor().RegisterWindowLocalized(77u, 4u, MsgId::Settings);
    EXPECT_NE(gwin, kInvalidNodeId);
    EXPECT_TRUE(ApplySettingsLocaleSelection(4u, "fr-FR", true));
    EXPECT_EQ(GetSessionLocale(4u), LocaleId::FrFr);
    EXPECT_EQ(GlobalImeInputBridge().GetSessionImeMode(4u), ImeMode::DeadKeyLatin);
    EXPECT_TRUE(GetNode(gwin, &snap));
    EXPECT_STREQ(snap.name, "Param\xC3\xA8tres");
    EXPECT_TRUE(DrainNextNarration(nar, static_cast<u32>(sizeof(nar)), &assertive));
    EXPECT_NE(std::string(nar).find("fr-FR"), std::string::npos);

    GlobalA11yCompositor().Reset(true, false);
    GlobalImeInputBridge().Reset();
    ResetLocaleState();
}

// ---------------------------------------------------------------------------
// 5. Boot Self-Test `I18nA11yBridgeSelfTest()` Single-Line Serial Verification
// ---------------------------------------------------------------------------

void TestI18nA11yBridgeBootSelfTest()
{
    g_crypto_serial.clear();
    I18nA11yBridgeSelfTest();

    EXPECT_NE(g_crypto_serial.find("[i18n-a11y-bridge-selftest] PASS ("), std::string::npos);
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);

    // Verify single-line emission (exactly one trailing newline).
    const std::string::size_type first_nl = g_crypto_serial.find('\n');
    EXPECT_NE(first_nl, std::string::npos);
    if (first_nl != std::string::npos)
    {
        EXPECT_EQ(first_nl + 1u, g_crypto_serial.size());
    }
}

} // namespace

int main()
{
    TestCompositorLifecycleAndTeardown();
    TestLocalizedLabelBindingAndRefresh();
    TestPerSessionImeOverlayRouting();
    TestSettingsLocaleSwitcherIntegration();
    TestI18nA11yBridgeBootSelfTest();
    return ::duetos_host_test::finish_main("i18n_a11y_bridge_wave21");
}
