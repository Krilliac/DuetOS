#include "i18n/ime_input_bridge.h"

#include "accessibility/a11y_compositor.h"
#include "accessibility/screen_reader.h"
#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "sync/spinlock.h"

namespace duetos::i18n
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define IME_BRIDGE_NOINLINE __declspec(noinline)
#else
#define IME_BRIDGE_NOINLINE __attribute__((noinline))
#endif

constinit sync::SpinLock g_ime_bridge_lock{};
constinit ImeInputBridge g_global_ime_bridge{};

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
    dst[pos] = '\0';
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

void FormatLocaleAnnouncement(LocaleId locale, char* out, u32 cap) noexcept
{
    if (out == nullptr || cap == 0u)
    {
        return;
    }
    u32 pos = 0u;
    out[0] = '\0';
    AppendStrBounded(out, cap, pos, LookupString(locale, MsgId::KeyboardLayout));
    AppendStrBounded(out, cap, pos, ": ");
    AppendStrBounded(out, cap, pos, LocaleNativeName(locale));
    AppendStrBounded(out, cap, pos, " (");
    AppendStrBounded(out, cap, pos, LocaleTag(locale));
    AppendStrBounded(out, cap, pos, ")");
}

void EmitBridgeSelfTestFail(const char* stage)
{
    arch::SerialWrite("[i18n-a11y-bridge-selftest] FAIL (");
    arch::SerialWrite(stage);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x210Fu);
}

// Static scratch instances keep boot self-test stack frames well below 2 KiB.
constinit accessibility::A11yCompositorBridge g_selftest_compositor{};
constinit ImeInputBridge g_selftest_ime{};
constinit ImeOverlayState g_selftest_overlay{};

IME_BRIDGE_NOINLINE bool SelfTestCompositorAndLocalization()
{
    using namespace duetos::accessibility;

    ResetLocaleState();
    g_selftest_compositor.Reset(true, true);

    const u32 win_node =
        g_selftest_compositor.RegisterWindowLocalized(10u, 1u, MsgId::Settings, A11yRect{0, 0, 640u, 480u});
    const u32 btn_node =
        g_selftest_compositor.RegisterWidget(10u, 101u, A11yRole::Button, "Apply", A11yRect{16, 40, 96u, 28u});
    const u32 chk_node = g_selftest_compositor.RegisterWidget(10u, 102u, A11yRole::CheckBox, "Screen Reader",
                                                              A11yRect{16, 80, 180u, 24u});
    const u32 txt_node =
        g_selftest_compositor.RegisterWidget(10u, 103u, A11yRole::TextField, "Input", A11yRect{16, 120, 200u, 24u});
    if (win_node == kInvalidNodeId || btn_node == kInvalidNodeId || chk_node == kInvalidNodeId ||
        txt_node == kInvalidNodeId || NodeCount() != 4u)
    {
        return false;
    }

    if (!g_selftest_compositor.BindLocalizedLabel(10u, 101u, 1u, MsgId::Apply) ||
        !g_selftest_compositor.BindLocalizedLabel(10u, 102u, 1u, MsgId::AccessScreenReader))
    {
        return false;
    }

    // Switch session 1 to Spanish and refresh labels cleanly.
    if (!SetSessionLocale(1u, LocaleId::EsEs) || g_selftest_compositor.RefreshLocalizedLabels(1u) != 3u)
    {
        return false;
    }

    A11yNode snap{};
    if (!GetNode(btn_node, &snap) || !StrEqLocal(snap.name, "Aplicar"))
    {
        return false;
    }
    if (!GetNode(win_node, &snap) || !StrEqLocal(snap.name, "Configuraci\xC3\xB3n"))
    {
        return false;
    }

    // Focus, value update, and assertive live-region narration drain.
    if (!g_selftest_compositor.FocusWidget(10u, 101u) || !g_selftest_compositor.UpdateWidgetValue(10u, 103u, "es-ES"))
    {
        return false;
    }

    char nar[kUtteranceTextCap] = {};
    bool assertive = true;
    if (!g_selftest_compositor.DrainNextNarration(nar, kUtteranceTextCap, &assertive) || assertive ||
        !StrContainsLocal(nar, "Aplicar"))
    {
        return false;
    }
    if (!g_selftest_compositor.Announce("Critical alert", LivePoliteness::Assertive))
    {
        return false;
    }
    if (!g_selftest_compositor.DrainNextNarration(nar, kUtteranceTextCap, &assertive) || !assertive ||
        !StrEqLocal(nar, "Critical alert"))
    {
        return false;
    }

    // Closing the window must destroy all 3 child nodes + root node without leaks.
    if (!g_selftest_compositor.CloseWindow(10u) || g_selftest_compositor.WindowCount() != 0u || NodeCount() != 0u)
    {
        return false;
    }

    return true;
}

IME_BRIDGE_NOINLINE bool SelfTestImeOverlayAndLocaleSwitcher()
{
    using namespace duetos::accessibility;
    using namespace duetos::drivers::input::ime;

    ResetLocaleState();
    g_selftest_compositor.Reset(true, true);
    g_selftest_ime.Reset();

    const u32 win_node =
        g_selftest_compositor.RegisterWindowLocalized(20u, 2u, MsgId::Settings, A11yRect{10, 10, 500u, 400u});
    const u32 lbl_node =
        g_selftest_compositor.RegisterWidget(20u, 201u, A11yRole::Label, "Input Method", A11yRect{20, 48, 200u, 24u});
    if (win_node == kInvalidNodeId || lbl_node == kInvalidNodeId ||
        !g_selftest_compositor.BindLocalizedLabel(20u, 201u, 2u, MsgId::InputMethod))
    {
        return false;
    }

    if (!g_selftest_ime.SetFocusTarget(2u, 20u, 120, 240, 18u))
    {
        return false;
    }

    // Switch session 2 to ja-JP -> auto-syncs RomajiKana, refreshes labels, announces locale.
    if (!g_selftest_ime.ApplySettingsLocaleSelection(2u, "ja-JP", true, &g_selftest_compositor))
    {
        return false;
    }
    if (GetSessionLocale(2u) != LocaleId::JaJp || g_selftest_ime.GetSessionImeMode(2u) != ImeMode::RomajiKana)
    {
        return false;
    }

    A11yNode snap{};
    if (!GetNode(win_node, &snap) || !StrEqLocal(snap.name, "\xE8\xA8\xAD\xE5\xAE\x9A"))
    {
        return false;
    }

    char nar[kUtteranceTextCap] = {};
    bool assertive = true;
    if (!g_selftest_compositor.DrainNextNarration(nar, kUtteranceTextCap, &assertive) || assertive ||
        !StrContainsLocal(nar, "ja-JP"))
    {
        return false;
    }

    // Feed "ka" -> overlay visible with Hiragana preedit + Katakana/Kanji candidates + anchor.
    (void)g_selftest_ime.RouteChar(2u, 'k', &g_selftest_overlay);
    const ImeResult r_a = g_selftest_ime.RouteChar(2u, 'a', &g_selftest_overlay);
    if (r_a.outcome != ImeOutcome::Composing || !g_selftest_overlay.visible ||
        g_selftest_overlay.mode != ImeMode::RomajiKana || g_selftest_overlay.window_id != 20u ||
        g_selftest_overlay.anchor_x != 120 || g_selftest_overlay.anchor_y != 240 ||
        g_selftest_overlay.cursor_height != 18u || !StrEqLocal(g_selftest_overlay.preedit, "\xE3\x81\x8B") ||
        g_selftest_overlay.candidate_count < 3u)
    {
        return false;
    }

    // Switching locale to fr-FR mid-composition must reset stale composition and switch to DeadKeyLatin.
    if (!g_selftest_ime.ApplySettingsLocaleSelection(2u, "fr-FR", true, &g_selftest_compositor))
    {
        return false;
    }
    if (g_selftest_ime.GetSessionImeMode(2u) != ImeMode::DeadKeyLatin || g_selftest_ime.IsSessionComposing(2u))
    {
        return false;
    }
    if (!g_selftest_ime.GetOverlayState(2u, &g_selftest_overlay) || g_selftest_overlay.visible)
    {
        return false;
    }

    // Dead-key composition in fr-FR: '\'' + 'e' -> U+00E9.
    const ImeResult r_dead = g_selftest_ime.RouteChar(2u, '\'', &g_selftest_overlay);
    if (r_dead.outcome != ImeOutcome::Composing || !g_selftest_overlay.visible ||
        !StrEqLocal(g_selftest_overlay.preedit, "'"))
    {
        return false;
    }
    const ImeResult r_commit = g_selftest_ime.RouteChar(2u, 'e', &g_selftest_overlay);
    if (r_commit.outcome != ImeOutcome::Committed || !StrEqLocal(r_commit.committed, "\xC3\xA9") ||
        g_selftest_overlay.visible)
    {
        return false;
    }

    if (!g_selftest_compositor.CloseWindow(20u) || NodeCount() != 0u)
    {
        return false;
    }
    return true;
}

} // namespace

void ImeInputBridge::BuildOverlaySnapshot(const SessionImeSlot& slot, ImeOverlayState* out) noexcept
{
    if (out == nullptr)
    {
        return;
    }
    *out = ImeOverlayState{};
    out->visible = slot.ctx.IsComposing();
    out->mode = slot.ctx.mode;
    out->window_id = slot.focus.window_id;
    out->anchor_x = slot.focus.anchor_x;
    out->anchor_y = slot.focus.anchor_y;
    out->cursor_height = slot.focus.cursor_height;
    CopyStrBounded(out->preedit, drivers::input::ime::kMaxPreeditBytes, slot.ctx.preedit);
    out->preedit_len = slot.ctx.preedit_len;

    const u32 count = (slot.ctx.candidate_count <= drivers::input::ime::kMaxCandidates)
                          ? slot.ctx.candidate_count
                          : drivers::input::ime::kMaxCandidates;
    out->candidate_count = count;
    for (u32 i = 0u; i < count; ++i)
    {
        CopyStrBounded(out->candidates[i], drivers::input::ime::kMaxCandidateBytes, slot.ctx.candidates[i].text);
    }
    out->selected_candidate = (count > 0u && slot.ctx.selected_candidate < count) ? slot.ctx.selected_candidate : 0u;
}

void ImeInputBridge::Reset()
{
    sync::SpinLockGuard guard(g_ime_bridge_lock);
    for (u32 i = 0u; i < kMaxLocaleSessions; ++i)
    {
        drivers::input::ime::ImeSetMode(m_sessions[i].ctx, drivers::input::ime::ImeMode::DirectAscii);
        m_sessions[i].focus = ImeFocusTarget{};
    }
}

bool ImeInputBridge::SetFocusTarget(u32 session_id, u32 window_id, i32 anchor_x, i32 anchor_y, u32 cursor_height)
{
    if (session_id >= kMaxLocaleSessions)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_ime_bridge_lock);
    SessionImeSlot& slot = m_sessions[session_id];
    if (slot.focus.window_id != window_id)
    {
        // Window focus transition: drop stale composition so it never leaks into the new window.
        drivers::input::ime::ImeReset(slot.ctx);
    }
    slot.focus.window_id = window_id;
    slot.focus.anchor_x = anchor_x;
    slot.focus.anchor_y = anchor_y;
    slot.focus.cursor_height = cursor_height;
    return true;
}

bool ImeInputBridge::ClearFocusTarget(u32 session_id)
{
    if (session_id >= kMaxLocaleSessions)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_ime_bridge_lock);
    SessionImeSlot& slot = m_sessions[session_id];
    drivers::input::ime::ImeReset(slot.ctx);
    slot.focus = ImeFocusTarget{};
    return true;
}

bool ImeInputBridge::GetFocusTarget(u32 session_id, ImeFocusTarget* out)
{
    if (session_id >= kMaxLocaleSessions || out == nullptr)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_ime_bridge_lock);
    *out = m_sessions[session_id].focus;
    return true;
}

bool ImeInputBridge::SetSessionImeMode(u32 session_id, drivers::input::ime::ImeMode mode)
{
    if (session_id >= kMaxLocaleSessions)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_ime_bridge_lock);
    drivers::input::ime::ImeSetMode(m_sessions[session_id].ctx, mode);
    return true;
}

drivers::input::ime::ImeMode ImeInputBridge::GetSessionImeMode(u32 session_id)
{
    if (session_id >= kMaxLocaleSessions)
    {
        return drivers::input::ime::ImeMode::DirectAscii;
    }
    sync::SpinLockGuard guard(g_ime_bridge_lock);
    return drivers::input::ime::ImeGetMode(m_sessions[session_id].ctx);
}

bool ImeInputBridge::ResetSessionComposition(u32 session_id)
{
    if (session_id >= kMaxLocaleSessions)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_ime_bridge_lock);
    drivers::input::ime::ImeReset(m_sessions[session_id].ctx);
    return true;
}

bool ImeInputBridge::IsSessionComposing(u32 session_id)
{
    if (session_id >= kMaxLocaleSessions)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_ime_bridge_lock);
    return m_sessions[session_id].ctx.IsComposing();
}

drivers::input::ime::ImeResult ImeInputBridge::RouteKey(u32 session_id, u16 keycode, bool is_release,
                                                        ImeOverlayState* out_overlay)
{
    if (session_id >= kMaxLocaleSessions)
    {
        if (out_overlay != nullptr)
        {
            *out_overlay = ImeOverlayState{};
        }
        return drivers::input::ime::ImeResult{};
    }

    sync::SpinLockGuard guard(g_ime_bridge_lock);
    SessionImeSlot& slot = m_sessions[session_id];
    const drivers::input::ime::ImeResult res = drivers::input::ime::ImeFeedKey(slot.ctx, keycode, is_release);
    if (out_overlay != nullptr)
    {
        BuildOverlaySnapshot(slot, out_overlay);
    }
    return res;
}

drivers::input::ime::ImeResult ImeInputBridge::RouteChar(u32 session_id, char ch, ImeOverlayState* out_overlay)
{
    return RouteKey(session_id, static_cast<u16>(static_cast<u8>(ch)), false, out_overlay);
}

bool ImeInputBridge::SelectCandidate(u32 session_id, u32 index, ImeOverlayState* out_overlay)
{
    if (session_id >= kMaxLocaleSessions)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_ime_bridge_lock);
    SessionImeSlot& slot = m_sessions[session_id];
    const bool ok = drivers::input::ime::ImeSelectCandidate(slot.ctx, index);
    if (out_overlay != nullptr)
    {
        BuildOverlaySnapshot(slot, out_overlay);
    }
    return ok;
}

bool ImeInputBridge::GetOverlayState(u32 session_id, ImeOverlayState* out)
{
    if (session_id >= kMaxLocaleSessions || out == nullptr)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_ime_bridge_lock);
    BuildOverlaySnapshot(m_sessions[session_id], out);
    return true;
}

bool ImeInputBridge::ApplySettingsLocaleSelection(u32 session_id, const char* bcp47_tag, bool sync_ime_mode,
                                                  accessibility::A11yCompositorBridge* compositor)
{
    if (session_id >= kMaxLocaleSessions)
    {
        return false;
    }

    const LocaleId resolved = ParseLocaleTag(bcp47_tag);
    if (!SetSessionLocale(session_id, resolved))
    {
        return false;
    }

    {
        sync::SpinLockGuard guard(g_ime_bridge_lock);
        SessionImeSlot& slot = m_sessions[session_id];
        if (sync_ime_mode)
        {
            drivers::input::ime::ImeSetMode(slot.ctx, DefaultImeModeForLocale(resolved));
        }
        else
        {
            drivers::input::ime::ImeReset(slot.ctx);
        }
    }

    // Refresh bound accessible UI labels outside the IME bridge spinlock.
    if (compositor != nullptr)
    {
        (void)compositor->RefreshLocalizedLabels(session_id);
    }
    else
    {
        (void)accessibility::GlobalA11yCompositor().RefreshLocalizedLabels(session_id);
    }

    // Announce the locale transition via the accessibility live region.
    char announcement[accessibility::kUtteranceTextCap] = {};
    FormatLocaleAnnouncement(resolved, announcement, accessibility::kUtteranceTextCap);
    (void)accessibility::AnnounceLiveRegion(announcement, accessibility::LivePoliteness::Polite);

    return true;
}

ImeInputBridge& GlobalImeInputBridge() noexcept
{
    return g_global_ime_bridge;
}

bool ApplySettingsLocaleSelection(u32 session_id, const char* bcp47_tag, bool sync_ime_mode,
                                  accessibility::A11yCompositorBridge* compositor)
{
    return g_global_ime_bridge.ApplySettingsLocaleSelection(session_id, bcp47_tag, sync_ime_mode, compositor);
}

void I18nA11yBridgeSelfTest()
{
    if (!SelfTestCompositorAndLocalization())
    {
        g_selftest_compositor.Reset(true, false);
        g_selftest_ime.Reset();
        ResetLocaleState();
        EmitBridgeSelfTestFail("compositor-l10n");
        return;
    }

    if (!SelfTestImeOverlayAndLocaleSwitcher())
    {
        g_selftest_compositor.Reset(true, false);
        g_selftest_ime.Reset();
        ResetLocaleState();
        EmitBridgeSelfTestFail("ime-overlay-locale-switch");
        return;
    }

    g_selftest_compositor.Reset(true, false);
    g_selftest_ime.Reset();
    ResetLocaleState();
    arch::SerialWrite("[i18n-a11y-bridge-selftest] PASS (compositor+l10n+ime-overlay+locale-switch)\n");
}

} // namespace duetos::i18n
