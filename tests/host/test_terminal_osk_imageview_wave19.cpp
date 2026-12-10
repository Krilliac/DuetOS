// test_terminal_osk_imageview_wave19.cpp — hosted ASan+UBSan & MSVC /W4 /WX unit tests
// for Wave 19 Terminal/ConsoleMux, Accessibility OSK, and ImageView PNG Unification:
//   1. `kernel/drivers/video/console_mux.{h,cpp}` — per-session output rings,
//      independent edit buffers & history rings, sink fan-out, re-entrancy guard,
//      and active-session fallback on close.
//   2. `kernel/drivers/video/osk.{h,cpp}` — 4-layer virtual keyboard (Normal,
//      Shift, Sym 123, SymAlt #+=) + navigation row, docked bottom-center geometry,
//      exhaustive non-overlapping per-key hit-testing, sticky/locked modifiers,
//      close-grip dismiss, and hidden-after-selftest guarantee.
//   3. `kernel/apps/imageview.h` + `kernel/web/png.cpp` — ImageView PNG unification
//      covering colour-type 0 (4/8/16-bit gray), colour-type 2 (RGB + Paeth),
//      colour-type 3 (palette + tRNS), colour-type 4 (gray+alpha), colour-type 6
//      (RGBA), 7-pass Adam7 interlacing, RGBA8888->0x00RRGGBB alpha compositing
//      over kImageViewBg, aspect-fit downscale, and hostile-input rejection.

#include "apps/imageview.h"
#include "drivers/video/console_mux.h"
#include "drivers/video/osk.h"
#include "host_test_helper.h"
#include "shell/shell.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsys, const char* msg)
{
    std::fprintf(stderr, "HOST PANIC [%s]: %s\n", subsys ? subsys : "?", msg ? msg : "?");
    std::abort();
}
} // namespace duetos::core

namespace duetos::util
{
void SatLogClamp(const char* /*tag*/, u64 /*attempted*/, u64 /*clamped*/, void* /*caller_rip*/) {}
} // namespace duetos::util

namespace
{

using duetos::u32;
using duetos::u8;
using namespace duetos::drivers::video;
using namespace duetos::apps::imageview;

constexpr bool RectsOverlap(const OskRect& a, const OskRect& b) noexcept
{
    if (a.IsEmpty() || b.IsEmpty())
    {
        return false;
    }
    return a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h;
}

// ---------------------------------------------------------------------------
// 1. Per-Session Console/Shell Multiplex Sink tests
// ---------------------------------------------------------------------------

void TestConsoleMuxLifecycleAndIsolation()
{
    ConsoleMuxReset();
    EXPECT_EQ(ConsoleMuxActiveSession(), kConsoleSessionDefault);
    EXPECT_EQ(ConsoleMuxSessionCount(), 1u);
    EXPECT_TRUE(ConsoleMuxIsSessionOpen(kConsoleSessionDefault));
    // Session 0 cannot be closed.
    EXPECT_FALSE(ConsoleMuxCloseSession(kConsoleSessionDefault));

    // Create remaining kMaxMuxSessions - 1 sessions until full.
    ConsoleSessionId ids[kMaxMuxSessions] = {};
    ids[0] = kConsoleSessionDefault;
    for (u32 i = 1u; i < kMaxMuxSessions; ++i)
    {
        ids[i] = ConsoleMuxCreateSession("tab");
        EXPECT_NE(ids[i], kConsoleSessionInvalid);
        EXPECT_TRUE(ConsoleMuxIsSessionOpen(ids[i]));
    }
    EXPECT_EQ(ConsoleMuxSessionCount(), kMaxMuxSessions);
    EXPECT_EQ(ConsoleMuxCreateSession("overflow"), kConsoleSessionInvalid);

    // Register independent sinks for sessions 0, 1, and 2.
    struct SinkLog
    {
        char buf[128];
        u32 len;
        ConsoleSessionId last_sid;
        bool trigger_reentry;
    };
    SinkLog log0{}, log1{}, log2{};
    auto sink_fn = [](ConsoleSessionId sid, const char* data, u32 len, void* ctx)
    {
        auto* log = static_cast<SinkLog*>(ctx);
        log->last_sid = sid;
        for (u32 i = 0u; i < len && log->len + 1u < sizeof(log->buf); ++i)
        {
            log->buf[log->len++] = data[i];
        }
        log->buf[log->len] = '\0';
        if (log->trigger_reentry)
        {
            log->trigger_reentry = false;
            // Re-entrant write to same session must not recurse infinitely.
            ConsoleMuxWriteSessionStr(sid, "REENTRY");
        }
    };
    EXPECT_TRUE(ConsoleMuxRegisterSink(ids[0], sink_fn, &log0));
    EXPECT_TRUE(ConsoleMuxRegisterSink(ids[1], sink_fn, &log1));
    log2.trigger_reentry = true;
    EXPECT_TRUE(ConsoleMuxRegisterSink(ids[2], sink_fn, &log2));

    // Active session 0 writes only hit session 0.
    ConsoleMuxWriteStr("hello-s0");
    EXPECT_STREQ(log0.buf, "hello-s0");
    EXPECT_EQ(log1.len, 0u);
    EXPECT_EQ(log2.len, 0u);

    // Switch active session to 1, write to active + background write to 2.
    EXPECT_TRUE(ConsoleMuxSetActiveSession(ids[1]));
    EXPECT_EQ(ConsoleMuxActiveSession(), ids[1]);
    ConsoleMuxWriteStr("active-s1");
    ConsoleMuxWriteSessionStr(ids[2], "bg-s2");

    EXPECT_STREQ(log0.buf, "hello-s0");
    EXPECT_STREQ(log1.buf, "active-s1");
    EXPECT_STREQ(log2.buf, "bg-s2"); // re-entry was guarded from re-entering sink

    char hist[64] = {};
    EXPECT_EQ(ConsoleMuxReadHistory(ids[0], hist, sizeof(hist)), 8u);
    EXPECT_STREQ(hist, "hello-s0");
    EXPECT_EQ(ConsoleMuxReadHistory(ids[1], hist, sizeof(hist)), 9u);
    EXPECT_STREQ(hist, "active-s1");
    // Session 2's ring recorded both "bg-s2" and the guarded inner write "REENTRY".
    EXPECT_EQ(ConsoleMuxReadHistory(ids[2], hist, sizeof(hist)), 12u);
    EXPECT_STREQ(hist, "bg-s2REENTRY");

    // Independent per-session edit buffer & command history rings.
    EXPECT_TRUE(ConsoleMuxSetEditBuffer(ids[0], "ls /", 4u));
    EXPECT_TRUE(ConsoleMuxSetEditBuffer(ids[1], "ping 1.1.1.1", 12u));
    EXPECT_STREQ(ConsoleMuxGetSession(ids[0])->edit_buf, "ls /");
    EXPECT_STREQ(ConsoleMuxGetSession(ids[1])->edit_buf, "ping 1.1.1.1");

    EXPECT_TRUE(ConsoleMuxPushCmdHistory(ids[0], "help"));
    EXPECT_FALSE(ConsoleMuxPushCmdHistory(ids[0], "help")); // consecutive duplicate skipped
    EXPECT_TRUE(ConsoleMuxPushCmdHistory(ids[0], "uptime"));
    EXPECT_TRUE(ConsoleMuxPushCmdHistory(ids[1], "ifconfig"));
    EXPECT_EQ(ConsoleMuxCmdHistoryCount(ids[0]), 2u);
    EXPECT_EQ(ConsoleMuxCmdHistoryCount(ids[1]), 1u);
    EXPECT_STREQ(ConsoleMuxGetCmdHistory(ids[0], 1u), "uptime");
    EXPECT_STREQ(ConsoleMuxGetCmdHistory(ids[0], 2u), "help");
    EXPECT_STREQ(ConsoleMuxGetCmdHistory(ids[1], 1u), "ifconfig");

    // Closing the active session automatically falls back to session 0.
    EXPECT_TRUE(ConsoleMuxCloseSession(ids[1]));
    EXPECT_EQ(ConsoleMuxActiveSession(), kConsoleSessionDefault);
    EXPECT_FALSE(ConsoleMuxIsSessionOpen(ids[1]));
    EXPECT_FALSE(ConsoleMuxSetActiveSession(ids[1]));
    EXPECT_EQ(ConsoleMuxSessionCount(), kMaxMuxSessions - 1u);

    // Ring wrap-around check: write kMuxOutputRingCap + 100 bytes into session 3.
    const ConsoleSessionId wrap_sid = ids[3];
    EXPECT_TRUE(ConsoleMuxClearOutput(wrap_sid));
    for (u32 i = 0u; i < kMuxOutputRingCap + 100u; ++i)
    {
        const char ch = static_cast<char>('A' + (i % 26u));
        ConsoleMuxWriteSessionChar(wrap_sid, ch);
    }
    EXPECT_EQ(ConsoleMuxReadHistory(wrap_sid, nullptr, 0u), kMuxOutputRingCap);
    char tail[17] = {};
    EXPECT_EQ(ConsoleMuxReadHistory(wrap_sid, tail, sizeof(tail)), 16u);
    for (u32 i = 0u; i < 16u; ++i)
    {
        const u32 seq = (kMuxOutputRingCap + 100u) - 16u + i;
        EXPECT_EQ(tail[i], static_cast<char>('A' + (seq % 26u)));
    }
}

void TestShellClosedSessionFallbackRestoresSession0()
{
    using duetos::core::ShellMuxResolveActive;
    using duetos::core::ShellMuxSwitchLive;
    using duetos::core::ShellSessionLiveView;

    ConsoleMuxReset();

    char live_input[kMuxLineEditCap] = {};
    u32 live_len = 0u;
    char live_history[kMuxHistoryDepth][kMuxLineEditCap] = {};
    u32 live_hist_head = 0u;
    u32 live_hist_count = 0u;
    u32 live_hist_cursor = 0u;
    ConsoleSessionId live_sid = kConsoleSessionDefault;
    bool live_redraw_suppressed = true;

    const ShellSessionLiveView view{
        live_input,       &live_len,         live_history, &live_hist_head,
        &live_hist_count, &live_hist_cursor, &live_sid,    &live_redraw_suppressed,
    };

    // Populate session 0 live input + history.
    std::snprintf(live_input, sizeof(live_input), "%s", "s0-cmd");
    live_len = 6u;
    std::snprintf(live_history[0], sizeof(live_history[0]), "%s", "s0-hist");
    live_hist_head = 1u;
    live_hist_count = 1u;
    live_hist_cursor = 0u;

    // Create secondary session s1 and switch to it (saves session 0).
    const ConsoleSessionId s1 = ConsoleMuxCreateSession("s1");
    EXPECT_NE(s1, kConsoleSessionInvalid);
    EXPECT_TRUE(ShellMuxSwitchLive(s1, view));
    EXPECT_EQ(live_sid, s1);
    EXPECT_EQ(live_len, 0u);
    EXPECT_EQ(live_hist_count, 0u);

    // Populate s1 with distinct input + history.
    std::snprintf(live_input, sizeof(live_input), "%s", "s1-stale");
    live_len = 8u;
    std::snprintf(live_history[0], sizeof(live_history[0]), "%s", "s1-hist");
    live_hist_head = 1u;
    live_hist_count = 1u;
    live_redraw_suppressed = true;

    // Close s1 externally while Shell's live_sid still points at s1.
    EXPECT_TRUE(ConsoleMuxCloseSession(s1));

    // ShellMuxResolveActive MUST fall back to session 0 AND restore session 0's
    // saved input & history so stale s1 buffers never clobber session 0.
    EXPECT_EQ(ShellMuxResolveActive(view), kConsoleSessionDefault);
    EXPECT_EQ(live_sid, kConsoleSessionDefault);
    EXPECT_FALSE(live_redraw_suppressed);
    EXPECT_EQ(live_len, 6u);
    EXPECT_STREQ(live_input, "s0-cmd");
    EXPECT_EQ(live_hist_count, 1u);
    EXPECT_STREQ(live_history[0], "s0-hist");

    // Switching to a fresh session s2 and back to session 0 must still retain s0's state.
    const ConsoleSessionId s2 = ConsoleMuxCreateSession("s2");
    EXPECT_NE(s2, kConsoleSessionInvalid);
    EXPECT_TRUE(ShellMuxSwitchLive(s2, view));
    EXPECT_EQ(live_len, 0u);
    EXPECT_TRUE(ShellMuxSwitchLive(kConsoleSessionDefault, view));
    EXPECT_EQ(live_len, 6u);
    EXPECT_STREQ(live_input, "s0-cmd");
    EXPECT_EQ(live_hist_count, 1u);
    EXPECT_STREQ(live_history[0], "s0-hist");
}

// ---------------------------------------------------------------------------
// 2. Accessibility On-Screen Keyboard (OSK) tests
// ---------------------------------------------------------------------------

void TestOskGeometryAndExhaustiveHitTest()
{
    constexpr u32 kWidths[3] = {1024u, 1280u, 1920u};
    constexpr u32 kHeights[3] = {768u, 720u, 1080u};
    constexpr OskLayer kLayers[4] = {OskLayer::Normal, OskLayer::Shift, OskLayer::Sym, OskLayer::SymAlt};

    for (u32 ri = 0u; ri < 3u; ++ri)
    {
        const u32 fb_w = kWidths[ri];
        const u32 fb_h = kHeights[ri];
        const OskRect panel = ComputeOskRect(fb_w, fb_h, 44u);
        EXPECT_FALSE(panel.IsEmpty());
        EXPECT_TRUE(panel.x + panel.w <= fb_w);
        EXPECT_TRUE(panel.y + panel.h <= fb_h - 44u);
        // Bottom-center symmetry.
        const u32 left_margin = panel.x;
        const u32 right_margin = fb_w - (panel.x + panel.w);
        EXPECT_TRUE(left_margin <= right_margin + 1u && right_margin <= left_margin + 1u);

        const OskRect close_btn = ComputeOskCloseButtonRect(panel);
        EXPECT_FALSE(close_btn.IsEmpty());
        EXPECT_TRUE(panel.Contains(close_btn.x, close_btn.y));
        EXPECT_TRUE(panel.Contains(close_btn.x + close_btn.w - 1u, close_btn.y + close_btn.h - 1u));

        for (u32 li = 0u; li < 4u; ++li)
        {
            const OskLayer layer = kLayers[li];
            OskState st{};
            st.Show();
            if (layer == OskLayer::Shift)
            {
                st.shift_state = OskModState::Locked;
            }
            else if (layer == OskLayer::Sym || layer == OskLayer::SymAlt)
            {
                st.base_layer = layer;
            }
            EXPECT_EQ(OskEffectiveLayer(st), layer);

            OskRect prev_row_first{};
            for (u32 r = 0u; r < kOskMaxRows; ++r)
            {
                const OskLayoutRow& row = OskLayerRow(layer, r);
                EXPECT_TRUE(row.count > 0u && row.count <= kOskMaxCols);
                OskRect prev_key{};
                for (u32 c = 0u; c < row.count; ++c)
                {
                    const OskRect kr = ComputeOskKeyRect(panel, layer, r, c);
                    EXPECT_FALSE(kr.IsEmpty());
                    EXPECT_TRUE(panel.Contains(kr.x, kr.y));
                    EXPECT_TRUE(panel.Contains(kr.x + kr.w - 1u, kr.y + kr.h - 1u));
                    EXPECT_FALSE(RectsOverlap(kr, close_btn));
                    if (c > 0u)
                    {
                        EXPECT_FALSE(RectsOverlap(prev_key, kr));
                        EXPECT_TRUE(prev_key.x + prev_key.w < kr.x);
                    }
                    if (r > 0u && c == 0u)
                    {
                        EXPECT_TRUE(prev_row_first.y + prev_row_first.h < kr.y);
                    }
                    const OskHitResult h = OskHitTestKey(st, kr.x + kr.w / 2u, kr.y + kr.h / 2u, fb_w, fb_h, 44u);
                    EXPECT_TRUE(h.hit);
                    EXPECT_FALSE(h.is_close);
                    EXPECT_EQ(h.row, r);
                    EXPECT_EQ(h.col, c);
                    prev_key = kr;
                }
                prev_row_first = ComputeOskKeyRect(panel, layer, r, 0u);
            }
        }
    }

    // Degenerate viewports return empty rect.
    EXPECT_TRUE(ComputeOskRect(100u, 100u, 44u).IsEmpty());
}

void TestOskStateMachineAndModifiers()
{
    struct EventLog
    {
        OskEmittedKey evs[64];
        u32 count;
    };
    EventLog log{};
    auto sink = [](const OskEmittedKey& ev, void* ctx)
    {
        auto* l = static_cast<EventLog*>(ctx);
        if (l->count < 64u)
        {
            l->evs[l->count++] = ev;
        }
    };

    OskState st{};
    st.emit_fn = sink;
    st.emit_ctx = &log;

    // Hidden OSK ignores mouse & key taps.
    EXPECT_FALSE(OskFeedMouse(st, 500u, 600u, true, false, 1024u, 768u, 44u));
    EXPECT_FALSE(OskTapKey(st, 2u, 1u));
    EXPECT_EQ(log.count, 0u);

    st.Show();
    EXPECT_TRUE(st.visible);

    // Shift cycle: Off -> Sticky -> Locked -> Off.
    EXPECT_EQ(st.shift_state, OskModState::Off);
    EXPECT_TRUE(OskTapKey(st, 3u, 0u));
    EXPECT_EQ(st.shift_state, OskModState::Sticky);
    EXPECT_TRUE(OskTapKey(st, 3u, 0u));
    EXPECT_EQ(st.shift_state, OskModState::Locked);

    // Locked Shift emits multiple shifted characters without auto-clearing.
    EXPECT_TRUE(OskTapKey(st, 1u, 1u)); // 'Q'
    EXPECT_TRUE(OskTapKey(st, 0u, 1u)); // '!'
    EXPECT_EQ(st.shift_state, OskModState::Locked);
    EXPECT_EQ(log.count, 4u);
    EXPECT_EQ(log.evs[0].ch, 'Q');
    EXPECT_FALSE(log.evs[0].is_release);
    EXPECT_TRUE(log.evs[1].is_release);
    EXPECT_EQ(log.evs[2].ch, '!');

    // Third Shift tap turns it Off.
    EXPECT_TRUE(OskTapKey(st, 3u, 0u));
    EXPECT_EQ(st.shift_state, OskModState::Off);

    // CapsLock ON: 'a' -> 'A', '1' -> '1'. With Shift Sticky + CapsLock ON: 'a' -> 'a', '1' -> '!'.
    EXPECT_TRUE(OskTapKey(st, 2u, 0u)); // CapsLock ON
    EXPECT_TRUE(st.caps_lock);
    EXPECT_TRUE(OskTapKey(st, 2u, 1u)); // 'A'
    EXPECT_TRUE(OskTapKey(st, 0u, 1u)); // '1'
    EXPECT_EQ(log.evs[4].ch, 'A');
    EXPECT_EQ(log.evs[6].ch, '1');

    EXPECT_TRUE(OskTapKey(st, 3u, 0u)); // Shift Sticky
    EXPECT_TRUE(OskTapKey(st, 2u, 1u)); // 'a' (Caps + Shift invert)
    EXPECT_EQ(log.evs[8].ch, 'a');
    EXPECT_EQ(st.shift_state, OskModState::Off); // one-shot cleared
    EXPECT_TRUE(OskTapKey(st, 2u, 0u));          // CapsLock OFF

    // Ctrl + L -> 0x0C, Alt + Tab -> kOskKeyTab with kOskModAlt.
    EXPECT_TRUE(OskTapKey(st, 4u, 1u)); // Ctrl Sticky
    EXPECT_TRUE(OskTapKey(st, 2u, 9u)); // 'l' -> 0x0C
    EXPECT_EQ(log.evs[10].ch, 0x0C);
    EXPECT_TRUE((log.evs[10].modifiers & kOskModCtrl) != 0u);
    EXPECT_FALSE(st.CtrlActive());

    EXPECT_TRUE(OskTapKey(st, 4u, 2u)); // Alt Sticky
    EXPECT_TRUE(OskTapKey(st, 1u, 0u)); // Tab
    EXPECT_EQ(log.evs[12].keycode, kOskKeyTab);
    EXPECT_TRUE((log.evs[12].modifiers & kOskModAlt) != 0u);
    EXPECT_FALSE(st.AltActive());

    // Special action & navigation keys: Esc, Backspace, Enter, Space, Arrows, Home, End, Del.
    EXPECT_TRUE(OskTapKey(st, 0u, 0u));  // Esc
    EXPECT_TRUE(OskTapKey(st, 0u, 13u)); // Backspace
    EXPECT_TRUE(OskTapKey(st, 2u, 12u)); // Enter
    EXPECT_TRUE(OskTapKey(st, 4u, 3u));  // Space
    EXPECT_TRUE(OskTapKey(st, 4u, 4u));  // ArrowLeft
    EXPECT_TRUE(OskTapKey(st, 4u, 5u));  // ArrowUp
    EXPECT_TRUE(OskTapKey(st, 4u, 6u));  // ArrowDown
    EXPECT_TRUE(OskTapKey(st, 4u, 7u));  // ArrowRight
    EXPECT_TRUE(OskTapKey(st, 4u, 8u));  // Home
    EXPECT_TRUE(OskTapKey(st, 4u, 9u));  // End
    EXPECT_TRUE(OskTapKey(st, 4u, 10u)); // Delete
    EXPECT_EQ(log.evs[14].keycode, kOskKeyEsc);
    EXPECT_EQ(log.evs[16].keycode, kOskKeyBackspace);
    EXPECT_EQ(log.evs[18].keycode, kOskKeyEnter);
    EXPECT_EQ(log.evs[20].ch, ' ');
    EXPECT_EQ(log.evs[22].keycode, kOskKeyArrowLeft);
    EXPECT_EQ(log.evs[24].keycode, kOskKeyArrowUp);
    EXPECT_EQ(log.evs[26].keycode, kOskKeyArrowDown);
    EXPECT_EQ(log.evs[28].keycode, kOskKeyArrowRight);
    EXPECT_EQ(log.evs[30].keycode, kOskKeyHome);
    EXPECT_EQ(log.evs[32].keycode, kOskKeyEnd);
    EXPECT_EQ(log.evs[34].keycode, kOskKeyDelete);

    // Hover transition semantics (NIT #12):
    // - Enter key -> true; move within same key -> false (no redundant compose).
    // - Move to another key -> true; leave panel from key -> clears hover & returns true.
    // - Further outside moves -> false.
    const OskRect panel = ComputeOskRect(1024u, 768u, 44u);
    const OskRect key_a = ComputeOskKeyRect(panel, OskLayer::Normal, 2u, 1u);
    const OskRect key_s = ComputeOskKeyRect(panel, OskLayer::Normal, 2u, 2u);
    EXPECT_TRUE(OskFeedMouse(st, key_a.x + 2u, key_a.y + 2u, false, false, 1024u, 768u, 44u));
    EXPECT_TRUE(st.has_hover);
    EXPECT_EQ(st.hover_row, 2u);
    EXPECT_EQ(st.hover_col, 1u);
    EXPECT_FALSE(OskFeedMouse(st, key_a.x + 3u, key_a.y + 3u, false, false, 1024u, 768u, 44u));
    EXPECT_TRUE(OskFeedMouse(st, key_s.x + 2u, key_s.y + 2u, false, false, 1024u, 768u, 44u));
    EXPECT_EQ(st.hover_col, 2u);
    EXPECT_TRUE(OskFeedMouse(st, 0u, 0u, false, false, 1024u, 768u, 44u));
    EXPECT_FALSE(st.has_hover);
    EXPECT_FALSE(st.hover_close);
    EXPECT_FALSE(OskFeedMouse(st, 4u, 4u, false, false, 1024u, 768u, 44u));

    // Close-grip hover + drag-off cancels dismiss; direct click dismisses.
    const OskRect cb = ComputeOskCloseButtonRect(panel);
    EXPECT_TRUE(OskFeedMouse(st, cb.x + 2u, cb.y + 2u, false, false, 1024u, 768u, 44u));
    EXPECT_TRUE(st.hover_close);
    EXPECT_FALSE(OskFeedMouse(st, cb.x + 3u, cb.y + 3u, false, false, 1024u, 768u, 44u));
    EXPECT_TRUE(OskFeedMouse(st, 0u, 0u, false, false, 1024u, 768u, 44u));
    EXPECT_FALSE(st.hover_close);

    EXPECT_TRUE(OskFeedMouse(st, cb.x + 2u, cb.y + 2u, true, false, 1024u, 768u, 44u));
    EXPECT_TRUE(OskFeedMouse(st, 0u, 0u, false, true, 1024u, 768u, 44u));
    EXPECT_TRUE(st.visible); // dragged off -> stays visible
    EXPECT_TRUE(OskFeedMouse(st, cb.x + 2u, cb.y + 2u, true, false, 1024u, 768u, 44u));
    EXPECT_TRUE(OskFeedMouse(st, cb.x + 2u, cb.y + 2u, false, true, 1024u, 768u, 44u));
    EXPECT_FALSE(st.visible);

    // Boot self-test must pass and leave global OSK hidden.
    OskShow();
    EXPECT_TRUE(OskIsVisible());
    OskSelfTest();
    EXPECT_TRUE(OskSelfTestPassed());
    EXPECT_FALSE(OskIsVisible());
}

// ---------------------------------------------------------------------------
// 3. ImageView PNG Unification (`kernel/web/png.h`) tests
// ---------------------------------------------------------------------------

// Known-answer zlib-compressed PNG fixtures (matching kernel/web/png_selftest.cpp).
constexpr u8 kPng2x2Rgba[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00,
    0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x06, 0x00, 0x00, 0x00, 0x72, 0xB6, 0x0D, 0x24, 0x00, 0x00, 0x00,
    0x1D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x01, 0x01, 0x12, 0x00, 0xED, 0xFF, 0x00, 0xFF, 0x00, 0x00, 0xFF, 0x00,
    0xFF, 0x00, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x80, 0x49, 0x49, 0x09, 0x78, 0x4B, 0xD9,
    0xCE, 0x03, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
};

constexpr u8 kPng3x2RgbPaeth[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00,
    0x00, 0x03, 0x00, 0x00, 0x00, 0x02, 0x08, 0x02, 0x00, 0x00, 0x00, 0x12, 0x16, 0xF1, 0x4D, 0x00, 0x00, 0x00,
    0x1F, 0x49, 0x44, 0x41, 0x54, 0x78, 0x01, 0x01, 0x14, 0x00, 0xEB, 0xFF, 0x00, 0x0A, 0x14, 0x1E, 0x28, 0x32,
    0x3C, 0x46, 0x50, 0x5A, 0x04, 0x5A, 0x5A, 0x5A, 0x1E, 0x1E, 0x1E, 0x1E, 0x1E, 0x1E, 0x23, 0x28, 0x03, 0x89,
    0x29, 0xA0, 0xBE, 0xF6, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
};

constexpr u8 kPng2x2PalTrns[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x03, 0x00, 0x00, 0x00, 0x45, 0x68, 0xFD, 0x16, 0x00, 0x00, 0x00, 0x09, 0x50,
    0x4C, 0x54, 0x45, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0x2D, 0x4A, 0xCD, 0x8A, 0x00, 0x00, 0x00,
    0x02, 0x74, 0x52, 0x4E, 0x53, 0x10, 0x80, 0xD1, 0xE9, 0x5C, 0x49, 0x00, 0x00, 0x00, 0x11, 0x49, 0x44, 0x41, 0x54,
    0x78, 0x01, 0x01, 0x06, 0x00, 0xF9, 0xFF, 0x00, 0x00, 0x01, 0x00, 0x02, 0x01, 0x00, 0x0F, 0x00, 0x05, 0x18, 0x6A,
    0x22, 0x49, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
};

constexpr u8 kPng2x2GrayA[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x04, 0x00, 0x00, 0x00, 0xD8, 0xBF, 0xC5,
    0xAF, 0x00, 0x00, 0x00, 0x15, 0x49, 0x44, 0x41, 0x54, 0x78, 0x01, 0x01, 0x0A, 0x00, 0xF5, 0xFF,
    0x00, 0x11, 0xFF, 0x22, 0x80, 0x00, 0x33, 0x40, 0x44, 0x00, 0x0E, 0x9D, 0x02, 0x6A, 0x4B, 0x0F,
    0x72, 0xF0, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
};

constexpr u8 kPng4x1Gray4[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00,
    0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x19, 0xA7, 0xBD, 0x10, 0x00,
    0x00, 0x00, 0x0B, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x60, 0x5D, 0x0F, 0x00, 0x00, 0xBC, 0x00,
    0xB5, 0x11, 0xE5, 0xF5, 0x7B, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
};

constexpr u8 kPng2x1Gray16[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00,
    0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x10, 0x00, 0x00, 0x00, 0x00, 0x81, 0xD9, 0xFC, 0x15, 0x00, 0x00, 0x00,
    0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x10, 0x32, 0x59, 0x7D, 0x16, 0x00, 0x03, 0x0C, 0x01, 0xBF,
    0xB1, 0xE7, 0xD4, 0x4D, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
};

constexpr u8 kPng8x8GrayNonInterlaced[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00,
    0x00, 0x08, 0x00, 0x00, 0x00, 0x08, 0x08, 0x00, 0x00, 0x00, 0x00, 0xE1, 0x64, 0xE1, 0x57, 0x00, 0x00, 0x00,
    0x50, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x60, 0x10, 0x50, 0x30, 0x70, 0x08, 0x48, 0x28, 0x60, 0x60,
    0x12, 0x52, 0x32, 0x72, 0x0A, 0x4A, 0x2A, 0x62, 0x60, 0x11, 0x51, 0x31, 0x71, 0x09, 0x49, 0x29, 0x61, 0x60,
    0x13, 0x53, 0x33, 0x73, 0x0B, 0x4B, 0x2B, 0x63, 0xE0, 0x90, 0xD0, 0xB0, 0xF0, 0x88, 0xC8, 0xA8, 0x60, 0xE0,
    0x92, 0xD2, 0xB2, 0xF2, 0x8A, 0xCA, 0xAA, 0x62, 0xE0, 0x91, 0xD1, 0xB1, 0xF1, 0x89, 0xC9, 0xA9, 0x61, 0xE0,
    0x93, 0xD3, 0xB3, 0xF3, 0x8B, 0xCB, 0xAB, 0x03, 0x00, 0x0A, 0xC6, 0x0F, 0xC1, 0x4F, 0x90, 0x62, 0x55, 0x00,
    0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
};

constexpr u8 kPng8x8GrayAdam7[] = {
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00,
    0x00, 0x08, 0x00, 0x00, 0x00, 0x08, 0x08, 0x00, 0x00, 0x00, 0x01, 0x96, 0x63, 0xD1, 0xC1, 0x00, 0x00, 0x00,
    0x57, 0x49, 0x44, 0x41, 0x54, 0x78, 0xDA, 0x63, 0x60, 0x60, 0x70, 0x60, 0xE0, 0xF0, 0x60, 0x50, 0x48, 0x60,
    0xD0, 0xC8, 0x60, 0x60, 0x51, 0x71, 0x49, 0x61, 0xE0, 0xD1, 0xF1, 0xC9, 0x61, 0x10, 0x30, 0x08, 0x28, 0x60,
    0x10, 0x31, 0x09, 0x29, 0x61, 0x90, 0xB0, 0x88, 0xA8, 0x60, 0x90, 0xB1, 0x89, 0xA9, 0x61, 0x60, 0x12, 0x52,
    0x32, 0x72, 0x0A, 0x4A, 0x2A, 0x62, 0x60, 0x13, 0x53, 0x33, 0x73, 0x0B, 0x4B, 0x2B, 0x63, 0xE0, 0x92, 0xD2,
    0xB2, 0xF2, 0x8A, 0xCA, 0xAA, 0x62, 0xE0, 0x93, 0xD3, 0xB3, 0xF3, 0x8B, 0xCB, 0xAB, 0x03, 0x00, 0x21, 0x7D,
    0x0F, 0xC1, 0x2E, 0x23, 0x6A, 0x98, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
};

void TestImageViewPngUnification()
{
    u8 scratch[8192] = {};
    u32 px[64] = {};
    u32 px2[64] = {};
    u32 out_w = 0u;
    u32 out_h = 0u;
    u32 src_w = 0u;
    u32 src_h = 0u;

    // 1. Colour-type 6 RGBA (with semi-transparent white composited over kImageViewBg).
    EXPECT_TRUE(ImageViewDecodePngToBgra(kPng2x2Rgba, static_cast<u32>(sizeof(kPng2x2Rgba)), 64u, 64u, scratch,
                                         static_cast<u32>(sizeof(scratch)), px, 64u, &out_w, &out_h, &src_w, &src_h));
    EXPECT_EQ(out_w, 2u);
    EXPECT_EQ(out_h, 2u);
    EXPECT_EQ(src_w, 2u);
    EXPECT_EQ(src_h, 2u);
    EXPECT_EQ(px[0], 0x00FF0000u);
    EXPECT_EQ(px[1], 0x0000FF00u);
    EXPECT_EQ(px[2], 0x000000FFu);
    EXPECT_EQ(px[3], ImageViewCompositeRgbaOverRgb(0xFFu, 0xFFu, 0xFFu, 0x80u, kImageViewBg));

    // 2. Colour-type 2 RGB with Paeth filter.
    EXPECT_TRUE(ImageViewDecodePngToBgra(kPng3x2RgbPaeth, static_cast<u32>(sizeof(kPng3x2RgbPaeth)), 64u, 64u, scratch,
                                         static_cast<u32>(sizeof(scratch)), px, 64u, &out_w, &out_h));
    EXPECT_EQ(out_w, 3u);
    EXPECT_EQ(out_h, 2u);
    EXPECT_EQ(px[0], (10u << 16u) | (20u << 8u) | 30u);
    EXPECT_EQ(px[3], (100u << 16u) | (110u << 8u) | 120u);
    EXPECT_EQ(px[5], (160u << 16u) | (170u << 8u) | 180u);

    // 3. Colour-type 3 Palette + tRNS alpha compositing over kImageViewBg and custom bg.
    EXPECT_TRUE(ImageViewDecodePngToBgra(kPng2x2PalTrns, static_cast<u32>(sizeof(kPng2x2PalTrns)), 64u, 64u, scratch,
                                         static_cast<u32>(sizeof(scratch)), px, 64u, &out_w, &out_h));
    EXPECT_EQ(out_w, 2u);
    EXPECT_EQ(out_h, 2u);
    EXPECT_EQ(px[0], ImageViewCompositeRgbaOverRgb(0xFFu, 0x00u, 0x00u, 0x10u, kImageViewBg));
    EXPECT_EQ(px[1], ImageViewCompositeRgbaOverRgb(0x00u, 0xFFu, 0x00u, 0x80u, kImageViewBg));
    EXPECT_EQ(px[2], 0x000000FFu);
    EXPECT_EQ(px[3], ImageViewCompositeRgbaOverRgb(0x00u, 0xFFu, 0x00u, 0x80u, kImageViewBg));

    // 4. Colour-type 4 Grayscale + Alpha (including a=0x00 -> exact kImageViewBg).
    EXPECT_TRUE(ImageViewDecodePngToBgra(kPng2x2GrayA, static_cast<u32>(sizeof(kPng2x2GrayA)), 64u, 64u, scratch,
                                         static_cast<u32>(sizeof(scratch)), px, 64u, &out_w, &out_h));
    EXPECT_EQ(out_w, 2u);
    EXPECT_EQ(out_h, 2u);
    EXPECT_EQ(px[0], 0x00111111u);
    EXPECT_EQ(px[1], ImageViewCompositeRgbaOverRgb(0x22u, 0x22u, 0x22u, 0x80u, kImageViewBg));
    EXPECT_EQ(px[2], ImageViewCompositeRgbaOverRgb(0x33u, 0x33u, 0x33u, 0x40u, kImageViewBg));
    EXPECT_EQ(px[3], kImageViewBg);

    // 5. Colour-type 0 Grayscale: 4-bit sub-byte scaling & 16-bit downsampling.
    EXPECT_TRUE(ImageViewDecodePngToBgra(kPng4x1Gray4, static_cast<u32>(sizeof(kPng4x1Gray4)), 64u, 64u, scratch,
                                         static_cast<u32>(sizeof(scratch)), px, 64u, &out_w, &out_h));
    EXPECT_EQ(out_w, 4u);
    EXPECT_EQ(out_h, 1u);
    EXPECT_EQ(px[0], 0x00000000u);
    EXPECT_EQ(px[1], 0x00555555u);
    EXPECT_EQ(px[2], 0x00AAAAAAu);
    EXPECT_EQ(px[3], 0x00FFFFFFu);

    EXPECT_TRUE(ImageViewDecodePngToBgra(kPng2x1Gray16, static_cast<u32>(sizeof(kPng2x1Gray16)), 64u, 64u, scratch,
                                         static_cast<u32>(sizeof(scratch)), px, 64u, &out_w, &out_h));
    EXPECT_EQ(out_w, 2u);
    EXPECT_EQ(out_h, 1u);
    EXPECT_EQ(px[0], 0x00121212u);
    EXPECT_EQ(px[1], 0x00ABABABu);

    // 6. 7-pass Adam7 interlaced twin matches non-interlaced pixel-for-pixel.
    const ImageViewPngProbe p_il =
        ImageViewProbePngHeader(kPng8x8GrayAdam7, static_cast<u32>(sizeof(kPng8x8GrayAdam7)));
    EXPECT_TRUE(p_il.ok);
    EXPECT_TRUE(p_il.interlaced);
    EXPECT_EQ(p_il.width, 8u);
    EXPECT_EQ(p_il.height, 8u);

    EXPECT_TRUE(ImageViewDecodePngToBgra(kPng8x8GrayNonInterlaced, static_cast<u32>(sizeof(kPng8x8GrayNonInterlaced)),
                                         64u, 64u, scratch, static_cast<u32>(sizeof(scratch)), px, 64u, &out_w,
                                         &out_h));
    EXPECT_TRUE(ImageViewDecodePngToBgra(kPng8x8GrayAdam7, static_cast<u32>(sizeof(kPng8x8GrayAdam7)), 64u, 64u,
                                         scratch, static_cast<u32>(sizeof(scratch)), px2, 64u, &out_w, &out_h));
    EXPECT_EQ(out_w, 8u);
    EXPECT_EQ(out_h, 8u);
    for (u32 i = 0u; i < 64u; ++i)
    {
        EXPECT_EQ(px[i], px2[i]);
    }
    EXPECT_EQ(px2[0], 0x00000000u);
    EXPECT_EQ(px2[63], 0x007E7E7Eu);

    // 7. Aspect-fit downscale (8x8 -> 4x4).
    EXPECT_TRUE(ImageViewDecodePngToBgra(kPng8x8GrayAdam7, static_cast<u32>(sizeof(kPng8x8GrayAdam7)), 4u, 4u, scratch,
                                         static_cast<u32>(sizeof(scratch)), px, 64u, &out_w, &out_h, &src_w, &src_h));
    EXPECT_EQ(out_w, 4u);
    EXPECT_EQ(out_h, 4u);
    EXPECT_EQ(src_w, 8u);
    EXPECT_EQ(src_h, 8u);

    // 8. Hostile rejections: bad CRC, truncated payload, bad magic, undersized
    //    scratch arena, undersized pixel cap, and oversize IHDR dimensions.
    u8 bad_crc[sizeof(kPng2x2PalTrns)];
    std::memcpy(bad_crc, kPng2x2PalTrns, sizeof(bad_crc));
    bad_crc[8 + 4 + 13 + 3] ^= 0xFFu;
    EXPECT_FALSE(ImageViewDecodePngToBgra(bad_crc, static_cast<u32>(sizeof(bad_crc)), 64u, 64u, scratch,
                                          static_cast<u32>(sizeof(scratch)), px, 64u, &out_w, &out_h));
    EXPECT_FALSE(ImageViewDecodePngToBgra(kPng2x2PalTrns, static_cast<u32>(sizeof(kPng2x2PalTrns)) - 12u, 64u, 64u,
                                          scratch, static_cast<u32>(sizeof(scratch)), px, 64u, &out_w, &out_h));
    EXPECT_FALSE(ImageViewDecodePngToBgra(kPng8x8GrayAdam7, static_cast<u32>(sizeof(kPng8x8GrayAdam7)), 64u, 64u,
                                          scratch, 64u, px, 64u, &out_w, &out_h));
    EXPECT_FALSE(ImageViewDecodePngToBgra(kPng8x8GrayAdam7, static_cast<u32>(sizeof(kPng8x8GrayAdam7)), 64u, 64u,
                                          scratch, static_cast<u32>(sizeof(scratch)), px, 10u, &out_w, &out_h));

    // Oversize IHDR claiming 4096x4096 RGBA (64 MiB > 16 MiB cap) rejected by probe.
    u8 huge_ihdr[33] = {
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, 0x00,
        0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x00, 0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    EXPECT_FALSE(ImageViewProbePngHeader(huge_ihdr, static_cast<u32>(sizeof(huge_ihdr))).ok);
}

// Runs the exact PNG + JPEG sub-checks the boot self-test runs
// (`ImageViewSelfTest` -> `ImageViewCodecSelfCheck`). Regression: the boot
// self-test still demanded that the progressive (SOF2) fixture be rejected
// after the JPEG decoder gained progressive support, so every x86 boot logged
// "[imageview-selftest] FAIL" while the hosted tests stayed green.
void TestImageViewCodecSelfCheckMatchesBoot()
{
    static u8 scratch[kImageViewCodecSelfCheckScratchBytes];
    const u32 fail = ImageViewCodecSelfCheck(scratch, static_cast<u32>(sizeof(scratch)));
    if (fail != 0u)
    {
        std::fprintf(stderr, "ImageViewCodecSelfCheck fail mask=0x%08x\n", fail);
    }
    EXPECT_EQ(fail, 0u);
    EXPECT_EQ(ImageViewCodecSelfCheck(scratch, 64u), kIvCodecFailBadScratch);
    EXPECT_EQ(ImageViewCodecSelfCheck(nullptr, static_cast<u32>(sizeof(scratch))), kIvCodecFailBadScratch);

    // The real ImageView JPEG helper decodes the progressive fixture to a
    // solid (121,60,200) 8x8 image (Pillow reference, +/-12).
    u8 jscratch[kImageViewCodecSelfCheckScratchBytes];
    u32 px[64] = {};
    u32 w = 0u;
    u32 h = 0u;
#include "web/jpeg_fixtures.inc"
    static_cast<void>(kJpegColor420);
    static_cast<void>(kJpegGray);
    static_cast<void>(kJpegColor422);
    EXPECT_TRUE(ImageViewDecodeJpegToBgra(kJpegProgressive, static_cast<u32>(sizeof(kJpegProgressive)), 64u, 64u,
                                          jscratch, static_cast<u32>(sizeof(jscratch)), px, 64u, &w, &h));
    EXPECT_EQ(w, 8u);
    EXPECT_EQ(h, 8u);
    const u32 r = (px[63] >> 16u) & 0xFFu;
    const u32 g = (px[63] >> 8u) & 0xFFu;
    const u32 b = px[63] & 0xFFu;
    EXPECT_TRUE(r + 12u >= 121u && r <= 133u && g + 12u >= 60u && g <= 72u && b + 12u >= 200u && b <= 212u);
}

} // namespace

int main()
{
    TestConsoleMuxLifecycleAndIsolation();
    TestShellClosedSessionFallbackRestoresSession0();
    TestOskGeometryAndExhaustiveHitTest();
    TestOskStateMachineAndModifiers();
    TestImageViewPngUnification();
    TestImageViewCodecSelfCheckMatchesBoot();
    return duetos_host_test::finish_main("terminal_osk_imageview_wave19");
}
