/*
 * DuetOS app-widget self-test — Pass D umbrella feeder.
 *
 * Constructs each concrete widget without touching the framebuffer
 * (Paint is exercised by the hosted unit tests under
 * tests/host/app_widgets_*; this self-test focuses on the state
 * machine that runs on the kernel side). Drives a few synthetic
 * Event values through OnEvent and asserts the expected state-flag
 * transitions + on_click callbacks.
 *
 * On any failure the test emits `[app-widgets-selftest] FAIL <reason>`
 * on COM1 and fires KBP_PROBE_V(kBootSelftestFail, 0xD0-0xD3). On
 * success it emits `[app-widgets-selftest] PASS` and the Pass D
 * umbrella aggregator (in kernel/core/boot_bringup.cpp) reads the
 * AppWidgetsSelfTestPassed() flag to decide whether to emit
 * `[pass-d-selftest] PASS (widgets=ok, apps=0/0)`.
 *
 * C-style function pointers can't capture, so the on_click probes
 * use static flags the lambda writes through. Acceptable for a
 * self-test; the real apps wire on_click to plain free functions.
 */

#include "drivers/video/app_widgets/self_test.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/video/app_widgets/app_button.h"
#include "drivers/video/app_widgets/app_input.h"
#include "drivers/video/app_widgets/app_label.h"
#include "drivers/video/app_widgets/app_list_row.h"
#include "drivers/video/app_widgets/app_panel.h"
#include "drivers/video/app_widgets/app_scrollbar.h"
#include "drivers/video/app_widgets/app_text.h"
#include "drivers/video/app_widgets/app_widget_math.h"
#include "drivers/video/app_widgets/widget.h"

namespace duetos::drivers::video::app_widgets
{

namespace
{

constinit bool s_passed = false;

void mark_fail(duetos::u32 code, const char* msg)
{
    using duetos::arch::SerialWrite;
    SerialWrite(msg);
    SerialWrite("\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, code);
}

} // namespace

void AppWidgetsSelfTest()
{
    using duetos::arch::SerialWrite;

    // (1) Rect::Contains semantics — half-open interval [x, x+w) x
    //     [y, y+h). The button hit-test depends on this being
    //     exactly right or hover/press will fire one pixel off.
    Rect r{10, 20, 100, 50};
    if (!r.Contains(50, 40) || r.Contains(110, 40) || r.Contains(50, 70))
    {
        mark_fail(0xD0, "[app-widgets-selftest] FAIL Rect::Contains semantics wrong");
        return;
    }

    // (2) AppButton state machine: hover on/off, press, release-with-click.
    //     Uses a static flag because C-style fn-pointers can't capture.
    static bool s_click_flag = false;
    s_click_flag = false;
    AppButton btn{};
    btn.bounds = Rect{0, 0, 100, 30};
    btn.label = "Test";
    btn.on_click = +[] { s_click_flag = true; };

    // MouseMove into bounds -> Hover ON.
    if (btn.OnEvent(Event{EventKind::MouseMove, 50, 15, 0, 0}) != EventResult::Consumed ||
        !HasFlag(btn.state.flags, WidgetStateFlags::Hover))
    {
        mark_fail(0xD1, "[app-widgets-selftest] FAIL AppButton hover not set");
        return;
    }
    // MouseMove outside -> Hover OFF.
    if (btn.OnEvent(Event{EventKind::MouseMove, 200, 50, 0, 0}) != EventResult::NotInterested ||
        HasFlag(btn.state.flags, WidgetStateFlags::Hover))
    {
        mark_fail(0xD2, "[app-widgets-selftest] FAIL AppButton hover not cleared");
        return;
    }
    // MouseDown inside -> Pressed.
    (void)btn.OnEvent(Event{EventKind::MouseMove, 50, 15, 0, 0}); // hover ON again
    if (btn.OnEvent(Event{EventKind::MouseDown, 50, 15, 0, 0}) != EventResult::Consumed ||
        !HasFlag(btn.state.flags, WidgetStateFlags::Pressed))
    {
        mark_fail(0xD3, "[app-widgets-selftest] FAIL AppButton press not set");
        return;
    }
    // MouseUp inside -> on_click fired + Pressed cleared.
    (void)btn.OnEvent(Event{EventKind::MouseUp, 50, 15, 0, 0});
    if (!s_click_flag)
    {
        mark_fail(0xD3, "[app-widgets-selftest] FAIL AppButton on_click not fired");
        return;
    }

    // (3) AppListRow click fires immediately on MouseDown (not on
    //     release; rows are select-on-press by design).
    static bool s_row_flag = false;
    s_row_flag = false;
    AppListRow row{};
    row.bounds = Rect{0, 0, 200, 24};
    row.label = "Row";
    row.on_click = +[] { s_row_flag = true; };
    (void)row.OnEvent(Event{EventKind::MouseDown, 100, 12, 0, 0});
    if (!s_row_flag)
    {
        mark_fail(0xD0, "[app-widgets-selftest] FAIL AppListRow click not fired");
        return;
    }

    // (4) AppLabel / AppPanel: paint-only widgets. Sanity that
    //     value-init compiles and default state is None — catches a
    //     future regression where a default ctor accidentally sets
    //     a flag.
    AppLabel lab{};
    AppPanel pan{};
    if (HasFlag(lab.state.flags, WidgetStateFlags::Hover) || HasFlag(pan.state.flags, WidgetStateFlags::Hover))
    {
        mark_fail(0xD0, "[app-widgets-selftest] FAIL default state not None");
        return;
    }

    // Content-type helpers ride this same umbrella rather than
    // claiming a second boot_bringup hook: app_text.cpp is part of the
    // app-widget set, and its invariants (Fit never overruns its
    // column budget, RowY keeps the line box inside the band) are what
    // every measured column table in Files / Task Manager depends on.
    // AppTextSelfTest emits its own greppable
    // `[app-text-selftest] PASS|FAIL` line; the aggregate flag below
    // is what the Pass D umbrella reads.
    AppTextSelfTest();
    if (!AppTextSelfTestPassed())
    {
        mark_fail(0xD7, "[app-widgets-selftest] FAIL app-text invariants");
        return;
    }

    // (5) AppScrollbar + AppInput edge-case invariants:
    //     - Clicking a scrollbar whose content fits in the viewport
    //       clamps scroll_offset to 0; clicking at the end of a long
    //       track clamps to content_size - viewport_size.
    //     - AppInput supports Home/Left/Right/End caret navigation and
    //       in-place insertion / Backspace / Delete.
    {
        AppScrollbar sb{};
        sb.bounds = Rect{0, 0, 12, 100};
        sb.content_size = 50;
        sb.viewport_size = 100;
        (void)sb.OnEvent(Event{EventKind::MouseDown, 6, 80, 0, 0});
        if (sb.scroll_offset != 0)
        {
            mark_fail(0xD4, "[app-widgets-selftest] FAIL AppScrollbar non-scrollable clamp");
            return;
        }
        sb.content_size = 300;
        sb.viewport_size = 100;
        (void)sb.OnEvent(Event{EventKind::MouseDown, 6, 99, 0, 0});
        if (sb.scroll_offset > 200)
        {
            mark_fail(0xD5, "[app-widgets-selftest] FAIL AppScrollbar max_scroll clamp");
            return;
        }

        char ibuf[8] = {};
        AppInput inp{};
        inp.bounds = Rect{0, 0, 120, 24};
        inp.buf = ibuf;
        inp.buf_cap = sizeof(ibuf);
        (void)inp.OnEvent(Event{EventKind::MouseDown, 10, 10, 0, 0});
        (void)inp.OnEvent(Event{EventKind::KeyDown, 0, 0, 'A', 0});
        (void)inp.OnEvent(Event{EventKind::KeyDown, 0, 0, 'C', 0});
        (void)inp.OnEvent(Event{EventKind::KeyDown, 0, 0, kAppInputKeyArrowLeft, 0});
        (void)inp.OnEvent(Event{EventKind::KeyDown, 0, 0, 'B', 0});
        if (inp.buf_len != 3 || ibuf[0] != 'A' || ibuf[1] != 'B' || ibuf[2] != 'C')
        {
            mark_fail(0xD6, "[app-widgets-selftest] FAIL AppInput mid-buffer insert");
            return;
        }
    }

    SerialWrite("[app-widgets-selftest] PASS\n");
    s_passed = true;
}

bool AppWidgetsSelfTestPassed()
{
    return s_passed;
}

} // namespace duetos::drivers::video::app_widgets
