#pragma once

#include "apps/files_filter.h"
#include "drivers/video/widget.h"
#include "util/types.h"

/*
 * DuetOS Firewall — v0.
 *
 * Read-only viewer over `kernel/net/firewall.h`: defaults,
 * stats, rule table (first-match-wins), conntrack snapshot,
 * recent denials. Rule editing remains gated to the kernel
 * shell with `kCapNetAdmin` — the toolbar surfaces a read-only
 * RFRSH affordance only.
 *
 * Context: kernel. Draw is called under the compositor lock.
 */

namespace duetos::apps::firewall
{

/// Install the content-draw callback on `handle`.
void FirewallInit(duetos::drivers::video::WindowHandle handle);

/// Handle of the firewall window. Returns `kWindowInvalid` if
/// `FirewallInit` has not run.
duetos::drivers::video::WindowHandle FirewallWindow();

/// Boot self-test: drives a synthetic click through the Pass D
/// toolbar's WidgetGroup (RFRSH is read-only, so this is safe
/// to run unconditionally at boot) and verifies the dispatch
/// path is wired end-to-end. Confirms RFRSH does not mutate any
/// stats counter or denial-log sequence. Prints PASS/FAIL on
/// COM1.
void FirewallSelfTest();

/// Pass D umbrella accessor — true iff the most recent
/// FirewallSelfTest() invocation ran every check (including
/// the synthetic toolbar button click) without error.
bool FirewallSelfTestPassed();

/// Mouse-event entry point for the Pass D toolbar + labels.
/// Called from the boot-time mouse-reader thread on every
/// motion packet. Edge-detects left-button press / release
/// internally and dispatches MouseMove / MouseDown / MouseUp
/// into the WidgetGroup so toolbar RFRSH + read-only section tabs
/// track hover / clicks across all themes. Content remains
/// strictly read-only; rule editing is gated to the kernel shell
/// with `kCapNetAdmin`. No-op before FirewallInit has wired a
/// window.
void FirewallMouseInput(duetos::u32 cursor_x, duetos::u32 cursor_y, duetos::u8 button_mask);

/// Read-only section views selectable via the Firewall toolbar tabs.
enum class FirewallTab : duetos::u8
{
    All = 0,
    Rules = 1,
    Conntrack = 2,
    Denials = 3,
    kCount = 4,
};

/// Toolbar geometry shared between kernel paint/hit-test and host tests.
inline constexpr duetos::u32 kFwToolbarTabCount = static_cast<duetos::u32>(FirewallTab::kCount);
inline constexpr duetos::u32 kFwBtnWidths[1U + kFwToolbarTabCount] = {52U, 36U, 52U, 82U, 66U};
inline constexpr duetos::u32 kFwBtnGap = 4U;
inline constexpr duetos::u32 kFwSectionGap = 8U;

constexpr duetos::u32 FirewallToolbarButtonX(duetos::u32 client_x, duetos::u32 pad_x, duetos::u32 btn_index)
{
    duetos::u32 x = client_x + pad_x;
    for (duetos::u32 i = 0; i < btn_index && i < (1U + kFwToolbarTabCount); ++i)
    {
        x += kFwBtnWidths[i] + ((i == 0U) ? kFwSectionGap : kFwBtnGap);
    }
    return x;
}

} // namespace duetos::apps::firewall
