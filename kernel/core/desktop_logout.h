#pragma once

/*
 * DuetOS - LOG OUT from the desktop: the menus' entry and the Settings button.
 *
 * Logging out closes the programs that the user started (proc/desktop_turn.h),
 * so with one open a box asks first. The gate that follows and the rule of who
 * may end which session are LoginDesktopLogout's (security/login.h).
 */

namespace duetos::core
{

/// The user chose LOG OUT. Caller holds the compositor lock, on an input
/// reader task. A refusal is shown as a toast and changes nothing.
void DesktopLogoutRequest();

} // namespace duetos::core
