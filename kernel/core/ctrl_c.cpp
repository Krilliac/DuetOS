/*
 * DuetOS - who a local Ctrl+C belongs to: see ctrl_c.h.
 */

#include "core/ctrl_c.h"

#include "apps/browser.h"
#include "apps/files.h"
#include "apps/notes.h"
#include "apps/terminal.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/video/overlay_order.h"
#include "drivers/video/widget.h"
#include "security/guard.h"
#include "security/login.h"

namespace duetos::core
{

CtrlCTarget CtrlCTargetNow()
{
    const auto active = drivers::video::WindowActive();
    if (active == drivers::video::kWindowInvalid)
        return CtrlCTarget::Shell;
    if (active == apps::terminal::TerminalWindow())
        return CtrlCTarget::Terminal;
    if (active == apps::notes::NotesWindow())
        return CtrlCTarget::Notes;
    if (active == apps::files::FilesWindow())
        return CtrlCTarget::Files;
    if (active == apps::browser::BrowserWindow())
        return CtrlCTarget::Browser;
    return drivers::video::WindowOwnerPid(active) > 0 ? CtrlCTarget::Process : CtrlCTarget::Shell;
}

namespace
{

bool IsShellInterrupt(const drivers::input::KeyEvent& ev)
{
    using namespace drivers::input;
    constexpr u8 kChord = kKeyModCtrl | kKeyModAlt | kKeyModShift;
    if (ev.is_release || (ev.code != 'c' && ev.code != 'C') || (ev.modifiers & kChord) != kKeyModCtrl)
        return false;
    // The gate gets every key while it is up.
    if (LoginIsActive())
        return false;
    // As the reader does with the chord: text mode and the drop-down console
    // are the shell's own, whatever window lies behind them; any other overlay
    // keeps it.
    using drivers::video::OverlaySurface;
    const OverlaySurface keys = drivers::video::OverlayKeyboardOwner();
    if (keys == OverlaySurface::Tty || keys == OverlaySurface::QuakeShell)
        return true;
    if (keys != OverlaySurface::Desktop)
        return false;
    const CtrlCTarget target = CtrlCTargetNow();
    return target == CtrlCTarget::Shell || target == CtrlCTarget::Terminal;
}

} // namespace

bool KbdReaderInterruptPoll()
{
    // The image guard's prompt reads the scan codes itself, on the task that
    // loads the image (a program this command started, for example).
    if (security::GuardPromptActive())
        return false;
    return drivers::input::KeyboardLookAhead(&IsShellInterrupt);
}

} // namespace duetos::core
