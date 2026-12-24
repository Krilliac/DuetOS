#include "core/desktop_logout.h"

#include "core/session_restore.h"
#include "drivers/video/dialog.h"
#include "drivers/video/notify.h"
#include "drivers/video/widget.h"
#include "i18n/live_ui_hooks.h"
#include "proc/desktop_turn.h"
#include "security/auth.h"
#include "security/login.h"

namespace duetos::core
{

namespace
{

using drivers::video::DialogResult;
using drivers::video::NotifyKind;
using drivers::video::NotifyShowKind;

// Compositor lock held.
void LogOutNow()
{
    // Theme and window positions, before the gate goes up, so that the next
    // login lands in the layout the user left.
    SessionRestoreSave();
    // Read first: it names what this LOG OUT ends, whoever signs in meanwhile.
    const u64 turn = DesktopTurnNow();
    // A desktop logout ends only a session opened at the local console, and
    // only the one it checked (LoginDesktopLogout); a COM1 / drsh session stays
    // and the refusal is shown. GUI gate, never the stored mode: that can be a
    // stale Tty, and only the GUI gate holds back desktop mouse input.
    const char* refusal = DesktopLogoutRefusalText(LoginDesktopLogout(LoginMode::Gui));
    if (refusal != nullptr)
    {
        NotifyShowKind(refusal, NotifyKind::Warning);
        return;
    }
    AuthEndDesktopTurn(turn);
    i18n::UiClearNarrationCaption();
}

// From an input reader, with no lock held. A box that another session's
// arrival closed answers Cancel (drivers/video/dialog.h).
void OnAnswer(DialogResult result, const char*, void*)
{
    if (result != DialogResult::Ok)
        return;
    drivers::video::CompositorLock();
    LogOutNow();
    drivers::video::CompositorUnlock();
}

} // namespace

void DesktopLogoutRequest()
{
    if (DesktopTurnProgramCount() == 0)
    {
        LogOutNow();
        return;
    }
    if (!drivers::video::MessageBoxOpen("LOG OUT", "Programs that are open will be closed. Save your work first.",
                                        &OnAnswer, nullptr, "LOG OUT"))
        NotifyShowKind("Close the open box first, then log out.", NotifyKind::Warning);
}

} // namespace duetos::core
