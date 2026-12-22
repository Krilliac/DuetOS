#pragma once

#include "util/types.h"

/*
 * DuetOS - who a local Ctrl+C belongs to.
 *
 * Shared by the keyboard reader (KbdReaderTask), when it reads the key, and by
 * the check a shell command makes while it runs on that same task and so keeps
 * the reader from reading (shell/shell_interrupt.h).
 */

namespace duetos::core
{

enum class CtrlCTarget : u8
{
    Shell,    // no window, or one without a use for the key
    Terminal, // the Terminal window: the kernel shell too
    Notes,    // copy
    Files,    // copy the selected file, when the disk view is up
    Browser,  // copy the address, or what is selected of it
    Process,  // a window of a ring-3 program
};

/// By the window that has the focus now. For a chord no overlay has taken
/// (OverlayKeyboardOwner, video/overlay_order.h). Lock-free: two aligned loads, whose
/// answer can be one focus change old. Any task.
CtrlCTarget CtrlCTargetNow();

/// ShellInterruptPollFn of the keyboard reader: true when a Ctrl+C for the
/// shell waits (it is taken), or a Ctrl+Alt+Del (it stays, and the reader runs
/// the secure screen once the command has ended). Every other key stays, in
/// order. Keyboard reader task only.
bool KbdReaderInterruptPoll();

} // namespace duetos::core
