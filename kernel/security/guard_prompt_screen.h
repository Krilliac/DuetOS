#pragma once

#include "util/types.h"

/*
 * DuetOS - the screen half of the image guard's prompt (security/guard.cpp,
 * PromptUser).
 *
 * The prompt is a trust decision, so three rules hold while it is open:
 *   - Its own state is painted, in the kernel, by whoever has the compositor
 *     lock: the prompt's task, or any task that composes the desktop.
 *   - From its first paint to its end it holds the screen
 *     (FramebufferHoldScreen): nothing else reaches the live surface. The
 *     pointer sprite does not move meanwhile, and it may be missing: a frame
 *     that was due hid it, and nothing can draw it again. If the framebuffer
 *     moves to another surface (mode change, driver restart) or its pixels
 *     are lost (the adapter was off), the prompt is painted again and counts
 *     as newly shown.
 *   - GuardPromptScreenShown() says whether the user can see it; a display
 *     that DPMS keeps dark shows nothing. The guard
 *     takes no answer while it is false, and refuses the image if the prompt
 *     never got on the screen.
 * The login gate is the one thing that outranks it: while the gate is up the
 * prompt gives the screen back, and PromptUser denies.
 *
 * Locks: the prompt's state has its own spinlock (a leaf, never held over a
 * paint). Pixels, the hold and the presented snapshot change with the
 * compositor lock held. The prompt's task never blocks on that lock: a gate
 * can run on the boot task, whose stack does not survive a switch to another
 * address space, so it only ever tries. A gate can also run on a task that
 * holds the lock already (a launch from the Start menu); then it paints
 * under that hold.
 */

namespace duetos::security
{

struct GuardPromptView
{
    /// One row of the panel: 61 cells of 8 px. A longer name keeps its start
    /// and its end.
    static constexpr u32 kImageCells = 61;
    static constexpr u32 kMaxFindings = 4;

    char image[kImageCells + 1] = {};
    const char* kind = ""; // string literals from here on
    const char* verdict = "";
    const char* findings[kMaxFindings] = {};
    u32 finding_count = 0;
    const char* decision = nullptr; // shown once the prompt is answered
    u32 decision_rgb = 0;
};

/// Copy a file name for the panel: control bytes become '?', a name that does
/// not fit loses its middle. Each byte is at most one cell.
void GuardPromptSetImage(GuardPromptView& view, const char* name);

/// Open the prompt's screen. One prompt at a time (guard.cpp's g_prompt_active).
void GuardPromptScreenOpen(const GuardPromptView& view);
/// Show what was decided.
void GuardPromptScreenDecide(const char* what, u32 rgb);
/// Paint the prompt if it is not on the screen yet. Never blocks. Returns
/// GuardPromptScreenShown().
bool GuardPromptScreenPump();
/// The prompt as it is now is on a display that is on. Lock-free.
bool GuardPromptScreenShown();
/// Changes whenever the display goes off or on, its pixels are lost, the
/// framebuffer moves to another surface or the prompt loses the screen, also
/// if it was painted again since: two equal values around a true GuardPromptScreenShown() mean that the
/// prompt was on the screen all the time in between. Lock-free.
u64 GuardPromptScreenEpoch();
/// The prompt is open and has the screen: the desktop is not composed. False
/// again as soon as GuardPromptScreenClose starts the frame that replaces it.
bool GuardPromptOwnsScreen();
/// Close the prompt and give the screen back: the next frame repaints every
/// pixel. Paints that frame itself if it gets the compositor lock in time;
/// otherwise the next task that composes does.
void GuardPromptScreenClose();

/// The first question of DesktopCompose, of the login gate's repaint and of
/// SecureScreenPaintComposed, compositor lock held: true while the prompt owns
/// the screen (it has been painted, compose nothing else). Also ends the hold
/// of a prompt that is gone.
bool GuardPromptComposeGate();

} // namespace duetos::security
