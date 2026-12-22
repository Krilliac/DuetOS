#pragma once

#include "util/types.h"

/*
 * DuetOS - Secure Attention Key: the kernel-drawn secure screen (RBAC v1).
 *
 * Ctrl+Alt+Del is reserved below every consumer
 * (drivers/input/secure_attention_key.h). When the keyboard reader sees it,
 * the kernel takes the whole framebuffer and draws the secure screen itself.
 * Because no user-mode code can produce or swallow the key, whatever is on
 * screen right after the user presses it is the kernel's: a prompt shown
 * there is the real elevation broker, and "no elevation request is pending"
 * means a password prompt seen a moment earlier was not the broker's.
 *
 * While a secure screen is up:
 *   - `DesktopCompose` does not compose windows; it repaints the secure
 *     screen instead, so a focused full-screen surface cannot cover it;
 *   - the mouse reader delivers no clicks to the windows hidden underneath;
 *   - its owner acts on local keyboard keys only (secure_attention_policy.h:
 *     SakMenuKey for the menu, SecurePromptActsOnKey for a broker prompt).
 *
 * Two things can own the secure screen: the SAK menu (`SecureAttentionRun`)
 * and a broker password prompt that the user promoted with Ctrl+Alt+Del or
 * chose from the menu (security/broker.cpp). The owner registers a painter.
 *
 * Every secure-screen paint is a composed frame (SecureScreenPaintComposed):
 * it goes through the compositor's shadow surface, so the presented snapshot
 * stays equal to the display, and it is presented to the backend. When the
 * owner hands the framebuffer back it calls SecureScreenForceFullRepaint, so
 * the desktop (or the login gate) repaints every pixel and nothing of the
 * secure screen stays on the display. tools/test/sak-smoke.sh checks the
 * pixels on a live boot.
 *
 * GAP: paths that draw without going through DesktopCompose (cursor sprite,
 * toast / animation tickers) can still put pixels over the secure screen
 * until the next compose, at most about a second - the same limit the
 * security-guard modal has. They draw kernel-chosen content, not a window's.
 *
 * Context: kernel, task context. Threading is stated per function.
 */

namespace duetos::security
{

/// Paints the whole secure screen. Called with the compositor lock held, from
/// whichever task called DesktopCompose. `ctx` is the owner's state; the owner
/// only changes that state with the compositor lock held.
struct SecureScreenPainter
{
    void (*paint)(void* ctx) = nullptr;
    void* ctx = nullptr;
};

/// Install `painter` as the secure screen's owner and return the previous
/// one (`paint == nullptr`: none, the desktop owned the framebuffer). Pass
/// the returned value back to restore it. Caller holds the compositor lock
/// and is the keyboard-reader task.
SecureScreenPainter SecureScreenSwapPainter(SecureScreenPainter painter);

/// True while a secure screen owns the framebuffer. Lock-free read; any
/// task context.
bool SecureAttentionScreenActive();

/// Repaint the secure screen through its owner's painter, as one composed
/// and presented frame (SecureScreenPaintComposed). No-op when no secure
/// screen is up. Caller holds the compositor lock.
void SecureAttentionRepaint();

/// Paint one kernel-drawn frame so the compositor knows about every pixel:
/// `paint(ctx)` runs between FramebufferBeginCompose and FramebufferEndCompose
/// (its primitives land in the shadow surface and the presented snapshot is
/// kept in step), then the frame is presented to the display backend. A
/// paint made straight onto the live framebuffer is invisible to the
/// compositor's content diff, and the next DesktopCompose would leave its
/// pixels on screen wherever the desktop did not change. Every secure-screen
/// paint goes through here; the broker's v0 panel does too. An image guard
/// prompt that has closed but still holds the screen is taken off first; one
/// that is open keeps the screen and nothing is painted. Caller holds the
/// compositor lock; no compose pass may be open.
void SecureScreenPaintComposed(void (*paint)(void* ctx), void* ctx);

/// The secure screen's owner is handing the framebuffer back (to the desktop,
/// the login gate or the SAK menu): make the next compose repaint every pixel
/// it draws instead of trusting the content diff, so nothing of the secure
/// screen can stay on the display. Caller holds the compositor lock.
void SecureScreenForceFullRepaint();

/// Text mode: show what was written to the shell console. Writing only fills
/// its grid, and the kernel log may be what is on the screen (Ctrl+Alt+F2).
/// Task context; takes the compositor lock, which does not nest.
void TextConsolePaint();

/// Paint the frame every secure screen shares: full-framebuffer background,
/// title bar, and the line that tells the user why the screen can be trusted.
/// Returns the y coordinate where the owner's content starts. Caller holds
/// the compositor lock.
u32 SecureScreenPaintFrame();

enum class SakResult : u8
{
    Returned = 0,  ///< Secure screen dismissed (or the request was answered); desktop restored.
    LockRequested, ///< The user chose to lock: the caller locks the screen. Framebuffer not restored.
    GateRepainted, ///< The login gate was up: it was repainted from kernel state.
    Ignored,       ///< Another kernel modal (security guard) owns the screen.
};

/// Run the Secure Attention sequence. Called by the keyboard-reader task
/// (the legal Ps2KeyboardReadEvent consumer) when it reads a
/// kKeySecureAttention press, WITHOUT the compositor lock held. Blocks until
/// the user leaves the secure screen.
SakResult SecureAttentionRun();

/// Boot self-test: the SAK key filter and the secure screen's key policy.
/// Logs `[sak] selftest pass`; panics on a mismatch.
void SecureAttentionSelfTest();

} // namespace duetos::security
