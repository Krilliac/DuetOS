#pragma once

#include "util/types.h"

/*
 * DuetOS Screenshot — v0.
 *
 * One-shot framebuffer capture to a 32-bit top-down BMP file on
 * the FAT32 root volume. Triggered via Ctrl+Alt+P (BMP) /
 * Ctrl+Alt+Shift+P (TGA), wired in kernel/core/boot_tasks.cpp
 * KbdReaderTask; also exposed via the boot self-test and
 * shell command for headless verification.
 *
 * The output filename is the next available `SHOTNNNN.BMP` slot
 * — the root directory is scanned, the highest existing N is
 * found, and N+1 is used. Format: 32-bpp uncompressed, top-down
 * (negative DIB height) so source-row order matches framebuffer
 * order, no extra row-flip pass.
 *
 * Implementation streams the file in 64 KiB chunks via
 * Fat32CreateAtPath (first chunk) and Fat32AppendAtPath (rest);
 * the kernel heap is too small to buffer a full 1024×768 frame
 * at once. Chunks are row-aligned so any practical resolution
 * fits at least one row per chunk.
 *
 * Scope limits:
 *   - Single buffer (the primary framebuffer). No window-region
 *     capture, no compositor snapshot — what's on screen is what
 *     gets written.
 *   - 32-bpp framebuffer assumed (the only mode FramebufferInit
 *     accepts in v0).
 *   - 9999 slots per session — beyond that, ScreenshotCapture
 *     refuses (no slot recycle).
 *   - No compression, no PNG. BMP is the simplest format that
 *     downstream tooling can decode.
 *
 * Context: kernel. Caller MUST hold the compositor lock — the
 * framebuffer is read directly without an MMIO copy fence, and a
 * concurrent draw would race with the row copy.
 */

namespace duetos::apps::screenshot
{

/// Capture the current framebuffer to the FAT32 root volume as
/// the next available `SHOTNNNN.BMP`. Returns true on success.
/// Returns false (and logs a one-line reason) when no FAT32
/// volume is mounted, no framebuffer is available, the kernel
/// heap can't satisfy the scratch allocation, or the filename
/// counter overflows. On a partial write the partial file is
/// deleted before return so the FAT doesn't accumulate
/// corrupted entries.
bool ScreenshotCapture();

/// Same as `ScreenshotCapture` but writes a Truevision TGA 2.0
/// uncompressed 32-bpp top-down image to `SHOTNNNN.TGA`. The
/// pixel data is identical to the BMP path (BGRA8888 native);
/// only the 18-byte header differs. Bound to Ctrl+Alt+Shift+P
/// (Ctrl+Alt+T is the desktop/TTY flip).
bool ScreenshotCaptureTga();

/// Boot self-test. Drives a synthetic CAPTURE-button hover via
/// the Pass D WidgetGroup chain to confirm the chrome dispatch
/// path is wired, then (when FAT32 is mounted) synthesises a 4×4
/// BMP via the same write path ScreenshotCapture uses (against
/// `SHOTTEST.BMP` to avoid colliding with real captures),
/// verifies the file size on disk matches the BMP header (54 +
/// 4×4×4 = 118 bytes), then deletes the test file. Emits
/// `[screenshot-selftest] PASS` / `FAIL` on COM1; also emits the
/// legacy `[shot] self-test SKIP: no FAT32 volume` line when the
/// fs-leg is skipped so existing log triage still sees the
/// historical sentinel.
void ScreenshotSelfTest();

/// Pass D umbrella accessor — true iff the most recent
/// ScreenshotSelfTest() invocation ran every check (chrome
/// dispatch + label refresh; the BMP round-trip is gated on FAT32
/// being mounted but does not fail the umbrella when skipped).
bool ScreenshotSelfTestPassed();

/// Pass D mouse-input entry. Screenshot has no live windowed
/// surface today; the chrome WidgetGroup is anchored at a
/// notional (0,0,240,200) client rect so a hover / press over
/// those coordinates routes through the CAPTURE button. The
/// kernel mouse loop does not feed these coordinates without a
/// window registration — the entry point exists so a future
/// "Capture & Save" surface can be wired without adding a new
/// boot_tasks dispatch case. Edge-detects left-button state
/// internally so the caller can invoke unconditionally per
/// packet.
void ScreenshotMouseInput(duetos::u32 cursor_x, duetos::u32 cursor_y, duetos::u8 button_mask);

} // namespace duetos::apps::screenshot
