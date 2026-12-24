#pragma once

#include "drivers/video/widget.h"
#include "util/types.h"

/*
 * DuetOS Hex Viewer — v0.
 *
 * Read-only hex / ASCII inspector for files on the FAT32 root.
 * Complements ImageView (which decodes structured formats) by
 * showing the raw bytes of anything else — boot sectors, PE
 * headers, screenshots' BMP file structure, dump files,
 * unknown-format files dropped by the operator.
 *
 * Layout per 16-byte row:
 *
 *   00000000  4D 5A 90 00 03 00 00 00  04 00 00 00 FF FF 00 00  MZ..............
 *   ^ offset  ^ hex bytes (group of 8 + space + group of 8)     ^ ASCII gutter
 *
 * Why classic 16-bytes-per-row + ASCII gutter — every operator
 * with an `xxd` reflex reads this layout instantly. The gutter
 * folds non-printable bytes to '.' so a row of binary still
 * paints a fixed-width line.
 *
 * Controls (when this window is focused):
 *   J / Down            — scroll down by one row (16 bytes)
 *   K / Up              — scroll up by one row
 *   PageUp / PageDown   — scroll by one page (rows-per-screen)
 *   Home                — jump to start of file
 *   End                 — jump to last page
 *   N / Right           — next file in /  (FAT32 root scan)
 *   P / Left            — previous file
 *   R                   — re-scan / reload current file
 *   G                   — jump to a hex offset typed via InputBox
 *
 * Storage: lazy-load on selection — the current file's bytes
 * are read into a single kheap buffer (capped so a malformed
 * 100 GiB file can't exhaust memory). Wheel and arrow keys
 * advance the byte offset in 16-byte (or page) steps.
 *
 * Context: kernel. DrawFn runs under the compositor lock from
 * WindowDrawAllOrdered.
 */

namespace duetos::apps::hexview
{

/// Cap on a single file's byte count. 1 MiB covers boot sectors,
/// kernel ELFs (release stripped), small dumps, ramfs assets;
/// larger files load truncated and the status line says so.
inline constexpr duetos::u32 kHexViewMaxFileBytes = 1u * 1024 * 1024;

/// Install HexView state on `handle`. Initial scan + lazy
/// decode happen on the next paint.
void HexViewInit(duetos::drivers::video::WindowHandle handle);

/// Desktop handover (security/login.cpp kDesktopScrubHooks): wipe and free
/// the shown bytes, the file list and the status line, and close the window.
/// Caller holds the compositor lock.
void HexViewResetForLogout();

/// Handle of the HexView window, or `kWindowInvalid` until Init.
duetos::drivers::video::WindowHandle HexViewWindow();

/// Keyboard handlers — one for printable chars, one for arrow
/// / nav keys. Both return true iff consumed.
bool HexViewFeedChar(char c);
bool HexViewFeedArrow(duetos::u16 keycode);

/// Mouse-wheel handler. Each tick scrolls one row. With Ctrl
/// held, scrolls one page (16 rows).
void HexViewOnWheel(duetos::i32 dz, duetos::u8 modifiers);

/// Hand-off path used by Files double-click on an unknown
/// extension — load `name` (case-insensitive) and select it
/// as current. Returns true iff the file was found and queued
/// for decode on the next paint.
bool HexViewSelectByName(const char* name);

/// Show bytes[0..len) already in memory (Files RAM / DuetFS / Trash views,
/// FAT32 files with no extension handler). HexView keeps its own copy,
/// capped at kHexViewMaxFileBytes; `label` heads the status line, which
/// shows `total_size` and "(truncated)" when fewer bytes are held. N / P /
/// R return to the FAT32 root list. False (view unchanged) on empty input
/// or OOM. Caller holds the compositor lock.
bool HexViewLoadBytes(const char* label, const duetos::u8* bytes, duetos::u32 len, duetos::u64 total_size);

/// Boot self-test. Round-trips the offset-format helpers and
/// the printable-byte filter; pure compute, runs unconditionally.
/// Also drives a synthetic click through the Pass D toolbar's
/// WidgetGroup to verify the dispatch chain is wired end-to-end.
void HexViewSelfTest();

/// Pass D umbrella accessor — true iff the most recent
/// HexViewSelfTest() invocation ran every check (including
/// the synthetic toolbar button click) without error.
bool HexViewSelfTestPassed();

/// Mouse-event entry point for the Pass D toolbar + labels.
/// Called from the boot-time mouse-reader thread on every
/// motion packet. Edge-detects left-button press / release
/// internally and dispatches MouseMove / MouseDown / MouseUp
/// into the WidgetGroup so AppButton hover state tracks the
/// cursor on tactility themes. The raw byte grid (offset col +
/// 16 hex bytes + ASCII gutter) stays raw paint (carve-out) —
/// the grid's fixed-width cell alignment is its invariant and
/// AppPanel/AppLabel have no per-column alignment model. Wheel
/// / keyboard paths into the grid remain untouched. No-op
/// before HexViewInit has wired a window.
void HexViewMouseInput(duetos::u32 cursor_x, duetos::u32 cursor_y, duetos::u8 button_mask);

} // namespace duetos::apps::hexview
