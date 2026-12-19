#pragma once

#include "util/types.h"
#include "drivers/video/widget.h"

/*
 * DuetOS Notes — v1.
 *
 * The first user-facing application in the tree. A simple
 * notepad: a ring-free linear text buffer, a content-draw
 * callback the window system invokes during DesktopCompose,
 * and keyboard-feed entry points the kbd-reader thread calls
 * when the notes window is active.
 *
 * v1 adds a cursor model: insertion happens at a tracked
 * position, arrow keys move the cursor, Home/End jump to
 * line edges, Delete removes the char to the right of the
 * cursor. v0's append-only discipline is gone — the caret
 * is now authoritative.
 *
 * Scope limits:
 *   - Single document per user. Save / load round-trip lives
 *     at `NOTES/<8 hex>.TXT` on the FAT32 root volume, one file
 *     per account (Ctrl+S / Ctrl+O); the save is temp + rename,
 *     and v0 has no journaling.
 *   - Printable ASCII (0x20..0x7E), Enter, Backspace, Delete,
 *     arrow keys, Home, End, plus the selection, clipboard and
 *     undo-ring entry points declared below.
 *   - Hard buffer cap (kNotesBufCap). Inputs past the cap
 *     are dropped silently — a ring would be wrong for a
 *     notes app (oldest content is not less important than
 *     newest).
 *   - Draw path wraps at the column count derived from the
 *     window's client width (mid-word, no hyphenation).
 *   - Arrow Up / Down move by LOGICAL lines (delimited by
 *     '\n'), not visual wrap lines. The caller's column
 *     within the logical line is preserved when the target
 *     line is long enough, clamped otherwise.
 *
 * Context: kernel. All state mutated under CompositorLock —
 * NotesFeedChar / NotesFeedKey are invoked with the lock held
 * by kbd-reader, and the draw callback is invoked under the
 * same lock by DesktopCompose. No reentrancy concerns.
 */

namespace duetos::apps::notes
{

/// Install the content-draw callback on `handle` and seed the
/// buffer with a short greeting. Called once at boot after the
/// notes window is registered.
void NotesInit(duetos::drivers::video::WindowHandle handle);

/// Handle of the notes window, or `kWindowInvalid` until Init.
/// Used by the keyboard router to decide when to redirect keys
/// from the shell into the notes buffer.
duetos::drivers::video::WindowHandle NotesWindow();

/// Feed one character into the notes buffer. Accepts printable
/// ASCII (0x20-0x7E), newline (0x0A), and backspace (0x08).
/// Inserts at the cursor position; Backspace deletes the char
/// immediately to the left of the cursor. Returns true iff the
/// character was consumed.
///
/// MUST be called with the compositor lock held.
bool NotesFeedChar(char c);

/// Feed a non-ASCII key (arrows, Home, End, Delete, PageUp,
/// PageDown) into the notes buffer. `keycode` is one of the
/// kKey* values from `drivers/input/ps2kbd.h`. `modifiers` is a
/// bitmask of `kKeyMod*` values: Shift extends a selection
/// range from a remembered anchor; Ctrl turns Left/Right into
/// word-wise navigation and Home/End into document-wise jumps.
/// Returns true iff the key was consumed (i.e. matched a
/// navigation binding).
///
/// MUST be called with the compositor lock held.
bool NotesFeedKey(duetos::u16 keycode, duetos::u8 modifiers = 0);

/// Undo the last text mutation. Pops the most recent frame
/// off the 16-entry undo ring, restoring buffer contents,
/// length, cursor position, and selection anchor. Returns
/// true iff an undo step was taken. No-op if the ring is
/// empty. Bound to Ctrl+Z by the kbd-reader.
bool NotesUndo();

/// True iff the live buffer has been edited since the last
/// successful Save / Load. The "discard unsaved changes?"
/// close-prompt path reads this to decide whether the second
/// Alt+F4 press needs a confirmation toast.
bool NotesIsDirty();

/// True iff the live document cannot be saved at all: bytes opened from
/// RAM / DuetFS / Trash, or a file whose path did not fit (nowhere to
/// write back to). Caller holds the compositor lock.
bool NotesIsReadOnly();

/// Mouse-wheel handler. `dz` is the clamped wheel-tick delta
/// (positive = scroll up). v1 maps wheel motion to cursor
/// stepping (one logical line per tick) — keeps the buffer
/// small enough for v0 (`kBufCap = 4096`) to render the cursor
/// in view without separate viewport state. Registered as the
/// Notes window's WindowWheelFn at NotesInit time.
void NotesOnWheel(duetos::i32 dz, duetos::u8 modifiers);

/// Mouse double-click on the Notes window — word-snap select.
/// Maps the click to a buffer index (mirroring the visual-row /
/// column walk used by `DrawFn`), then anchors the selection to
/// the surrounding run of word chars (alnum + underscore).
/// Clicks on whitespace / punctuation consume the event without
/// disturbing the existing selection. Returns true iff the click
/// was consumed (always, in v1 — Notes claims every double-click
/// inside its window).
bool NotesOnDoubleClick(duetos::u32 cx, duetos::u32 cy);

/// Copy the entire buffer contents to the kernel clipboard
/// (`WindowClipboardSetText`). Truncates at the clipboard cap
/// — no separate selection model in v0, so "copy" always means
/// "copy everything". Returns the number of bytes published.
duetos::u32 NotesCopyToClipboard();

/// Insert the current kernel clipboard text at the cursor,
/// expanding the buffer in place. Newlines and printable ASCII
/// are accepted; anything else is dropped. Caller holds the
/// compositor lock. Returns the number of bytes inserted.
duetos::u32 NotesPasteFromClipboard();

/// Persist the current buffer to the desktop session user's own
/// document, `NOTES/<8 hex>.TXT` on the FAT32 root volume (temp
/// file + rename; v0 has no journaling). Returns true on success.
/// Returns false and leaves on-disk state alone if no FAT32 volume
/// is mounted or no session was opened at the local console.
///
/// This unasked save writes no other path. It refuses (silently) when the
/// buffer holds a file opened from Files / a drop / bytes, or a load that
/// was truncated / filtered (NotesSaveRefusal() != nullptr), so one file's
/// text is never written into another document and nothing is overwritten
/// without the user's say. Those documents are saved by
/// NotesSaveAndAnnounce, after its Overwrite / Cancel dialog.
///
/// Caller MUST hold the compositor lock — the buffer is read
/// directly without a copy.
bool NotesSave();

/// Why the unasked NotesSave would refuse the live document (opened from
/// Files / a drop / bytes, or loaded truncated / filtered), or nullptr if
/// it may save. Caller holds the compositor lock.
const char* NotesSaveRefusal();

/// Ctrl+S and the toolbar SAVE. The user's own notes save at once (one
/// toast: saved / failed). A file opened from Files / a drop is written
/// back to its own path, and a truncated / filtered load of the user's
/// notes over the saved copy, only after an "OVERWRITE FILE?" dialog
/// (Overwrite / Cancel); writing an opened file also needs a local-console
/// admin session and a path that is not canary / persistence protected
/// (Files' rules), and is refused when the path now names a different file
/// than the one opened. A read-only document (bytes) toasts why. Returns
/// true iff the document was saved now (false when it asked). Caller
/// holds the lock.
bool NotesSaveAndAnnounce();

/// Replace the current buffer with the desktop session user's own
/// document (see NotesSave). Bytes outside printable ASCII
/// + newline are dropped (mirrors NotesPasteFromClipboard).
/// Cursor lands at end-of-buffer. Returns true iff the buffer was
/// replaced now; false if there's no FAT32 volume, no local-console
/// session, no saved document, read I/O fails, or the buffer has unsaved
/// edits - then a Discard / Cancel dialog opens and the load happens only
/// on Discard. The live buffer is untouched on failure and on Cancel.
/// The replaced buffer is pushed onto the undo ring first, so Ctrl+Z
/// restores it (as unsaved). Notes toasts the outcome itself. A document
/// over 4 KiB, or one with TAB / CR / non-ASCII bytes, loads tagged
/// [truncated]; Save then asks before replacing the copy on disk.
///
/// Caller MUST hold the compositor lock.
bool NotesLoad();

/// Start a fresh, empty document (the everyday Ctrl+N). Undoable:
/// the prior buffer is pushed onto the undo stack first, so an
/// accidental New is one Ctrl+Z away. Clears the dirty flag (an
/// empty doc has nothing unsaved). Always returns true.
bool NotesNew();

/// Drop the previous user's document when the login gate hands the
/// desktop to a different user (login.cpp): scrubs the buffer, every
/// undo frame and the find query, and resets cursor, selection, dirty
/// flag and scroll. Unlike NotesNew nothing can be undone back.
/// Caller holds the compositor lock.
void NotesResetForLogout();

/// Same as NotesLoad but reads from an arbitrary FAT32 path
/// (used by the Files app's Enter-on-`.TXT` dispatch). The
/// path is interpreted by Fat32LookupPath, so a leading '/'
/// is tolerated and the format is the 8.3-component form. On
/// success, the live buffer is replaced with the file's
/// printable bytes; on failure, the live buffer is untouched.
/// Notes remembers the path and the file's identity: Save writes the text
/// back to that file (never into the user's own notes) after asking; see
/// NotesSaveAndAnnounce. A path of 96 bytes or more opens read-only.
/// Asking, undo, toasts and the [truncated] rule are as for NotesLoad.
/// Caller holds the compositor lock.
bool NotesLoadFile(const char* path);

/// Replace the live buffer with bytes[0..len) already in memory (Files RAM /
/// DuetFS / Trash views, FAT32 files with no extension handler), opened
/// READ-ONLY under `label`. `total_size` is the source size (>= len when only
/// a prefix was staged); anything lost is flagged [truncated]. Pushes an
/// undo frame like every load. Returns true iff the buffer was replaced
/// now; false (buffer untouched) when len == 0, or when unsaved edits made
/// it ask first. `interactive` false (boot self-tests): no dialog, no toast.
/// Caller holds the compositor lock.
bool NotesLoadBytes(const char* label, const duetos::u8* bytes, duetos::u32 len, duetos::u64 total_size,
                    bool interactive);

/// Copy up to `cap` bytes of the live document into `out` (no NUL).
/// Returns the count copied. Caller holds the compositor lock.
duetos::u32 NotesCopyDocument(char* out, duetos::u32 cap);

/// One-shot self-test: exercises insert / backspace / delete
/// and every navigation binding on a scratch state, asserts
/// each step, then restores the pre-test buffer. Prints one
/// PASS/FAIL line to COM1. Safe to call after NotesInit.
void NotesSelfTest();

/// Accessor for the Pass D umbrella aggregator. True iff the
/// most recent `NotesSelfTest()` invocation ran every check
/// (including the app_widgets click-dispatch path on the New
/// toolbar button) without error.
bool NotesSelfTestPassed();

/// Mouse-event entry point for the migrated (Pass D) notes
/// chrome. Called from the boot-time mouse-reader thread on
/// every motion packet. Detects left-button press / release
/// edges internally and dispatches MouseDown / MouseUp /
/// MouseMove into the toolbar's WidgetGroup. Clicks that miss
/// every widget land in the editor area and currently no-op
/// (the existing double-click word-snap path is wired through
/// the WM, not here). No-op before `NotesInit` has wired a
/// window.
void NotesMouseInput(duetos::u32 cursor_x, duetos::u32 cursor_y, duetos::u8 button_mask);

/// Round-trip self-test for NotesSave / NotesLoad. Plants a
/// known marker into a scratch buffer, saves, clears, loads,
/// and verifies the bytes match. Cleans up the test file at
/// the end. Skipped silently if no FAT32 volume is mounted or
/// if its scratch file `NOTESST.TXT` already exists on disk (so a real save isn't
/// trampled). Prints one PASS / FAIL / SKIP line to COM1.
void NotesPersistSelfTest();

/// Set the Find query and step to the first case-insensitive
/// match at or after the cursor. The query is stored across
/// calls so `NotesFindNext()` can step through subsequent
/// matches. On a successful find, the caret jumps to the
/// match's tail and the selection anchors at the match's head
/// so the band is visually highlighted by the existing
/// selection painter. Empty / nullptr query clears the stored
/// query and selection. Returns true iff a match was found.
///
/// MUST be called with the compositor lock held.
bool NotesFindSet(const char* query);

/// Step to the next case-insensitive match of the stored query,
/// starting one byte past the current cursor. Wraps to the
/// document head once the tail runs out (mirrors most editors'
/// "Find / find next" wrap-around behaviour). Returns true iff
/// a match was found; returns false and clears the selection
/// if no match exists or no query has been set.
///
/// MUST be called with the compositor lock held.
bool NotesFindNext();

/// Total matches of the stored query in the live buffer + the
/// 1-based ordinal of the currently-highlighted match. Either
/// pointer may be null. Returns false when no query is set or
/// no matches exist; the out-params are zeroed in that case so
/// the status footer can render a stable "—" placeholder.
///
/// MUST be called with the compositor lock held.
bool NotesFindStats(duetos::u32* total_out, duetos::u32* current_out);

/// Pointer to the stored query string (NUL-terminated, never
/// longer than `kDialogInputMax`). Returns "" when no query is
/// set so the status footer can concat unconditionally. Caller
/// must NOT mutate the returned pointer.
const char* NotesFindQuery();

/// Open & focus the inline Ctrl+F Find bar without blocking input
/// on a modal dialog. Re-focuses if already open.
void NotesOpenFindBar();

/// Toggle the inline Find bar open/closed (or focus it if unfocused).
void NotesToggleFindBar();

/// Close the inline Find bar (e.g. on Esc) and return keyboard focus
/// to the document editor. Returns true iff the bar was open.
bool NotesCloseFindBar();

/// True iff the inline Find bar is currently open.
bool NotesFindBarIsOpen();

/// Replace every case-insensitive occurrence of `query` in the
/// live buffer with `replacement`. Updates the cursor to the
/// position of the first replacement (or end-of-buffer if no
/// matches existed). Sets the dirty flag if any replacement
/// was made. Returns the count of substitutions performed.
///
/// `query` empty / nullptr is a no-op (returns 0). `replacement`
/// nullptr is treated as the empty string (delete-all-matches).
/// If the post-replace buffer would exceed kBufCap, replacement
/// stops at the first overflow point and the returned count
/// reflects what was actually applied.
///
/// MUST be called with the compositor lock held.
duetos::u32 NotesReplaceAll(const char* query, const char* replacement);

/// Select the entire buffer (anchor at byte 0, caret at end).
/// Subsequent Backspace / Delete / typing collapses the
/// selection per the existing edit semantics — Ctrl+A then
/// type replaces the whole document. Bound to Ctrl+A by the
/// kernel kbd-reader. MUST be called with the compositor lock.
void NotesSelectAll();

/// Move the caret to the start of logical line `line_1based`.
/// Lines are counted from 1 (matches what every editor's
/// status-bar shows). Out-of-range targets clamp: line 0 lands
/// at byte 0; targets past the last line land on the last
/// line's first column. Selection is cleared. MUST be called
/// with the compositor lock.
void NotesGotoLine(duetos::u32 line_1based);

} // namespace duetos::apps::notes
