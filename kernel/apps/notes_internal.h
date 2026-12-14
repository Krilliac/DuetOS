#pragma once

#include "util/types.h"

/*
 * Notes app — private detail surface shared between notes.cpp
 * (input + draw + cursor + the legacy NotesSelfTest) and
 * notes_persist.cpp (FAT32 save / load + the persist self-
 * test).
 *
 * Not part of the public API. Outside the kernel/apps/notes*
 * translation units, callers go through notes.h.
 */

namespace duetos::apps::notes::detail
{

constexpr duetos::u32 kBufCap = 4096;

// Live document state. Defined in notes.cpp; persistence
// reads / writes via these symbols.
extern char g_buf[kBufCap];
extern duetos::u32 g_len;
extern duetos::u32 g_cursor;

// Selection anchor — `-1` (`kNoSelection`) when no selection
// is active. Set to the caret position on the first shifted
// movement; cleared on any non-shifted movement, on insert /
// delete, and on save/load. The selected range is
// `[min(anchor, cursor), max(anchor, cursor))` — half-open at
// the upper end so a fresh shift-arrow that lands on the same
// caret position renders no selection.
constexpr duetos::i32 kNoSelection = -1;
extern duetos::i32 g_sel_anchor;

// Modified-since-last-save indicator. Set true on every
// mutation primitive (Insert / Delete / Backspace), cleared
// on a successful Save / Load round-trip. Drives the "*MOD"
// flag in the status footer + lets a future "save before
// closing" prompt know whether the buffer needs persisting.
extern bool g_dirty;

// Display name of the Notes document in the status footer. The
// bytes live in the desktop user's own file (UserNotesPath), not
// in a file of this name. Defined in notes.cpp.
extern const char kSaveFile[];

// Per-user Notes documents: "NOTES/<8 hex>.TXT" on the FAT32 root
// volume, the hex being FNV-1a 32 of the account name. 8.3 form so
// v0 doesn't need LFN emission. `temp` selects the ".TMP" sibling the
// atomic save writes first. False (and nothing written) for an empty
// name or a buffer under kUserNotesPathCap.
inline constexpr char kUserNotesDir[] = "NOTES";
constexpr duetos::u32 kUserNotesPathCap = 24;
bool UserNotesPath(const char* user, bool temp, char* out, duetos::u32 cap);

// Copy the user name of the session the desktop acts for into `out`:
// a session opened at the local console (a COM1 / drsh session is not
// the desktop's). False when there is none, or the session changed
// during the copy. Any task context.
bool DesktopSessionUser(char* out, duetos::u32 cap);

// Write g_buf[0..g_len) to `dst_path` via `tmp_path` + rename; clears
// g_dirty on success. Caller holds the compositor lock.
bool SaveAtomic(const char* tmp_path, const char* dst_path);

// Insert one character at the cursor, shifting the tail
// right by one. No byte-class filtering — callers vet input.
// Returns false if the buffer is full.
bool InsertAtCursor(char c);

// Perform FAT32 lookup + read + ASCII filtering into caller storage
// without mutating g_buf / g_len / g_cursor (safe outside CompositorLock).
bool StageLoadFromPath(const char* path, char* out_buf, duetos::u32 out_cap, duetos::u32* out_len);

// Commit a previously staged document into g_buf / g_len / g_cursor.
// Caller MUST hold CompositorLock (when the compositor is running).
void ApplyStagedDocument(const char* buf, duetos::u32 len);

} // namespace duetos::apps::notes::detail
