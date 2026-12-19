#pragma once

#include "apps/notes_doc.h"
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

// Live document identity (notes_doc.h). Defined in notes.cpp; copied into
// every undo frame and restored by NotesUndo.
extern DocState g_doc;
// Bumped by every successful NotesSave. An undo frame pushed before the
// latest save restores as dirty: its text is no longer what is on disk.
extern duetos::u32 g_save_epoch;
// Unasked-save refusals (an opened file / a lossy load is written only
// through the confirmed save). Read by NotesPersistSelfTest:
// at boot NotesSave also fails for lack of a session, so its bool alone
// cannot prove the refusal fired.
extern duetos::u32 g_save_refusals;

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

// FAT32 lookup + read + FilterLoadedText into caller storage, without
// touching g_buf / g_len / g_cursor (safe outside CompositorLock).
// `out_lossy` (optional) receives FilterLoadedText's verdict; `out_slot_pos`
// / `out_slot_gen` (optional) the identity of the file that was read.
bool StageLoadFromPath(const char* path, char* out_buf, duetos::u32 out_cap, duetos::u32* out_len,
                       bool* out_lossy = nullptr, duetos::u64* out_slot_pos = nullptr,
                       duetos::u64* out_slot_gen = nullptr);

// Commit a staged document without asking. Drops a previous session's
// buffer first (LoginDesktopFollowSession), pushes a forced undo frame of
// the current buffer + identity + dirty bit, then replaces both. Returns
// true iff a dirty buffer was replaced. Caller holds CompositorLock (when
// the compositor runs). UI paths go through ReplaceOrAsk instead.
bool ApplyStagedDocument(const char* buf, duetos::u32 len, const DocState& doc);

// What a UI load did with a staged document.
enum class ReplaceResult : duetos::u8
{
    Committed, // buffer replaced now
    Asked,     // unsaved edits: a Discard / Cancel dialog owns the staged copy
    Refused,   // unsaved edits and no dialog could open: nothing changed
};

// UI load commit: a clean buffer is replaced at once (ApplyStagedDocument +
// toast `ok_msg`); a dirty one is replaced only after the user confirms
// "Discard" in a MessageBox (the staged copy waits in one static slot,
// dropped on Cancel, on a session change and on logout). Caller holds
// CompositorLock. `buf` is copied before return. notes_persist.cpp.
ReplaceResult ReplaceOrAsk(const char* buf, duetos::u32 len, const DocState& doc, const char* ok_msg);

// Scrub the staged copy a pending Discard / Cancel dialog would load.
// Caller holds CompositorLock. notes_persist.cpp.
void DropPendingLoad();

// Forget the save a pending Overwrite / Cancel dialog would run (it holds
// the opened file's path). Caller holds CompositorLock. notes_persist.cpp.
void DropPendingSave();

// How a confirmed save ended.
enum class SaveOutcome : duetos::u8
{
    Saved,
    Failed,        // no volume, I/O error, or the session changed under the document
    NoSession,     // no local-console session to stage the write for
    ReadOnly,      // the document has nowhere to be written back to
    ChangedOnDisk, // the path now names a different file than the one opened
    OwnTemp,       // the opened file is the temp this save stages into
};

// Save the live document after the user confirmed (or when no confirmation
// is needed): the user's own notes as NotesSave, an opened file back to its
// own path. The new text is first written to `tmp_path` (nullptr = the
// session user's own NOTES/<8 hex>.TMP; never a sibling of the opened file,
// where it could replace a user's X.TMP), then renamed over the file under
// one FAT32 volume-guard hold that also checks the file is still the
// incarnation that was opened. A document that is `tmp_path` itself is
// refused (OwnTemp) before anything is touched. On Saved the document is
// clean and no longer lossy. No admin / protected-path check here: the UI entry points
// (NotesSaveAndAnnounce and its dialog callback) make them at the commit.
// Caller holds CompositorLock. notes_persist.cpp.
SaveOutcome SaveConfirmed(const char* tmp_path);

// Push an undo frame unconditionally (never coalesced). notes.cpp.
void PushUndoSnapshot();

// A confirmed save changed the live document's identity (a written-back
// file is a new directory slot; a lossy document is no longer lossy). Undo
// frames of that same document follow, or Ctrl+Z would bring back the old
// identity and the next save would refuse it as "replaced on disk".
// Caller holds CompositorLock. notes.cpp.
void RebindUndoFrames(const DocState& before, const DocState& after);

// Toast a load outcome: failure; "unsaved edits replaced - Ctrl+Z"; the
// read-only / truncated notice for such a document; else ok_msg.
// Caller holds CompositorLock. notes_persist.cpp.
void AnnounceLoad(bool ok, bool replaced_dirty, const DocState& doc, const char* ok_msg);

} // namespace duetos::apps::notes::detail
