#include "apps/notes.h"

#include "apps/files.h"
#include "apps/notes_internal.h"
#include "apps/user_scope.h"
#include "arch/x86_64/serial.h"
#include "drivers/video/dialog.h"
#include "drivers/video/notify.h"
#include "drivers/video/widget.h"
#include "fs/fat32.h"
#include "log/klog.h"
#include "security/auth.h"
#include "security/login.h"

/*
 * Notes — FAT32 persistence layer.
 *
 * Reads / writes the live document state defined in notes.cpp via
 * the cross-TU surface in notes_internal.h. The kernel-app context
 * has direct access to the FAT32 driver (no syscall round-trip),
 * so save / load talk to fs::fat32 directly.
 *
 * Path: one document per user, `NOTES/<8 hex>.TXT` on the FAT32 root
 * volume (`Fat32Volume(0)`), named by FNV-1a 32 of the desktop
 * session's account name (detail::UserNotesPath). 8.3 form so v0
 * doesn't need LFN emission. Save / Load refuse without a session
 * opened at the local console.
 *
 * Atomicity: NotesSave writes `NOTES/<8 hex>.TMP`, deletes the old
 * document, then renames the temp into place (detail::SaveAtomic;
 * Fat32RenameAtPath does not overwrite). A failed temp write leaves the
 * old document; a power loss between the delete and the rename leaves
 * the new content in the .TMP. v0 has no journaling.
 *
 * Document identity (notes_doc.h): the buffer knows where it came from.
 * The user's own notes save at once. A file opened from Files / a drop is
 * saved back to its own path, never into the user's notes, and only after
 * an Overwrite / Cancel dialog; a truncated or filtered load asks the same
 * way before it replaces what is on disk. Bytes from RAM / DuetFS / Trash
 * have nowhere to go back to and are read-only. The unasked NotesSave
 * refuses everything that needs the dialog. A UI load over unsaved edits
 * asks first (ReplaceOrAsk) and every load pushes an undo frame.
 *
 * Locking: callers (the Ctrl+S / Ctrl+O dispatch in boot_tasks.cpp, the
 * persist self-test) hold the compositor lock when entering, same
 * discipline as NotesPasteFromClipboard.
 */

namespace duetos::apps::notes
{

namespace detail
{

bool UserNotesPath(const char* user, bool temp, char* out, duetos::u32 cap)
{
    // The scheme is shared with Calendar and the Browser bookmarks.
    return duetos::apps::user_scope::UserScopedPath(kUserNotesDir, user, temp, out, cap);
}

bool DesktopSessionUser(char* out, duetos::u32 cap)
{
    return duetos::apps::user_scope::DesktopSessionUser(out, cap);
}

bool SaveAtomic(const char* tmp_path, const char* dst_path)
{
    if (!duetos::apps::user_scope::FatWriteAtomic(tmp_path, dst_path, g_buf, g_len))
        return false;
    g_dirty = false;
    return true;
}

} // namespace detail

// Silent: NotesSaveAndAnnounce toasts the outcome for the UI.
bool NotesSave()
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
    // The document belongs to the desktop session's user and is saved only
    // to that user's own file (E-S7 / E-S8): with one shared NOTES.TXT,
    // Notes itself loaded the previous user's document for the next user
    // and saved over it. This unasked save writes no other path, so no
    // admin rule applies here; an opened file goes through SaveConfirmed.
    // GAP: per-user files are separate, not private - FAT32 has no per-file
    // owner, so any desktop user can still open another user's
    // NOTES/<8 hex>.TXT from Files (or NotesLoadFile); overwriting it from
    // Files needs admin. Two account names with the same FNV-1a 32 hash
    // share one document, undetected - revisit with a native FS that
    // carries owners.
    // A shell `su` / `login` since the document was bound to the session:
    // the buffer is the previous session's, so it is dropped, not saved.
    if (duetos::core::LoginDesktopFollowSession())
    {
        SerialWrite("[notes] save: session changed; previous document dropped\n");
        return false;
    }
    // An opened file is never written into the user's own notes (the old
    // wrong-file bug), and neither it nor a truncated / filtered load is
    // written without the user's say: both go through the confirmed save
    // (NotesSaveAndAnnounce -> SaveConfirmed). This check sits before any
    // session / path work, so it cannot depend on a session.
    if (detail::SaveRefusal(detail::g_doc) != nullptr)
    {
        ++detail::g_save_refusals;
        SerialWrite("[notes] save: refused (opened file or lossy document needs the confirmed save)\n");
        return false;
    }
    char user[duetos::core::kAuthNameMax];
    char dst[detail::kUserNotesPathCap];
    char tmp[detail::kUserNotesPathCap];
    if (!detail::DesktopSessionUser(user, sizeof(user)) || !detail::UserNotesPath(user, false, dst, sizeof(dst)) ||
        !detail::UserNotesPath(user, true, tmp, sizeof(tmp)))
    {
        SerialWrite("[notes] save: no desktop session\n");
        return false;
    }
    const fat::Volume* v = fat::Fat32Volume(0);
    fat::DirEntry dir_probe;
    if (v != nullptr && !fat::Fat32LookupPath(v, detail::kUserNotesDir, &dir_probe) &&
        !fat::Fat32MkdirAtPath(v, detail::kUserNotesDir))
    {
        SerialWrite("[notes] save: cannot create NOTES directory\n");
        return false;
    }
    if (v != nullptr && !duetos::apps::user_scope::RecoverFatBackup(dst))
    {
        SerialWrite("[notes] save: failed to recover backup; refused\n");
        return false;
    }
    if (!duetos::apps::user_scope::CheckExistingDocOwner(dst, user))
    {
        SerialWrite("[notes] save: existing document belongs to another account; refused\n");
        return false;
    }
    char framed[duetos::apps::user_scope::kOwnerHeaderPrefixLen + duetos::core::kAuthNameMax + 1u + detail::kBufCap];
    u32 fpos = 0;
    for (u32 i = 0; i < duetos::apps::user_scope::kOwnerHeaderPrefixLen; ++i)
        framed[fpos++] = duetos::apps::user_scope::kOwnerHeaderPrefix[i];
    for (u32 i = 0; user[i] != '\0' && fpos + 1u < sizeof(framed); ++i)
        framed[fpos++] = user[i];
    framed[fpos++] = '\n';
    for (u32 i = 0; i < detail::g_len && fpos < sizeof(framed); ++i)
        framed[fpos++] = detail::g_buf[i];
    if (!duetos::apps::user_scope::FatWriteAtomic(tmp, dst, framed, fpos))
        return false;
    detail::g_dirty = false;
    ++detail::g_save_epoch;
    SerialWrite("[notes] save: user document written (backup-rename + owner header)\n");
    return true;
}

namespace
{

// ok_msg == nullptr: silent and unasked (the boot self-test). Otherwise a
// UI load: asks before discarding unsaved edits and toasts the outcome.
// True iff the document was replaced now.
bool LoadFromPath(const char* path, detail::DocOrigin origin, const char* ok_msg)
{
    char tmp[detail::kBufCap];
    u32 len = 0;
    bool lossy = false;
    u64 slot_pos = 0;
    u64 slot_gen = 0;
    if (!detail::StageLoadFromPath(path, tmp, detail::kBufCap, &len, &lossy, &slot_pos, &slot_gen))
    {
        if (ok_msg != nullptr)
        {
            detail::AnnounceLoad(false, false, detail::g_doc, nullptr);
        }
        return false;
    }
    detail::DocState doc;
    if (origin == detail::DocOrigin::External)
    {
        detail::SetDocFile(&doc, path, lossy, slot_pos, slot_gen);
    }
    else
    {
        detail::SetDocState(&doc, origin, path, lossy);
    }
    if (ok_msg == nullptr)
    {
        (void)detail::ApplyStagedDocument(tmp, len, doc);
        return true;
    }
    return detail::ReplaceOrAsk(tmp, len, doc, ok_msg) == detail::ReplaceResult::Committed;
}

// The one load waiting on its Discard / Cancel dialog. Written and read
// under CompositorLock. Bound to the auth session that staged it: a
// confirm after a session change loads nothing.
struct PendingLoad
{
    bool live;
    u32 len;
    u64 auth_generation;
    const char* ok_msg; // string literal
    detail::DocState doc;
    char buf[detail::kBufCap];
};
constinit PendingLoad g_pending_load = {};

// MessageBox result for a load over unsaved edits. Dialog callbacks run
// without the compositor lock.
void OnReplaceConfirm(duetos::drivers::video::DialogResult result, const char* /*text*/, void* /*user*/)
{
    namespace video = duetos::drivers::video;
    video::CompositorLock();
    PendingLoad& p = g_pending_load;
    const bool same_session = p.auth_generation == duetos::core::AuthCurrentSession().generation;
    if (p.live && result == video::DialogResult::Ok && same_session)
    {
        const bool replaced_dirty = detail::ApplyStagedDocument(p.buf, p.len, p.doc);
        detail::AnnounceLoad(true, replaced_dirty, detail::g_doc, p.ok_msg);
        const video::WindowHandle nh = NotesWindow();
        if (nh != video::kWindowInvalid)
        {
            video::WindowRaise(nh);
            video::WindowInvalidate(nh);
        }
        duetos::arch::SerialWrite("[notes] load: unsaved edits discarded on confirm (Ctrl+Z restores)\n");
    }
    else
    {
        duetos::arch::SerialWrite("[notes] load: cancelled, unsaved edits kept\n");
    }
    detail::DropPendingLoad();
    video::CompositorUnlock();
}

// The one save waiting on its Overwrite / Cancel dialog. Written and read
// under CompositorLock. Bound to the auth session and to the document the
// dialog asked about: a confirm after either changed saves nothing.
struct PendingSave
{
    bool live;
    u64 auth_generation;
    detail::DocState doc;
};
constinit PendingSave g_pending_save = {};
// MessageBoxOpen keeps the body by reference until the callback fires.
constinit char g_save_prompt[224] = {};

// Writing an opened file is a FAT32 mutation of an arbitrary path, so it
// follows Files' rules: a local-console admin session, and never a canary
// or persistence-protected path. Toasts the refusal. Caller holds
// CompositorLock. Checked when the dialog is asked for AND again at the
// write (OnSaveConfirm); tests/host/test_w3s_e3_desktop_authz.cpp pins both.
bool OpenedFileWriteAllowed(const char* path)
{
    namespace video = duetos::drivers::video;
    if (!duetos::apps::files::FilesFatMutationAllowed(/*locked=*/true))
    {
        // Shown over Files' own refusal toast: name Notes, and say how the
        // text can still be kept (the user's own notes need no admin).
        video::NotifyShowKind("notes: saving this file needs admin - Ctrl+N and paste to keep a copy",
                              video::NotifyKind::Warning);
        duetos::arch::SerialWrite("[notes] save: opened file not written (needs admin)\n");
        return false;
    }
    if (duetos::apps::files::FilesFatTargetProtected(path))
    {
        video::NotifyShowKind("notes: save blocked (protected or canary path)", video::NotifyKind::Error);
        duetos::arch::SerialWrite("[notes] save: opened file not written (protected path)\n");
        return false;
    }
    return true;
}

void AnnounceSave(detail::SaveOutcome out)
{
    namespace video = duetos::drivers::video;
    switch (out)
    {
    case detail::SaveOutcome::Saved:
        video::NotifyShowKind("notes: saved", video::NotifyKind::Success);
        break;
    case detail::SaveOutcome::ReadOnly:
        video::NotifyShowKind("notes: read-only file - Ctrl+N and paste to keep a copy", video::NotifyKind::Warning);
        break;
    case detail::SaveOutcome::ChangedOnDisk:
        video::NotifyShowKind("notes: not saved - the file was replaced on disk since it was opened",
                              video::NotifyKind::Error);
        break;
    case detail::SaveOutcome::NoSession:
        video::NotifyShowKind("notes: save failed - no desktop session", video::NotifyKind::Error);
        break;
    case detail::SaveOutcome::OwnTemp:
        video::NotifyShowKind("notes: this is the save's own temp file - Ctrl+N and paste to keep a copy",
                              video::NotifyKind::Warning);
        break;
    case detail::SaveOutcome::Failed:
        video::NotifyShowKind("notes: save failed", video::NotifyKind::Error);
        break;
    }
}

// MessageBox result for a save that overwrites an opened file or a lossy
// load. Dialog callbacks run without the compositor lock.
void OnSaveConfirm(duetos::drivers::video::DialogResult result, const char* /*text*/, void* /*user*/)
{
    namespace video = duetos::drivers::video;
    video::CompositorLock();
    const PendingSave& p = g_pending_save;
    const bool same_session = p.auth_generation == duetos::core::AuthCurrentSession().generation;
    if (p.live && result == video::DialogResult::Ok && same_session && detail::DocSame(p.doc, detail::g_doc))
    {
        // The session can change while the dialog is up: the admin and
        // protected-path rules are checked again here, at the write.
        const bool file = detail::SaveNeedsAsk(detail::g_doc) == detail::SaveAsk::OverwriteFile;
        if (!file || OpenedFileWriteAllowed(detail::g_doc.path))
        {
            AnnounceSave(detail::SaveConfirmed(nullptr));
            const video::WindowHandle nh = NotesWindow();
            if (nh != video::kWindowInvalid)
            {
                video::WindowInvalidate(nh);
            }
        }
    }
    else
    {
        duetos::arch::SerialWrite("[notes] save: not confirmed, nothing written\n");
    }
    detail::DropPendingSave();
    video::CompositorUnlock();
}

void PromptAppend(u32* o, const char* text)
{
    for (; *text != '\0' && *o + 1 < sizeof(g_save_prompt); ++text)
    {
        g_save_prompt[(*o)++] = *text;
    }
    g_save_prompt[*o] = '\0';
}

// Ask before a save that overwrites an opened file or a lossy load. False:
// nothing was saved (the dialog, if it opened, saves on Overwrite). Caller
// holds CompositorLock.
bool AskThenSave(detail::SaveAsk ask)
{
    namespace video = duetos::drivers::video;
    if (ask == detail::SaveAsk::OverwriteFile && !OpenedFileWriteAllowed(detail::g_doc.path))
    {
        return false;
    }
    if (g_pending_save.live)
    {
        video::NotifyShowKind("notes: answer the save prompt first", video::NotifyKind::Warning);
        return false;
    }
    u32 o = 0;
    g_save_prompt[0] = '\0';
    if (ask == detail::SaveAsk::OverwriteFile)
    {
        PromptAppend(&o, "Replace this file on disk?\n");
        PromptAppend(&o, detail::g_doc.path);
        if (detail::g_doc.lossy)
        {
            PromptAppend(&o, "\nCut or filtered on open: lost text stays lost.");
        }
    }
    else
    {
        PromptAppend(&o, "Your notes were cut or filtered on load.\nSave replaces them with this text.");
    }
    g_pending_save.doc = detail::g_doc;
    g_pending_save.auth_generation = duetos::core::AuthCurrentSession().generation;
    g_pending_save.live = true;
    if (!video::MessageBoxOpen("OVERWRITE FILE?", g_save_prompt, OnSaveConfirm, nullptr, "Overwrite", "Cancel"))
    {
        detail::DropPendingSave();
        video::NotifyShowKind("notes: not saved - close the open dialog and retry", video::NotifyKind::Warning);
        return false;
    }
    duetos::arch::SerialWrite("[notes] save: asking before overwrite\n");
    return false;
}

// Fat32RenameAtPathOverwriteIf veto for the opened-file save: the staged
// temp is this save's own; an existing destination is replaced only while
// it is still the incarnation that was opened. A document whose identity is
// unknown (0: the lookup after an earlier save failed) matches no file - a
// decoded entry never has slot_pos 0 (fat32.h) - so it replaces nothing.
struct OverwriteCtx
{
    u64 tmp_pos;
    u64 tmp_gen;
    u64 doc_pos;
    u64 doc_gen;
};

bool AllowOverwrite(const duetos::fs::fat32::Volume* /*v*/, const duetos::fs::fat32::DirEntry& e, void* ctx_v)
{
    const auto* c = static_cast<const OverwriteCtx*>(ctx_v);
    if (e.slot_pos == c->tmp_pos && e.slot_gen == c->tmp_gen)
    {
        return true;
    }
    return c->doc_pos != 0 && e.slot_pos == c->doc_pos && e.slot_gen == c->doc_gen;
}

// True when volume paths `a` and `b` name the same entry by spelling:
// ASCII case does not matter on FAT32, and Files hands over "/DIR/NAME"
// where Notes builds "DIR/NAME".
bool SameVolumePath(const char* a, const char* b)
{
    while (*a == '/')
        ++a;
    while (*b == '/')
        ++b;
    for (;; ++a, ++b)
    {
        char ca = *a;
        char cb = *b;
        if (ca >= 'a' && ca <= 'z')
            ca = static_cast<char>(ca - 'a' + 'A');
        if (cb >= 'a' && cb <= 'z')
            cb = static_cast<char>(cb - 'a' + 'A');
        if (ca != cb)
            return false;
        if (ca == '\0')
            return true;
    }
}

} // namespace

namespace detail
{

void DropPendingSave()
{
    g_pending_save = PendingSave{};
    volatile char* prompt = g_save_prompt;
    for (u32 i = 0; i < sizeof(g_save_prompt); ++i)
    {
        prompt[i] = '\0';
    }
}

SaveOutcome SaveConfirmed(const char* tmp_path)
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
    // A shell `su` / `login` since the document was bound to the session:
    // the buffer is the previous session's, so it is dropped, not saved.
    if (duetos::core::LoginDesktopFollowSession())
    {
        SerialWrite("[notes] save: session changed; previous document dropped\n");
        return SaveOutcome::Failed;
    }
    // GAP: the FAT32 calls below wait for the volume without a bound
    // (fat32.cpp LockVolumeSlot), under CompositorLock, and the Files worker
    // holds the volume for a whole folder-tree copy / move / delete
    // (trash.cpp VolumeHold): a save during one freezes every window until
    // it ends. Taking a short bounded hold here needs this function's and
    // NotesSave's serial lines moved out of the hold (fat32.cpp lock rule) -
    // revisit by running the save on the Files-style worker.
    const SaveAsk ask = SaveNeedsAsk(g_doc);
    if (ask == SaveAsk::ReadOnly)
    {
        return SaveOutcome::ReadOnly;
    }
    if (ask != SaveAsk::OverwriteFile)
    {
        // The user's own notes. A lossy load was confirmed by the caller:
        // from here the text in the buffer is the document.
        const DocState before = g_doc;
        g_doc.lossy = false;
        if (NotesSave())
        {
            RebindUndoFrames(before, g_doc);
            return SaveOutcome::Saved;
        }
        g_doc = before;
        return SaveOutcome::Failed;
    }

    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        SerialWrite("[notes] save: no FAT32 volume mounted\n");
        return SaveOutcome::Failed;
    }
    char user[duetos::core::kAuthNameMax];
    char own_tmp[kUserNotesPathCap];
    if (tmp_path == nullptr)
    {
        if (!DesktopSessionUser(user, sizeof(user)) || !UserNotesPath(user, true, own_tmp, sizeof(own_tmp)))
        {
            SerialWrite("[notes] save: no desktop session\n");
            return SaveOutcome::NoSession;
        }
        fat::DirEntry dir_probe;
        if (!fat::Fat32LookupPath(v, kUserNotesDir, &dir_probe) && !fat::Fat32MkdirAtPath(v, kUserNotesDir))
        {
            SerialWrite("[notes] save: cannot create NOTES directory\n");
            return SaveOutcome::Failed;
        }
        tmp_path = own_tmp;
    }
    // The opened file IS the staging temp (the user opened their own
    // NOTES/<8 hex>.TMP from Files). Staging deletes a stale temp first:
    // that would remove the opened file before the identity-checked
    // replace, and a failed create would then leave nothing. Refused
    // before anything is touched; the text stays in the buffer.
    if (SameVolumePath(g_doc.path, tmp_path))
    {
        SerialWrite("[notes] save: the opened file is the save's own temp; not written\n");
        return SaveOutcome::OwnTemp;
    }
    // Stage the new text (a stale temp from an interrupted save goes first).
    fat::DirEntry staged;
    if (fat::Fat32LookupPath(v, tmp_path, &staged))
    {
        fat::Fat32DeleteAtPath(v, tmp_path);
    }
    if (fat::Fat32CreateAtPath(v, tmp_path, g_buf, g_len) != static_cast<i64>(g_len) ||
        !fat::Fat32LookupPath(v, tmp_path, &staged))
    {
        fat::Fat32DeleteAtPath(v, tmp_path);
        SerialWrite("[notes] save: create temp failed\n");
        return SaveOutcome::Failed;
    }
    // Swap it over the opened file. Lookup, the identity check and the
    // replace run under one volume-guard hold (fat32.h), so "whatever now
    // has that name" is never overwritten. A missing destination (the file
    // was deleted since) is simply created again.
    OverwriteCtx ctx{staged.slot_pos, staged.slot_gen, g_doc.slot_pos, g_doc.slot_gen};
    const fat::Fat32GuardedStatus st = fat::Fat32RenameAtPathOverwriteIf(v, tmp_path, g_doc.path, AllowOverwrite, &ctx);
    if (st != fat::Fat32GuardedStatus::Ok)
    {
        // The buffer still holds the text; the temp is not left behind.
        fat::Fat32DeleteAtPath(v, tmp_path);
        SerialWrite(st == fat::Fat32GuardedStatus::Vetoed
                        ? "[notes] save: the opened file was replaced on disk; not overwritten\n"
                        : "[notes] save: replacing the opened file failed\n");
        return st == fat::Fat32GuardedStatus::Vetoed ? SaveOutcome::ChangedOnDisk : SaveOutcome::Failed;
    }
    fat::DirEntry now;
    const bool found = fat::Fat32LookupPath(v, g_doc.path, &now);
    const DocState before = g_doc;
    g_doc.slot_pos = found ? now.slot_pos : 0;
    g_doc.slot_gen = found ? now.slot_gen : 0;
    g_doc.lossy = false;
    RebindUndoFrames(before, g_doc);
    g_dirty = false;
    ++g_save_epoch;
    SerialWrite("[notes] save: opened file written back (temp + guarded replace)\n");
    return SaveOutcome::Saved;
}

bool StageLoadFromPath(const char* path, char* out_buf, duetos::u32 out_cap, duetos::u32* out_len, bool* out_lossy,
                       duetos::u64* out_slot_pos, duetos::u64* out_slot_gen)
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
    if (out_lossy != nullptr)
        *out_lossy = false;
    if (path == nullptr || path[0] == '\0' || out_buf == nullptr || out_len == nullptr)
        return false;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        SerialWrite("[notes] load: no FAT32 volume mounted\n");
        return false;
    }
    fat::DirEntry e;
    if (!fat::Fat32LookupPath(v, path, &e))
    {
        SerialWrite("[notes] load: file not found\n");
        return false;
    }
    if (e.attributes & 0x10) // ATTR_DIRECTORY
    {
        SerialWrite("[notes] load: target is a directory\n");
        return false;
    }
    char tmp[kBufCap];
    const u64 cap = (e.size_bytes < kBufCap) ? e.size_bytes : kBufCap;
    const i64 n = fat::Fat32ReadFile(v, &e, tmp, cap);
    if (n < 0)
    {
        SerialWrite("[notes] load: read failed\n");
        return false;
    }
    // e.size_bytes, not n: only the first kBufCap bytes are read, so a
    // larger file must still be reported as truncated.
    const bool lossy = FilterLoadedText(tmp, static_cast<u64>(n), e.size_bytes, out_buf, out_cap, out_len);
    if (out_lossy != nullptr)
        *out_lossy = lossy;
    if (out_slot_pos != nullptr)
        *out_slot_pos = e.slot_pos;
    if (out_slot_gen != nullptr)
        *out_slot_gen = e.slot_gen;
    if (lossy)
    {
        // Legitimate outcome (CRLF / >4 KiB file); the user is told by toast +
        // footer, so this stays DEBUG.
        KLOG_DEBUG_S("notes", "load lossy (truncated or filtered); save asks first", "path", path);
    }
    SerialWrite("[notes] load OK\n");
    return true;
}

bool ApplyStagedDocument(const char* buf, duetos::u32 len, const DocState& doc)
{
    // Drop a previous session's buffer before it can be pushed onto the
    // undo ring where the next user's Ctrl+Z would find it.
    (void)duetos::core::LoginDesktopFollowSession();
    const bool replaced_dirty = g_dirty;
    PushUndoSnapshot(); // the replaced buffer stays one Ctrl+Z away
    const u32 clamped = (len <= kBufCap) ? len : kBufCap;
    for (u32 i = 0; i < clamped; ++i)
    {
        g_buf[i] = buf[i];
    }
    g_len = clamped;
    g_cursor = clamped;
    g_dirty = false;
    // Loading a fresh document drops any in-flight selection —
    // the indices wouldn't refer to the same content anyway.
    g_sel_anchor = kNoSelection;
    g_doc = doc;
    return replaced_dirty;
}

void DropPendingLoad()
{
    PendingLoad& p = g_pending_load;
    volatile char* staged = p.buf;
    for (u32 i = 0; i < kBufCap; ++i)
    {
        staged[i] = '\0';
    }
    p.doc = DocState{};
    p.len = 0;
    p.auth_generation = 0;
    p.ok_msg = nullptr;
    p.live = false;
}

ReplaceResult ReplaceOrAsk(const char* buf, duetos::u32 len, const DocState& doc, const char* ok_msg)
{
    namespace video = duetos::drivers::video;
    // A previous session's buffer is scrubbed here, so its unsaved edits are
    // never offered to (or kept for) the next user.
    (void)duetos::core::LoginDesktopFollowSession();
    if (!ReplaceNeedsConfirm(g_dirty))
    {
        const bool replaced_dirty = ApplyStagedDocument(buf, len, doc);
        AnnounceLoad(true, replaced_dirty, g_doc, ok_msg);
        return ReplaceResult::Committed;
    }
    // Unsaved edits: park the staged copy and ask. One slot: a second load
    // while a dialog is up finds MessageBoxOpen refusing and changes nothing.
    if (g_pending_load.live)
    {
        video::NotifyShowKind("notes: answer the unsaved-changes prompt first", video::NotifyKind::Warning);
        return ReplaceResult::Refused;
    }
    PendingLoad& p = g_pending_load;
    const u32 clamped = (len <= kBufCap) ? len : kBufCap;
    for (u32 i = 0; i < clamped; ++i)
    {
        p.buf[i] = buf[i];
    }
    p.len = clamped;
    p.doc = doc;
    p.ok_msg = ok_msg;
    p.auth_generation = duetos::core::AuthCurrentSession().generation;
    p.live = true;
    if (!video::MessageBoxOpen("UNSAVED CHANGES",
                               "Notes has unsaved changes.\n"
                               "Discard replaces them (Ctrl+Z restores).",
                               OnReplaceConfirm, nullptr, "Discard", "Cancel"))
    {
        DropPendingLoad();
        video::NotifyShowKind("notes: unsaved changes kept - close the open dialog and retry",
                              video::NotifyKind::Warning);
        return ReplaceResult::Refused;
    }
    duetos::arch::SerialWrite("[notes] load: unsaved edits, asking before replace\n");
    return ReplaceResult::Asked;
}

void AnnounceLoad(bool ok, bool replaced_dirty, const DocState& doc, const char* ok_msg)
{
    namespace video = duetos::drivers::video;
    if (!ok)
    {
        video::NotifyShowKind("notes: load failed", video::NotifyKind::Error);
        return;
    }
    if (replaced_dirty)
    {
        video::NotifyShowKind("notes: unsaved edits replaced - Ctrl+Z restores them", video::NotifyKind::Warning);
        return;
    }
    if (SaveNeedsAsk(doc) == SaveAsk::ReadOnly)
    {
        video::NotifyShowKind("notes: opened read-only - Ctrl+N and paste to keep a copy", video::NotifyKind::Warning);
        return;
    }
    if (doc.lossy)
    {
        video::NotifyShowKind("notes: file was truncated or filtered on load - Save asks before overwriting it",
                              video::NotifyKind::Warning);
        return;
    }
    video::NotifyShowKind(ok_msg != nullptr ? ok_msg : "loaded", video::NotifyKind::Success);
}

} // namespace detail

bool NotesLoad()
{
    (void)duetos::core::LoginDesktopFollowSession();
    char user[duetos::core::kAuthNameMax];
    char path[detail::kUserNotesPathCap];
    if (!detail::DesktopSessionUser(user, sizeof(user)) || !detail::UserNotesPath(user, false, path, sizeof(path)))
    {
        duetos::arch::SerialWrite("[notes] load: no desktop session\n");
        detail::AnnounceLoad(false, false, detail::g_doc, nullptr);
        return false;
    }
    (void)duetos::apps::user_scope::RecoverFatBackup(path);
    {
        namespace fat = duetos::fs::fat32;
        const fat::Volume* v = fat::Fat32Volume(0);
        if (v == nullptr)
        {
            detail::AnnounceLoad(false, false, detail::g_doc, nullptr);
            return false;
        }
        fat::DirEntry e{};
        if (!fat::Fat32LookupPath(v, path, &e) || (e.attributes & 0x10u) != 0u)
        {
            detail::AnnounceLoad(false, false, detail::g_doc, nullptr);
            return false;
        }
        char hdr[duetos::apps::user_scope::kOwnerHeaderPrefixLen + duetos::core::kAuthNameMax + 4u] = {};
        const u64 hdr_want = (e.size_bytes < sizeof(hdr)) ? e.size_bytes : sizeof(hdr);
        const i64 hdr_n = fat::Fat32ReadAt(v, &e, 0u, hdr, hdr_want);
        if (hdr_n < 0)
        {
            detail::AnnounceLoad(false, false, detail::g_doc, nullptr);
            return false;
        }
        const char* after_hdr = nullptr;
        u32 after_len = 0;
        bool had_hdr = false;
        if (!duetos::apps::user_scope::VerifyAndStripDocOwner(user, hdr, static_cast<u32>(hdr_n), &after_hdr,
                                                              &after_len, &had_hdr))
        {
            duetos::arch::SerialWrite("[notes] load: document owner mismatch; refused\n");
            detail::AnnounceLoad(false, false, detail::g_doc, nullptr);
            return false;
        }
        const u64 body_off = had_hdr ? static_cast<u64>(after_hdr - hdr) : 0u;
        const u64 body_total = (e.size_bytes >= body_off) ? (e.size_bytes - body_off) : 0u;
        char raw[detail::kBufCap];
        const u64 read_cap = (body_total < detail::kBufCap) ? body_total : detail::kBufCap;
        const i64 n = (read_cap > 0u) ? fat::Fat32ReadAt(v, &e, body_off, raw, read_cap) : 0;
        if (n < 0)
        {
            detail::AnnounceLoad(false, false, detail::g_doc, nullptr);
            return false;
        }
        char filtered[detail::kBufCap];
        u32 out_len = 0;
        const bool lossy =
            detail::FilterLoadedText(raw, static_cast<u64>(n), body_total, filtered, detail::kBufCap, &out_len);
        detail::DocState doc;
        detail::SetDocState(&doc, detail::DocOrigin::UserNotes, path, lossy);
        return detail::ReplaceOrAsk(filtered, out_len, doc, "loaded your notes") == detail::ReplaceResult::Committed;
    }
}

bool NotesLoadFile(const char* path)
{
    if (path == nullptr || path[0] == '\0')
        return false;
    return LoadFromPath(path, detail::DocOrigin::External, "opened in notes - Save asks before overwriting it");
}

bool NotesLoadBytes(const char* label, const duetos::u8* bytes, duetos::u32 len, duetos::u64 total_size,
                    bool interactive)
{
    // Never replace the (possibly unsaved) document with nothing: an empty
    // file and a failed copy look the same to the caller.
    if (bytes == nullptr || len == 0)
    {
        return false;
    }
    char staged[detail::kBufCap];
    u32 n = 0;
    const bool lossy = detail::FilterLoadedText(reinterpret_cast<const char*>(bytes), len,
                                                total_size > len ? total_size : len, staged, detail::kBufCap, &n);
    // Bytes have no path to go back to: External and never writable.
    detail::DocState doc;
    detail::SetDocState(&doc, detail::DocOrigin::External, label, lossy);
    if (!interactive)
    {
        (void)detail::ApplyStagedDocument(staged, n, doc);
        return true;
    }
    return detail::ReplaceOrAsk(staged, n, doc, "opened read-only in notes") == detail::ReplaceResult::Committed;
}

const char* NotesSaveRefusal()
{
    return detail::SaveRefusal(detail::g_doc);
}

bool NotesSaveAndAnnounce()
{
    const detail::SaveAsk ask = detail::SaveNeedsAsk(detail::g_doc);
    if (ask == detail::SaveAsk::OverwriteFile || ask == detail::SaveAsk::OverwriteLossyNotes)
    {
        return AskThenSave(ask);
    }
    const detail::SaveOutcome out = detail::SaveConfirmed(nullptr);
    AnnounceSave(out);
    return out == detail::SaveOutcome::Saved;
}

void NotesPersistSelfTest()
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        SerialWrite("[notes] persist self-test SKIP: no FAT32 volume\n");
        return;
    }
    // A fixed scratch document, not a user's: the boot self-test runs with
    // no desktop session, and must never touch a real user's notes.
    constexpr const char kTestFile[] = "NOTESST.TXT";
    constexpr const char kTestTmp[] = "NOTESST.TMP";
    constexpr const char kTestBak[] = "NOTESST.BAK";
    fat::DirEntry pre;
    if (fat::Fat32LookupPath(v, kTestFile, &pre) || fat::Fat32LookupPath(v, kTestTmp, &pre) ||
        fat::Fat32LookupPath(v, kTestBak, &pre))
    {
        // Don't trample whatever is on disk under any fixture name.
        SerialWrite("[notes] persist self-test SKIP: fixture file exists\n");
        return;
    }

    // Snapshot the live buffer so the round-trip on a known
    // marker doesn't disturb whatever the user (or the boot
    // greeting) seeded into Notes.
    char saved_buf[detail::kBufCap];
    const u32 saved_len = detail::g_len;
    const u32 saved_cursor = detail::g_cursor;
    const bool saved_dirty = detail::g_dirty;
    const detail::DocState saved_doc = detail::g_doc;
    const u32 saved_epoch = detail::g_save_epoch;
    for (u32 i = 0; i < saved_len; ++i)
    {
        saved_buf[i] = detail::g_buf[i];
    }

    // Plant a known marker → save → clear → load → compare.
    constexpr const char kMark[] = "PERSIST-OK\n";
    constexpr u32 kMarkLen = sizeof(kMark) - 1;
    detail::g_len = 0;
    detail::g_cursor = 0;
    for (u32 i = 0; i < kMarkLen; ++i)
    {
        detail::InsertAtCursor(kMark[i]);
    }

    const bool save_ok = detail::SaveAtomic(kTestTmp, kTestFile);
    fat::DirEntry test_entry{};
    const bool have_test_entry = save_ok && fat::Fat32LookupPath(v, kTestFile, &test_entry);
    detail::g_len = 0;
    detail::g_cursor = 0;
    const bool load_ok = LoadFromPath(kTestFile, detail::DocOrigin::UserNotes, nullptr);

    bool match = save_ok && load_ok && (detail::g_len == kMarkLen);
    for (u32 i = 0; match && i < kMarkLen; ++i)
    {
        match = (detail::g_buf[i] == kMark[i]);
    }

    if (load_ok)
    {
        (void)NotesUndo(); // pop the frame that load pushed: the boot undo ring is unchanged
    }

    // Clean up the test file regardless of outcome (identity-checked so a
    // concurrent replacement is never deleted).
    if (have_test_entry && test_entry.slot_pos != 0u)
    {
        struct IdCtx
        {
            u64 pos;
            u64 gen;
        } id{test_entry.slot_pos, test_entry.slot_gen};
        (void)fat::Fat32DeleteAtPathIf(
            v, kTestFile,
            [](const fat::Volume*, const fat::DirEntry& e, void* ctx)
            {
                const auto* want = static_cast<const IdCtx*>(ctx);
                return want->pos != 0u && e.slot_pos == want->pos && e.slot_gen == want->gen;
            },
            &id);
    }

    // ---- open / lossy policy --------------------------------------------
    // The unasked save never writes an opened file (the file and the user's
    // notes stay untouched); the confirmed save writes it back to its own
    // path, and refuses once that path names a different file; a load is one
    // Ctrl+Z from the replaced dirty buffer; a truncated load needs the
    // confirmed save too. Silent loads (no boot toasts, no dialog). SKIPs
    // when a scratch name already exists so a user file is never trampled.
    bool policy_ok = true;
    bool policy_ran = false;
    {
        constexpr const char kExt[] = "NOTESEXT.TXT";
        constexpr const char kExtBody[] = "external\n";
        constexpr u32 kExtLen = sizeof(kExtBody) - 1;
        constexpr const char kBig[] = "NOTESBIG.TXT";
        fat::DirEntry pre_e;
        if (!fat::Fat32LookupPath(v, kExt, &pre_e) && !fat::Fat32LookupPath(v, kBig, &pre_e))
        {
            policy_ran = true;
            static char big[5000];
            // Dirty user document "mine" (direct writes: no undo frame).
            constexpr const char kMine[] = "mine";
            for (u32 i = 0; i < 4; ++i)
            {
                detail::g_buf[i] = kMine[i];
            }
            detail::g_len = 4;
            detail::g_cursor = 4;
            detail::g_dirty = true;
            detail::SetDocState(&detail::g_doc, detail::DocOrigin::UserNotes, nullptr, false);

            policy_ok = fat::Fat32CreateAtPath(v, kExt, kExtBody, kExtLen) == static_cast<i64>(kExtLen);
            policy_ok = policy_ok && LoadFromPath(kExt, detail::DocOrigin::External, nullptr);
            policy_ok = policy_ok && detail::g_doc.origin == detail::DocOrigin::External && detail::g_len == kExtLen;
            policy_ok = policy_ok && NotesSaveRefusal() != nullptr &&
                        detail::SaveNeedsAsk(detail::g_doc) == detail::SaveAsk::OverwriteFile;
            if (detail::g_len < detail::kBufCap)
            {
                detail::g_buf[detail::g_len++] = 'X'; // edit the opened file
            }
            detail::g_dirty = true;
            const u32 refusals_before = detail::g_save_refusals;
            policy_ok = policy_ok && !NotesSave() && detail::g_save_refusals == refusals_before + 1;
            fat::DirEntry ext_e;
            char ext_back[16] = {};
            policy_ok = policy_ok && fat::Fat32LookupPath(v, kExt, &ext_e) &&
                        fat::Fat32ReadFile(v, &ext_e, ext_back, sizeof(ext_back)) == static_cast<i64>(kExtLen);
            for (u32 i = 0; policy_ok && i < kExtLen; ++i)
            {
                policy_ok = (ext_back[i] == kExtBody[i]);
            }
            // Confirmed: the edited text lands in the opened file itself (the
            // scratch temp stands in for the session user's NOTES/<hex>.TMP).
            detail::PushUndoSnapshot(); // a frame of the opened file, as typing leaves
            policy_ok = policy_ok && detail::SaveConfirmed(kTestTmp) == detail::SaveOutcome::Saved &&
                        !detail::g_dirty && fat::Fat32LookupPath(v, kExt, &ext_e) &&
                        ext_e.slot_pos == detail::g_doc.slot_pos && ext_e.slot_gen == detail::g_doc.slot_gen &&
                        fat::Fat32ReadFile(v, &ext_e, ext_back, sizeof(ext_back)) == static_cast<i64>(kExtLen + 1) &&
                        ext_back[kExtLen] == 'X' && !fat::Fat32LookupPath(v, kTestTmp, &ext_e);
            // That frame follows the file to its new identity: undo, then the
            // next save, must not see "replaced on disk".
            const u64 saved_pos = detail::g_doc.slot_pos;
            const u64 saved_gen = detail::g_doc.slot_gen;
            policy_ok = policy_ok && NotesUndo() && detail::g_doc.writable && detail::g_doc.slot_pos == saved_pos &&
                        detail::g_doc.slot_gen == saved_gen && detail::g_len == kExtLen + 1;
            // The file is replaced behind Notes: the next save must not
            // overwrite the newcomer, and leaves no temp.
            constexpr const char kOther[] = "other";
            policy_ok =
                policy_ok && fat::Fat32DeleteAtPath(v, kExt) &&
                fat::Fat32CreateAtPath(v, kExt, kOther, sizeof(kOther) - 1) == static_cast<i64>(sizeof(kOther) - 1);
            detail::g_dirty = true;
            policy_ok = policy_ok && detail::SaveConfirmed(kTestTmp) == detail::SaveOutcome::ChangedOnDisk &&
                        detail::g_dirty && fat::Fat32LookupPath(v, kExt, &ext_e) &&
                        ext_e.size_bytes == sizeof(kOther) - 1 && !fat::Fat32LookupPath(v, kTestTmp, &ext_e);
            // An unknown identity (0) is no licence to overwrite either.
            detail::g_doc.slot_pos = 0;
            detail::g_doc.slot_gen = 0;
            policy_ok = policy_ok && detail::SaveConfirmed(kTestTmp) == detail::SaveOutcome::ChangedOnDisk &&
                        fat::Fat32LookupPath(v, kExt, &ext_e) && ext_e.size_bytes == sizeof(kOther) - 1 &&
                        !fat::Fat32LookupPath(v, kTestTmp, &ext_e);
            // Undo brings back the dirty user document, identity and *MOD.
            policy_ok = policy_ok && NotesUndo() && detail::g_len == 4 && detail::g_buf[0] == 'm' &&
                        detail::g_doc.origin == detail::DocOrigin::UserNotes && NotesIsDirty();

            for (u32 i = 0; i < sizeof(big); ++i)
            {
                big[i] = static_cast<char>('a' + (i % 26));
            }
            policy_ok = policy_ok && fat::Fat32CreateAtPath(v, kBig, big, sizeof(big)) == static_cast<i64>(sizeof(big));
            const bool big_loaded = policy_ok && LoadFromPath(kBig, detail::DocOrigin::UserNotes, nullptr);
            const u32 refusals_big = detail::g_save_refusals;
            policy_ok = big_loaded && detail::g_doc.lossy && detail::g_len == detail::kBufCap && !NotesSave() &&
                        detail::g_save_refusals == refusals_big + 1 &&
                        detail::SaveNeedsAsk(detail::g_doc) == detail::SaveAsk::OverwriteLossyNotes;
            if (big_loaded)
            {
                (void)NotesUndo();
            }
            fat::Fat32DeleteAtPath(v, kExt);
            fat::Fat32DeleteAtPath(v, kBig);
            fat::Fat32DeleteAtPath(v, kTestTmp);
        }
    }

    // Restore the pre-test buffer.
    detail::g_len = saved_len;
    detail::g_cursor = saved_cursor;
    for (u32 i = 0; i < saved_len; ++i)
    {
        detail::g_buf[i] = saved_buf[i];
    }
    detail::g_dirty = saved_dirty;
    detail::g_doc = saved_doc;
    detail::g_save_epoch = saved_epoch;

    if (match && policy_ok)
    {
        SerialWrite(
            policy_ran
                ? "[notes] persist self-test OK (save -> load round-trip, opened-file save-back, undoable load, lossy "
                  "guard)\n"
                : "[notes] persist self-test OK (save -> load round-trip; policy SKIP: scratch name exists)\n");
    }
    else
    {
        SerialWrite(!policy_ok ? "[notes] persist self-test FAILED (open/lossy policy)\n"
                               : "[notes] persist self-test FAILED\n");
    }
}

} // namespace duetos::apps::notes
