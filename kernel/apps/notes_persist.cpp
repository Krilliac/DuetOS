#include "apps/notes.h"

#include "apps/notes_internal.h"
#include "arch/x86_64/serial.h"
#include "fs/fat32.h"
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
 * Locking: callers (the Ctrl+S / Ctrl+O dispatch in main.cpp, the
 * persist self-test) hold the compositor lock when entering, same
 * discipline as NotesPasteFromClipboard.
 */

namespace duetos::apps::notes
{

namespace detail
{

bool UserNotesPath(const char* user, bool temp, char* out, duetos::u32 cap)
{
    // "NOTES/" + 8 hex + ".TXT" / ".TMP" + NUL.
    constexpr u32 kPathLen = 6 + 8 + 4;
    if (user == nullptr || user[0] == '\0' || out == nullptr || cap < kPathLen + 1)
        return false;
    // FNV-1a 32 over the account name. A name is any printable ASCII
    // (auth.cpp IsValidAuthString), including '/', '\\' and ':', so it can
    // never be a path component itself; its hash always is a valid 8.3 one.
    u32 h = 0x811C9DC5u;
    for (const char* p = user; *p != '\0'; ++p)
    {
        h ^= static_cast<u8>(*p);
        h *= 0x01000193u;
    }
    constexpr char kHex[] = "0123456789ABCDEF";
    const char* dir = kUserNotesDir;
    u32 o = 0;
    while (*dir != '\0')
        out[o++] = *dir++;
    out[o++] = '/';
    for (u32 shift = 32; shift != 0; shift -= 4)
        out[o++] = kHex[(h >> (shift - 4)) & 0xFu];
    const char* ext = temp ? ".TMP" : ".TXT";
    while (*ext != '\0')
        out[o++] = *ext++;
    out[o] = '\0';
    return true;
}

bool DesktopSessionUser(char* out, duetos::u32 cap)
{
    if (out == nullptr || cap == 0)
        return false;
    out[0] = '\0';
    // AuthCurrentUserName points into the live session slot. Every write
    // to that slot moves the generation under the auth lock, so equal
    // generations around the copy mean the copy is one session's name.
    const duetos::core::AuthSessionSnapshot before = duetos::core::AuthCurrentSession();
    if (!duetos::core::AuthSnapshotOwnedByLine(before, duetos::core::AuthChannel::Local))
        return false;
    const char* name = duetos::core::AuthCurrentUserName();
    u32 i = 0;
    for (; name != nullptr && name[i] != '\0' && i + 1 < cap; ++i)
        out[i] = name[i];
    out[i] = '\0';
    const duetos::core::AuthSessionSnapshot after = duetos::core::AuthCurrentSession();
    return after.generation == before.generation && out[0] != '\0';
}

bool SaveAtomic(const char* tmp_path, const char* dst_path)
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        SerialWrite("[notes] save: no FAT32 volume mounted\n");
        return false;
    }
    // Atomic save via a temp file + rename. Window of vulnerability
    // shrinks from "delete-then-create" (where a power loss between
    // the two leaves no file at all) to "rename" (where a power
    // loss before the rename leaves the previous content intact and
    // a stale temp that the next save will overwrite). Real
    // crash safety requires a journaling FS — that's out of scope
    // for v0 — but the rename is enough to defeat the common case.
    fat::DirEntry tmp_existing;
    if (fat::Fat32LookupPath(v, tmp_path, &tmp_existing))
    {
        // Stale temp from a previous interrupted save. Drop it so
        // the create below succeeds.
        fat::Fat32DeleteAtPath(v, tmp_path);
    }
    const i64 rc = fat::Fat32CreateAtPath(v, tmp_path, g_buf, g_len);
    if (rc < 0)
    {
        SerialWrite("[notes] save: create temp failed\n");
        return false;
    }
    // Now swap the temp into place. Delete-target is required by
    // Fat32RenameAtPath's no-overwrite contract.
    fat::DirEntry existing;
    if (fat::Fat32LookupPath(v, dst_path, &existing))
    {
        if (!fat::Fat32DeleteAtPath(v, dst_path))
        {
            // Couldn't make room for the rename — leave the temp
            // around so the user / next save can recover by hand.
            SerialWrite("[notes] save: delete-existing failed; temp retained\n");
            return false;
        }
    }
    if (!fat::Fat32RenameAtPath(v, tmp_path, dst_path))
    {
        SerialWrite("[notes] save: rename temp -> document failed\n");
        return false;
    }
    g_dirty = false;
    return true;
}

} // namespace detail

bool NotesSave()
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
    // The document belongs to the desktop session's user and is saved only
    // to that user's own file (E-S7 / E-S8): with one shared NOTES.TXT,
    // Notes itself loaded the previous user's document for the next user
    // and saved over it. Notes never writes any other path, so no admin
    // rule applies here, unlike Files.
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
    if (!detail::SaveAtomic(tmp, dst))
        return false;
    SerialWrite("[notes] save: user document written (atomic via temp)\n");
    return true;
}

namespace
{

bool LoadFromPath(const char* path)
{
    char tmp[detail::kBufCap];
    u32 len = 0;
    if (!detail::StageLoadFromPath(path, tmp, detail::kBufCap, &len))
        return false;
    detail::ApplyStagedDocument(tmp, len);
    return true;
}

} // namespace

namespace detail
{

bool StageLoadFromPath(const char* path, char* out_buf, duetos::u32 out_cap, duetos::u32* out_len)
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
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
    u32 len = 0;
    for (i64 i = 0; i < n; ++i)
    {
        const char c = tmp[i];
        const u8 uc = static_cast<u8>(c);
        if (c == '\n' || (uc >= 0x20 && uc <= 0x7E))
        {
            if (len < out_cap)
            {
                out_buf[len++] = c;
            }
        }
    }
    *out_len = len;
    SerialWrite("[notes] load OK\n");
    return true;
}

void ApplyStagedDocument(const char* buf, duetos::u32 len)
{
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
        return false;
    }
    return LoadFromPath(path);
}

bool NotesLoadFile(const char* path)
{
    if (path == nullptr || path[0] == '\0')
        return false;
    return LoadFromPath(path);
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
    fat::DirEntry pre;
    if (fat::Fat32LookupPath(v, kTestFile, &pre))
    {
        // Don't trample whatever is on disk under that name.
        SerialWrite("[notes] persist self-test SKIP: NOTESST.TXT exists\n");
        return;
    }

    // Snapshot the live buffer so the round-trip on a known
    // marker doesn't disturb whatever the user (or the boot
    // greeting) seeded into Notes.
    char saved_buf[detail::kBufCap];
    const u32 saved_len = detail::g_len;
    const u32 saved_cursor = detail::g_cursor;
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
    detail::g_len = 0;
    detail::g_cursor = 0;
    const bool load_ok = LoadFromPath(kTestFile);

    bool match = save_ok && load_ok && (detail::g_len == kMarkLen);
    for (u32 i = 0; match && i < kMarkLen; ++i)
    {
        match = (detail::g_buf[i] == kMark[i]);
    }

    // Clean up the test file regardless of outcome.
    fat::Fat32DeleteAtPath(v, kTestFile);

    // Restore the pre-test buffer.
    detail::g_len = saved_len;
    detail::g_cursor = saved_cursor;
    for (u32 i = 0; i < saved_len; ++i)
    {
        detail::g_buf[i] = saved_buf[i];
    }

    if (match)
    {
        SerialWrite("[notes] persist self-test OK (save -> load round-trip)\n");
    }
    else
    {
        SerialWrite("[notes] persist self-test FAILED\n");
    }
}

} // namespace duetos::apps::notes
