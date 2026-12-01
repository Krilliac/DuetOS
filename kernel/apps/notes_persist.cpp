#include "apps/notes.h"

#include "apps/notes_internal.h"
#include "arch/x86_64/serial.h"
#include "fs/fat32.h"

/*
 * Notes — FAT32 persistence layer.
 *
 * Reads / writes the live document state defined in notes.cpp via
 * the cross-TU surface in notes_internal.h. The kernel-app context
 * has direct access to the FAT32 driver (no syscall round-trip),
 * so save / load talk to fs::fat32 directly.
 *
 * Path: `NOTES.TXT` on the FAT32 root volume (`Fat32Volume(0)`).
 * 8.3 form so v0 doesn't need LFN emission. Mirrors the convention
 * the shell-mode FAT* commands use.
 *
 * Atomicity: NotesSave is delete-then-create. v0 has no journaling
 * — a power loss between the delete and the create truncates the
 * file. Documented via // GAP marker; revisit when FS journaling
 * lands.
 *
 * Locking: callers (the Ctrl+S / Ctrl+O dispatch in main.cpp, the
 * persist self-test) hold the compositor lock when entering, same
 * discipline as NotesPasteFromClipboard.
 */

namespace duetos::apps::notes
{

bool NotesSave()
{
    namespace fat = duetos::fs::fat32;
    using duetos::arch::SerialWrite;
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v == nullptr)
    {
        SerialWrite("[notes] save: no FAT32 volume mounted\n");
        return false;
    }
    // Atomic save via NOTES.TMP + rename. Window of vulnerability
    // shrinks from "delete-then-create" (where a power loss between
    // the two leaves no file at all) to "rename" (where a power
    // loss before the rename leaves the previous content intact and
    // a stale NOTES.TMP that the next save will overwrite). Real
    // crash safety requires a journaling FS — that's out of scope
    // for v0 — but the rename is enough to defeat the common case.
    constexpr const char kTmpFile[] = "NOTES.TMP";
    fat::DirEntry tmp_existing;
    if (fat::Fat32LookupPath(v, kTmpFile, &tmp_existing))
    {
        // Stale temp from a previous interrupted save. Drop it so
        // the create below succeeds.
        fat::Fat32DeleteAtPath(v, kTmpFile);
    }
    const i64 rc = fat::Fat32CreateAtPath(v, kTmpFile, detail::g_buf, detail::g_len);
    if (rc < 0)
    {
        SerialWrite("[notes] save: create NOTES.TMP failed\n");
        return false;
    }
    // Now swap the temp into place. Delete-target is required by
    // Fat32RenameAtPath's no-overwrite contract.
    fat::DirEntry existing;
    if (fat::Fat32LookupPath(v, detail::kSaveFile, &existing))
    {
        if (!fat::Fat32DeleteAtPath(v, detail::kSaveFile))
        {
            // Couldn't make room for the rename — leave NOTES.TMP
            // around so the user / next save can recover by hand.
            SerialWrite("[notes] save: delete-existing failed; NOTES.TMP retained\n");
            return false;
        }
    }
    if (!fat::Fat32RenameAtPath(v, kTmpFile, detail::kSaveFile))
    {
        SerialWrite("[notes] save: rename NOTES.TMP -> NOTES.TXT failed\n");
        return false;
    }
    detail::g_dirty = false;
    SerialWrite("[notes] save: NOTES.TXT written (atomic via NOTES.TMP)\n");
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
    return LoadFromPath(detail::kSaveFile);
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
    fat::DirEntry pre;
    if (fat::Fat32LookupPath(v, detail::kSaveFile, &pre))
    {
        // Don't trample whatever the user has on disk.
        SerialWrite("[notes] persist self-test SKIP: NOTES.TXT exists\n");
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

    const bool save_ok = NotesSave();
    detail::g_len = 0;
    detail::g_cursor = 0;
    const bool load_ok = NotesLoad();

    bool match = save_ok && load_ok && (detail::g_len == kMarkLen);
    for (u32 i = 0; match && i < kMarkLen; ++i)
    {
        match = (detail::g_buf[i] == kMark[i]);
    }

    // Clean up the test file regardless of outcome.
    fat::Fat32DeleteAtPath(v, detail::kSaveFile);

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
