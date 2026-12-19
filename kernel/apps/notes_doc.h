#pragma once

#include "util/types.h"

/*
 * Notes document identity + load filter (pure, freestanding; hosted test
 * tests/host/test_notes_doc.cpp). Included by notes_internal.h.
 *
 * UserNotes: the desktop user's own NOTES/<8 hex>.TXT (boot greeting,
 * Ctrl+N, Ctrl+O). External: anything else. An External document opened
 * from a FAT32 path (Files Enter / OPEN, a drop) is `writable`: Save writes
 * it back to that path, never into the user's own notes, and only after
 * the user confirms the overwrite. One handed over as bytes (RAM, DuetFS,
 * Trash preview), or whose path did not fit, has nowhere to go back to and
 * is read-only. `lossy`: the load dropped bytes (the file is larger than
 * the buffer, or a byte outside '\n' + 0x20..0x7E was filtered), so saving
 * writes a shortened copy; that too needs the user's confirmation.
 *
 * No state, no allocation, any context.
 */

namespace duetos::apps::notes::detail
{

enum class DocOrigin : u8
{
    UserNotes = 0,
    External = 1,
};

inline constexpr u32 kDocPathCap = 96; // an External document's path / label

struct DocState
{
    DocOrigin origin = DocOrigin::UserNotes;
    bool lossy = false;
    // External only: `path` is the whole FAT32 path the document was opened
    // from (not a label, not cut), so Save may write it back after asking.
    bool writable = false;
    // Directory-slot identity (fat32.h DirEntry) of that file when it was
    // opened or last saved; 0 = unknown. Save replaces only that incarnation
    // (with 0: no existing file at all).
    u64 slot_pos = 0;
    u64 slot_gen = 0;
    char path[kDocPathCap] = {};
};

// Bounded, always NUL-terminated. `path` may be nullptr (UserNotes). The
// result is never writable: see SetDocFile.
inline void SetDocState(DocState* d, DocOrigin origin, const char* path, bool lossy)
{
    if (d == nullptr)
    {
        return;
    }
    d->origin = origin;
    d->lossy = lossy;
    d->writable = false;
    d->slot_pos = 0;
    d->slot_gen = 0;
    u32 i = 0;
    for (; path != nullptr && path[i] != '\0' && i + 1 < kDocPathCap; ++i)
    {
        d->path[i] = path[i];
    }
    d->path[i] = '\0';
}

// An External document opened from FAT32 path `path`, the file being the
// incarnation (`slot_pos`, `slot_gen`). Writable only when the whole path
// fits: a cut path would name a different file, so that one is read-only.
inline void SetDocFile(DocState* d, const char* path, bool lossy, u64 slot_pos, u64 slot_gen)
{
    SetDocState(d, DocOrigin::External, path, lossy);
    if (d == nullptr || path == nullptr)
    {
        return;
    }
    u32 n = 0;
    while (n < kDocPathCap && path[n] != '\0')
    {
        ++n;
    }
    d->writable = n != 0 && n < kDocPathCap;
    d->slot_pos = slot_pos;
    d->slot_gen = slot_gen;
}

// True when `a` and `b` name the same document (a save confirmed in a
// dialog applies only to the document the dialog asked about).
inline bool DocSame(const DocState& a, const DocState& b)
{
    if (a.origin != b.origin || a.lossy != b.lossy || a.writable != b.writable || a.slot_pos != b.slot_pos ||
        a.slot_gen != b.slot_gen)
    {
        return false;
    }
    for (u32 i = 0; i < kDocPathCap; ++i)
    {
        if (a.path[i] != b.path[i])
        {
            return false;
        }
        if (a.path[i] == '\0')
        {
            break;
        }
    }
    return true;
}

// What Save has to do first for the live document.
enum class SaveAsk : u8
{
    None = 0,            // the user's own notes: save at once
    OverwriteFile,       // an opened file: ask, then write it back to its own path
    OverwriteLossyNotes, // the user's own notes, loaded truncated / filtered: ask first
    ReadOnly,            // nowhere to write back to (bytes, or a path that did not fit)
};

inline SaveAsk SaveNeedsAsk(const DocState& d)
{
    if (d.origin == DocOrigin::External)
    {
        return d.writable ? SaveAsk::OverwriteFile : SaveAsk::ReadOnly;
    }
    return d.lossy ? SaveAsk::OverwriteLossyNotes : SaveAsk::None;
}

// Why the unasked save (NotesSave) must not write the live document, or
// nullptr if it may. An opened file and a lossy load are written only
// through the confirmed save (SaveNeedsAsk).
inline const char* SaveRefusal(const DocState& d)
{
    if (d.origin == DocOrigin::External)
    {
        return "notes: read-only file - Ctrl+N and paste to keep a copy";
    }
    if (d.lossy)
    {
        return "notes: file was truncated or filtered on load - save refused";
    }
    return nullptr;
}

// Keep the '\n' + printable-ASCII bytes of in[0..in_len) in out[0..out_cap).
// `file_size` is the real size of the source (>= in_len when only a prefix
// was read). Returns true when anything was lost: the source is larger
// than what was read, a byte was filtered (TAB, CR, NUL, non-ASCII), or
// out_cap ran out.
inline bool FilterLoadedText(const char* in, u64 in_len, u64 file_size, char* out, u32 out_cap, u32* out_len)
{
    bool lossy = file_size > in_len;
    u32 len = 0;
    for (u64 i = 0; in != nullptr && i < in_len; ++i)
    {
        const char c = in[i];
        const u8 uc = static_cast<u8>(c);
        if (c != '\n' && (uc < 0x20 || uc > 0x7E))
        {
            lossy = true;
            continue;
        }
        if (out == nullptr || len >= out_cap)
        {
            lossy = true;
            break;
        }
        out[len++] = c;
    }
    if (out_len != nullptr)
    {
        *out_len = len;
    }
    return lossy;
}

// A load may replace the live buffer without asking only when nothing
// unsaved would be discarded. Every UI load path asks through this.
inline bool ReplaceNeedsConfirm(bool buffer_dirty)
{
    return buffer_dirty;
}

} // namespace duetos::apps::notes::detail
