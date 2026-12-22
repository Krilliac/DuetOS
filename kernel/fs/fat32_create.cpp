/*
 * DuetOS — FAT32 filesystem driver: directory-mutation path.
 *
 * Sibling to fat32_write.cpp. Houses the public Fat32* entries
 * that grow / shrink directory contents — file create/delete and
 * dir create/delete (mkdir/rmdir) — plus their private workers
 * (CreateInDir, DeleteInDir, SeedDotEntries, PlantDirEntry,
 * DirHasOnlyDots) and the SFN/LFN encoding helpers (MakeSfn,
 * NeedsLfn, SfnChecksum, GenerateUniqueSfn, EncodeLfnFragment).
 *
 * Cross-TU helpers shared with fat32_write.cpp (FAT-table
 * mutators, on-disk dir walker, free-slot finder, path resolver)
 * come from `namespace internal_write` declared in
 * fat32_write_internal.h. Read-side primitives (g_scratch,
 * Fat32Guard, ReadFatEntry, FormatShortName, ...) come from
 * fat32_internal.h.
 */

#include "fs/fat32.h"

#include "log/klog.h"
#include "drivers/storage/block.h"
#include "fs/fat32_geometry.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_bounds.h"
#include "fs/fat32_write_internal.h"
#include "fs/quota_hooks.h"
#include "mm/kheap.h"
#include "util/compiler.h"

namespace duetos::fs::fat32
{

using namespace internal;
using namespace internal_write;

namespace
{
// Disk quota: the policy resolves the volume pointer to its registry index.
quota::QuotaHookTarget QuotaTarget(const Volume* v)
{
    return {quota::QuotaHookBackend::Fat32, 0u, v};
}
} // namespace

namespace
{

// Convert user-supplied "NAME.EXT" into the 11-byte space-padded
// uppercase 8.3 form FAT32 stores on disk. Returns true on success
// and fills `out_11`; false if the name is invalid (base > 8 chars,
// ext > 3 chars, reserved initial char 0x00 / 0xE5, or contains a
// disallowed character).
bool MakeSfn(const char* name, u8* out_11)
{
    if (name == nullptr || name[0] == 0)
        return false;
    for (u32 i = 0; i < 11; ++i)
        out_11[i] = ' ';
    // Split at the LAST '.' — FAT doesn't support multiple dots
    // (spec forbids them in SFN), but users may type "a.b.c". We
    // reject multi-dot for now; operator can rename.
    u32 dot_pos = 0xFFFFFFFFu;
    u32 n = 0;
    while (name[n] != 0)
        ++n;
    for (u32 i = 0; i < n; ++i)
    {
        if (name[i] == '.')
        {
            if (dot_pos != 0xFFFFFFFFu)
                return false; // multiple dots
            dot_pos = i;
        }
    }
    const u32 base_len = (dot_pos == 0xFFFFFFFFu) ? n : dot_pos;
    const u32 ext_len = (dot_pos == 0xFFFFFFFFu) ? 0 : (n - dot_pos - 1);
    if (base_len == 0 || base_len > 8 || ext_len > 3)
        return false;

    auto to_sfn_char = [](char c) -> int
    {
        if (c >= 'a' && c <= 'z')
            c = static_cast<char>(c - 32);
        // Permitted: A-Z 0-9 and "!#$%&'()-@^_`{}~" (subset; spec is
        // wider). Space inside a name is not allowed — would confuse
        // the padding.
        if (c >= 'A' && c <= 'Z')
            return static_cast<u8>(c);
        if (c >= '0' && c <= '9')
            return static_cast<u8>(c);
        const char kExtra[] = "!#$%&'()-@^_`{}~";
        for (u32 i = 0; kExtra[i] != 0; ++i)
            if (c == kExtra[i])
                return static_cast<u8>(c);
        return -1;
    };

    for (u32 i = 0; i < base_len; ++i)
    {
        const int ch = to_sfn_char(name[i]);
        if (ch < 0)
            return false;
        out_11[i] = static_cast<u8>(ch);
    }
    for (u32 i = 0; i < ext_len; ++i)
    {
        const int ch = to_sfn_char(name[dot_pos + 1 + i]);
        if (ch < 0)
            return false;
        out_11[8 + i] = static_cast<u8>(ch);
    }
    // Spec forbids 0x00 / 0xE5 as the first byte — 0xE5 collides
    // with the deletion marker; 0x05 is the escape in the SFN
    // record for a legitimate 0xE5 first char. v0 rejects rather
    // than escaping.
    if (out_11[0] == 0x00 || out_11[0] == 0xE5)
        return false;
    return true;
}

bool IsSfnSafeUpperChar(char c)
{
    if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return true;
    const char kExtra[] = "!#$%&'()-@^_`{}~";
    for (u32 i = 0; kExtra[i] != 0; ++i)
    {
        if (c == kExtra[i])
            return true;
    }
    return false;
}

// Validate a single FAT32 directory-entry basename before attempting SFN or
// LFN emission. Rejects empty, oversized (> 127 chars), dot-only / space-only
// names (including "." and ".."), control bytes (< 0x20), and FAT-reserved
// path/wildcard characters.
bool IsValidFatName(const char* name)
{
    if (name == nullptr || name[0] == 0)
        return false;
    u32 n = 0;
    bool has_non_dot_space = false;
    while (name[n] != 0)
    {
        if (n >= sizeof(DirEntry::name) - 1)
            return false;
        const char c = name[n];
        const u8 uc = static_cast<u8>(c);
        if (uc < 0x20 || c == '/' || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' ||
            c == '>' || c == '|')
        {
            return false;
        }
        if (c != '.' && c != ' ')
            has_non_dot_space = true;
        ++n;
    }
    return has_non_dot_space;
}

// Detects whether an input name requires an LFN sequence to
// round-trip losslessly: any lowercase, any multi-dot, leading or
// trailing dot, any length > 8 base or > 3 ext, or any char outside
// the strict uppercase SFN character set. If this returns false (on
// a name that passed IsValidFatName), MakeSfn succeeds and the input
// round-trips identically in 8.3 form.
bool NeedsLfn(const char* name)
{
    if (name == nullptr || name[0] == 0)
        return false;
    if (static_cast<u8>(name[0]) == 0xE5)
        return true;
    u32 n = 0;
    u32 dot_count = 0;
    u32 dot_pos = 0xFFFFFFFFu;
    while (name[n] != 0)
    {
        const char c = name[n];
        if (c >= 'a' && c <= 'z')
            return true;
        if (c == '.')
        {
            ++dot_count;
            if (dot_count > 1)
                return true;
            dot_pos = n;
        }
        else if (!IsSfnSafeUpperChar(c))
        {
            return true;
        }
        ++n;
    }
    const u32 base_len = (dot_pos == 0xFFFFFFFFu) ? n : dot_pos;
    const u32 ext_len = (dot_pos == 0xFFFFFFFFu) ? 0 : (n - dot_pos - 1);
    if (base_len == 0 || base_len > 8 || ext_len > 3)
        return true;
    if (dot_pos != 0xFFFFFFFFu && ext_len == 0)
        return true; // trailing dot ("FOO.") needs LFN to preserve the dot
    return false;
}

// FAT LFN checksum of the 11-byte SFN — delegates to the shared
// directory-side helper so reader and writer can never drift.
u8 SfnChecksum(const u8* sfn11)
{
    return ComputeLfnChecksum(sfn11);
}

// True via `*out_exists` iff `dir_cluster` already contains a live
// on-disk directory entry whose raw 11-byte SFN equals `sfn11`.
// Compares raw on-disk SFN bytes rather than LFN-decoded DirEntry::name
// so sibling LFN entries cannot collide on the same short alias (e.g.
// two siblings both receiving "MATERI~1"). `skip_slot` (a DirEntry::slot_pos,
// 0 = none) is a record that does not count. Returns false on I/O error.
bool SfnExistsInDir(const Volume& v, u32 dir_cluster, const u8 sfn11[11], bool* out_exists, u64 skip_slot = 0)
{
    if (out_exists == nullptr)
        return false;
    struct Ctx
    {
        const Volume* v;
        const u8* want;
        u64 skip_slot;
        bool found;
    };
    Ctx ctx{&v, sfn11, skip_slot, false};
    if (!WalkDirOnDisk(
            v, dir_cluster,
            [](u64 lba, u32 off, const u8* raw, const DirEntry& /*e*/, void* cx) -> bool
            {
                auto* c = static_cast<Ctx*>(cx);
                if (c->skip_slot != 0 && Fat32SlotPosition(*c->v, lba, off) == c->skip_slot)
                    return true;
                for (u32 i = 0; i < 11; ++i)
                {
                    if (raw[i] != c->want[i])
                        return true;
                }
                c->found = true;
                return false;
            },
            &ctx))
    {
        return false;
    }
    *out_exists = ctx.found;
    return true;
}

// Generate a unique "BASE~N.EXT" short name for the given long
// name within `dir_cluster`. Picks up to 6 SFN-legal characters
// of the base and up to 3 of the extension, then tries numeric
// tails 1..999 checking raw on-disk 11-byte SFN uniqueness.
// Returns false on I/O error or if all 999 tails are exhausted.
DUETOS_NO_SANITIZE_WRAP bool GenerateUniqueSfn(const Volume& v, u32 dir_cluster, const char* long_name, u8* out_sfn_11)
{
    auto sfn_safe = [](char c) -> int
    {
        if (c >= 'a' && c <= 'z')
            c = static_cast<char>(c - 32);
        if (IsSfnSafeUpperChar(c))
            return static_cast<u8>(c);
        return -1;
    };

    u32 n = 0;
    while (long_name[n] != 0)
        ++n;
    // Skip leading dots when separating base and extension so dotfiles
    // like ".godot" derive base="GODOT" instead of empty base + ext="GOD".
    u32 name_start = 0;
    while (name_start < n && long_name[name_start] == '.')
        ++name_start;
    u32 last_dot = 0xFFFFFFFFu;
    for (u32 i = n; i-- > name_start;)
    {
        if (long_name[i] == '.')
        {
            last_dot = i;
            break;
        }
    }
    const u32 base_end = (last_dot == 0xFFFFFFFFu) ? n : last_dot;

    // Pack first 6 safe chars of base.
    u8 base_chars[6];
    u32 bi = 0;
    for (u32 i = name_start; i < base_end && bi < 6; ++i)
    {
        const int c = sfn_safe(long_name[i]);
        if (c < 0)
            continue;
        base_chars[bi++] = static_cast<u8>(c);
    }
    // Ext: first 3 safe chars after last '.'.
    u8 ext_chars[3] = {' ', ' ', ' '};
    u32 ei = 0;
    if (last_dot != 0xFFFFFFFFu)
    {
        for (u32 i = last_dot + 1; i < n && ei < 3; ++i)
        {
            const int c = sfn_safe(long_name[i]);
            if (c < 0)
                continue;
            ext_chars[ei++] = static_cast<u8>(c);
        }
    }
    // Guarantee a valid non-empty SFN base even for valid LFNs made solely
    // of non-SFN characters (e.g. "+++" or spaces).
    if (bi == 0)
    {
        base_chars[0] = '_';
        bi = 1;
    }

    for (u32 tail = 1; tail <= 999; ++tail)
    {
        for (u32 i = 0; i < 11; ++i)
            out_sfn_11[i] = ' ';
        const u32 max_base = (tail < 10) ? 6u : ((tail < 100) ? 5u : 4u);
        const u32 use_base = (bi < max_base) ? bi : max_base;
        for (u32 i = 0; i < use_base; ++i)
            out_sfn_11[i] = base_chars[i];
        u32 pos = use_base;
        out_sfn_11[pos++] = '~';
        if (tail >= 100)
            out_sfn_11[pos++] = static_cast<u8>('0' + (tail / 100));
        if (tail >= 10)
            out_sfn_11[pos++] = static_cast<u8>('0' + ((tail / 10) % 10));
        out_sfn_11[pos++] = static_cast<u8>('0' + (tail % 10));
        for (u32 i = 0; i < 3; ++i)
            out_sfn_11[8 + i] = ext_chars[i];

        bool exists = false;
        if (!SfnExistsInDir(v, dir_cluster, out_sfn_11, &exists))
            return false; // I/O error — fail closed
        if (!exists)
            return true; // unused on-disk SFN tail found
    }
    return false;
}

// Encode one LFN fragment into `out_32`. `chunk` holds up to 13
// ASCII chars; chunks shorter than 13 get a 0x0000 terminator at
// position `chunk_len` and 0xFFFF padding beyond.
void EncodeLfnFragment(const char* chunk, u32 chunk_len, u8 ordinal, bool is_last, u8 checksum, u8* out_32)
{
    VZero(out_32, 32);
    out_32[0] = static_cast<u8>(is_last ? (ordinal | 0x40) : ordinal);
    out_32[11] = 0x0F; // LFN attr
    out_32[12] = 0;
    out_32[13] = checksum;
    out_32[26] = 0; // cluster must be 0
    out_32[27] = 0;
    static constexpr u32 kLfnOffs[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
    bool past_terminator = false;
    for (u32 i = 0; i < 13; ++i)
    {
        const u32 o = kLfnOffs[i];
        if (i < chunk_len)
        {
            const u8 c = static_cast<u8>(chunk[i]);
            out_32[o] = c;
            out_32[o + 1] = 0;
        }
        else if (!past_terminator && i == chunk_len)
        {
            out_32[o] = 0x00;
            out_32[o + 1] = 0x00;
            past_terminator = true;
        }
        else
        {
            out_32[o] = 0xFF;
            out_32[o + 1] = 0xFF;
        }
    }
}

i64 CreateInDir(const Volume* v, u32 dir_cluster, const char* name, const void* buf, u64 len)
{
    if (v == nullptr || v->read_only || !IsValidFatName(name))
        return -1;
    if (!ValidateGeometry(*v))
        return -1;
    if (buf == nullptr && len != 0)
        return -1;
    if (len > 0xFFFFFFFFu)
        return -1;

    u8* const scratch = VolumeScratch(v);

    // Decide which directory-entry layout to use: plain SFN (fast
    // path for clean 8.3 uppercase names) or LFN sequence + SFN
    // fallback (long, mixed-case, or non-ASCII-safe names).
    const bool use_lfn = NeedsLfn(name);
    u8 sfn[11];
    u32 lfn_frag_count = 0;
    u32 long_len = 0;
    if (!use_lfn)
    {
        if (!MakeSfn(name, sfn))
            return -1;
        char human[13];
        FormatShortName(sfn, human);
        DirEntry tmp;
        if (FindInDirByName(*v, dir_cluster, human, &tmp) != DirFind::Absent)
            return -1; // duplicate visible name, or I/O error (never "absent")
        bool sfn_exists = false;
        if (!SfnExistsInDir(*v, dir_cluster, sfn, &sfn_exists) || sfn_exists)
            return -1; // duplicate on-disk SFN or I/O error
    }
    else
    {
        while (name[long_len] != 0)
            ++long_len;
        if (long_len > 127)
            return -1; // exceeds DirEntry::name capacity
        // LFN duplicate check via full-name walk — walker already
        // emits the long name in DirEntry.name.
        DirEntry tmp;
        if (FindInDirByName(*v, dir_cluster, name, &tmp) != DirFind::Absent)
            return -1;
        if (!GenerateUniqueSfn(*v, dir_cluster, name, sfn))
            return -1;
        lfn_frag_count = (long_len + 12) / 13;
        if (lfn_frag_count == 0 || lfn_frag_count > 20)
            return -1;
    }

    // Reserve (lfn_frag_count + 1) consecutive slots — ReserveRunInDir
    // reuses contiguous 0xE5 runs, uses 0x00 tail space, and grows the
    // directory cluster chain when full (for both SFN and LFN entries).
    u64 slot_lba = 0;
    u32 slot_off = 0;
    const u32 slots_needed = lfn_frag_count + 1;
    if (!ReserveRunInDir(*v, dir_cluster, slots_needed, &slot_lba, &slot_off))
        return -1;

    // Allocate + populate content clusters.
    FreshChain content{};
    if (len > 0 && !Fat32BuildChain(*v, static_cast<const u8*>(buf), len, &content))
        return -1;
    const u32 first_cluster = content.first;

    // I1: the data clusters, their FAT marks and chain links are durable
    // before the record that publishes them is written (a write cache may
    // otherwise persist the record without them: a record over free
    // clusters that the next allocation hands to another file).
    if (first_cluster != 0 && !Fat32Barrier(*v))
    {
        (void)FreeClusterChain(*v, first_cluster);
        return -1;
    }

    // Write the entry records. For LFN case, write `lfn_frag_count`
    // fragments (highest ordinal first on disk) followed by the
    // SFN; the SFN sits slot_off + lfn_frag_count * 32 bytes in.
    // All records live inside one sector (guaranteed by
    // FindFreeRunInDir for the common v0 case with ≤ 16 slots
    // per sector).
    if (VolumeBlockRead(*v, slot_lba, 1, scratch) != 0)
    {
        if (first_cluster != 0)
            FreeClusterChain(*v, first_cluster);
        return -1;
    }
    bool consumed_eod = false;
    for (u32 s = 0; s < slots_needed; ++s)
    {
        if (scratch[slot_off + s * 32] == 0x00)
        {
            consumed_eod = true;
            break;
        }
    }
    if (use_lfn)
    {
        const u8 chk = SfnChecksum(sfn);
        for (u32 i = 0; i < lfn_frag_count; ++i)
        {
            const u32 ord = lfn_frag_count - i;
            const bool is_last_piece = (i == 0);
            const u32 chunk_start = (ord - 1) * 13;
            u32 chunk_len = 0;
            while (chunk_len < 13 && chunk_start + chunk_len < long_len)
                ++chunk_len;
            u8* rec = scratch + slot_off + i * 32;
            EncodeLfnFragment(name + chunk_start, chunk_len, static_cast<u8>(ord), is_last_piece, chk, rec);
        }
    }
    u8* rec = scratch + slot_off + lfn_frag_count * 32;
    // A new file incarnation takes this slot: give it a fresh generation so
    // no identity cached for an earlier occupant can match it.
    (void)Fat32SlotGenerationBump(*v, Fat32SlotPosition(*v, slot_lba, slot_off + lfn_frag_count * 32));
    VZero(rec, 32);
    for (u32 i = 0; i < 11; ++i)
        rec[i] = sfn[i];
    rec[11] = 0x20; // ATTR_ARCHIVE
    rec[26] = static_cast<u8>(first_cluster & 0xFF);
    rec[27] = static_cast<u8>((first_cluster >> 8) & 0xFF);
    rec[20] = static_cast<u8>((first_cluster >> 16) & 0xFF);
    rec[21] = static_cast<u8>((first_cluster >> 24) & 0xFF);
    const u32 size32 = static_cast<u32>(len);
    rec[28] = static_cast<u8>(size32 & 0xFF);
    rec[29] = static_cast<u8>((size32 >> 8) & 0xFF);
    rec[30] = static_cast<u8>((size32 >> 16) & 0xFF);
    rec[31] = static_cast<u8>((size32 >> 24) & 0xFF);
    const u32 past_end = slot_off + slots_needed * 32;
    if (consumed_eod && past_end + 32 <= v->bytes_per_sector)
    {
        scratch[past_end] = 0x00;
    }
    if (VolumeBlockWrite(*v, slot_lba, 1, scratch) != 0)
    {
        // The failed write may still reach the media (a timeout): the record
        // may name the chain, so freeing it could alias a later file. Leak.
        if (first_cluster != 0)
            Fat32LeakUnpublished(*v, first_cluster, "create: record write failed");
        return -1;
    }

    if (dir_cluster == v->root_cluster)
    {
        Volume* vm = const_cast<Volume*>(v);
        WalkRootIntoSnapshot(*vm, vm->root_cluster);
    }
    return static_cast<i64>(len);
}

// Remove `name` from `dir_cluster`. `moving` = the record is being moved by
// a rename (its chain now belongs to the new record): never free the chain.
// Otherwise a file still referenced by an open description / mapping becomes
// an orphan (record removed, chain kept until the last holder is gone; see
// Fat32TrackDeleteKeepsChain) -- POSIX unlink-while-open semantics.
// A directory is refused unless `empty_dir` says that the caller found it empty
// under the same guard hold: freeing one that holds files leaks their clusters,
// and open files would keep naming record slots inside a cluster that the next
// allocation hands to file data.
bool DeleteInDir(const Volume* v, u32 dir_cluster, const char* name, bool moving = false, bool empty_dir = false)
{
    if (v == nullptr || v->read_only || name == nullptr)
        return false;
    if (!ValidateGeometry(*v))
        return false;
    struct FindCtx
    {
        const char* want;
        u64 lba;
        u32 off;
        u32 first_cluster;
        u32 size;
        u8 attributes;
        bool found;
    };
    FindCtx fc{name, 0, 0, 0, 0, 0, false};
    WalkDirOnDisk(
        *v, dir_cluster,
        [](u64 lba, u32 off, const u8* raw, const DirEntry& e, void* cx) -> bool
        {
            auto* c = static_cast<FindCtx*>(cx);
            if (NameIEqual(e.name, c->want))
            {
                c->lba = lba;
                c->off = off;
                c->first_cluster = e.first_cluster;
                c->size = e.size_bytes;
                c->attributes = e.attributes;
                c->found = true;
                (void)raw;
                return false;
            }
            return true;
        },
        &fc);
    if (!fc.found)
        return false;
    if ((fc.attributes & 0x10) != 0 && !moving && !empty_dir)
        return false;

    // Durable order (fat32_write_internal.h I2): W record 0xE5 -> F -> zero
    // the chain's FAT entries -> F -> discard (Fat32ReleaseChain does the
    // part after the record). A crash anywhere leaves the intact file, or no
    // record plus (partially) leaked clusters - never a live record over
    // freed clusters, which the next allocation would hand to another file
    // (a cross-link: the next delete of that record frees the other file).
    //
    // The identity is captured before the write and tracking state is only
    // touched after it succeeded: a failed write leaves the file exactly as
    // it was (same slot generation, no orphan row whose later reap would free
    // the chain of a record that is still live).
    const u64 slot_pos = Fat32SlotPosition(*v, fc.lba, fc.off);
    const u64 slot_gen = Fat32SlotGeneration(*v, slot_pos);
    if (!RetireRecordOnDisk(*v, fc.lba, fc.off))
        return false;

    // The record is gone. A referenced file keeps its chain as an orphan
    // (POSIX unlink-while-open); a moved record's chain belongs to its new
    // record. Then retire the slot's identity (holders of a moved / orphaned
    // file resolve it through the forward / orphan tables, never this slot).
    const bool keep_chain =
        moving || Fat32TrackDeleteKeepsChain(*v, slot_pos, slot_gen, fc.first_cluster, fc.size, fc.attributes);
    (void)Fat32SlotGenerationBump(*v, slot_pos);
    if (!keep_chain && fc.first_cluster >= 2)
        Fat32ReleaseChain(*v, fc.first_cluster);
    // An orphan's blocks are refunded when its chain is freed.
    if (!moving)
        quota::QuotaHookRelease(QuotaTarget(v), quota::kQuotaCallerUid, 1u, keep_chain ? 0u : fc.size, 0u);

    if (dir_cluster == v->root_cluster)
    {
        Volume* vm = const_cast<Volume*>(v);
        WalkRootIntoSnapshot(*vm, vm->root_cluster);
    }
    return true;
}


// Plant the "." and ".." synthetic entries at the start of a new
// directory's cluster. Per FAT32 spec:
//   "." entry's first_cluster = the new directory's own cluster
//   ".." entry's first_cluster = the parent directory's cluster,
//        except when the parent is the root, where it must be 0.
bool SeedDotEntries(const Volume& v, u32 new_dir_cluster, u32 parent_cluster)
{
    if (!ZeroCluster(v, new_dir_cluster))
        return false;
    u8* const scratch = VolumeScratch(&v);
    // One sector of the new cluster = first two 32-B records.
    const u64 lba = u64(v.data_start_sector) + u64(new_dir_cluster - 2) * u64(v.sectors_per_cluster);
    VZero(scratch, v.bytes_per_sector);

    u8* dot = scratch;
    for (u32 i = 0; i < 11; ++i)
        dot[i] = ' ';
    dot[0] = '.';
    dot[11] = 0x10; // ATTR_DIRECTORY
    dot[26] = static_cast<u8>(new_dir_cluster & 0xFF);
    dot[27] = static_cast<u8>((new_dir_cluster >> 8) & 0xFF);
    dot[20] = static_cast<u8>((new_dir_cluster >> 16) & 0xFF);
    dot[21] = static_cast<u8>((new_dir_cluster >> 24) & 0xFF);

    u8* dotdot = scratch + 32;
    for (u32 i = 0; i < 11; ++i)
        dotdot[i] = ' ';
    dotdot[0] = '.';
    dotdot[1] = '.';
    dotdot[11] = 0x10;
    const u32 dotdot_cluster = (parent_cluster == v.root_cluster) ? 0 : parent_cluster;
    dotdot[26] = static_cast<u8>(dotdot_cluster & 0xFF);
    dotdot[27] = static_cast<u8>((dotdot_cluster >> 8) & 0xFF);
    dotdot[20] = static_cast<u8>((dotdot_cluster >> 16) & 0xFF);
    dotdot[21] = static_cast<u8>((dotdot_cluster >> 24) & 0xFF);

    return VolumeBlockWrite(v, lba, 1, scratch) == 0;
}

// Write a directory-slot SFN (+ optional LFN fragments) that
// describes an existing new entry (cluster already allocated,
// content already populated). Shared between file-create and
// mkdir, factored out because their only difference is the
// attribute byte.
// `record_write_issued` (optional) reports whether the failing call got as
// far as issuing the record write: a failed write may still reach the media
// (a timeout), so the caller must then treat `first_cluster` as published.
// `move` (optional): the record is the new one of a move, see PlantMove.
struct PlantMove
{
    u64 from_slot;  // in: the old record; its own names do not count as taken
    const u8* from; // in: that record's 32 bytes: times are copied from it
    u64 lba;        // out: where the new record was written
    u32 off;
};

bool PlantDirEntry(const Volume& v, u32 dir_cluster, const char* name, u32 first_cluster, u32 size, u8 attributes,
                   bool* record_write_issued = nullptr, PlantMove* move = nullptr)
{
    const auto name_free = [&](const char* want)
    {
        DirEntry tmp;
        const DirFind f = FindInDirByName(v, dir_cluster, want, &tmp);
        return f == DirFind::Absent || (f == DirFind::Found && move != nullptr && tmp.slot_pos == move->from_slot);
    };
    if (record_write_issued != nullptr)
        *record_write_issued = false;
    if (!IsValidFatName(name))
        return false;
    const bool use_lfn = NeedsLfn(name);
    u8 sfn[11];
    u32 lfn_frag_count = 0;
    u32 long_len = 0;
    if (!use_lfn)
    {
        if (!MakeSfn(name, sfn))
            return false;
        char human[13];
        FormatShortName(sfn, human);
        if (!name_free(human))
            return false;
        bool sfn_exists = false;
        if (!SfnExistsInDir(v, dir_cluster, sfn, &sfn_exists, move != nullptr ? move->from_slot : 0) || sfn_exists)
            return false;
    }
    else
    {
        while (name[long_len] != 0)
            ++long_len;
        if (long_len > 127)
            return false;
        if (!name_free(name))
            return false;
        if (!GenerateUniqueSfn(v, dir_cluster, name, sfn))
            return false;
        lfn_frag_count = (long_len + 12) / 13;
        if (lfn_frag_count == 0 || lfn_frag_count > 20)
            return false;
    }

    u64 slot_lba = 0;
    u32 slot_off = 0;
    const u32 slots_needed = lfn_frag_count + 1;
    if (!ReserveRunInDir(v, dir_cluster, slots_needed, &slot_lba, &slot_off))
        return false;
    u8* const scratch = VolumeScratch(&v);
    if (VolumeBlockRead(v, slot_lba, 1, scratch) != 0)
        return false;
    bool consumed_eod = false;
    for (u32 s = 0; s < slots_needed; ++s)
    {
        if (scratch[slot_off + s * 32] == 0x00)
        {
            consumed_eod = true;
            break;
        }
    }
    if (use_lfn)
    {
        const u8 chk = SfnChecksum(sfn);
        for (u32 i = 0; i < lfn_frag_count; ++i)
        {
            const u32 ord = lfn_frag_count - i;
            const bool is_last_piece = (i == 0);
            const u32 chunk_start = (ord - 1) * 13;
            u32 chunk_len = 0;
            while (chunk_len < 13 && chunk_start + chunk_len < long_len)
                ++chunk_len;
            u8* rec = scratch + slot_off + i * 32;
            EncodeLfnFragment(name + chunk_start, chunk_len, static_cast<u8>(ord), is_last_piece, chk, rec);
        }
    }
    u8* rec = scratch + slot_off + lfn_frag_count * 32;
    (void)Fat32SlotGenerationBump(v, Fat32SlotPosition(v, slot_lba, slot_off + lfn_frag_count * 32));
    VZero(rec, 32);
    for (u32 i = 0; i < 11; ++i)
        rec[i] = sfn[i];
    rec[11] = attributes;
    rec[26] = static_cast<u8>(first_cluster & 0xFF);
    rec[27] = static_cast<u8>((first_cluster >> 8) & 0xFF);
    rec[20] = static_cast<u8>((first_cluster >> 16) & 0xFF);
    rec[21] = static_cast<u8>((first_cluster >> 24) & 0xFF);
    rec[28] = static_cast<u8>(size & 0xFF);
    rec[29] = static_cast<u8>((size >> 8) & 0xFF);
    rec[30] = static_cast<u8>((size >> 16) & 0xFF);
    rec[31] = static_cast<u8>((size >> 24) & 0xFF);
    if (move != nullptr)
    {
        for (u32 i = 13; i < 20; ++i) // creation and last-access times
            rec[i] = move->from[i];
        for (u32 i = 22; i < 26; ++i) // write time
            rec[i] = move->from[i];
        move->lba = slot_lba;
        move->off = slot_off + lfn_frag_count * 32;
    }
    const u32 past_end = slot_off + slots_needed * 32;
    if (consumed_eod && past_end + 32 <= v.bytes_per_sector)
    {
        scratch[past_end] = 0x00;
    }
    if (record_write_issued != nullptr)
        *record_write_issued = true;
    return VolumeBlockWrite(v, slot_lba, 1, scratch) == 0;
}

// True when the FAT has no free entry; false when it has one or cannot be
// read. Reads the whole FAT of a full volume: failure paths only. Caller
// holds the volume guard; uses the volume scratch.
bool AllClustersInUse(const Volume& v)
{
    if (!ValidateGeometry(v))
        return false;
    const u32 cap = internal::CheckedAllocClusterCap(v.bytes_per_sector, v.fat_size_sectors, v.total_sectors,
                                                     v.data_start_sector, v.sectors_per_cluster);
    const u32 per_sector = v.bytes_per_sector / 4;
    u8* const scratch = VolumeScratch(&v);
    for (u32 cluster = 2; cluster < cap; ++cluster)
    {
        const u32 slot = cluster % per_sector;
        if ((slot == 0 || cluster == 2) &&
            VolumeBlockRead(v, u64(v.reserved_sectors) + cluster / per_sector, 1, scratch) != 0)
            return false;
        // The root's own entry can be clear on tiny images (AllocateFreeCluster).
        if ((LeU32(scratch + slot * 4) & 0x0FFFFFFFu) == 0 && cluster != v.root_cluster)
            return false;
    }
    return cap > 2;
}

// True if a directory's cluster chain contains ANY entry beyond
// the "." / ".." synthetic pair. Used by rmdir to enforce the
// "must be empty" precondition. False when the walk fails (a sector or
// FAT link read error, an invalid link, an over-long chain): rmdir frees
// the chain, so "empty" must never be concluded from a truncated walk.
// WalkDirOnDisk (whole chain, 2 MiB bound; past it is an error)
// for the same reason.
bool DirHasOnlyDots(const Volume& v, u32 dir_cluster)
{
    struct Ctx
    {
        bool only_dots;
    };
    Ctx ctx{true};
    const bool walk_ok = WalkDirOnDisk(
        v, dir_cluster,
        [](u64 /*lba*/, u32 /*off*/, const u8* /*raw*/, const DirEntry& /*e*/, void* cx) -> bool
        {
            auto* c = static_cast<Ctx*>(cx);
            // Walker already filters dot entries, so any surviving
            // visit is a real entry — directory is not empty.
            c->only_dots = false;
            return false;
        },
        &ctx);
    return walk_ok && ctx.only_dots;
}

} // namespace

i64 Fat32CreateInRoot(const Volume* v, const char* name, const void* buf, u64 len)
{
    if (v == nullptr)
        return -1;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return -1;
    if (Fat32ReservedPathRefused(*v, name))
        return -1;
    quota::QuotaHookReservation inode(QuotaTarget(v), 1u, 0u, 0u);
    if (!inode.Ok())
        return -1;
    internal::Fat32InvalidatePathCache(v);
    const i64 rc = CreateInDir(v, v->root_cluster, name, buf, len);
    if (rc >= 0)
    {
        inode.Keep();
        internal::Fat32InvalidatePathCache(v);
    }
    return rc;
}

i64 Fat32CreateAtPath(const Volume* v, const char* path, const void* buf, u64 len)
{
    if (v == nullptr || path == nullptr)
        return -1;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return -1;
    if (Fat32ReservedPathRefused(*v, path))
        return -1;
    internal::Fat32InvalidatePathCache(v);
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return -1;
    quota::QuotaHookReservation inode(QuotaTarget(v), 1u, 0u, 0u);
    if (!inode.Ok())
        return -1;
    const i64 rc = CreateInDir(v, parent_cluster, basename, buf, len);
    if (rc >= 0)
    {
        inode.Keep();
        internal::Fat32InvalidatePathCache(v);
    }
    return rc;
}

Fat32CreateStatus Fat32CreateEmptyAtPath(const Volume* v, const char* path, DirEntry* out)
{
    if (v == nullptr || path == nullptr || out == nullptr)
        return Fat32CreateStatus::Io;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v))
        return Fat32CreateStatus::Io;
    if (v->read_only)
        return Fat32CreateStatus::ReadOnly;
    if (Fat32ReservedPathRefused(*v, path))
        return Fat32CreateStatus::Refused;
    internal::Fat32InvalidatePathCache(v);
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return Fat32CreateStatus::NoParent;
    if (!IsValidFatName(basename))
        return Fat32CreateStatus::BadName;
    const DirFind before = FindInDirByName(*v, parent_cluster, basename, out);
    if (before != DirFind::Absent)
        return before == DirFind::Found ? Fat32CreateStatus::Exists : Fat32CreateStatus::Io;
    quota::QuotaHookReservation inode(QuotaTarget(v), 1u, 0u, 0u);
    if (!inode.Ok())
        return Fat32CreateStatus::OverQuota;
    const bool created = CreateInDir(v, parent_cluster, basename, nullptr, 0) >= 0;
    internal::Fat32InvalidatePathCache(v);
    if (created)
    {
        inode.Keep();
        return FindInDirByName(*v, parent_cluster, basename, out) == DirFind::Found ? Fat32CreateStatus::Created
                                                                                    : Fat32CreateStatus::Io;
    }
    // An empty file needs a cluster only to grow its directory: with none
    // free that is why it failed.
    return AllClustersInUse(*v) ? Fat32CreateStatus::NoSpace : Fat32CreateStatus::Io;
}

bool Fat32DeleteInRoot(const Volume* v, const char* name)
{
    if (v == nullptr)
        return false;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return false;
    if (Fat32ReservedPathRefused(*v, name))
        return false;
    internal::Fat32InvalidatePathCache(v);
    if (!DeleteInDir(v, v->root_cluster, name))
        return false;
    internal::Fat32InvalidatePathCache(v);
    (void)Fat32Barrier(*v); // trailing: a failure WARNs and blocks the clean unmount
    return true;
}

bool Fat32DeleteAtPath(const Volume* v, const char* path)
{
    if (v == nullptr || path == nullptr)
        return false;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return false;
    if (Fat32ReservedPathRefused(*v, path))
        return false;
    internal::Fat32InvalidatePathCache(v);
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return false;
    if (!DeleteInDir(v, parent_cluster, basename))
        return false;
    internal::Fat32InvalidatePathCache(v);
    // Lazy reap point: orphans / forwards whose holders are gone.
    Fat32TrackReapLocked(*v);
    (void)Fat32Barrier(*v); // trailing: a failure WARNs and blocks the clean unmount
    return true;
}

bool Fat32MkdirAtPath(const Volume* v, const char* path)
{
    if (v == nullptr || path == nullptr)
        return false;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v) || !ValidateGeometry(*v))
        return false;
    if (Fat32ReservedPathRefused(*v, path))
        return false;
    internal::Fat32InvalidatePathCache(v);
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return false;
    quota::QuotaHookReservation inode(QuotaTarget(v), 1u, 0u, 0u);
    if (!inode.Ok())
        return false;

    const u32 new_cluster = AllocateFreeCluster(*v);
    if (new_cluster == 0)
        return false;
    // I1: the seeded cluster and its EOC mark are durable before the
    // directory record publishes it.
    if (!SeedDotEntries(*v, new_cluster, parent_cluster) || !Fat32Barrier(*v))
    {
        FreeClusterChain(*v, new_cluster);
        return false;
    }

    bool record_issued = false;
    if (!PlantDirEntry(*v, parent_cluster, basename, new_cluster, 0, /*attrs=*/0x10, &record_issued))
    {
        // Free only when the record write was never issued.
        if (record_issued)
            Fat32LeakUnpublished(*v, new_cluster, "mkdir: record write failed");
        else
            FreeClusterChain(*v, new_cluster);
        return false;
    }
    if (parent_cluster == v->root_cluster)
    {
        Volume* vm = const_cast<Volume*>(v);
        WalkRootIntoSnapshot(*vm, vm->root_cluster);
    }
    inode.Keep();
    internal::Fat32InvalidatePathCache(v);
    (void)Fat32Barrier(*v); // trailing: a failure WARNs and blocks the clean unmount
    return true;
}

bool Fat32RmdirAtPath(const Volume* v, const char* path)
{
    if (v == nullptr || path == nullptr)
        return false;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v) || !ValidateGeometry(*v))
        return false;
    if (Fat32ReservedPathRefused(*v, path))
        return false;
    internal::Fat32InvalidatePathCache(v);
    u32 parent_cluster = 0;
    char basename[128];
    if (!ResolveParentDir(*v, path, &parent_cluster, basename, sizeof(basename)))
        return false;
    DirEntry target;
    if (FindInDirByName(*v, parent_cluster, basename, &target) != DirFind::Found)
        return false;
    if ((target.attributes & 0x10) == 0)
        return false; // not a directory
    if (!DirHasOnlyDots(*v, target.first_cluster))
        return false; // not empty, or its chain could not be read
    if (!DeleteInDir(v, parent_cluster, basename, /*moving=*/false, /*empty_dir=*/true))
        return false;
    internal::Fat32InvalidatePathCache(v);
    (void)Fat32Barrier(*v); // trailing: a failure WARNs and blocks the clean unmount
    return true;
}

Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume* v, const char* final_path, const char* staging_path,
                                                   const void* buf, u64 len)
{
    if (v == nullptr || final_path == nullptr || staging_path == nullptr || (buf == nullptr && len != 0))
        return Fat32ReplaceStatus::Invalid;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return Fat32ReplaceStatus::Invalid;
    // Nothing is touched yet, so a refusal reports the old final as preserved.
    if (Fat32ReservedPathRefused(*v, final_path) || Fat32ReservedPathRefused(*v, staging_path))
        return Fat32ReplaceStatus::OldPreserved;
    internal::Fat32InvalidatePathCache(v);

    auto next_canon_seg = [](const char*& p, const char*& seg_out, u32& len_out) -> bool
    {
        for (;;)
        {
            while (*p == '/' || *p == '\\')
                ++p;
            if (*p == '\0')
                return false;
            const char* s = p;
            while (*p != '\0' && *p != '/' && *p != '\\')
                ++p;
            const u32 seg_len = static_cast<u32>(p - s);
            if (seg_len == 1 && s[0] == '.')
                continue;
            seg_out = s;
            len_out = seg_len;
            return true;
        }
    };
    auto paths_canon_iequal = [&](const char* a, const char* b, bool* out_any_empty) -> bool
    {
        const char* pa = a;
        const char* pb = b;
        u32 segs_a = 0;
        u32 segs_b = 0;
        bool same = true;
        for (;;)
        {
            const char* sa = nullptr;
            const char* sb = nullptr;
            u32 la = 0;
            u32 lb = 0;
            const bool ha = next_canon_seg(pa, sa, la);
            const bool hb = next_canon_seg(pb, sb, lb);
            if (ha)
                ++segs_a;
            if (hb)
                ++segs_b;
            if (!ha && !hb)
                break;
            if (ha != hb || la != lb)
            {
                same = false;
                continue;
            }
            for (u32 i = 0; i < la; ++i)
            {
                char ca = sa[i];
                char cb = sb[i];
                if (ca >= 'a' && ca <= 'z')
                    ca = static_cast<char>(ca - 32);
                if (cb >= 'a' && cb <= 'z')
                    cb = static_cast<char>(cb - 32);
                if (ca != cb)
                {
                    same = false;
                    break;
                }
            }
        }
        *out_any_empty = (segs_a == 0 || segs_b == 0);
        return same;
    };

    bool any_empty = false;
    if (paths_canon_iequal(final_path, staging_path, &any_empty) || any_empty)
        return Fat32ReplaceStatus::Invalid;

    const auto file_matches = [&](const char* path) -> bool
    {
        DirEntry entry;
        if (!Fat32LookupPath(v, path, &entry) || (entry.attributes & 0x10) != 0 || entry.size_bytes != len)
            return false;
        const auto* expected = static_cast<const u8*>(buf);
        u8 verify[256];
        u64 offset = 0;
        while (offset < len)
        {
            const u64 take = (len - offset < sizeof(verify)) ? (len - offset) : sizeof(verify);
            if (Fat32ReadAt(v, &entry, offset, verify, take) != static_cast<i64>(take))
            {
                core::LogWithValue(core::LogLevel::Warn, "fs/fat32", "replace verify: short read at offset", offset);
                return false;
            }
            for (u64 i = 0; i < take; ++i)
            {
                if (verify[i] != expected[offset + i])
                {
                    u8 again = 0;
                    const bool reread_ok = Fat32ReadAt(v, &entry, offset + i, &again, 1) == 1;
                    core::LogWith2Values(core::LogLevel::Warn, "fs/fat32", "replace verify: content differs, offset",
                                         "expected", expected[offset + i], "got", verify[i]);
                    core::LogWith2Values(core::LogLevel::Warn, "fs/fat32", "replace verify: offset / short re-read",
                                         "offset", offset + i, "reread", reread_ok ? again : 0x1FFull);
                    return false;
                }
            }
            offset += take;
        }
        return true;
    };

    bool staging_ready = false;
    DirEntry staging_probe;
    if (Fat32LookupPath(v, staging_path, &staging_probe))
    {
        // Reject aliasing staging/final paths (e.g. 8.3 SFN vs LFN alias or
        // non-canonical path pointing to the exact same directory slot) before
        // touching either entry (gm:s23:11).
        DirEntry alias_check{};
        if (staging_probe.slot_pos != 0 && Fat32LookupPath(v, final_path, &alias_check) &&
            alias_check.slot_pos == staging_probe.slot_pos && alias_check.slot_gen == staging_probe.slot_gen)
            return Fat32ReplaceStatus::Invalid;
        // A matching regular file is a previous post-delete recovery copy;
        // resume its promotion. Never destroy a non-matching or directory
        // staging object merely to make room: it may be the only durable copy.
        if ((staging_probe.attributes & 0x10) != 0)
        {
            DirEntry final_probe;
            return Fat32LookupPath(v, final_path, &final_probe) ? Fat32ReplaceStatus::OldPreserved
                                                                : Fat32ReplaceStatus::Invalid;
        }
        if (!file_matches(staging_path))
        {
            DirEntry final_probe;
            return Fat32LookupPath(v, final_path, &final_probe) ? Fat32ReplaceStatus::OldPreserved
                                                                : Fat32ReplaceStatus::Invalid;
        }
        staging_ready = true;
    }
    else
    {
        const i64 created = Fat32CreateAtPath(v, staging_path, buf, len);
        if (created != static_cast<i64>(len))
        {
            core::LogWithValue(core::LogLevel::Warn, "fs/fat32", "replace: staging create wrote fewer bytes, wrote",
                               static_cast<u64>(created));
            return Fat32ReplaceStatus::OldPreserved;
        }
        if (!file_matches(staging_path))
        {
            (void)Fat32DeleteAtPath(v, staging_path);
            return Fat32ReplaceStatus::OldPreserved;
        }
        staging_ready = true;
    }

    if (!staging_ready)
        return Fat32ReplaceStatus::OldPreserved;
    // The recovery copy must reach stable storage before the old name is
    // touched (Fat32Barrier: a device without flush support proceeds).
    if (!Fat32Barrier(*v))
    {
        (void)Fat32DeleteAtPath(v, staging_path);
        return Fat32ReplaceStatus::OldPreserved;
    }

    DirEntry existing;
    if (Fat32LookupPath(v, final_path, &existing))
    {
        if ((existing.attributes & 0x10) != 0 || !Fat32DeleteAtPath(v, final_path))
            return Fat32ReplaceStatus::RecoveryStaged;
    }

    if (Fat32CreateAtPath(v, final_path, buf, len) != static_cast<i64>(len))
        return Fat32ReplaceStatus::RecoveryStaged;
    if (!file_matches(final_path))
    {
        (void)Fat32DeleteAtPath(v, final_path);
        return Fat32ReplaceStatus::RecoveryStaged;
    }
    if (!Fat32Barrier(*v))
        return Fat32ReplaceStatus::RecoveryStaged;

    if (!Fat32DeleteAtPath(v, staging_path))
        return Fat32ReplaceStatus::CommittedStagingRetained;
    return Fat32ReplaceStatus::Committed;
}

namespace
{
bool PathIEqualTrimmed(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    while (*a == '/')
        ++a;
    while (*b == '/')
        ++b;
    u32 ia = 0;
    u32 ib = 0;
    while (a[ia] != '\0' && b[ib] != '\0')
    {
        char ca = a[ia];
        char cb = b[ib];
        if (ca >= 'a' && ca <= 'z')
            ca = static_cast<char>(ca - 32);
        if (cb >= 'a' && cb <= 'z')
            cb = static_cast<char>(cb - 32);
        if (ca != cb)
            return false;
        ++ia;
        ++ib;
    }
    while (a[ia] == '/')
        ++ia;
    while (b[ib] == '/')
        ++ib;
    return a[ia] == '\0' && b[ib] == '\0';
}

// Does the folder part of `path` lead through (or to) the directory whose
// record is at `slot`? Compares records, not names, so neither letter case nor a
// short-name alias hides it. True as well when that cannot be told: a path too
// long to resolve, a folder on it that is missing or cannot be read.
bool PathRunsThrough(const Volume& v, const char* path, u64 slot)
{
    char parent[kParentPathCap];
    char base[128];
    if (!SplitPath(path, parent, sizeof(parent), base, sizeof(base)))
        return true;
    for (u32 n = 0;; ++n)
    {
        const char c = parent[n];
        if (n > 0 && (c == '/' || c == '\0'))
        {
            parent[n] = '\0';
            DirEntry e;
            if (!Fat32LookupPath(&v, parent, &e) || e.slot_pos == slot)
                return true;
            parent[n] = c;
        }
        if (c == '\0')
            return false;
    }
}

enum class NameRewrite : u8
{
    Done,
    NeedsNewRecord, // the new spelling needs another set of slots; nothing written
    Failed,
};

// Change the spelling of the record at (lba, off) to `name`, which differs in
// letter case only, inside its own slots: re-encode the long-name run, or drop
// it when the 8.3 name alone spells `name`. One sector write, so a power cut
// leaves one spelling or the other.
NameRewrite RewriteNameCase(const Volume& v, u64 lba, u32 off, const char* name)
{
    u8* const scratch = VolumeScratch(&v);
    if (!Fat32MarkDirty(v) || VolumeBlockRead(v, lba, 1, scratch) != 0)
        return NameRewrite::Failed;
    u8* const rec = scratch + off;
    const u8 chk = SfnChecksum(rec);
    u32 frags = 0;
    bool whole = false; // the run starts in this sector
    while (!whole && frags < 20 && (frags + 1) * 32 <= off)
    {
        const u8* const e = rec - (frags + 1) * 32;
        if (e[0] == 0xE5 || e[11] != 0x0F || e[13] != chk || (e[0] & 0x3Fu) != frags + 1)
            break;
        ++frags;
        whole = (e[0] & 0x40u) != 0;
    }
    if (!whole)
        return NameRewrite::NeedsNewRecord;
    if (!NeedsLfn(name))
    {
        u8 sfn[11];
        if (!MakeSfn(name, sfn))
            return NameRewrite::NeedsNewRecord;
        for (u32 i = 0; i < 11; ++i)
        {
            if (sfn[i] != rec[i])
                return NameRewrite::NeedsNewRecord;
        }
        for (u32 i = 1; i <= frags; ++i)
            *(rec - i * 32) = 0xE5;
        rec[12] = 0; // no lower-case display flags
    }
    else
    {
        u32 len = 0;
        while (name[len] != 0)
            ++len;
        if ((len + 12) / 13 != frags)
            return NameRewrite::NeedsNewRecord;
        for (u32 ord = 1; ord <= frags; ++ord)
        {
            const u32 start = (ord - 1) * 13;
            const u32 left = len - start;
            EncodeLfnFragment(name + start, left < 13 ? left : 13, static_cast<u8>(ord), ord == frags, chk,
                              rec - ord * 32);
        }
    }
    return VolumeBlockWrite(v, lba, 1, scratch) == 0 ? NameRewrite::Done : NameRewrite::Failed;
}

// Rename of a regular file = chain-preserving move: plant the destination
// record on the SAME cluster chain, then remove the source record without
// freeing the chain. No data is copied (no size cap), and open descriptions
// / mappings of the file follow it: the move is recorded as a forward from
// the source record's identity to the new one (Fat32TrackMoved), so
// Fat32EntryAtSlot keeps resolving the identity they hold.
bool Fat32RenameAtPathImpl(const Volume* v, const char* src_path, const char* dst_path, bool allow_overwrite)
{
    if (v == nullptr || src_path == nullptr || dst_path == nullptr)
        return false;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return false;
    // Moving a reserved file away and moving anything onto a reserved name
    // (or into /boot) are both refused.
    if (Fat32ReservedPathRefused(*v, src_path) || Fat32ReservedPathRefused(*v, dst_path))
        return false;
    internal::Fat32InvalidatePathCache(v);

    // Resolve src — must exist + be a regular file.
    DirEntry src_entry;
    if (!Fat32LookupPath(v, src_path, &src_entry))
        return false;
    if ((src_entry.attributes & 0x10) != 0)
        return false; // Fat32RenameDirAtPath

    if (PathIEqualTrimmed(src_path, dst_path))
        return true;

    DirEntry dst_probe;
    const bool dst_exists = Fat32LookupPath(v, dst_path, &dst_probe);
    if (dst_exists)
    {
        // The destination is the source record reached through another path
        // string (its 8.3 alias, which resolves when the long name's LFN run
        // fails its checksum - fat32_dir.cpp falls back to the SFN): renaming
        // a file onto itself is a successful no-op, and must not unlink the
        // source below. Case-only renames are already no-ops above (FAT
        // lookup is case-insensitive).
        if (src_entry.slot_pos != 0 && dst_probe.slot_pos == src_entry.slot_pos &&
            dst_probe.slot_gen == src_entry.slot_gen)
            return true;
        if (src_entry.first_cluster >= 2 && dst_probe.first_cluster == src_entry.first_cluster)
        {
            // Both records own the same chain. Only an exact twin (same
            // size and attributes, regular file) is a rename torn between
            // planting the destination and retiring the source: finish it by
            // retiring the source WITHOUT freeing (freeing it - the overwrite
            // path - would leave the destination over freed clusters). Not an
            // overwrite, so allowed in both modes. Any other pair is a real
            // cross-link: touch nothing.
            if ((dst_probe.attributes & 0x10) != 0 || dst_probe.attributes != src_entry.attributes ||
                dst_probe.size_bytes != src_entry.size_bytes)
            {
                KLOG_WARN_V("fs/fat32", "rename refused: source and destination share a chain but differ (fsck)",
                            src_entry.first_cluster);
                return false;
            }
            u32 src_parent = 0;
            char src_base[128];
            if (!ResolveParentDir(*v, src_path, &src_parent, src_base, sizeof(src_base)) ||
                !DeleteInDir(v, src_parent, src_base, /*moving=*/true))
                return false;
            (void)Fat32Barrier(*v);
            Fat32TrackMoved(*v, src_entry.slot_pos, src_entry.slot_gen, dst_probe.slot_pos, dst_probe.slot_gen);
            if (src_parent == v->root_cluster)
            {
                Volume* vm = const_cast<Volume*>(v);
                WalkRootIntoSnapshot(*vm, vm->root_cluster);
            }
            internal::Fat32InvalidatePathCache(v);
            return true;
        }
        if (!allow_overwrite)
            return false;
        if ((dst_probe.attributes & 0x10) != 0)
            return false; // cannot overwrite directory with regular file
    }

    // Resolve both parents before mutating anything.
    u32 src_parent = 0;
    char src_base[128];
    u32 dst_parent = 0;
    char dst_base[128];
    if (!ResolveParentDir(*v, src_path, &src_parent, src_base, sizeof(src_base)) ||
        !ResolveParentDir(*v, dst_path, &dst_parent, dst_base, sizeof(dst_base)))
        return false;

    // Overwrite-rename (gm:s23:04): patch the existing destination SFN record
    // in place (keeping its 11-byte SFN intact so any preceding LFN run keeps
    // its checksum) BEFORE retiring the source, and restore the saved 32-byte
    // destination record if the flush or source-unlink fails. Old destination
    // clusters are released (or kept as an open-handle orphan) ONLY after the
    // rename has committed.
    if (dst_exists)
    {
        if (!ValidateGeometry(*v) || !IsValidFatName(dst_base) || dst_probe.slot_pos == 0)
            return false;
        const u64 bps = v->bytes_per_sector;
        const u64 dst_lba = dst_probe.slot_pos / bps;
        const u32 dst_off = static_cast<u32>(dst_probe.slot_pos % bps);
        if (dst_off + 32u > bps || !Fat32MarkDirty(*v))
            return false;

        u8* const scratch = VolumeScratch(v);
        if (VolumeBlockRead(*v, dst_lba, 1, scratch) != 0)
            return false;
        u8 old_dst_raw[32];
        for (u32 i = 0; i < 32; ++i)
            old_dst_raw[i] = scratch[dst_off + i];
        if (old_dst_raw[0] == 0x00 || old_dst_raw[0] == 0xE5 || old_dst_raw[11] == 0x0F ||
            (old_dst_raw[11] & 0x08) != 0)
            return false;

        u8* rec = scratch + dst_off;
        rec[11] = src_entry.attributes;
        rec[20] = static_cast<u8>((src_entry.first_cluster >> 16) & 0xFF);
        rec[21] = static_cast<u8>((src_entry.first_cluster >> 24) & 0xFF);
        rec[22] = static_cast<u8>(src_entry.mtime_time & 0xFF);
        rec[23] = static_cast<u8>((src_entry.mtime_time >> 8) & 0xFF);
        rec[24] = static_cast<u8>(src_entry.mtime_date & 0xFF);
        rec[25] = static_cast<u8>((src_entry.mtime_date >> 8) & 0xFF);
        rec[26] = static_cast<u8>(src_entry.first_cluster & 0xFF);
        rec[27] = static_cast<u8>((src_entry.first_cluster >> 8) & 0xFF);
        rec[28] = static_cast<u8>(src_entry.size_bytes & 0xFF);
        rec[29] = static_cast<u8>((src_entry.size_bytes >> 8) & 0xFF);
        rec[30] = static_cast<u8>((src_entry.size_bytes >> 16) & 0xFF);
        rec[31] = static_cast<u8>((src_entry.size_bytes >> 24) & 0xFF);

        if (VolumeBlockWrite(*v, dst_lba, 1, scratch) != 0)
            return false;

        auto restore_dst = [&]()
        {
            u8* const s = VolumeScratch(v);
            if (VolumeBlockRead(*v, dst_lba, 1, s) == 0)
            {
                for (u32 i = 0; i < 32; ++i)
                    s[dst_off + i] = old_dst_raw[i];
                (void)VolumeBlockWrite(*v, dst_lba, 1, s);
            }
            if (dst_parent == v->root_cluster)
            {
                Volume* vm = const_cast<Volume*>(v);
                WalkRootIntoSnapshot(*vm, vm->root_cluster);
            }
            internal::Fat32InvalidatePathCache(v);
        };

        const bool same_sector = src_entry.slot_pos != 0 && (src_entry.slot_pos / bps) == dst_lba;
        if (!same_sector && !Fat32Barrier(*v))
        {
            restore_dst();
            return false;
        }
        if (!DeleteInDir(v, src_parent, src_base, /*moving=*/true))
        {
            restore_dst();
            return false;
        }
        (void)Fat32Barrier(*v);

        // Commit open-handle tracking: preserve the overwritten destination's
        // chain as an orphan if referenced, bump dst_probe's slot generation
        // for the incoming moved incarnation, forward src's holders to it, and
        // release old dst's chain only if unreferenced.
        const bool keep_dst_chain =
            Fat32TrackDeleteKeepsChain(*v, dst_probe.slot_pos, dst_probe.slot_gen, dst_probe.first_cluster,
                                       dst_probe.size_bytes, dst_probe.attributes);
        const u64 new_dst_gen = Fat32SlotGenerationBump(*v, dst_probe.slot_pos);
        Fat32TrackMoved(*v, src_entry.slot_pos, src_entry.slot_gen, dst_probe.slot_pos, new_dst_gen);
        if (!keep_dst_chain && dst_probe.first_cluster >= 2)
            Fat32ReleaseChain(*v, dst_probe.first_cluster);
        quota::QuotaHookRelease(QuotaTarget(v), quota::kQuotaCallerUid, 1u, keep_dst_chain ? 0u : dst_probe.size_bytes,
                                0u);

        if (dst_parent == v->root_cluster || src_parent == v->root_cluster)
        {
            Volume* vm = const_cast<Volume*>(v);
            WalkRootIntoSnapshot(*vm, vm->root_cluster);
        }
        internal::Fat32InvalidatePathCache(v);
        Fat32TrackReapLocked(*v);
        return true;
    }

    // W plant dst -> F -> W src 0xE5 -> F. A crash leaves the source, both
    // records (an exact twin pair: the mount-time scan retires one, or a
    // re-run of this rename finishes it above), or the destination - never
    // neither. The middle flush is skipped when both records sit in one
    // sector (that sector persists whole, as one of its written versions).
    if (!PlantDirEntry(*v, dst_parent, dst_base, src_entry.first_cluster, src_entry.size_bytes, src_entry.attributes))
        return false;
    DirEntry moved{};
    if (FindInDirByName(*v, dst_parent, dst_base, &moved) != DirFind::Found)
    {
        // Cannot name the new record: take it back so the chain is never
        // owned by two records.
        (void)DeleteInDir(v, dst_parent, dst_base, /*moving=*/true);
        return false;
    }
    const u64 bps = v->bytes_per_sector;
    const bool same_sector =
        src_entry.slot_pos != 0 && moved.slot_pos != 0 && (src_entry.slot_pos / bps) == (moved.slot_pos / bps);
    if (!same_sector && !Fat32Barrier(*v))
    {
        (void)DeleteInDir(v, dst_parent, dst_base, /*moving=*/true);
        return false;
    }
    if (!DeleteInDir(v, src_parent, src_base, /*moving=*/true))
    {
        (void)DeleteInDir(v, dst_parent, dst_base, /*moving=*/true);
        return false;
    }
    (void)Fat32Barrier(*v);
    Fat32TrackMoved(*v, src_entry.slot_pos, src_entry.slot_gen, moved.slot_pos, moved.slot_gen);
    if (dst_parent == v->root_cluster || src_parent == v->root_cluster)
    {
        Volume* vm = const_cast<Volume*>(v);
        WalkRootIntoSnapshot(*vm, vm->root_cluster);
    }
    internal::Fat32InvalidatePathCache(v);
    Fat32TrackReapLocked(*v);
    return true;
}
} // namespace

bool Fat32RenameAtPath(const Volume* v, const char* src_path, const char* dst_path)
{
    return Fat32RenameAtPathImpl(v, src_path, dst_path, false);
}

// Rename of a directory. Durable order, W = sector write, F = flush:
//
//   W new record -> F -> W ".." -> F -> W old record 0xE5 -> F
//
// (".." only when the parent changes.) What a power cut leaves:
//   old record only                    the old name
//   both, ".." names the old parent    the mount scan drops the new record
//   both, ".." names the new parent    the mount scan drops the old record
//   new record only                    the new name, ".." already right
// ".." is written while both records exist, so no state needs it repaired and
// it always tells which half of a pair is stale. The folder's contents are
// never touched.
bool Fat32RenameDirAtPath(const Volume* v, const char* src_path, const char* dst_path)
{
    if (v == nullptr || src_path == nullptr || dst_path == nullptr)
        return false;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v) || !ValidateGeometry(*v))
        return false;
    if (Fat32ReservedPathRefused(*v, src_path) || Fat32ReservedPathRefused(*v, dst_path))
        return false;
    internal::Fat32InvalidatePathCache(v);

    DirEntry src;
    u32 src_parent = 0;
    u32 dst_parent = 0;
    char src_base[128];
    char dst_base[128];
    if (!Fat32LookupPath(v, src_path, &src) || (src.attributes & 0x10) == 0 || src.slot_pos == 0 ||
        src.first_cluster < 2 || src.first_cluster == v->root_cluster || Fat32ChainShared(*v, src.first_cluster) ||
        PathRunsThrough(*v, dst_path, src.slot_pos) ||
        !ResolveParentDir(*v, src_path, &src_parent, src_base, sizeof(src_base)) ||
        !ResolveParentDir(*v, dst_path, &dst_parent, dst_base, sizeof(dst_base)) || !IsValidFatName(dst_base))
        return false;
    DirEntry at_dst;
    const DirFind probe = FindInDirByName(*v, dst_parent, dst_base, &at_dst);
    const bool case_only = probe == DirFind::Found && at_dst.slot_pos == src.slot_pos;
    if (probe != DirFind::Absent && !case_only)
        return false;

    const auto finish = [&]()
    {
        if (dst_parent == v->root_cluster || src_parent == v->root_cluster)
        {
            Volume* vm = const_cast<Volume*>(v);
            WalkRootIntoSnapshot(*vm, vm->root_cluster);
        }
        internal::Fat32InvalidatePathCache(v);
        Fat32TrackReapLocked(*v);
    };

    const u64 bps = v->bytes_per_sector;
    const u64 src_lba = src.slot_pos / bps;
    const u32 src_off = static_cast<u32>(src.slot_pos % bps);
    if (case_only)
    {
        bool same = true;
        for (u32 i = 0; same && i < sizeof(src_base); ++i)
        {
            same = src.name[i] == dst_base[i];
            if (dst_base[i] == '\0')
                break;
        }
        if (same)
            return true;
        const NameRewrite rc = RewriteNameCase(*v, src_lba, src_off, dst_base);
        if (rc != NameRewrite::NeedsNewRecord)
        {
            (void)Fat32Barrier(*v);
            finish();
            return rc == NameRewrite::Done;
        }
    }

    // A wrong ".." could not tell the halves of a cut move apart.
    const bool reparent = src_parent != dst_parent;
    u32 parent = 0;
    if (reparent && (!ReadDirParent(*v, src.first_cluster, &parent) || parent != src_parent))
    {
        KLOG_WARN_V("fs/fat32", "folder move refused: damaged dot records (fsck) at cluster", src.first_cluster);
        return false;
    }
    u8 old_record[32];
    u8* const scratch = VolumeScratch(v);
    if (src_off + 32u > bps || VolumeBlockRead(*v, src_lba, 1, scratch) != 0)
        return false;
    for (u32 i = 0; i < 32; ++i)
        old_record[i] = scratch[src_off + i];

    PlantMove move{src.slot_pos, old_record, 0, 0};
    // Back to the old name: ".." first, then the new record goes, in the order
    // that keeps every power cut in between one of the states above.
    const auto undo = [&](bool parent_written)
    {
        const bool ok = (!parent_written || (WriteDirParent(*v, src.first_cluster, src_parent) && Fat32Barrier(*v))) &&
                        RetireRecordOnDisk(*v, move.lba, move.off);
        if (ok)
        {
            (void)Fat32SlotGenerationBump(*v, Fat32SlotPosition(*v, move.lba, move.off));
            (void)Fat32Barrier(*v);
        }
        else
        {
            Fat32LatchShared(*v, src.first_cluster, "folder move could not be taken back");
        }
        finish();
        return false;
    };

    bool issued = false;
    if (!PlantDirEntry(*v, dst_parent, dst_base, src.first_cluster, 0, old_record[11], &issued, &move))
        return issued ? undo(false) : false; // a failed write may still have landed
    // Both records in one sector: it persists whole, no flush needed between.
    if (move.lba != src_lba && !Fat32Barrier(*v))
        return undo(false);
    if (reparent && (!WriteDirParent(*v, src.first_cluster, dst_parent) || !Fat32Barrier(*v)))
        return undo(true);
    // A failed write may have landed, so the new record cannot be taken back
    // any more (that could leave no name). Writing 0xE5 again is harmless.
    if (!RetireRecordOnDisk(*v, src_lba, src_off) && !RetireRecordOnDisk(*v, src_lba, src_off))
    {
        Fat32LatchShared(*v, src.first_cluster, "folder move: old record could not be removed");
        finish();
        return false;
    }
    (void)Fat32Barrier(*v);
    const u64 new_pos = Fat32SlotPosition(*v, move.lba, move.off);
    (void)Fat32SlotGenerationBump(*v, src.slot_pos);
    Fat32TrackMoved(*v, src.slot_pos, src.slot_gen, new_pos, Fat32SlotGeneration(*v, new_pos));
    finish();
    return true;
}

bool Fat32RenameAtPathOverwrite(const Volume* v, const char* src_path, const char* dst_path)
{
    return Fat32RenameAtPathImpl(v, src_path, dst_path, true);
}

namespace
{
// Entry of the regular file `path` names, for the guarded operations' veto
// check (directories and the synthesized root are never offered). Caller
// holds the volume guard.
bool LookupRegularLocked(const Volume* v, const char* path, DirEntry* out)
{
    return Fat32LookupPath(v, path, out) && (out->attributes & 0x10) == 0 && out->slot_pos != 0;
}
} // namespace

Fat32GuardedStatus Fat32DeleteAtPathIf(const Volume* v, const char* path, Fat32MutationAllowFn allow, void* ctx)
{
    if (v == nullptr || path == nullptr)
        return Fat32GuardedStatus::Failed;
    // One hold across lookup, check and unlink (the nested calls re-enter the
    // guard recursively).
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return Fat32GuardedStatus::Failed;
    DirEntry e{};
    if (allow != nullptr && LookupRegularLocked(v, path, &e) && !allow(v, e, ctx))
        return Fat32GuardedStatus::Vetoed;
    return Fat32DeleteAtPath(v, path) ? Fat32GuardedStatus::Ok : Fat32GuardedStatus::Failed;
}

Fat32GuardedStatus Fat32RenameAtPathOverwriteIf(const Volume* v, const char* src_path, const char* dst_path,
                                                Fat32MutationAllowFn allow, void* ctx)
{
    if (v == nullptr || src_path == nullptr || dst_path == nullptr)
        return Fat32GuardedStatus::Failed;
    Fat32VolumeGuard guard(v);
    if (v->read_only || !VolumeIsLiveLocked(v))
        return Fat32GuardedStatus::Failed;
    if (allow != nullptr)
    {
        DirEntry s{};
        const bool src_regular = LookupRegularLocked(v, src_path, &s);
        if (src_regular && !allow(v, s, ctx))
            return Fat32GuardedStatus::Vetoed;
        // A replaced destination is unlinked by the rename; the same file
        // under a case-variant name is not.
        DirEntry d{};
        if (LookupRegularLocked(v, dst_path, &d) &&
            !(src_regular && d.slot_pos == s.slot_pos && d.slot_gen == s.slot_gen) && !allow(v, d, ctx))
            return Fat32GuardedStatus::Vetoed;
    }
    return Fat32RenameAtPathImpl(v, src_path, dst_path, true) ? Fat32GuardedStatus::Ok : Fat32GuardedStatus::Failed;
}

} // namespace duetos::fs::fat32
