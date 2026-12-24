/*
 * DuetOS — FAT32 filesystem driver: directory walk + decode.
 *
 * Sibling to fat32.cpp (probe / accessors / block primitives) and
 * fat32_lookup.cpp / fat32_read.cpp / fat32_write.cpp / fat32_selftest.cpp.
 *
 * Holds every primitive that decodes an on-disk directory entry
 * and walks the cluster chain that backs a directory:
 *
 *   internal::FormatShortName    — render 11-byte 8.3 to "NAME.EXT\0"
 *   internal::IsDotEntry         — predicate for "." / ".." synthetic entries
 *   internal::NameIEqual         — case-insensitive ASCII compare
 *   internal::DecodeEntry        — 32-byte on-disk record -> DirEntry
 *   internal::DecodeLfnChars     — pull 13 UTF-16 codepoints out of an LFN frag
 *   internal::ComputeLfnChecksum — FAT32 SFN-checksum (spec §7.2)
 *   internal::WalkDirChain       — full cluster-chain iterator with LFN stitching
 *   internal::WalkRootIntoSnapshot — fill Volume::root_entries[] cache
 *   internal::Fat32SlotGeneration* — per-volume directory-slot generations
 *                                    (DirEntry::slot_pos / slot_gen)
 *
 * Plus the two public dir-shaped APIs:
 *
 *   Fat32ListDirByCluster — enumerate a directory's entries
 *   Fat32FindInRoot       — case-insensitive lookup in cached root snapshot
 *
 * Cross-TU declarations live in fat32_internal.h. Public fat32.h API
 * is unchanged.
 */

#include "fs/fat32.h"

#include "fs/fat32_geometry.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_internal.h"
#include "fs/object_generation.h"
#include "log/klog.h"

namespace duetos::fs::fat32
{

using namespace internal;

namespace internal
{

namespace
{

// Directory-slot generations of one volume slot: `base` for every slot never
// mutated since mount (0 = not seeded yet), `map` for the others. Read and
// mutated only under the volume's Fat32VolumeGuard (or the mount + slot guard
// on reset).
struct SlotGenTable
{
    u64 base;
    ObjectGenerationMap map;
};

constinit SlotGenTable g_slot_gens[kMaxVolumes] = {};
constinit Fat32FileChangedFn g_file_changed_hook = nullptr;

SlotGenTable& SlotTableFor(const Volume& v)
{
    return g_slot_gens[VolumeSlotIndex(&v) % kMaxVolumes];
}

void SeedSlotTable(SlotGenTable& t)
{
    if (t.base == 0)
        t.base = NextObjectGeneration();
}

} // namespace

u64 Fat32SlotGeneration(const Volume& v, u64 slot_pos)
{
    if (slot_pos == 0)
        return 0;
    SlotGenTable& t = SlotTableFor(v);
    SeedSlotTable(t);
    return t.map.Get(slot_pos, t.base);
}

void Fat32NotifyFileChanged(const Volume& v, u64 slot_pos)
{
    const Fat32FileChangedFn fn = __atomic_load_n(&g_file_changed_hook, __ATOMIC_ACQUIRE);
    if (fn != nullptr)
        fn(v.mount_incarnation, slot_pos);
}

u64 Fat32SlotGenerationBump(const Volume& v, u64 slot_pos)
{
    if (slot_pos == 0)
        return 0;
    Fat32NotifyFileChanged(v, slot_pos);
    SlotGenTable& t = SlotTableFor(v);
    SeedSlotTable(t);
    const u64 gen = NextObjectGeneration();
    if (!t.map.Set(slot_pos, gen))
    {
        // Cannot record the slot: retire every identity on the volume. The
        // new base is past every generation issued so far, so no cached
        // identity (any slot, any mount) can match a live slot again.
        t.base = gen;
        t.map.Reset();
        KLOG_WARN("fs/fat32", "slot generation table full: retired every cached file identity on the volume");
    }
    return gen;
}

void Fat32SlotGenerationReset(const Volume* v, bool unmount)
{
    if (v == nullptr)
        return;
    // Forwards / orphans name slots of the old mount. On unmount, orphan
    // chains nobody references any more are freed first (their last holder
    // went away since the last reap point). A chain still referenced at
    // unmount (an unlinked file still open) is not freed: its holder may
    // still be reading it; like a crash, it is left as lost clusters for
    // fsck.
    internal_write::Fat32TrackResetVolume(*v, unmount);
    SlotGenTable& t = SlotTableFor(*v);
    t.map.Clear();
    t.base = 0;
}

// Populate `out` with "NAME.EXT\0" given an 11-byte FAT 8.3 name.
// `name` is caller-owned; `out` must be at least 13 bytes. Trailing
// spaces in the base or extension are stripped.
void FormatShortName(const u8* name, char* out)
{
    u32 w = 0;
    // Base (bytes 0..7).
    for (u32 i = 0; i < 8; ++i)
    {
        if (name[i] == ' ')
            break;
        out[w++] = static_cast<char>(name[i]);
    }
    // Extension (bytes 8..10). Only emit the '.' if there's an ext.
    bool has_ext = false;
    for (u32 i = 8; i < 11; ++i)
    {
        if (name[i] != ' ')
        {
            has_ext = true;
            break;
        }
    }
    if (has_ext)
    {
        out[w++] = '.';
        for (u32 i = 8; i < 11; ++i)
        {
            if (name[i] == ' ')
                break;
            out[w++] = static_cast<char>(name[i]);
        }
    }
    out[w] = 0;
}
// True if the formatted name is exactly "." or "..". Used by the
// enumerators to suppress the self / parent pseudo-entries that
// every non-root directory carries.
bool IsDotEntry(const char* n)
{
    if (n[0] != '.')
        return false;
    if (n[1] == 0)
        return true;
    if (n[1] == '.' && n[2] == 0)
        return true;
    return false;
}

// Case-insensitive ASCII compare of two NUL-terminated strings.
bool NameIEqual(const char* a, const char* b)
{
    u32 i = 0;
    for (; a[i] != 0 && b[i] != 0; ++i)
    {
        char ca = a[i];
        char cb = b[i];
        if (ca >= 'a' && ca <= 'z')
            ca = static_cast<char>(ca - 32);
        if (cb >= 'a' && cb <= 'z')
            cb = static_cast<char>(cb - 32);
        if (ca != cb)
            return false;
    }
    return a[i] == 0 && b[i] == 0;
}

// Fill one DirEntry from the 32-byte on-disk record.
void DecodeEntry(const u8* e, DirEntry& out)
{
    VZero(&out, sizeof(out));
    FormatShortName(e, out.name);
    out.attributes = e[11];
    const u16 cl_lo = LeU16(e + 26);
    const u16 cl_hi = LeU16(e + 20);
    out.first_cluster = ((u32(cl_hi) << 16) | u32(cl_lo)) & kClusterNumberMask;
    out.size_bytes = LeU32(e + 28);
    out.mtime_time = LeU16(e + 22); // FAT write-time (WrtTime)
    out.mtime_date = LeU16(e + 24); // FAT write-date (WrtDate)
}

// Visitor type for the directory-cluster walker. Return true to
// keep walking, false to short-circuit. `ctx` is caller-opaque.
using DirVisitor = bool (*)(const DirEntry& e, void* ctx);

// Extract the 13 UTF-16 code units from a single LFN entry into
// `out_chars` at offsets [0..12]. Stops writing on the first
// 0x0000 terminator; `*did_terminate` reports whether the NUL was
// hit inside this fragment. Non-ASCII codepoints collapse to '?'
// — v0 is ASCII-friendly only.
void DecodeLfnChars(const u8* e, char* out_chars, bool* did_terminate)
{
    *did_terminate = false;
    // 13 positions: entry bytes (1..10) = 5 chars, (14..25) = 6 chars,
    // (28..31) = 2 chars. Each char is a little-endian u16.
    static constexpr u32 kLfnOffsets[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
    for (u32 i = 0; i < 13; ++i)
    {
        const u32 o = kLfnOffsets[i];
        const u16 wc = static_cast<u16>(e[o] | (u16(e[o + 1]) << 8));
        if (wc == 0x0000)
        {
            out_chars[i] = 0;
            *did_terminate = true;
            // Don't break — zero out remaining positions explicitly
            // so the caller's concatenator sees a clean tail.
            for (u32 j = i + 1; j < 13; ++j)
                out_chars[j] = 0;
            return;
        }
        if (wc > 0x7F)
            out_chars[i] = '?';
        else
            out_chars[i] = static_cast<char>(wc);
    }
}

// FAT32 short-name checksum, per the spec: rotate-right one bit and
// add each of the 11 SFN bytes. All LFN fragments in a sequence
// carry this checksum at offset 13 — when it mismatches the SFN
// that follows, the LFN is orphaned (typical after a partial
// rename) and we must fall back to the 8.3 name.
u8 ComputeLfnChecksum(const u8* sfn11)
{
    u8 sum = 0;
    for (u32 i = 0; i < 11; ++i)
        sum = static_cast<u8>(((sum & 1) ? 0x80 : 0) + static_cast<u8>(sum >> 1) + sfn11[i]);
    return sum;
}

// Walk a directory's cluster chain, decode each in-use entry, and
// feed it to `visit`. LFN sequences are assembled into the DirEntry's
// `name` field before the visitor is called on the SFN. Deleted /
// volume-label / dot entries are filtered. Returns true on clean
// completion (end-of-dir or EOC), false on I/O error. A visitor
// returning false also ends the walk (still not an error).
//
// Reuses `VolumeScratch(&v)` for cluster data; the visitor MUST copy any
// DirEntry fields it wants to keep before returning.
bool WalkDirChain(const Volume& v, u32 first_cluster, DirVisitor visit, void* ctx)
{
    return WalkDirChainFrom(v, first_cluster, 0, visit, ctx, nullptr, nullptr);
}

bool WalkDirChainFrom(const Volume& v, u32 first_cluster, u64 start_slot, DirVisitor visit, void* ctx,
                      u64* out_resume_slot, bool* out_at_end)
{
    if (out_resume_slot != nullptr)
        *out_resume_slot = start_slot;
    if (out_at_end != nullptr)
        *out_at_end = false;
    u8* const scratch = VolumeScratch(&v);
    // LFN accumulator. FAT32 spec allows up to 20 LFN fragments ×
    // 13 UTF-16 chars = 260 chars; we truncate to DirEntry::name's
    // 128-byte budget at copy-out time.
    char pending_long[260];
    // The write `pending_long[(ord-1)*13 + i]` below is bounds-safe ONLY
    // because the ordinal is clamped to `ord <= 20` (max index
    // (20-1)*13 + 12 = 259). Pin that coupling so raising the clamp to
    // the spec's nominal 0x3F without growing the buffer can't silently
    // become a stack overflow (CLAUDE.md "whitelist incompleteness").
    static_assert((20u - 1u) * 13u + 13u <= sizeof(pending_long), "LFN ordinal clamp (<=20) must fit pending_long");
    bool pending_any = false;
    u8 pending_checksum = 0;
    bool pending_checksum_set = false;
    bool pending_checksum_consistent = true;
    VZero(pending_long, sizeof(pending_long));

    // FAT spec: a directory holds at most 65536 32-byte records (2 MiB). A
    // chain still going past that is corrupt (typically a FAT cycle) and is
    // an ERROR: reporting it as a complete walk would make a lookup call an
    // existing name absent and a listing silently drop its tail.
    if (!ValidateGeometry(v))
        return false;
    const u32 bytes = v.sectors_per_cluster * v.bytes_per_sector;
    const u64 max_steps = (u64(kMaxDirBytes) + bytes - 1) / bytes;
    // A resume slot (absolute 32-byte record ordinal) always follows an SFN
    // record, so no LFN run is pending at the start. FAT never compacts a
    // directory, so the ordinal stays valid between calls.
    const u64 slots_per_cluster = bytes / 32u;
    const u64 skip = start_slot / slots_per_cluster;
    const u32 first_off = static_cast<u32>((start_slot % slots_per_cluster) * 32u);
    u32 cluster = first_cluster;
    for (u64 i = 0; i < skip; ++i)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
            break;
        if (i >= max_steps)
        {
            KLOG_WARN_V("fs/fat32", "directory chain exceeds 2 MiB (corrupt or cyclic FAT); walk failed at cluster",
                        cluster);
            return false;
        }
        u32 hop = 0;
        const FatLink skip_link = ReadFatLink(v, cluster, &hop);
        if (skip_link == FatLink::Error)
            return false;
        if (skip_link == FatLink::End)
        {
            if (out_at_end != nullptr)
                *out_at_end = true;
            return true;
        }
        cluster = hop;
    }
    for (u64 step = skip;; ++step)
    {
        if (cluster < 2 || cluster >= 0x0FFFFFF8u)
        {
            if (out_at_end != nullptr)
                *out_at_end = true;
            break;
        }
        if (step == max_steps)
        {
            KLOG_WARN_V("fs/fat32", "directory chain exceeds 2 MiB (corrupt or cyclic FAT); walk failed at cluster",
                        cluster);
            return false;
        }
        // The cluster is loaded one scratch-sized piece at a time:
        // `loaded_from` is the cluster offset of scratch[0], and records up to
        // `loaded_to` are in the buffer. Pieces start on a scratch boundary,
        // so a 32-byte record never straddles two of them.
        u32 loaded_from = 0;
        u32 loaded_to = 0;
        for (u32 off = (step == skip) ? first_off : 0; off + 32 <= bytes; off += 32)
        {
            if (off >= loaded_to)
            {
                ClusterPiece piece{};
                loaded_from = off - off % kScratchBytes;
                if (!ReadClusterPiece(v, cluster, loaded_from, bytes - loaded_from, &piece))
                    return false;
                loaded_to = loaded_from + piece.bytes;
            }
            const u8* e = scratch + (off - loaded_from);
            if (e[0] == 0x00)
            {
                if (out_at_end != nullptr)
                    *out_at_end = true;
                return true; // end of dir
            }
            if (e[0] == 0xE5)
            {
                pending_any = false;
                pending_checksum_set = false;
                pending_checksum_consistent = true;
                continue;
            }
            const u8 attr = e[11];
            if ((attr & kAttrLongName) == kAttrLongName)
            {
                // LFN fragment. Ordinal low 6 bits = 1..20; bit 6
                // set on the LAST (first-in-physical-order) entry.
                const u8 ord = static_cast<u8>(e[0] & 0x3F);
                if (ord == 0 || ord > 20)
                {
                    pending_any = false;
                    pending_checksum_set = false;
                    pending_checksum_consistent = true;
                    continue;
                }
                const bool is_last_frag = (e[0] & 0x40) != 0;
                const u8 frag_chk = e[13];
                if (is_last_frag || !pending_checksum_set)
                {
                    if (is_last_frag)
                        VZero(pending_long, sizeof(pending_long));
                    pending_checksum = frag_chk;
                    pending_checksum_set = true;
                    pending_checksum_consistent = true;
                }
                else if (frag_chk != pending_checksum)
                {
                    pending_checksum_consistent = false;
                }
                char chars[13];
                for (u32 i = 0; i < 13; ++i)
                    chars[i] = 0;
                bool terminated = false;
                DecodeLfnChars(e, chars, &terminated);
                const u32 base = u32(ord - 1) * 13;
                for (u32 i = 0; i < 13; ++i)
                    pending_long[base + i] = chars[i];
                pending_any = true;
                continue;
            }
            if (attr & kAttrVolumeId)
            {
                pending_any = false;
                pending_checksum_set = false;
                pending_checksum_consistent = true;
                continue;
            }

            DirEntry decoded;
            DecodeEntry(e, decoded);
            if (IsDotEntry(decoded.name))
            {
                pending_any = false;
                pending_checksum_set = false;
                pending_checksum_consistent = true;
                continue;
            }
            if (pending_any)
            {
                // Replace the 8.3 name with the assembled LFN, but
                // only if every fragment carried the same checksum
                // AND that checksum matches the trailing SFN's
                // 11-byte computation. Otherwise the LFN is
                // orphaned — fall back to the SFN.
                bool lfn_ok = pending_checksum_set && pending_checksum_consistent;
                if (lfn_ok && ComputeLfnChecksum(e) != pending_checksum)
                    lfn_ok = false;
                if (lfn_ok)
                {
                    u32 n = 0;
                    while (n + 1 < sizeof(decoded.name) && pending_long[n] != 0)
                    {
                        decoded.name[n] = pending_long[n];
                        ++n;
                    }
                    decoded.name[n] = 0;
                }
            }
            pending_any = false;
            pending_checksum_set = false;
            pending_checksum_consistent = true;
            VZero(pending_long, sizeof(pending_long));

            // Slot identity: absolute position of this SFN record.
            const u64 cluster_lba = u64(v.data_start_sector) + u64(cluster - 2) * u64(v.sectors_per_cluster);
            decoded.slot_pos = Fat32SlotPosition(v, cluster_lba + off / v.bytes_per_sector, off % v.bytes_per_sector);
            decoded.slot_gen = Fat32SlotGeneration(v, decoded.slot_pos);
            decoded.mount_incarnation = v.mount_incarnation;

            if (out_resume_slot != nullptr)
                *out_resume_slot = step * slots_per_cluster + off / 32u + 1u;
            if (!visit(decoded, ctx))
                return true;
        }
        u32 next = 0;
        const FatLink link = ReadFatLink(v, cluster, &next);
        if (link == FatLink::Error)
            return false;
        if (link == FatLink::End)
        {
            if (out_at_end != nullptr)
                *out_at_end = true;
            return true;
        }
        cluster = next;
    }
    return true;
}

// Probe-time root snapshot filler. Uses the generic walker with a
// cookie that appends into v.root_entries[].
bool WalkRootIntoSnapshot(Volume& v, u32 first_cluster)
{
    v.root_entry_count = 0;
    struct Ctx
    {
        Volume* v;
    };
    Ctx ctx{&v};
    return WalkDirChain(
        v, first_cluster,
        [](const DirEntry& e, void* cx) -> bool
        {
            auto* c = static_cast<Ctx*>(cx);
            if (c->v->root_entry_count >= kMaxDirEntries)
                return false;
            CopyEntry(c->v->root_entries[c->v->root_entry_count++], e);
            return true;
        },
        &ctx);
}

} // namespace internal

bool Fat32RegisterFileChangedHook(Fat32FileChangedFn fn)
{
    Fat32FileChangedFn expected = nullptr;
    if (fn == nullptr)
        return false;
    return __atomic_compare_exchange_n(&internal::g_file_changed_hook, &expected, fn, false, __ATOMIC_ACQ_REL,
                                       __ATOMIC_ACQUIRE) ||
           expected == fn;
}

bool Fat32ListDirByClusterChecked(const Volume* v, u32 first_cluster, DirEntry* out, u32 cap, u32* out_count)
{
    if (out_count == nullptr)
        return false;
    *out_count = 0;
    if (v == nullptr || out == nullptr || cap == 0)
        return false;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v))
        return false;
    struct Ctx
    {
        DirEntry* out;
        u32 cap;
        u32 n;
    };
    Ctx ctx{out, cap, 0};
    const bool ok = WalkDirChain(
        *v, first_cluster,
        [](const DirEntry& e, void* cx) -> bool
        {
            auto* c = static_cast<Ctx*>(cx);
            if (c->n >= c->cap)
                return false;
            CopyEntry(c->out[c->n++], e);
            return true;
        },
        &ctx);
    *out_count = ctx.n;
    return ok;
}

u32 Fat32ListDirByCluster(const Volume* v, u32 first_cluster, DirEntry* out, u32 cap)
{
    // GAP: on an I/O error or a corrupt (> 2 MiB / cyclic) chain this returns
    // the entries read so far (the u32 count API has no error channel) -
    // callers that must tell a truncated listing from a complete one use
    // Fat32ListDirByClusterChecked. No FAT32 mutator decides from this
    // listing (rmdir's emptiness test and every name probe use
    // WalkDirOnDisk, which fails on an I/O error).
    u32 n = 0;
    (void)Fat32ListDirByClusterChecked(v, first_cluster, out, cap, &n);
    return n;
}

i64 Fat32ListDirWindow(const Volume* v, u32 first_cluster, u64 start_slot, DirEntry* out, u32 cap, u64* out_next_slot,
                       bool* out_end)
{
    if (out_next_slot == nullptr || out_end == nullptr)
        return -1;
    *out_next_slot = start_slot;
    *out_end = false;
    if (v == nullptr || out == nullptr || cap == 0)
        return -1;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v))
        return -1;
    struct Ctx
    {
        DirEntry* out;
        u32 cap;
        u32 n;
    };
    Ctx ctx{out, cap, 0};
    u64 resume = start_slot;
    bool at_end = false;
    const bool ok = WalkDirChainFrom(
        *v, first_cluster, start_slot,
        [](const DirEntry& e, void* cx) -> bool
        {
            auto* c = static_cast<Ctx*>(cx);
            CopyEntry(c->out[c->n++], e);
            return c->n < c->cap; // consumed: the resume slot is past this record
        },
        &ctx, &resume, &at_end);
    if (!ok)
        return -1;
    *out_next_slot = resume;
    *out_end = at_end;
    return static_cast<i64>(ctx.n);
}


const DirEntry* Fat32FindInRoot(const Volume* v, const char* name)
{
    if (v == nullptr || name == nullptr)
        return nullptr;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v))
        return nullptr;
    for (u32 i = 0; i < v->root_entry_count; ++i)
    {
        const DirEntry& e = v->root_entries[i];
        bool match = true;
        u32 k = 0;
        for (; e.name[k] != 0 && name[k] != 0; ++k)
        {
            // Case-insensitive over ASCII A-Z.
            char a = e.name[k];
            char b = name[k];
            if (a >= 'a' && a <= 'z')
                a = static_cast<char>(a - 32);
            if (b >= 'a' && b <= 'z')
                b = static_cast<char>(b - 32);
            if (a != b)
            {
                match = false;
                break;
            }
        }
        if (match && e.name[k] == 0 && name[k] == 0)
        {
            return &e;
        }
    }
    return nullptr;
}

bool Fat32FindInRootCopy(const Volume* v, const char* name, DirEntry* out)
{
    if (v == nullptr || name == nullptr || out == nullptr)
        return false;
    Fat32VolumeGuard guard(v);
    if (!VolumeIsLiveLocked(v))
        return false;
    for (u32 i = 0; i < v->root_entry_count; ++i)
    {
        const DirEntry& e = v->root_entries[i];
        bool match = true;
        u32 k = 0;
        for (; e.name[k] != 0 && name[k] != 0; ++k)
        {
            char a = e.name[k];
            char b = name[k];
            if (a >= 'a' && a <= 'z')
                a = static_cast<char>(a - 32);
            if (b >= 'a' && b <= 'z')
                b = static_cast<char>(b - 32);
            if (a != b)
            {
                match = false;
                break;
            }
        }
        if (match && e.name[k] == 0 && name[k] == 0)
        {
            CopyEntry(*out, e);
            out->mount_incarnation = v->mount_incarnation;
            return true;
        }
    }
    return false;
}

} // namespace duetos::fs::fat32
