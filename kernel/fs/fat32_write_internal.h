#pragma once

// Cross-TU surface for the FAT32 driver's mutating side.
//
// fat32_write.cpp houses the file-content write/append/truncate
// path. fat32_create.cpp houses the directory-mutation publics
// (create/delete/mkdir/rmdir). Both touch a shared pool of FAT-
// allocation primitives + on-disk dir helpers — those live in
// fat32_write.cpp under `namespace duetos::fs::fat32::internal_write`
// and are declared here for the create-side TU to consume.
//
// Anything in `internal_write` is intended for the driver's own
// mutating TUs only; never include this header from outside
// kernel/fs/. The read-side primitives live in fat32_internal.h
// under `namespace internal`.

#include "util/types.h"
#include "fs/fat32.h"
#include "drivers/storage/block.h"


namespace duetos::fs::fat32::internal_write
{

// FAT-table mutators. WriteFatEntry preserves the top 4 reserved
// bits and mirrors to every FAT copy; AllocateFreeCluster scans
// for the lowest free slot and marks it EOC; ZeroCluster wipes a
// freshly allocated cluster's data sectors. FreeClusterChain zeroes
// a chain's FAT entries with no flush and no discard: it is ONLY the
// rollback free for clusters this operation allocated and never
// published (no record or published chain ever pointed at them). On false
// (I/O error) the clusters it could not free were reported leaked.
bool WriteFatEntry(const Volume& v, u32 cluster, u32 value);
u32 AllocateFreeCluster(const Volume& v);
bool ZeroCluster(const Volume& v, u32 cluster);
bool FreeClusterChain(const Volume& v, u32 first_cluster);

// A chain that no record and no other chain leads to yet.
struct FreshChain
{
    u32 first = 0;
    u32 lowest = 0xFFFFFFFFu; // lowest and highest cluster number in it
    u32 highest = 0;
};

// Allocate a chain for `len` (> 0) bytes, fill it with `src` (zeros when null)
// and the rest of its last cluster with zeros. Clusters are found, filled and
// marked in runs, not one by one. Nothing is flushed: the caller owes a
// Fat32Barrier before it publishes the chain (I1), and FreeClusterChain if it
// gives up before that. `src` must not be the volume scratch. On false (full
// disk, I/O error) every cluster is free again, or was reported leaked.
bool Fat32BuildChain(const Volume& v, const u8* src, u64 len, FreshChain* out);

// Rollback after a FAILED write that would have referenced `first_cluster`
// from a published structure (record, size, FAT link): a failed write may
// still reach the media (a timeout), so the chain is leaked, never freed.
// FreeClusterChain is for clusters no issued write ever referenced.
// Also keeps the volume dirty (no clean unmount) and fires the fsck probe:
// leaked clusters are an inconsistency only an fsck reclaims.
void Fat32LeakUnpublished(const Volume& v, u32 first_cluster, const char* why);

// Durable ordering (wiki/filesystem/FAT32.md "Crash consistency"). A write
// cache may persist any subset of the writes issued between two flushes, so
// two invariants are enforced with flushes, not with issue order:
//   I1 publish: a write that makes clusters reachable (a record's first
//      cluster / size, a FAT link from a published chain) is issued only
//      after a flush covering those clusters' FAT marks and contents.
//   I2 release: a write that makes clusters allocatable (FAT entry -> 0,
//      discard) is issued only after a flush covering the removal of the
//      last reference to them.
// Fat32Barrier flushes; a failed flush WARNs and latches the volume's
// frees-inhibited flag until the next mount (every later release leaks
// instead of freeing). Fat32ReleaseChain is the only way a published chain
// goes back to the free pool: barrier, zero the FAT entries, then (discard-
// capable devices) barrier and discard. It leaks (WARN) when frees are
// inhibited or `first` heads a chain the mount-time scan found shared.
// Fat32MarkDirty clears the FAT[1] clean-shutdown bit (both FAT copies) and
// flushes, once per mount, before the first metadata write; a clean unmount
// sets it again. Fat32ChainShared: `first` heads a chain the scan found
// shared (truncate / append refuse it). All under the volume guard.
// A device without flush support (BlockDeviceFlush returns
// kBlockFlushUnsupported) has no barrier: Fat32Barrier proceeds (true), WARNs
// once per mount, and does not inhibit frees (that would leak every free).
bool Fat32Barrier(const Volume& v);
void Fat32ReleaseChain(const Volume& v, u32 first_cluster);
bool Fat32MarkDirty(const Volume& v);
bool Fat32ChainShared(const Volume& v, u32 first_cluster);
// Mount-time duplicate-chain reconciliation (Fat32Probe, writable volume
// whose clean bit is clear; mount + slot guard held). Retires the second
// record of an exact torn-rename twin pair (equal first cluster, size and
// attributes, distinct records) without freeing - for a folder, the record in
// the directory its ".." does not name; records every other shared
// chain in the volume's shared table (or inhibits frees) and WARNs "needs
// fsck". Bounded by a per-mount I/O budget; an incomplete scan inhibits
// frees for the mount. It repairs torn renames only and never certifies the
// volume: a volume found dirty stays dirty until an fsck clears the bit.
void Fat32ReconcileSharedChains(const Volume& v);
// Make everything written so far durable (file data overwritten in place too),
// then set the FAT[1] clean bit and flush it. Refused (false, the volume stays
// dirty) when the mount found the volume dirty, leaked clusters, has shared
// chains or inhibited frees, or when a write or flush fails. Only a mount that
// wrote no metadata leaves the bit set on false: the file system is sound, but
// file data may be lost. A later mutation clears the bit again first.
bool Fat32MarkClean(const Volume& v);
// End of this mount's life: free the chains of files unlinked while open
// whose holders are gone, then Fat32MarkClean. A chain still held is freed too
// when `free_held` (shutdown: the volume is frozen next, so the clusters cannot
// be handed out again while a holder lives); otherwise (unmount) it leaks and
// the volume stays dirty. True = the volume is marked clean on disk.
bool Fat32CloseOutLocked(const Volume& v, bool free_held);
// Mount / unmount: forget the per-volume durability state (frees-inhibited,
// dirty-marked, shared table). Called from Fat32TrackResetVolume.
void Fat32ResetDurability(const Volume& v);
// Stamp the SFN record at (lba, off) and its same-sector LFN fragments 0xE5
// in one sector write. Frees nothing and touches no tracking state.
bool RetireRecordOnDisk(const Volume& v, u64 lba, u32 off);

// The parent directory that the ".." record of the directory at `dir` names
// (the root is returned as v.root_cluster). False on a read error, or unless
// the directory starts with a "." record naming itself and a ".." record.
bool ReadDirParent(const Volume& v, u32 dir, u32* parent);
// Point that ".." record at `parent`, in one sector write. Same checks.
bool WriteDirParent(const Volume& v, u32 dir, u32 parent);
// Two live records may own the chain at `first` (a move that could neither be
// finished nor taken back): refuse every further write of this mount, since a
// delete through one record would empty the other, and leave the volume dirty
// so that the next mount settles it.
void Fat32LatchShared(const Volume& v, u32 first, const char* why);

// On-disk SFN walker. `visit` receives the absolute sector LBA,
// the 32-byte offset inside that sector, the raw 32-byte record,
// and a decoded DirEntry. Returning false stops the walk.
using OnDiskSfnVisitor = bool (*)(u64 sector_lba, u32 off_in_sec, const u8* raw, const DirEntry& e, void* ctx);
// `io_count` (optional) is incremented once per directory sector read and
// once per FAT hop, so a caller can bound the I/O a walk may cost.
bool WalkDirOnDisk(const Volume& v, u32 first_cluster, OnDiskSfnVisitor visit, void* ctx, u64* io_count = nullptr);

// Look up an entry by name inside `dir_cluster`'s chain (LFN-aware, via
// WalkDirOnDisk over the whole chain). `out` (caller storage) is filled only
// on Found. IoError (a failed sector read, a failed or invalid FAT link, an
// over-long chain) is never Absent: a mutator that would create on Absent
// must refuse on IoError.
enum class DirFind : u8
{
    Found,
    Absent,
    IoError,
};
DirFind FindInDirByName(const Volume& v, u32 dir_cluster, const char* want, DirEntry* out);

// Free-slot finder + run reservation, used by every dir-mutation
// path that plants a new entry. ReserveRunInDir reuses free slots, else
// grows the directory by one cluster linked after its tail; it fails (no
// write) when any sector or FAT link on the way cannot be read: a link read
// error is never taken for the tail.
bool FindFreeSlotInDir(const Volume& v, u32 first_cluster, u64* out_lba, u32* out_off);
bool ReserveRunInDir(const Volume& v, u32 dir_cluster, u32 count, u64* out_first_lba, u32* out_first_off);

// Path-resolution helpers used by every public *AtPath entry.
// SplitPath splits "/A/B/FILE" into parent="A/B" + base="FILE";
// ResolveParentDir then walks `parent` and reports its first
// cluster.
bool SplitPath(const char* path, char* parent_out, u32 parent_cap, char* base_out, u32 base_cap);
bool ResolveParentDir(const Volume& v, const char* path, u32* out_parent_cluster, char* base_out, u32 base_cap);

// Where a file's first-cluster / size record lives: an on-disk SFN record
// (sector LBA + byte offset) or, for a file unlinked while still referenced,
// row `orphan` of the volume's orphan table (kNoOrphan = on-disk).
inline constexpr u32 kNoOrphan = 0xFFFFFFFFu;
struct RecordLoc
{
    u64 lba;
    u32 off;
    u32 orphan;
};

// Open-file tracking (fat32_write.cpp). All under the volume guard.
// Fat32TrackDeleteKeepsChain: the record (slot_pos, slot_gen) was just
// retired on disk (call only after the 0xE5 write succeeded, with the
// generation captured before it); true = it is still referenced, now an
// orphan: the caller must NOT free its chain. Fat32TrackMoved: a rename moved the record (old -> new
// identity). Fat32TrackReapLocked: drop unreferenced forwards, free
// unreferenced orphan chains. Fat32TrackResetVolume: mount / unmount (an
// unmount runs Fat32CloseOutLocked first).
// Fat32TrackResolve: identity -> live record (follows a forward; orphans).
// Fat32RecordLoad / Fat32RecordStore: read / patch first cluster and size.
bool Fat32TrackDeleteKeepsChain(const Volume& v, u64 slot_pos, u64 slot_gen, u32 first_cluster, u32 size,
                                u8 attributes);
void Fat32TrackMoved(const Volume& v, u64 old_pos, u64 old_gen, u64 new_pos, u64 new_gen);
void Fat32TrackReapLocked(const Volume& v);
void Fat32TrackResetVolume(const Volume& v, bool unmount);
bool Fat32TrackResolve(const Volume& v, u64 slot_pos, u64 slot_gen, RecordLoc* loc);
bool Fat32RecordLoad(const Volume& v, const RecordLoc& loc, DirEntry* out);
bool Fat32RecordStore(const Volume& v, const RecordLoc& loc, bool set_first, u32 first_cluster, bool set_size,
                      u32 size);

// System-reserved gate (fs/system_reserved.h), called by every public
// mutator with `v`'s volume guard held, before anything is modified.
// The gate covers writable volumes that carry the DuetOS ownership marker
// plus the selected system volume / ESP (by block handle); a foreign volume
// is not gated. Fat32ReservedPathRefused: `path`
// (volume-relative, as the caller passed it) is reserved and no
// SystemFileWriteScope is open on `v` -> true, refuse; on false the mutation
// proceeds and the slot's identity-verdict cache is retired.
// Fat32ReservedSlotRefused: the same for the identity-addressed mutators:
// the live record at `loc` is a reserved root file, a reserved top directory
// record (/boot, /EFI), or a record inside one of those trees (an orphan is
// linked nowhere and is never reserved; an I/O error or an over-wide tree
// fails closed). Definite verdicts are cached per (slot, lba, off) until the
// next path-addressed mutation or registry change.
// Fat32ReservedUnidentifiedRefused: Fat32WriteInPlace of an entry WITHOUT a
// slot identity (raw first cluster) outside a scope: the clusters cannot be
// tied to a file, so the write fails closed (every lookup / walk fills
// slot_pos, so only hand-built entries reach this). All three log a
// rate-limited WARN.
// Implemented in fat32_reserved.cpp.
bool Fat32ReservedPathRefused(const Volume& v, const char* path);
bool Fat32ReservedSlotRefused(const Volume& v, const RecordLoc& loc);
bool Fat32ReservedUnidentifiedRefused(const Volume& v);

} // namespace duetos::fs::fat32::internal_write
