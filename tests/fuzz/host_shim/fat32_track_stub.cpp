// fuzz_fat32 links the read-side FAT32 TUs only (no fat32_write.cpp).
// fat32_dir.cpp resets the per-volume rename/orphan tracking tables at
// mount; a read-only parser fuzz has no tracked state to reset.
//
// Fat32Probe calls the mount-time shared-chain reconciliation on every
// DuetOS-owned volume it mounts. The real function returns at once for a
// read-only volume, and the fuzz block shim's only disk is read-only
// (BlockDeviceIsWritable == false), so every mount here is read-only and
// the no-op below is the real behaviour.
//
// fat32_reserved.cpp (linked for the ownership marker the mount path keys
// on) also carries the mutator gate, whose reserved-tree walk uses the
// write-side WalkDirOnDisk (fat32_create.cpp). No mutator is linked, so the
// probe can never reach it; the stub aborts so a path that does is a crash.

#include "fs/fat32.h"
#include "drivers/storage/block.h"
#include "fs/fat32_geometry.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_internal.h"

#include <cstdlib>

namespace duetos::fs::fat32::internal_write
{
using namespace ::duetos::fs::fat32::internal;
void Fat32TrackResetVolume(const Volume&, bool) {}
void Fat32ReconcileSharedChains(const Volume&) {}
// Read-only fuzz volume: no unlink ever runs, so the orphan and forward
// tables are always empty and identity resolution reduces to the real
// function's live-record branch (slot generation match, then the 32-byte
// SFN record read). Mirrors Fat32TrackResolve / Fat32RecordLoad in
// fat32_write.cpp for that case.
bool Fat32TrackResolve(const Volume& v, u64 slot_pos, u64 slot_gen, RecordLoc* loc)
{
    if (slot_pos == 0 || loc == nullptr || v.bytes_per_sector == 0)
        return false;
    if (Fat32SlotGeneration(v, slot_pos) != slot_gen)
        return false;
    *loc = RecordLoc{slot_pos / v.bytes_per_sector, static_cast<u32>(slot_pos % v.bytes_per_sector), kNoOrphan};
    return true;
}

bool Fat32RecordLoad(const Volume& v, const RecordLoc& loc, DirEntry* out)
{
    VZero(out, sizeof(*out));
    if (loc.orphan != kNoOrphan)
        return false;
    u8* const scratch = VolumeScratch(&v);
    if (loc.off + 32u > v.bytes_per_sector ||
        drivers::storage::BlockDeviceRead(v.block_handle, loc.lba, 1, scratch) != 0)
        return false;
    const u8* raw = scratch + loc.off;
    if (raw[0] == 0x00 || raw[0] == 0xE5 || raw[11] == 0x0F || (raw[11] & 0x08) != 0)
        return false;
    FormatShortName(raw, out->name);
    out->attributes = raw[11];
    out->first_cluster =
        (static_cast<u32>(LeU16(raw + 26)) | (static_cast<u32>(LeU16(raw + 20)) << 16)) & kClusterNumberMask;
    out->size_bytes = LeU32(raw + 28);
    out->mtime_time = LeU16(raw + 22);
    out->mtime_date = LeU16(raw + 24);
    return true;
}
bool WalkDirOnDisk(const Volume&, u32, OnDiskSfnVisitor, void*, u64*)
{
    abort();
}
// Shutdown closes out writable volumes only.
bool Fat32CloseOutLocked(const Volume&, bool)
{
    abort();
}
} // namespace duetos::fs::fat32::internal_write
