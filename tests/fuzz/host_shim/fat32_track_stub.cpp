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
#include "fs/fat32_write_internal.h"

#include <cstdlib>

namespace duetos::fs::fat32::internal_write
{
void Fat32TrackResetVolume(const Volume&, bool) {}
void Fat32ReconcileSharedChains(const Volume&) {}
bool WalkDirOnDisk(const Volume&, u32, OnDiskSfnVisitor, void*, u64*)
{
    abort();
}
} // namespace duetos::fs::fat32::internal_write
