// fuzz_fat32 links the read-side FAT32 TUs only (no fat32_write.cpp).
// fat32_dir.cpp resets the per-volume rename/orphan tracking tables at
// mount; a read-only parser fuzz has no tracked state to reset.

#include "fs/fat32.h"
#include "fs/fat32_write_internal.h"

namespace duetos::fs::fat32::internal_write
{
void Fat32TrackResetVolume(const Volume&, bool) {}
} // namespace duetos::fs::fat32::internal_write
