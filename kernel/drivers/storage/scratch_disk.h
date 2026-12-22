#pragma once

#include "util/types.h"

namespace duetos::drivers::storage
{

/// Start of sector 0 on a disk made for self-tests to overwrite
/// (tools/qemu/make-scratch-disk.sh writes it). Such a disk has neither a
/// partition table nor a boot signature.
inline constexpr char kScratchDiskMarker[] = "DUETOS-SCRATCH-DISK-V1";

/// `sector0` holds at least 512 bytes. The terminating zero is part of the marker.
constexpr bool HasScratchDiskMarker(const u8* sector0)
{
    for (u32 i = 0; i < sizeof(kScratchDiskMarker); ++i)
    {
        if (sector0[i] != static_cast<u8>(kScratchDiskMarker[i]))
            return false;
    }
    return true;
}

} // namespace duetos::drivers::storage
