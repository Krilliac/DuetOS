#pragma once

// Host fuzz shim for the DuetOS block layer. Serves the libFuzzer
// input as a single read-only disk so the real GPT parser
// (kernel/fs/gpt.cpp) walks attacker-controlled sector bytes —
// the exact threat model for any disk/USB stick plugged into a
// machine. The fuzz harness sets g_fuzz_block_img / _len before
// each GptProbe; everything here reads from that.

#include "util/result.h"
#include "util/types.h"

namespace duetos::fuzz
{
// Defined in the harness TU (fuzz_gpt.cpp).
extern const duetos::u8* g_fuzz_block_img;
extern duetos::u64 g_fuzz_block_len;
inline constexpr duetos::u32 kFuzzSectorSize = 512;
// A harness that also drives the write paths points this at a private,
// writable copy of the image (g_fuzz_block_len bytes): the disk is then
// writable and reads see earlier writes. Null (the default) = read-only disk.
inline duetos::u8* g_fuzz_block_rw = nullptr;
} // namespace duetos::fuzz

namespace duetos::drivers::storage
{

inline constexpr u32 kBlockHandleInvalid = 0xFFFFFFFFu;
// Same registry capacity as the real layer: the FS drivers size
// per-handle tables with it.
inline constexpr u32 kBlockMaxDevices = 64u;

inline u32 BlockDeviceCount()
{
    return 1;
}

// The registry holds exactly one device, "fuzz0" at handle 0, registered
// once and never detached.
inline bool BlockDeviceIsAlive(u32 handle)
{
    return handle == 0u;
}

// Real contract: monotonic per-slot generation, non-zero once a slot has
// been registered, 0 for an out-of-range or never-registered handle. Handle
// 0 registered once, so its generation is 1 for the whole run.
inline u32 BlockDeviceGeneration(u32 handle)
{
    return (handle == 0u) ? 1u : 0u;
}

inline u32 BlockDeviceLiveGenerationPanic(u32 handle)
{
    return BlockDeviceGeneration(handle);
}

// The fuzz input models a removable physical disk (the threat model), not a
// volatile ramdisk, so the probe paths that skip RAM devices still walk it.
inline bool BlockDeviceIsRamBacked(u32)
{
    return false;
}

inline const char* BlockDeviceName(u32)
{
    return "fuzz0";
}

inline u32 BlockDeviceSectorSize(u32)
{
    return ::duetos::fuzz::kFuzzSectorSize;
}

inline u64 BlockDeviceSectorCount(u32)
{
    return ::duetos::fuzz::g_fuzz_block_len / ::duetos::fuzz::kFuzzSectorSize;
}

inline bool BlockDeviceIsWritable(u32)
{
    return ::duetos::fuzz::g_fuzz_block_rw != nullptr;
}

// Real contract: returns 0 on success, non-zero on failure. The
// GPT reader treats any non-zero as "I/O error" and bails — so an
// out-of-range LBA here exercises gpt.cpp's read-failure path
// rather than over-reading the fuzz buffer.
inline i32 BlockDeviceRead(u32, u64 lba, u32 count, void* buf)
{
    const u64 ss = ::duetos::fuzz::kFuzzSectorSize;
    const u64 start = lba * ss;
    const u64 bytes = static_cast<u64>(count) * ss;
    if (count == 0 || start / ss != lba || start + bytes < start) // overflow
        return -1;
    if (start + bytes > ::duetos::fuzz::g_fuzz_block_len)
        return -1;
    const u8* const src =
        ::duetos::fuzz::g_fuzz_block_rw != nullptr ? ::duetos::fuzz::g_fuzz_block_rw : ::duetos::fuzz::g_fuzz_block_img;
    auto* dst = static_cast<u8*>(buf);
    for (u64 i = 0; i < bytes; ++i)
        dst[i] = src[start + i];
    return 0;
}

// Like the real layer, every *ForGeneration call refuses expected generation 0.
inline i32 BlockDeviceReadForGeneration(u32 handle, u32 expected_generation, u64 lba, u32 count, void* buf)
{
    if (expected_generation == 0u || BlockDeviceGeneration(handle) != expected_generation)
        return -1;
    return BlockDeviceRead(handle, lba, count, buf);
}

inline i32 BlockDeviceWrite(u32, u64 lba, u32 count, const void* buf)
{
    if (::duetos::fuzz::g_fuzz_block_rw == nullptr)
        return -1; // read-only fuzz disk
    const u64 sectors = ::duetos::fuzz::g_fuzz_block_len / ::duetos::fuzz::kFuzzSectorSize;
    if (count == 0 || lba >= sectors || count > sectors - lba)
        return -1;
    const auto* src = static_cast<const u8*>(buf);
    u8* const dst = ::duetos::fuzz::g_fuzz_block_rw + lba * ::duetos::fuzz::kFuzzSectorSize;
    for (u64 i = 0; i < static_cast<u64>(count) * ::duetos::fuzz::kFuzzSectorSize; ++i)
        dst[i] = src[i];
    return 0;
}

inline i32 BlockDeviceWriteForGeneration(u32 handle, u32 expected_generation, u64 lba, u32 count, const void* buf)
{
    if (expected_generation != 0u && BlockDeviceGeneration(handle) != expected_generation)
        return -1;
    return BlockDeviceWrite(handle, lba, count, buf);
}

// Real contract: 0 when every completed write is durable,
// kBlockFlushUnsupported when the device has no flush command, negative on
// I/O error. The fuzz disk is read-only (the real layer returns 0 for a
// device with no flush op), so a flush has nothing to commit — report
// success so the FS write paths that flush after a (no-op) write don't
// spuriously surface an I/O error.
inline constexpr i32 kBlockFlushUnsupported = 1;

inline i32 BlockDeviceFlush(u32)
{
    return 0;
}

inline i32 BlockDeviceFlushForGeneration(u32 handle, u32 expected_generation)
{
    if (expected_generation == 0u || BlockDeviceGeneration(handle) != expected_generation)
        return -1;
    return BlockDeviceFlush(handle);
}

inline i32 BlockDeviceDiscard(u32, u64, u32)
{
    return 0;
}

inline i32 BlockDeviceDiscardForGeneration(u32 handle, u32 expected_generation, u64 lba, u32 count)
{
    if (expected_generation == 0u || BlockDeviceGeneration(handle) != expected_generation)
        return -1;
    return BlockDeviceDiscard(handle, lba, count);
}

inline bool BlockDeviceSupportsDiscard(u32)
{
    return false;
}

inline bool BlockDeviceIsPartition(u32)
{
    return false;
}

inline u32 PartitionBlockDeviceCreate(const char*, u32, u64, u64)
{
    return 0;
}

inline u32 PartitionBlockDeviceCreateForGeneration(const char* name, u32 parent_handle, u32 expected_parent_generation,
                                                   u64 first_lba, u64 last_lba, u32* out_child_generation = nullptr,
                                                   bool /*read_only*/ = false)
{
    if (expected_parent_generation == 0u || BlockDeviceGeneration(parent_handle) != expected_parent_generation)
        return kBlockHandleInvalid;
    const u32 h = PartitionBlockDeviceCreate(name, parent_handle, first_lba, last_lba);
    if (out_child_generation != nullptr)
        *out_child_generation = (h != kBlockHandleInvalid) ? 1u : 0u;
    return h;
}

inline bool BlockDeviceUnregisterForGeneration(u32, u32)
{
    return false;
}

inline u32 RamBlockDeviceCreate(const char*, u32, u64)
{
    return 0;
}

// Block-layer owned-write chokepoint registration. The kernel uses
// this to mark a DuetOS-owned partition as write-permitted; the
// fuzz harness has no write-enforcement layer, so it is a no-op.
inline void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}

inline bool BlockOwnedRegionAddForGeneration(u32 handle, u32 expected_generation, u64, u64, const char*)
{
    return expected_generation != 0u && BlockDeviceGeneration(handle) == expected_generation;
}

inline ::duetos::core::Result<void> TryBlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (BlockDeviceRead(handle, lba, count, buf) < 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    return {};
}

inline ::duetos::core::Result<void> TryBlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (BlockDeviceWrite(handle, lba, count, buf) < 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    return {};
}

} // namespace duetos::drivers::storage
