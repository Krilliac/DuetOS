#pragma once

/*
 * DuetOS - (st_dev, st_ino) of the files Linux stat reports.
 *
 * Programs take two names with the same pair for one file (`cp`, `mv`, `tar`,
 * `find`, `rm -r`, Python's samefile), so path stat, fstat and every check
 * that compares a stat answer with a node build the pair here, from what
 * identifies the file in its backend. For a FAT32 file that is its directory
 * slot AND the slot's generation: a freed slot goes to the next new file.
 * Numbers hold for one mount; they are not on disk.
 *
 * Pure functions, no lock, any context.
 */

#include "fs/fat32.h"
#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

struct LinuxFileId
{
    u64 dev;
    u64 ino;
};

/// st_dev of a FAT32 volume: vol 0 -> 1, vol 1 -> 2, vol >= 2 -> 16 + vol, so
/// it never meets RamVol (3) .. exFAT (8). cgroup_linux.cpp uses the same.
inline constexpr u64 Fat32StDevForVolume(u32 vol_idx)
{
    return (vol_idx <= 1u) ? (static_cast<u64>(vol_idx) + 1ull) : (16ull + static_cast<u64>(vol_idx));
}

/// A FAT32 file is one incarnation of its directory slot (slot_pos,
/// slot_gen); its first cluster would be 0 while it is empty and change with
/// the first write. The number holds both: slot_pos is a multiple of 32 below
/// 2^44 (32-bit sector count, sectors up to 4 KiB), so it takes bits 25..63,
/// and the generation's low 24 bits take 1..24. Two files of one slot would
/// share a number only if exactly a multiple of 2^24 generations lay between
/// them. The position is on top so that a program that keeps the number in a
/// double loses generation bits first.
/// A directory is its first cluster, which "." and the volume root share. Bit
/// 0 is set for it, and for an entry without a slot, and clear for a file.
/// A rename moves the file to another slot, so its number changes: callers
/// pass the entry the file has now (Fat32LookupPath by name,
/// Fat32CurrentEntryAtSlot for a descriptor), and both then agree.
inline constexpr LinuxFileId LinuxFat32FileId(u32 vol_idx, const fs::fat32::DirEntry& e)
{
    const u64 cluster = static_cast<u64>(e.first_cluster) << 5;
    const bool is_dir = (e.attributes & 0x10) != 0;
    // An entry that carries no slot: by cluster, or 0 when it has none either.
    const u64 by_cluster = (cluster != 0) ? (cluster | 3u) : 0;
    const u64 file = (e.slot_pos != 0) ? ((e.slot_pos << 20) | ((e.slot_gen & 0xFFFFFFu) << 1)) : by_cluster;
    return {Fat32StDevForVolume(vol_idx), is_dir ? (cluster | 1u) : file};
}

/// The root directory of a FAT32 volume.
inline constexpr LinuxFileId LinuxFat32RootId(u32 vol_idx, u32 root_cluster)
{
    fs::fat32::DirEntry root{};
    root.attributes = 0x10;
    root.first_cluster = root_cluster;
    return LinuxFat32FileId(vol_idx, root);
}

/// RamVol: the node id, never reused.
inline constexpr LinuxFileId LinuxRamVolFileId(u64 node_id)
{
    return {3, node_id};
}

/// Built-in files: a hash (FNV-1a) of the canonical path. The tree is
/// immutable and has no links, so the path is the file.
inline constexpr LinuxFileId LinuxRamfsFileId(const char* canon)
{
    u64 h = 0xcbf29ce484222325ull;
    for (const char* c = canon; *c != '\0'; ++c)
        h = (h ^ static_cast<u8>(*c)) * 0x100000001b3ull;
    return {4, h != 0 ? h : 1};
}

} // namespace duetos::subsystems::linux::internal
