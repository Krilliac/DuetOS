#pragma once

/*
 * DuetOS -- Linux ABI: memfd file-seal rules.
 *
 * Pure constexpr helpers for the memfd pool in extra_syscalls.cpp
 * (F_ADD_SEALS / F_GET_SEALS, write, ftruncate, MAP_SHARED mmap). They
 * follow Linux mm/memfd.c (memfd_add_seals) and mm/shmem.c
 * (shmem_write_begin, shmem_setattr). tests/host exercises every rule
 * directly (tests/host/test_linux_memfd_seal_rules_l10.cpp).
 *
 * Thread affinity: none; every function is a pure value transform. The
 * callers evaluate them under g_memfd_lock.
 */

#include "subsystems/linux/syscall_internal.h"
#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

inline constexpr u32 kFSealSeal = 0x0001u;
inline constexpr u32 kFSealShrink = 0x0002u;
inline constexpr u32 kFSealGrow = 0x0004u;
inline constexpr u32 kFSealWrite = 0x0008u;
inline constexpr u32 kFSealFutureWrite = 0x0010u;
// F_SEAL_EXEC (0x20, Linux 6.3+) is outside the supported set: F_ADD_SEALS
// fails it with -EINVAL, as a pre-6.3 kernel does.
// -EBUSY (16); syscall_internal.h carries no kEBUSY.
inline constexpr i64 kMemfdEBUSY = -16;

inline constexpr u32 kFSealSupported = kFSealSeal | kFSealShrink | kFSealGrow | kFSealWrite | kFSealFutureWrite;

// F_ADD_SEALS validation, in Linux memfd_add_seals order. `raw_seals` is the
// fcntl argument (Linux narrows the seal mask to `unsigned int`, ignoring
// upper-register garbage); `fd_writable` is the OFD's FMODE_WRITE. A new
// F_SEAL_WRITE is refused with -EBUSY while a writable MAP_SHARED claim made
// before the seal exists (`maywrite_maps`).
constexpr i64 MemfdAddSealsError(u32 current_seals, u64 raw_seals, bool fd_writable, u32 maywrite_maps)
{
    const u32 seals = static_cast<u32>(raw_seals);
    if (!fd_writable)
        return kEPERM;
    if ((seals & ~kFSealSupported) != 0)
        return kEINVAL;
    if ((current_seals & kFSealSeal) != 0)
        return kEPERM;
    if ((seals & kFSealWrite) != 0 && (current_seals & kFSealWrite) == 0 && maywrite_maps != 0)
        return kMemfdEBUSY;
    return 0;
}

// write(2) into the memfd: WRITE and FUTURE_WRITE refuse every write.
constexpr bool MemfdSealsDenyWrite(u32 seals)
{
    return (seals & (kFSealWrite | kFSealFutureWrite)) != 0;
}

// One page chunk of a write ending at `chunk_end`: F_SEAL_GROW refuses the
// chunk that would extend the file (shmem_write_begin returns -EPERM).
constexpr bool MemfdSealsDenyChunk(u32 seals, u64 chunk_end, u64 size_bytes)
{
    return (seals & kFSealGrow) != 0 && chunk_end > size_bytes;
}

// ftruncate: SHRINK / GROW only (shmem_setattr). F_SEAL_WRITE alone does not
// block it.
constexpr bool MemfdSealsDenyResize(u32 seals, u64 old_size, u64 new_size)
{
    if (new_size < old_size && (seals & kFSealShrink) != 0)
        return true;
    if (new_size > old_size && (seals & kFSealGrow) != 0)
        return true;
    return false;
}

// A PROT_WRITE MAP_SHARED claim of a write-sealed memfd (WRITE or
// FUTURE_WRITE, Linux 6.7+ is_write_sealed) is -EPERM.
constexpr bool MemfdSealsDenyWritableMap(u32 seals, bool writable)
{
    return writable && MemfdSealsDenyWrite(seals);
}

} // namespace duetos::subsystems::linux::internal
