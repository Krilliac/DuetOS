#pragma once

#include "util/types.h"

/*
 * DuetOS fs - Win32 FILE_ATTRIBUTE_READONLY <-> DuetFS permission bits.
 *
 * Pure, freestanding, header-only helpers shared by the SYS_FILE_SET_MODE
 * routing (kernel/fs/file_route.cpp) and the hosted unit test
 * tests/host/test_l23_win32_attr_mode.cpp.
 *
 * GetFileAttributes reports READONLY for a DuetFS file whose owner-write bit
 * (0200) is clear. SetFileAttributes(READONLY) therefore clears every write
 * bit (0222), and clearing READONLY sets owner-write (0200) back. The stored
 * mode is metadata only: authority stays capability-based, so a read-only
 * mode does not make a later write fail.
 *
 * Thread-safety: pure functions, no state.
 */

namespace duetos::fs::win32attr
{

/// Permission bits a SYS_FILE_SET_MODE mask may name. setuid, setgid and
/// sticky (07000) are never writable through this path.
inline constexpr u32 kModePermBits = 0777;
inline constexpr u32 kModeAllWrite = 0222;
inline constexpr u32 kModeOwnerWrite = 0200;

/// True when `clear_bits` / `set_bits` only name permission bits and do not
/// overlap.
constexpr bool ModeMasksValid(u32 clear_bits, u32 set_bits)
{
    return ((clear_bits | set_bits) & ~kModePermBits) == 0 && (clear_bits & set_bits) == 0;
}

/// The stored mode after applying a masked update.
constexpr u32 ApplyModeMasks(u32 mode, u32 clear_bits, u32 set_bits)
{
    return (mode & ~clear_bits) | set_bits;
}

/// `mode` with the Win32 READONLY state set (`readonly`) or cleared.
constexpr u32 Win32ReadOnlyApplyToMode(u32 mode, bool readonly)
{
    return readonly ? (mode & ~kModeAllWrite) : (mode | kModeOwnerWrite);
}

} // namespace duetos::fs::win32attr
