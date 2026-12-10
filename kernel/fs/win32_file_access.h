#pragma once

#include "util/types.h"

/*
 * DuetOS — granted-access mask of Win32 file handles.
 *
 * CreateFile's dwDesiredAccess is normalized once at SYS_FILE_OPEN into the
 * specific FILE_* rights (generic bits mapped through the file generic
 * mapping) and stored in the handle row (Process::Win32FileHandle::
 * granted_access). Every transfer then checks the row: reads need
 * FILE_READ_DATA, writes FILE_WRITE_DATA or FILE_APPEND_DATA, SetFileTime
 * FILE_WRITE_ATTRIBUTES (which GENERIC_WRITE maps to).
 *
 * kWin32FileAccessTracked marks a mask that came from this normalization.
 * Rows built by paths that predate access masks (pipes, SYS_FILE_CREATE,
 * inherited stdio) carry 0 and are not checked, which keeps their existing
 * behaviour. Generic bits are never stored, so bit 31 is free for the marker.
 *
 * SYS_FILE_OPEN ABI: a caller that sets kFileOpenAccessPresent (bit 31) in
 * rsi (the path-length cap) passes dwDesiredAccess in rdx. Without the bit
 * the caller is legacy (it never set rdx; the register holds garbage), and
 * the mask is derived from what such an open always allowed: read and write
 * data (writes still need kCapFsWrite). Bit 31 is reachable from PE32
 * callers, whose `int $0x80` arguments are zero-extended 32-bit registers.
 *
 * Pure constexpr; shared with tests/host/test_win32_file_access_wave26.cpp
 * and tests/host/test_win32_fat32_share_delete.cpp.
 */

namespace duetos::fs
{

inline constexpr u32 kFileReadData = 0x0001;
inline constexpr u32 kFileWriteData = 0x0002;
inline constexpr u32 kFileAppendData = 0x0004;
inline constexpr u32 kFileWriteAttributes = 0x0100;
inline constexpr u32 kFileGenericRead = 0x00120089;
inline constexpr u32 kFileGenericWrite = 0x00120116;
inline constexpr u32 kFileGenericExecute = 0x001200A0;
inline constexpr u32 kFileAllAccess = 0x001F01FF;
inline constexpr u32 kGenericRead = 0x80000000;
inline constexpr u32 kGenericWrite = 0x40000000;
inline constexpr u32 kGenericExecute = 0x20000000;
inline constexpr u32 kGenericAll = 0x10000000;
inline constexpr u32 kMaximumAllowed = 0x02000000;

inline constexpr u32 kWin32FileAccessTracked = 0x80000000;
inline constexpr u64 kFileOpenAccessPresent = 1ULL << 31;

// Rights a transfer needs (any one of the listed bits suffices).
inline constexpr u32 kWin32FileNeedRead = kFileReadData;
inline constexpr u32 kWin32FileNeedWrite = kFileWriteData | kFileAppendData;
inline constexpr u32 kWin32FileNeedSetTimes = kFileWriteAttributes;

/// Map a caller's dwDesiredAccess to the stored, tracked specific mask.
constexpr u32 Win32FileAccessNormalize(u32 desired)
{
    u32 out = desired & kFileAllAccess;
    if ((desired & kGenericRead) != 0)
        out |= kFileGenericRead;
    if ((desired & kGenericWrite) != 0)
        out |= kFileGenericWrite;
    if ((desired & kGenericExecute) != 0)
        out |= kFileGenericExecute;
    if ((desired & (kGenericAll | kMaximumAllowed)) != 0)
        out |= kFileAllAccess;
    return out | kWin32FileAccessTracked;
}

/// The mask of a legacy SYS_FILE_OPEN (no kFileOpenAccessPresent): what an
/// open always allowed before access masks existed.
constexpr u32 Win32FileAccessLegacy()
{
    return Win32FileAccessNormalize(kGenericRead | kGenericWrite);
}

/// Decode SYS_FILE_OPEN's rsi / rdx into the stored mask.
constexpr u32 Win32FileAccessFromOpenArgs(u64 rsi, u64 rdx)
{
    if ((rsi & kFileOpenAccessPresent) == 0)
        return Win32FileAccessLegacy();
    return Win32FileAccessNormalize(static_cast<u32>(rdx));
}

/// True when a row whose stored mask is `granted` may perform an operation
/// needing any bit of `need`. Untracked rows (0) are not checked.
constexpr bool Win32FileAccessAllows(u32 granted, u32 need)
{
    if ((granted & kWin32FileAccessTracked) == 0)
        return true;
    return (granted & need) != 0;
}

/*
 * Share mode (CreateFile dwShareMode), stored next to granted_access in
 * Process::Win32FileHandle::share_mode.
 *
 * SYS_FILE_OPEN ABI: a caller that sets kFileOpenShareModePresent (bit 30) in
 * rsi passes dwShareMode in r10, the same opt-in shape as the access bit.
 * Without it the caller is legacy and the row is untracked (0), which shares
 * everything (the behaviour before share modes existed). Today the kernel
 * enforces FILE_SHARE_DELETE: DeleteFile / MoveFile of a FAT32 file that has
 * an open Win32 handle without it fails with STATUS_SHARING_VIOLATION
 * (fs/win32_fat32_holds.h). With it, the delete or move proceeds and the
 * open handles keep working on the file (unlinked-while-open orphan /
 * rename forward in the FAT32 identity tables), as Windows' POSIX delete
 * semantics do.
 */
inline constexpr u32 kFileShareRead = 0x1;
inline constexpr u32 kFileShareWrite = 0x2;
inline constexpr u32 kFileShareDelete = 0x4;
inline constexpr u32 kFileShareValidMask = kFileShareRead | kFileShareWrite | kFileShareDelete;
inline constexpr u32 kWin32FileShareTracked = 0x80000000;
inline constexpr u64 kFileOpenShareModePresent = 1ULL << 30;

/// Decode SYS_FILE_OPEN's rsi / r10 into the stored share mode (0 = legacy,
/// untracked: shares everything). Undefined dwShareMode bits are dropped.
constexpr u32 Win32FileShareFromOpenArgs(u64 rsi, u64 r10)
{
    if ((rsi & kFileOpenShareModePresent) == 0)
        return 0;
    return (static_cast<u32>(r10) & kFileShareValidMask) | kWin32FileShareTracked;
}

/// True when a row with stored share mode `share` lets another caller delete
/// or rename the file. Untracked rows (0) share everything.
constexpr bool Win32FileShareAllowsDelete(u32 share)
{
    if ((share & kWin32FileShareTracked) == 0)
        return true;
    return (share & kFileShareDelete) != 0;
}

/// SYS_FILE_OPEN's rsi with both opt-in flag bits removed: the path cap.
constexpr u64 Win32FileOpenPathCap(u64 rsi)
{
    return rsi & ~(kFileOpenAccessPresent | kFileOpenShareModePresent);
}

} // namespace duetos::fs
