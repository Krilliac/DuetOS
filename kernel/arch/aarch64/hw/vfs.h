#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 minimal VFS for EL0 file descriptors.
 *
 * Two object kinds sit behind a file descriptor:
 *   - the console (read: EOF; write: the caller prints, see user.cpp), and
 *   - ramfs regular files: a flat table of kVfsMaxNodes named nodes, each
 *     with a fixed kVfsMaxFileBytes data area in BSS (no heap, so file
 *     contents never disturb the frame accounting of the self-tests).
 *     "/etc/motd" is seeded read-only on first use.
 *
 * Open file descriptions (OpenFile) come from a fixed pool and are
 * reference counted: dup() and fork() share one description, so they share
 * the file offset (POSIX semantics); close() drops one reference and the
 * description returns to the pool at zero. Per-process descriptor tables
 * live in user.cpp and hold OpenFile pointers.
 *
 * Concurrency: one IrqSpinLock guards the node table, the description pool,
 * every offset and every data area; each call is one short critical
 * section on kernel buffers (the caller copies to/from EL0 outside it).
 * Any CPU, any thread context; never sleeps; no allocation.
 *
 * Path names: absolute, at most kVfsNameMax - 1 bytes, compared exactly
 * (no directories: "/tmp/log" is one flat name).
 */

namespace duetos::arch::aarch64::hw
{

inline constexpr u32 kVfsMaxNodes = 8;
inline constexpr u64 kVfsMaxFileBytes = 4096;
inline constexpr u32 kVfsNameMax = 32;
inline constexpr u32 kVfsMaxOpen = 64;

// Linux open(2) flag values.
inline constexpr u32 kOpenAccMode = 3;
inline constexpr u32 kOpenRdOnly = 0;
inline constexpr u32 kOpenWrOnly = 1;
inline constexpr u32 kOpenRdWr = 2;
inline constexpr u32 kOpenCreat = 0x40;
inline constexpr u32 kOpenTrunc = 0x200;
inline constexpr u32 kOpenAppend = 0x400;

enum class FileKind : u8
{
    kConsole = 0,
    kRamfs,
};

struct OpenFile;

/// Open `path` (NUL-terminated kernel string) with Linux `flags`. On
/// success *out holds a new description with one reference and 0 is
/// returned; otherwise a negative errno (-ENOENT, -EACCES for a write
/// open of a read-only node, -ENOSPC when the node table is full,
/// -ENFILE when the description pool is empty, -EINVAL for bad flags or
/// a bad name).
i64 VfsOpen(const char* path, u32 flags, OpenFile** out);

/// A new console description (read: EOF, write: allowed). nullptr when
/// the pool is empty.
OpenFile* VfsOpenConsole();

void VfsRef(OpenFile* f);
void VfsUnref(OpenFile* f);

FileKind VfsKind(const OpenFile* f);
bool VfsReadable(const OpenFile* f);
bool VfsWritable(const OpenFile* f);

/// Read up to `len` bytes at the description's offset into `kbuf` and
/// advance it. Returns bytes read (0 at EOF or for the console) or a
/// negative errno (-EBADF if not readable).
i64 VfsRead(OpenFile* f, void* kbuf, u64 len);

/// Write `len` bytes from `kbuf` at the description's offset (or at the
/// end with O_APPEND) and advance it; ramfs only. Returns bytes written,
/// short when the file reaches kVfsMaxFileBytes (-ENOSPC if nothing
/// fits), or -EBADF if not writable / a console description.
i64 VfsWrite(OpenFile* f, const void* kbuf, u64 len);

/// Descriptions currently allocated (leak checks).
u32 VfsOpenCount();

} // namespace duetos::arch::aarch64::hw
