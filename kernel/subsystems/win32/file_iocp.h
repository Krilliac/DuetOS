#pragma once

#include "util/types.h"

/*
 * DuetOS -- Win32 file-handle -> I/O completion port association.
 *
 * CreateIoCompletionPort(hFile, hPort, key, n) binds a FILE handle to a port;
 * from then on every overlapped ReadFile / WriteFile that completes on that
 * handle queues a completion packet {lpOverlapped, key, bytes, status} on the
 * port (MSDN "I/O Completion Ports"). Kernel file I/O on DuetOS completes
 * synchronously inside the call, so the DLL issues the transfer and then asks
 * the kernel to post the packet through SYS_WIN32_EXT_OP op 14
 * (kWin32ExtFileIocpComplete); the association itself is op 13.
 *
 * The association is keyed by (owner pid, file slot, file generation) --
 * Win32 file handles are generation-tagged and a generation is never reused
 * for a slot, so a stale association can never deliver to a later file that
 * reuses the slot.
 *
 * The port is held as a RETAINED ipc::IocpPort* (one KObject reference per
 * row), not as a handle value: a handle value can be closed and re-minted for
 * a different port, which would silently re-route completions. Closing the
 * port's last handle runs IocpClose, so a retained-but-closed port refuses
 * further posts (IocpPostResult::Closed) and the row is dropped on the next
 * completion attempt; the reference itself is released on unbind, re-bind,
 * that drop, or process exit.
 *
 * Storage is per process: each process that binds at least one file owns one
 * FileIocpProcessRows block (kernel heap, allocated on first bind, freed at
 * process exit). A process can hold at most kFileIocpPerProcessCap rows; the
 * next distinct file slot fails with ERROR_NO_SYSTEM_RESOURCES for THAT
 * process only -- there is no global row table another process could fill.
 *
 * Locking (kernel side, file_iocp.cpp):
 *   g_file_iocp_lock (IRQ-saving spinlock) -> g_kobject_lock (KObjectAcquire).
 *   A row's port is retained while the table lock is held; every
 *   KObjectRelease (which may run IocpDestroy -> IocpClose, a sleeping Mutex)
 *   happens strictly AFTER the table lock is dropped. proc->win32_file_lock is
 *   never nested with the table lock.
 *
 * The structures below are freestanding (no locks, no allocation) and
 * host-tested by tests/host/test_win32_file_iocp.cpp. They never touch the
 * port object; ownership of the references is the caller's protocol:
 *   - Bind() adopts the caller's reference on success; on a re-bind of the
 *     same slot it hands the displaced port back through *displaced.
 *   - Unbind / TakeIfMatches / DrainAll hand the removed ports back.
 *   - The caller releases every handed-back port after unlocking.
 */

namespace duetos::ipc
{
struct IocpPort;
}

namespace duetos::core
{
struct Process;
}

namespace duetos::subsystems::win32
{

/// Most rows one process may hold. Win32 file slots per process are fewer
/// (Process::kWin32HandleCap) and a slot owns at most one row, so an honest
/// process never reaches it; the cap bounds what a forged slot stream could
/// pin.
inline constexpr u32 kFileIocpPerProcessCap = 32;

struct FileIocpRow
{
    bool used;
    u32 file_slot;
    u64 file_generation;
    ipc::IocpPort* port; // one retained KObject reference while `used`
    u64 completion_key;
};

enum class FileIocpBindResult : u8
{
    Bound,        // new row; the caller's reference was adopted
    Rebound,      // stale row (same slot, older generation) replaced; *displaced = old port
    ProcessCap,   // this process already holds kFileIocpPerProcessCap rows
    Invalid,      // null port
    AlreadyBound, // this exact file (slot, generation) is already associated:
                  // nothing changed (Win32: ERROR_INVALID_PARAMETER)
};

/// One process's association rows. Not thread-safe: the kernel guards it
/// with g_file_iocp_lock.
struct FileIocpProcessRows
{
    u64 pid;
    FileIocpProcessRows* next; // registry chain
    FileIocpRow rows[kFileIocpPerProcessCap];

    constexpr FileIocpBindResult Bind(u32 slot, u64 generation, ipc::IocpPort* port, u64 key, ipc::IocpPort** displaced)
    {
        if (displaced != nullptr)
            *displaced = nullptr;
        if (port == nullptr)
            return FileIocpBindResult::Invalid;
        FileIocpRow* free_row = nullptr;
        for (FileIocpRow& r : rows)
        {
            if (r.used && r.file_slot == slot)
            {
                // A file handle can be associated with one completion port
                // once; a second CreateIoCompletionPort on the same live
                // handle fails and leaves the first association intact.
                if (r.file_generation == generation)
                    return FileIocpBindResult::AlreadyBound;
                // Stale row of a closed handle whose slot was reused: replace.
                if (displaced != nullptr)
                    *displaced = r.port;
                r.file_generation = generation;
                r.port = port;
                r.completion_key = key;
                return FileIocpBindResult::Rebound;
            }
            if (!r.used && free_row == nullptr)
                free_row = &r;
        }
        if (free_row == nullptr)
            return FileIocpBindResult::ProcessCap;
        *free_row = FileIocpRow{true, slot, generation, port, key};
        return FileIocpBindResult::Bound;
    }

    /// Exact (slot, generation) match. Returns the row's port (NOT retained:
    /// the caller retains it before dropping the lock) or nullptr.
    constexpr ipc::IocpPort* Lookup(u32 slot, u64 generation, u64* key_out) const
    {
        for (const FileIocpRow& r : rows)
        {
            if (r.used && r.file_slot == slot && r.file_generation == generation)
            {
                if (key_out != nullptr)
                    *key_out = r.completion_key;
                return r.port;
            }
        }
        return nullptr;
    }

    /// Remove the row for `slot` (any generation); returns its port or nullptr.
    constexpr ipc::IocpPort* Unbind(u32 slot)
    {
        for (FileIocpRow& r : rows)
        {
            if (r.used && r.file_slot == slot)
            {
                ipc::IocpPort* p = r.port;
                r = FileIocpRow{};
                return p;
            }
        }
        return nullptr;
    }

    /// Remove the row only if it still is (slot, generation, port) -- used to
    /// drop a row whose port turned out closed without racing a re-bind.
    constexpr bool TakeIfMatches(u32 slot, u64 generation, const ipc::IocpPort* port)
    {
        for (FileIocpRow& r : rows)
        {
            if (r.used && r.file_slot == slot && r.file_generation == generation && r.port == port)
            {
                r = FileIocpRow{};
                return true;
            }
        }
        return false;
    }

    /// Remove every row; writes up to kFileIocpPerProcessCap ports to `out`.
    constexpr u32 DrainAll(ipc::IocpPort** out)
    {
        u32 n = 0;
        for (FileIocpRow& r : rows)
        {
            if (r.used)
            {
                out[n++] = r.port;
                r = FileIocpRow{};
            }
        }
        return n;
    }

    constexpr u32 Count() const
    {
        u32 n = 0;
        for (const FileIocpRow& r : rows)
            n += r.used ? 1u : 0u;
        return n;
    }
};

/// Singly linked per-process blocks. Not thread-safe (g_file_iocp_lock).
struct FileIocpRegistry
{
    FileIocpProcessRows* head;

    constexpr FileIocpProcessRows* Find(u64 pid) const
    {
        for (FileIocpProcessRows* b = head; b != nullptr; b = b->next)
            if (b->pid == pid)
                return b;
        return nullptr;
    }

    /// Link a caller-allocated, zero-initialised block for `pid` (which must
    /// not already have one). Returns `block`.
    constexpr FileIocpProcessRows* Insert(u64 pid, FileIocpProcessRows* block)
    {
        block->pid = pid;
        block->next = head;
        head = block;
        return block;
    }

    /// Unlink `pid`'s block and return it (caller drains + frees), or nullptr.
    constexpr FileIocpProcessRows* Remove(u64 pid)
    {
        FileIocpProcessRows** link = &head;
        while (*link != nullptr)
        {
            FileIocpProcessRows* b = *link;
            if (b->pid == pid)
            {
                *link = b->next;
                b->next = nullptr;
                return b;
            }
            link = &b->next;
        }
        return nullptr;
    }
};

// Results of FileIocpComplete (also the SYS_WIN32_EXT_OP op 14 return).
inline constexpr u64 kFileIocpPosted = 0;
inline constexpr u64 kFileIocpNotAssociated = 1;
// NTSTATUS STATUS_INSUFFICIENT_RESOURCES: the port's ring is full.
inline constexpr u64 kFileIocpQueueFull = 0xC000009Aull;
// NTSTATUS STATUS_INVALID_PARAMETER (op 13): the file handle is already
// associated with a completion port (Win32 ERROR_INVALID_PARAMETER).
inline constexpr u64 kFileIocpAlreadyAssociated = 0xC000000Dull;

/// Bind (iocp_handle != 0) or unbind (iocp_handle == 0) `file_handle` of
/// `proc`. The file must be a live handle of `proc`; the port must be an
/// IOCP handle of `proc` with write rights (resolved once, here, and
/// retained). Returns 0, or -1 on a bad handle, -2 when this process hit
/// kFileIocpPerProcessCap or its row block could not be allocated, -3 when
/// this live file handle is already associated (the existing association is
/// kept; Win32 CreateIoCompletionPort fails with ERROR_INVALID_PARAMETER).
/// [syscall context, process context; may allocate; never sleeps under the
///  table spinlock]
i64 FileIocpAssociate(core::Process* proc, u64 file_handle, u64 iocp_handle, u64 key);

/// Queue the completion of an overlapped transfer on `file_handle`:
/// kFileIocpPosted, kFileIocpNotAssociated (no association / port closed:
/// the caller just signals hEvent), kFileIocpQueueFull, or u64(-1) for a
/// dead / foreign file handle. [syscall context]
u64 FileIocpComplete(core::Process* proc, u64 file_handle, u64 overlapped_va, u64 bytes, u32 ntstatus);

/// Drop every association owned by `pid` and release the retained ports
/// (process teardown). [process context; may run IocpDestroy]
void FileIocpDetachProcess(u64 pid);

} // namespace duetos::subsystems::win32
