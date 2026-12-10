/*
 * DuetOS -- Win32 file-handle -> IOCP association + file completion packets.
 * Contract: file_iocp.h.
 *
 * Locking: `g_file_iocp_lock` (IRQ-saving spinlock) guards the per-process
 * registry. Nested under it only `g_kobject_lock` (KObjectAcquire of a row's
 * port). `proc->win32_file_lock` is taken only on its own for the liveness
 * check, never nested with the table lock. Every KObjectRelease, IocpPost
 * (scheduler Mutex), KMalloc and KFree runs with no spinlock held.
 *
 * Ownership: each used row owns one KObject reference on its IocpPort; each
 * registry block is a KMalloc'd FileIocpProcessRows owned by the registry
 * until FileIocpDetachProcess unlinks and frees it.
 */

#include "subsystems/win32/file_iocp.h"

#include "ipc/handle_table.h"
#include "ipc/iocp.h"
#include "ipc/kobject.h"
#include "mm/kheap.h"
#include "proc/process.h"
#include "subsystems/win32/iocp_syscall.h"
#include "sync/spinlock.h"

namespace duetos::subsystems::win32
{

namespace
{

constinit FileIocpRegistry g_file_iocp = {};
constinit sync::SpinLock g_file_iocp_lock = {};

// Decode `handle` and confirm it names a live (published, same-generation)
// file row of `proc`.
bool LiveFileIdentity(core::Process* proc, u64 handle, core::Process::Win32FileHandleIdentity* out)
{
    core::Process::Win32FileHandleIdentity id{};
    if (proc == nullptr || !core::DecodeWin32FileHandle(handle, &id) || id.slot >= core::Process::kWin32HandleCap)
        return false;
    bool live = false;
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
        const core::Process::Win32FileHandle& row = proc->win32_handles[id.slot];
        live = row.generation == id.generation && row.kind != core::Process::FsBackingKind::None;
        sync::SpinLockRelease(proc->win32_file_lock, flags);
    }
    if (live)
        *out = id;
    return live;
}

void ReleasePort(ipc::IocpPort* port)
{
    if (port != nullptr)
        ipc::KObjectRelease(&port->base);
}

FileIocpProcessRows* NewBlock()
{
    auto* b = static_cast<FileIocpProcessRows*>(mm::KMalloc(sizeof(FileIocpProcessRows)));
    if (b != nullptr)
        *b = FileIocpProcessRows{};
    return b;
}

} // namespace

i64 FileIocpAssociate(core::Process* proc, u64 file_handle, u64 iocp_handle, u64 key)
{
    core::Process::Win32FileHandleIdentity id{};
    if (!LiveFileIdentity(proc, file_handle, &id))
        return -1;
    if (iocp_handle == 0)
    {
        ipc::IocpPort* old = nullptr;
        {
            sync::SpinLockGuard guard(g_file_iocp_lock);
            if (FileIocpProcessRows* b = g_file_iocp.Find(proc->pid))
                old = b->Unbind(id.slot);
        }
        ReleasePort(old);
        return 0;
    }
    // Resolve the port ONCE (right + type) and keep that reference for the
    // row: later completions never re-resolve a handle value.
    ipc::IocpPort* port = RetainIocpPortForProcess(proc, iocp_handle, ipc::kHandleRightWrite);
    if (port == nullptr)
        return -1;

    FileIocpProcessRows* spare = nullptr;
    for (;;)
    {
        ipc::IocpPort* displaced = nullptr;
        FileIocpBindResult r = FileIocpBindResult::Invalid;
        bool need_block = false;
        {
            sync::SpinLockGuard guard(g_file_iocp_lock);
            FileIocpProcessRows* b = g_file_iocp.Find(proc->pid);
            if (b == nullptr && spare != nullptr)
            {
                b = g_file_iocp.Insert(proc->pid, spare);
                spare = nullptr;
            }
            if (b == nullptr)
                need_block = true;
            else
                r = b->Bind(id.slot, id.generation, port, key, &displaced);
        }
        if (need_block)
        {
            spare = NewBlock(); // no spinlock held
            if (spare == nullptr)
            {
                ReleasePort(port);
                return -2;
            }
            continue;
        }
        if (spare != nullptr)
            mm::KFree(spare); // another thread of this process inserted first
        switch (r)
        {
        case FileIocpBindResult::Bound:
            return 0;
        case FileIocpBindResult::Rebound:
            ReleasePort(displaced);
            return 0;
        case FileIocpBindResult::ProcessCap:
            ReleasePort(port);
            return -2;
        case FileIocpBindResult::AlreadyBound:
            ReleasePort(port);
            return -3;
        case FileIocpBindResult::Invalid:
            break;
        }
        ReleasePort(port);
        return -1;
    }
}

u64 FileIocpComplete(core::Process* proc, u64 file_handle, u64 overlapped_va, u64 bytes, u32 ntstatus)
{
    core::Process::Win32FileHandleIdentity id{};
    if (!LiveFileIdentity(proc, file_handle, &id))
        return ~u64{0};
    u64 key = 0;
    ipc::IocpPort* port = nullptr;
    {
        sync::SpinLockGuard guard(g_file_iocp_lock);
        const FileIocpProcessRows* b = g_file_iocp.Find(proc->pid);
        port = (b != nullptr) ? b->Lookup(id.slot, id.generation, &key) : nullptr;
        // The row's reference keeps the port alive while we hold the lock;
        // take our own pin before dropping it (g_file_iocp_lock -> g_kobject_lock).
        if (port != nullptr && !ipc::KObjectAcquire(&port->base))
            port = nullptr;
    }
    if (port == nullptr)
        return kFileIocpNotAssociated;
    ipc::IocpCompletion c{};
    c.overlapped_user_va = overlapped_va;
    c.completion_key = key;
    c.bytes_transferred = bytes;
    c.ntstatus = ntstatus;
    const ipc::IocpPostResult r = ipc::IocpPost(port, c);
    if (r == ipc::IocpPostResult::Closed)
    {
        // Every handle to the port is gone: drop the association and its
        // reference, unless it was re-bound meanwhile.
        bool took = false;
        {
            sync::SpinLockGuard guard(g_file_iocp_lock);
            if (FileIocpProcessRows* b = g_file_iocp.Find(proc->pid))
                took = b->TakeIfMatches(id.slot, id.generation, port);
        }
        if (took)
            ReleasePort(port); // the row's reference
    }
    ReleasePort(port); // our pin
    switch (r)
    {
    case ipc::IocpPostResult::Posted:
        return kFileIocpPosted;
    case ipc::IocpPostResult::Full:
        return kFileIocpQueueFull;
    case ipc::IocpPostResult::Closed:
    case ipc::IocpPostResult::Invalid:
        break;
    }
    return kFileIocpNotAssociated;
}

void FileIocpDetachProcess(u64 pid)
{
    if (pid == 0)
        return;
    FileIocpProcessRows* b = nullptr;
    {
        sync::SpinLockGuard guard(g_file_iocp_lock);
        b = g_file_iocp.Remove(pid);
    }
    if (b == nullptr)
        return;
    // Unlinked: no other thread can reach `b` any more.
    ipc::IocpPort* ports[kFileIocpPerProcessCap] = {};
    const u32 n = b->DrainAll(ports);
    mm::KFree(b);
    for (u32 i = 0; i < n; ++i)
        ReleasePort(ports[i]);
}

} // namespace duetos::subsystems::win32
