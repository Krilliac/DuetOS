/*
 * SYS_NAMED_PIPE_CREATE / SYS_NAMED_PIPE_OPEN — Win32 named-pipe
 * server + client paths.
 *
 * See ipc/named_pipes.h for the registry contract and named_pipe_syscall.h
 * for the user-visible ABI.
 */

#include "subsystems/win32/named_pipe_syscall.h"

#include "ipc/named_pipes.h"
#include "ipc/pipe_pool.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"

namespace duetos::subsystems::win32
{

namespace
{

constexpr u64 kBadResult = static_cast<u64>(-1);
constexpr u64 kPipeBusyResult = static_cast<u64>(-2); // the server has a client

// Win32 PIPE_ACCESS_* constants. We only honour INBOUND/OUTBOUND;
// DUPLEX requires two pool slots and a wider Win32FileHandle.
constexpr u64 kPipeAccessInbound = 0x00000001;
constexpr u64 kPipeAccessOutbound = 0x00000002;

void StampPipeHandle(::duetos::core::Process::Win32FileHandle& h, u32 pool_idx, bool is_write_end, i8 registry_slot,
                     u32 registry_gen)
{
    using ::duetos::core::Process;
    h.kind = Process::FsBackingKind::Pipe;
    h.ramfs_node = nullptr;
    h.fat32_volume_idx = 0;
    h.duetfs_block_handle = 0;
    h.duetfs_node_id = 0;
    h.duetfs_size_bytes = 0;
    h.cursor = 0;
    h.is_canary = false;
    h.fat32_path[0] = '\0';
    h.pipe_pool_idx = pool_idx;
    h.pipe_is_write_end = is_write_end;
    h.named_pipe_registry_slot = registry_slot;
    h.named_pipe_registry_gen = registry_gen;
}

bool CopyUserName(::duetos::core::Process* proc, const void* user_src, u64 name_len, char* dst, u64 dst_cap)
{
    (void)proc;
    // The caller passes the length without the terminator, and the copy needs
    // room for both.
    const u64 cap = (name_len == 0 || name_len >= dst_cap) ? dst_cap : name_len + 1;
    const auto r = ::duetos::mm::CopyUserCString(dst, cap, user_src);
    if (!r.ok() || dst[0] == '\0')
        return false;
    return true;
}

bool AuthorizeNamedPipeName(::duetos::core::Process* proc, const char* raw_name, bool open_only,
                            ::duetos::ipc::NamedKObjectAuthDecision* out_auth)
{
    using namespace ::duetos::ipc;
    const ::duetos::core::CapSet caps = ::duetos::core::ProcessCapsSnapshot(proc);
    const bool has_global_cap = ::duetos::core::CapSetHas(caps, ::duetos::core::kCapDebug);
    const NamedKObjectScope caller_scope =
        ::duetos::core::ResourceDomainKeyIsValid(proc->resource_domain)
            ? MakeDomainNamedScope(proc->resource_domain.slot, proc->resource_domain.generation)
            : MakeProcessFallbackNamedScope(proc->process_identity);
    *out_auth = ParseAndAuthorizeNamedKObject(raw_name, caller_scope, /*is_mutex=*/false, open_only,
                                              /*mutex_initial_owner=*/false, has_global_cap, /*has_signal_cap=*/true);
    if (out_auth->status == NamedKObjectAuthStatus::DeniedGlobalCap)
    {
        ::duetos::core::RecordSandboxDenial(::duetos::core::kCapDebug);
        return false;
    }
    return out_auth->status == NamedKObjectAuthStatus::Allowed;
}

} // namespace

void DoNamedPipeCreate(arch::TrapFrame* frame)
{
    using ::duetos::core::Process;
    using namespace ::duetos::ipc;

    Process* proc = ::duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = kBadResult;
        return;
    }

    // Validate open_mode: only INBOUND and OUTBOUND.  DUPLEX needs
    // two pool slots; reject so callers know to fall back rather
    // than silently downgrading.
    const u64 open_mode = frame->rdx;
    bool server_is_writer;
    if (open_mode == kPipeAccessInbound)
        server_is_writer = false;
    else if (open_mode == kPipeAccessOutbound)
        server_is_writer = true;
    else
    {
        frame->rax = kBadResult;
        return;
    }

    // Copy the name into a kernel buffer and enforce ResourceDomain / Global\ scope policy.
    char name[kNamedPipeMaxNameLen] = {};
    if (!CopyUserName(proc, reinterpret_cast<const void*>(frame->rdi), frame->rsi, name, sizeof(name)))
    {
        frame->rax = kBadResult;
        return;
    }
    NamedKObjectAuthDecision auth{};
    if (!AuthorizeNamedPipeName(proc, name, /*open_only=*/false, &auth))
    {
        frame->rax = kBadResult;
        return;
    }

    // Find a free Win32 file-handle slot before allocating the
    // pipe pool slot so we can fail without leaking.
    Process::Win32FileReservation reservation{};
    if (!::duetos::core::ProcessReserveWin32FileHandle(proc, &reservation))
    {
        frame->rax = kBadResult;
        return;
    }

    // Charged to this process and its spawn tree. read_refs = write_refs = 1.
    const i32 pool_idx = ::duetos::ipc::PipeAlloc();
    if (pool_idx < 0)
    {
        ::duetos::core::ProcessAbortWin32FileHandle(proc, reservation);
        frame->rax = kBadResult;
        return;
    }

    // Register the scoped name. On collision or per-scope cap exhaustion, free
    // both pool refs and bail out.
    u32 registry_gen = 0;
    const i32 registry_slot = NamedPipeRegisterServerScoped(
        auth.effective_scope, auth.canonical_name, static_cast<u32>(pool_idx), server_is_writer, &registry_gen);
    if (registry_slot < 0)
    {
        ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_idx));
        ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(pool_idx));
        ::duetos::core::ProcessAbortWin32FileHandle(proc, reservation);
        frame->rax = kBadResult;
        return;
    }

    // Plant the server-end handle. The server keeps ONE end's ref (the
    // matching one from PipeAlloc); the registration turned the other one
    // into the listener hold, which NamedPipeOnServerClose gives back. Every
    // client acquires its own ref.
    Process::Win32FileHandle candidate{};
    StampPipeHandle(candidate, static_cast<u32>(pool_idx), /*is_write_end=*/server_is_writer,
                    static_cast<i8>(registry_slot), registry_gen);
    u64 handle = 0;
    if (!::duetos::core::ProcessPublishWin32FileHandle(proc, reservation, candidate, &handle))
    {
        ::duetos::core::ProcessAbortWin32FileHandle(proc, reservation);
        if (server_is_writer)
            ::duetos::ipc::PipeReleaseWrite(static_cast<u32>(pool_idx));
        else
            ::duetos::ipc::PipeReleaseRead(static_cast<u32>(pool_idx));
        NamedPipeOnServerClose(static_cast<i8>(registry_slot), registry_gen);
        frame->rax = kBadResult;
        return;
    }

    frame->rax = handle;
}

void DoNamedPipeOpen(arch::TrapFrame* frame)
{
    using ::duetos::core::Process;
    using namespace ::duetos::ipc;

    Process* proc = ::duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = kBadResult;
        return;
    }

    char name[kNamedPipeMaxNameLen] = {};
    if (!CopyUserName(proc, reinterpret_cast<const void*>(frame->rdi), frame->rsi, name, sizeof(name)))
    {
        frame->rax = kBadResult;
        return;
    }
    NamedKObjectAuthDecision auth{};
    if (!AuthorizeNamedPipeName(proc, name, /*open_only=*/true, &auth))
    {
        frame->rax = kBadResult;
        return;
    }

    // Reserve the destination row before acquiring an opposite-end reference,
    // so a full table cannot consume a client retain.
    Process::Win32FileReservation reservation{};
    if (!::duetos::core::ProcessReserveWin32FileHandle(proc, &reservation))
    {
        frame->rax = kBadResult;
        return;
    }

    // Lookup and opposite-end retain are one scoped registry transaction. Exact
    // server close cannot recycle the pool slot between those steps.
    u32 pool_idx = 0;
    bool server_is_writer = false;
    bool busy = false;
    if (!NamedPipeConnectClientScoped(auth.effective_scope, auth.canonical_name, &pool_idx, &server_is_writer, &busy))
    {
        ::duetos::core::ProcessAbortWin32FileHandle(proc, reservation);
        frame->rax = busy ? kPipeBusyResult : kBadResult;
        return;
    }

    const bool client_is_writer = !server_is_writer;

    // The client's handle does NOT touch the registry on close —
    // it's an ordinary pipe-pool end (slot = -1).
    Process::Win32FileHandle candidate{};
    StampPipeHandle(candidate, pool_idx, /*is_write_end=*/client_is_writer,
                    /*registry_slot=*/-1, /*registry_gen=*/0);
    u64 handle = 0;
    if (!::duetos::core::ProcessPublishWin32FileHandle(proc, reservation, candidate, &handle))
    {
        if (client_is_writer)
            ::duetos::ipc::PipeReleaseWrite(pool_idx);
        else
            ::duetos::ipc::PipeReleaseRead(pool_idx);
        ::duetos::core::ProcessAbortWin32FileHandle(proc, reservation);
        frame->rax = kBadResult;
        return;
    }

    frame->rax = handle;
}

::duetos::ipc::NamedPipeAvailability NamedPipeQueryForProcess(::duetos::core::Process* proc, u64 user_name,
                                                              u64 name_len)
{
    using namespace ::duetos::ipc;
    char name[kNamedPipeMaxNameLen] = {};
    NamedKObjectAuthDecision auth{};
    if (proc == nullptr ||
        !CopyUserName(proc, reinterpret_cast<const void*>(user_name), name_len, name, sizeof(name)) ||
        !AuthorizeNamedPipeName(proc, name, /*open_only=*/true, &auth))
        return NamedPipeAvailability::Missing;
    return NamedPipeQueryScoped(auth.effective_scope, auth.canonical_name);
}

} // namespace duetos::subsystems::win32
