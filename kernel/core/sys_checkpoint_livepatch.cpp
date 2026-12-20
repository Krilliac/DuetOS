#include "core/sys_checkpoint_livepatch.h"

#include "arch/x86_64/serial.h"
#include "crypto/wipe.h"
#include "debug/probes.h"

#if defined(DUETOS_HOST_TEST)
#include <atomic>
#else
#include "arch/x86_64/traps.h"
#include "fs/file_route.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sync/spinlock.h"
#endif

namespace duetos::core
{

#if !defined(DUETOS_HOST_TEST)
static_assert(static_cast<u32>(kCapFsRead) == kCapIdFsRead, "kCapIdFsRead must match Cap::kCapFsRead");
static_assert(static_cast<u32>(kCapFsWrite) == kCapIdFsWrite, "kCapIdFsWrite must match Cap::kCapFsWrite");
static_assert(static_cast<u32>(kCapDiag) == kCapIdDiag, "kCapIdDiag must match Cap::kCapDiag");
static_assert(static_cast<u32>(kCapServiceControl) == kCapIdServiceControl,
              "kCapIdServiceControl must match Cap::kCapServiceControl");
#endif

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define DUETOS_SYS_CKPT_LP_NOINLINE __declspec(noinline)
#else
#define DUETOS_SYS_CKPT_LP_NOINLINE __attribute__((noinline))
#endif

namespace ckpt = ::duetos::proc::checkpoint;
namespace lp = ::duetos::core::livepatch;
namespace kcfi = ::duetos::security::kcfi;

// ---------------------------------------------------------------------------
// Freestanding helpers
// ---------------------------------------------------------------------------

void CopyBytes(u8* dst, const u8* src, usize len) noexcept
{
    for (usize i = 0u; i < len; ++i)
    {
        dst[i] = src[i];
    }
}

void ZeroBytes(u8* dst, usize len) noexcept
{
    for (usize i = 0u; i < len; ++i)
    {
        dst[i] = 0u;
    }
}

u32 CStrLenBounded(const char* s, u32 max_len) noexcept
{
    if (s == nullptr)
    {
        return 0u;
    }
    u32 n = 0u;
    while (n < max_len && s[n] != '\0')
    {
        ++n;
    }
    return n;
}

void CopyCStrBounded(char* dst, u32 dst_cap, const char* src) noexcept
{
    if (dst == nullptr || dst_cap == 0u)
    {
        return;
    }
    u32 i = 0u;
    if (src != nullptr)
    {
        for (; i + 1u < dst_cap && src[i] != '\0'; ++i)
        {
            dst[i] = src[i];
        }
    }
    for (; i < dst_cap; ++i)
    {
        dst[i] = '\0';
    }
}

bool StrEq(const char* a, const char* b) noexcept
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    for (u32 i = 0u;; ++i)
    {
        if (a[i] != b[i])
        {
            return false;
        }
        if (a[i] == '\0')
        {
            return true;
        }
    }
}

// Parity with `kernel/fs/file_route.h::IsKernelPrivateRamVolPath`: blocks both
// `/run/guard-allowed` and any `/run/guard-allowed/...` subtree regardless of
// ASCII case or repeated slashes.
bool IsKernelPrivatePathPure(const char* path) noexcept
{
#if !defined(DUETOS_HOST_TEST)
    return ::duetos::fs::routing::IsKernelPrivateRamVolPath(path);
#else
    if (path == nullptr)
    {
        return false;
    }
    auto lower = [](char c) -> char { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c; };
    auto match_comp = [&](const char*& p, const char* want) -> bool
    {
        while (*p == '/')
        {
            ++p;
        }
        const char* q = p;
        while (*want != '\0')
        {
            if (lower(*q) != *want)
            {
                return false;
            }
            ++q;
            ++want;
        }
        if (*q != '\0' && *q != '/')
        {
            return false;
        }
        p = q;
        return true;
    };
    const char* p = path;
    if (!match_comp(p, "run"))
    {
        return false;
    }
    return match_comp(p, "guard-allowed");
#endif
}

// ---------------------------------------------------------------------------
// Spinlock & spinlock-guarded BSS busy reservation (never held across uaccess)
// ---------------------------------------------------------------------------

struct LocalLock
{
#if defined(DUETOS_HOST_TEST)
    u32 word = 0u;
#else
    ::duetos::sync::SpinLock spin{};
#endif
};

class LocalLockGuard
{
  public:
    explicit LocalLockGuard(LocalLock* lk) : m_lock(lk)
    {
#if defined(DUETOS_HOST_TEST)
        std::atomic_ref<u32> w(m_lock->word);
        while (w.exchange(1u, std::memory_order_acquire) != 0u)
        {
        }
#else
        m_flags = ::duetos::sync::SpinLockAcquire(m_lock->spin);
#endif
    }

    ~LocalLockGuard()
    {
#if defined(DUETOS_HOST_TEST)
        std::atomic_ref<u32> w(m_lock->word);
        w.store(0u, std::memory_order_release);
#else
        ::duetos::sync::SpinLockRelease(m_lock->spin, m_flags);
#endif
    }

    LocalLockGuard(const LocalLockGuard&) = delete;
    LocalLockGuard& operator=(const LocalLockGuard&) = delete;

  private:
    LocalLock* m_lock;
#if !defined(DUETOS_HOST_TEST)
    ::duetos::sync::IrqFlags m_flags{};
#endif
};

class BusyTokenGuard
{
  public:
    BusyTokenGuard(LocalLock* lk, bool* busy_flag) : m_lock(lk), m_busy(busy_flag), m_owned(false)
    {
        LocalLockGuard g(m_lock);
        if (!(*m_busy))
        {
            *m_busy = true;
            m_owned = true;
        }
    }

    ~BusyTokenGuard()
    {
        if (m_owned)
        {
            LocalLockGuard g(m_lock);
            *m_busy = false;
        }
    }

    bool Owned() const noexcept { return m_owned; }

    BusyTokenGuard(const BusyTokenGuard&) = delete;
    BusyTokenGuard& operator=(const BusyTokenGuard&) = delete;

  private:
    LocalLock* m_lock;
    bool* m_busy;
    bool m_owned;
};

// ---------------------------------------------------------------------------
// User-memory copy adapters
// ---------------------------------------------------------------------------

bool DirectCopyFromAddr(void* kernel_dst, u64 user_src, u64 len)
{
    if (len == 0ULL)
    {
        return true;
    }
    if (kernel_dst == nullptr || user_src == 0ULL)
    {
        return false;
    }
    const auto* src = reinterpret_cast<const u8*>(static_cast<uptr>(user_src));
    CopyBytes(static_cast<u8*>(kernel_dst), src, static_cast<usize>(len));
    return true;
}

bool DirectCopyToAddr(u64 user_dst, const void* kernel_src, u64 len)
{
    if (len == 0ULL)
    {
        return true;
    }
    if (user_dst == 0ULL || kernel_src == nullptr)
    {
        return false;
    }
    auto* dst = reinterpret_cast<u8*>(static_cast<uptr>(user_dst));
    CopyBytes(dst, static_cast<const u8*>(kernel_src), static_cast<usize>(len));
    return true;
}

constexpr UserMemCopyOps kDirectCopyOps = {&DirectCopyFromAddr, &DirectCopyToAddr};

#if !defined(DUETOS_HOST_TEST)
bool KernelCopyFromUser(void* kernel_dst, u64 user_src, u64 len)
{
    return ::duetos::mm::CopyFromUser(kernel_dst, reinterpret_cast<const void*>(user_src), len);
}

bool KernelCopyToUser(u64 user_dst, const void* kernel_src, u64 len)
{
    return ::duetos::mm::CopyToUser(reinterpret_cast<void*>(user_dst), kernel_src, len);
}

constexpr UserMemCopyOps kKernelCopyOps = {&KernelCopyFromUser, &KernelCopyToUser};
#endif

const UserMemCopyOps* ResolveCopyOps(const UserMemCopyOps* caller_ops) noexcept
{
    if (caller_ops != nullptr && caller_ops->copy_from_user != nullptr && caller_ops->copy_to_user != nullptr)
    {
        return caller_ops;
    }
#if defined(DUETOS_HOST_TEST)
    return &kDirectCopyOps;
#else
    return &kKernelCopyOps;
#endif
}

// ---------------------------------------------------------------------------
// SYS_CHECKPOINT_OP static BSS storage + RamVol I/O vtable
// ---------------------------------------------------------------------------

struct CheckpointWorkState
{
    LocalLock lock{};
    bool work_busy = false;
    u8 work_buf[kCheckpointSysWorkBufBytes] = {};
    u8 payload_buf[kCheckpointSysMaxPayloadBytes] = {};
    ckpt::CheckpointSnapshot snap_work{};
    ckpt::CheckpointSnapshot snap_expected{};
};

struct CheckpointSysContext
{
    ckpt::CheckpointSessionRegistry* reg = nullptr;
    const ckpt::CheckpointIoOps* ops = nullptr;
    CheckpointWorkState* work = nullptr;
};

constinit CheckpointWorkState g_ckpt_prod_work{};

#if defined(DUETOS_HOST_TEST)
constinit LocalLock g_ckpt_host_override_lock{};
constinit const ckpt::CheckpointIoOps* g_ckpt_override_ops = nullptr;
constinit ckpt::CheckpointSessionRegistry* g_ckpt_override_reg = nullptr;
#endif

#if !defined(DUETOS_HOST_TEST)
bool StrStartsWith(const char* s, const char* prefix) noexcept
{
    if (s == nullptr || prefix == nullptr)
    {
        return false;
    }
    for (u32 i = 0u; prefix[i] != '\0'; ++i)
    {
        if (s[i] != prefix[i])
        {
            return false;
        }
    }
    return true;
}

bool EnsureRamVolParentDirs(const char* path)
{
    if (path == nullptr || path[0] != '/')
    {
        return false;
    }
    char dir_buf[ckpt::kCheckpointPathCap] = {};
    for (u32 i = 1u; i < ckpt::kCheckpointPathCap && path[i] != '\0'; ++i)
    {
        if (path[i] == '/')
        {
            for (u32 k = 0u; k < i; ++k)
            {
                dir_buf[k] = path[k];
            }
            dir_buf[i] = '\0';
            bool is_dir = false;
            if (::duetos::fs::RamVolStat(dir_buf, nullptr, &is_dir, nullptr))
            {
                if (!is_dir)
                {
                    return false;
                }
            }
            else if (!::duetos::fs::RamVolMkdir(dir_buf))
            {
                return false;
            }
        }
    }
    return true;
}

bool RamVolPathPermitted(const char* path) noexcept
{
    if (path == nullptr || path[0] != '/')
    {
        return false;
    }
    if (IsKernelPrivatePathPure(path))
    {
        return false;
    }
    return StrStartsWith(path, "/run/") || StrStartsWith(path, "/tmp/");
}

i64 RamVolCkptWriteAt(void*, const char* path, u64 offset, const u8* data, usize len)
{
    if (!RamVolPathPermitted(path) || data == nullptr)
    {
        return -1;
    }
    if (offset == 0ULL)
    {
        if (!EnsureRamVolParentDirs(path))
        {
            return -1;
        }
        bool is_dir = false;
        bool sealed = false;
        if (::duetos::fs::RamVolStat(path, nullptr, &is_dir, &sealed))
        {
            if (is_dir || sealed)
            {
                return -1;
            }
            if (!::duetos::fs::RamVolTruncate(path, 0ULL))
            {
                return -1;
            }
        }
    }
    return ::duetos::fs::RamVolWrite(path, offset, data, static_cast<u64>(len));
}

i64 RamVolCkptReadAt(void*, const char* path, u64 offset, u8* out_data, usize len)
{
    if (!RamVolPathPermitted(path) || out_data == nullptr)
    {
        return -1;
    }
    return ::duetos::fs::RamVolRead(path, offset, out_data, static_cast<u64>(len));
}

bool RamVolCkptRemove(void*, const char* path)
{
    if (!RamVolPathPermitted(path))
    {
        return false;
    }
    return ::duetos::fs::RamVolUnlink(path);
}

bool RamVolCkptFileSize(void*, const char* path, u64* out_size)
{
    if (!RamVolPathPermitted(path) || out_size == nullptr)
    {
        return false;
    }
    u64 sz = 0ULL;
    bool is_dir = false;
    if (!::duetos::fs::RamVolStat(path, &sz, &is_dir, nullptr) || is_dir)
    {
        return false;
    }
    *out_size = sz;
    return true;
}

constexpr ckpt::CheckpointIoOps kRamVolCheckpointOps = {
    &RamVolCkptWriteAt, &RamVolCkptReadAt, &RamVolCkptRemove, &RamVolCkptFileSize, nullptr,
};
#endif

ckpt::CheckpointSessionRegistry* ActiveCheckpointRegistry() noexcept
{
#if defined(DUETOS_HOST_TEST)
    LocalLockGuard g(&g_ckpt_host_override_lock);
    return (g_ckpt_override_reg != nullptr) ? g_ckpt_override_reg : ckpt::CheckpointDefaultSessionRegistry();
#else
    return ckpt::CheckpointDefaultSessionRegistry();
#endif
}

CheckpointSysContext MakeProdCheckpointContext() noexcept
{
    CheckpointSysContext ctx{};
    ctx.reg = ActiveCheckpointRegistry();
    ctx.ops = CheckpointActiveIoOps();
    ctx.work = &g_ckpt_prod_work;
    return ctx;
}

bool LookupSlotOnRegistry(ckpt::CheckpointSessionRegistry* reg, u32 slot_id, CheckpointSessionSlotView* out_view)
{
    if (reg == nullptr || out_view == nullptr || slot_id >= ckpt::kMaxCheckpointSessions)
    {
        return false;
    }
    *out_view = CheckpointSessionSlotView{};

    u32 gen = 0u;
    {
#if defined(DUETOS_HOST_TEST)
        std::atomic_ref<u32> w(reg->host_lock_word);
        while (w.exchange(1u, std::memory_order_acquire) != 0u)
        {
        }
        const ckpt::CheckpointSessionEntry& e = reg->entries[slot_id];
        if (e.state != ckpt::CheckpointSessionState::Free)
        {
            gen = e.generation;
        }
        w.store(0u, std::memory_order_release);
#else
        const auto flags = ::duetos::sync::SpinLockAcquire(reg->lock);
        const ckpt::CheckpointSessionEntry& e = reg->entries[slot_id];
        if (e.state != ckpt::CheckpointSessionState::Free)
        {
            gen = e.generation;
        }
        ::duetos::sync::SpinLockRelease(reg->lock, flags);
#endif
    }
    if (gen == 0u)
    {
        return false;
    }

    ckpt::CheckpointSessionInfo info{};
    if (ckpt::GetSessionInfo(reg, ckpt::CheckpointSessionHandle{slot_id, gen}, &info) != ckpt::CheckpointIoStatus::Ok)
    {
        return false;
    }
    out_view->live = true;
    out_view->slot = slot_id;
    out_view->generation = info.generation;
    out_view->pid = info.pid;
    out_view->state = info.state;
    out_view->active_slot = info.active_slot;
    out_view->staging_slot = info.staging_slot;
    out_view->commit_count = info.commit_count;
    out_view->committed_bytes = info.committed_bytes;
    out_view->committed_header_crc32 = info.committed_header_crc32;
    out_view->committed_payload_crc32 = info.committed_payload_crc32;
    CopyCStrBounded(out_view->base_path, ckpt::kCheckpointPathCap, info.base_path);
    return true;
}

i64 MapCheckpointIoErrno(ckpt::CheckpointIoStatus st) noexcept
{
    switch (st)
    {
    case ckpt::CheckpointIoStatus::Ok:
        return 0;
    case ckpt::CheckpointIoStatus::InvalidArg:
    case ckpt::CheckpointIoStatus::PathTooLong:
    case ckpt::CheckpointIoStatus::BadState:
    case ckpt::CheckpointIoStatus::EncodeFailed:
    case ckpt::CheckpointIoStatus::DecodeFailed:
    case ckpt::CheckpointIoStatus::ValidationFailed:
    case ckpt::CheckpointIoStatus::CrcMismatch:
    case ckpt::CheckpointIoStatus::ConsistencyMismatch:
        return kSysErrnoEINVAL;
    case ckpt::CheckpointIoStatus::InvalidOps:
        return kSysErrnoENODEV;
    case ckpt::CheckpointIoStatus::RegistryFull:
        return kSysErrnoENOMEM;
    case ckpt::CheckpointIoStatus::NotFound:
    case ckpt::CheckpointIoStatus::StaleGeneration:
        return kSysErrnoENOENT;
    case ckpt::CheckpointIoStatus::DuplicatePath:
        return kSysErrnoEEXIST;
    case ckpt::CheckpointIoStatus::BufferTooSmall:
        return kSysErrnoERANGE;
    case ckpt::CheckpointIoStatus::IoWriteFailed:
    case ckpt::CheckpointIoStatus::IoReadFailed:
    case ckpt::CheckpointIoStatus::IoSizeFailed:
        return kSysErrnoEIO;
    case ckpt::CheckpointIoStatus::Unsupported:
        return kSysErrnoENOSYS;
    }
    return kSysErrnoEINVAL;
}

// SYS_CHECKPOINT_OP stores a caller-supplied record (registers + an opaque
// payload) in the DKCP format; it does not capture a live process. The image
// therefore carries only what the caller passed: no fd table, no "frozen"
// claim, and no VMAs beyond the one that frames the payload chunk (the codec
// requires every memory chunk to sit inside a VMA). The payload address is a
// fixed record convention, not a mapping of the target process.
constexpr u64 kCheckpointSysRecordPayloadVaddr = 0x00007FFFFFFFE000ULL;
constexpr u64 kCheckpointSysRecordPayloadVmaBytes = 0x1000ULL;
static_assert(kCheckpointSysMaxPayloadBytes <= kCheckpointSysRecordPayloadVmaBytes,
              "the record payload must fit its single framing VMA");

// True when the request carries no register record, i.e. it asks the kernel
// to capture the target's live state. That is not implemented.
bool RequestHasNoRegisterRecord(const CheckpointOpRequest& req) noexcept
{
    return req.snap_rip == 0ULL && req.snap_rsp == 0ULL;
}

void BuildSnapshotFromRequest(ckpt::CheckpointSnapshot* out, u32 pid, const CheckpointOpRequest& req,
                              const u8* payload_ptr, u32 payload_len) noexcept
{
    *out = ckpt::CheckpointSnapshot{};
    out->header.flags = (payload_len > 0u) ? ckpt::kCheckpointFlagHasMemory : ckpt::kCheckpointFlagNone;
    out->header.pid = pid;
    out->header.ppid = 0u;
    out->header.uid = 0u;
    out->header.gid = 0u;
    out->header.vma_count = (payload_len > 0u) ? 1u : 0u;
    out->header.fd_count = 0u;
    out->header.mem_region_count = (payload_len > 0u) ? 1u : 0u;

    out->regs.rip = req.snap_rip;
    out->regs.rsp = req.snap_rsp;
    out->regs.rbp = req.snap_rbp;
    out->regs.rflags = req.snap_rflags;
    out->regs.rax = req.snap_rax;
    out->regs.rbx = req.snap_rbx;

    if (payload_len > 0u)
    {
        out->vmas[0] = {kCheckpointSysRecordPayloadVaddr, kCheckpointSysRecordPayloadVmaBytes,
                        ckpt::kVmaProtRead | ckpt::kVmaProtWrite, ckpt::kVmaFlagPrivate | ckpt::kVmaFlagAnonymous};
        out->mem_chunks[0].vaddr = kCheckpointSysRecordPayloadVaddr;
        out->mem_chunks[0].length = payload_len;
        out->mem_chunks[0].flags = ckpt::kMemChunkFlagRaw;
        out->mem_chunks[0].data = payload_ptr;
    }
}

i64 SysCheckpointOpExecuteWithContext(const CheckpointSysContext& ctx, CheckpointOp op, SyscallCallerAuth* auth,
                                      CheckpointOpRequest* req, const UserMemCopyOps* user_copy)
{
    if (ctx.reg == nullptr || ctx.work == nullptr || auth == nullptr || req == nullptr)
    {
        return kSysErrnoEINVAL;
    }
    auth->denied_cap = 0u;
    req->status = 0u;
    req->codec_status = 0u;
    req->diff_index = 0u;

    // Strict reserved-field hygiene.
    if (req->reserved0[0] != 0u || req->reserved0[1] != 0u || req->reserved1 != 0u)
    {
        req->status = static_cast<u32>(ckpt::CheckpointIoStatus::InvalidArg);
        return kSysErrnoEINVAL;
    }

    // Validate opcode and per-opcode flag mask before any authority or state check.
    bool is_mutating = false;
    u32 allowed_flags = kCheckpointOpFlagNone;
    switch (op)
    {
    case CheckpointOp::CreateSession:
    case CheckpointOp::SaveAndCommitSnapshot:
    case CheckpointOp::RemoveSession:
        is_mutating = true;
        allowed_flags = kCheckpointOpFlagNone;
        break;
    case CheckpointOp::GetSessionInfo:
        is_mutating = false;
        allowed_flags = kCheckpointOpFlagNone;
        break;
    case CheckpointOp::RestoreAndVerifySnapshot:
        is_mutating = false;
        allowed_flags = kCheckpointOpFlagValidMask;
        break;
    default:
        return kSysErrnoENOSYS;
    }

    if ((req->flags & ~allowed_flags) != 0u)
    {
        req->status = static_cast<u32>(ckpt::CheckpointIoStatus::InvalidArg);
        return kSysErrnoEINVAL;
    }

    // Root-jailed / chroot processes cannot reach global RamVol checkpoint paths
    // unless explicitly granted kCapServiceControl.
    if (auth->root_jailed && !auth->has_cap_service_control)
    {
        auth->denied_cap = kCapIdServiceControl;
        return kSysErrnoEACCES;
    }

    // FS capability gate: mutators need kCapFsWrite || kCapServiceControl;
    // readers/info need kCapFsRead || kCapServiceControl.
    if (is_mutating)
    {
        if (!auth->has_cap_fs_write && !auth->has_cap_service_control)
        {
            auth->denied_cap = kCapIdFsWrite;
            return kSysErrnoEACCES;
        }
    }
    else
    {
        if (!auth->has_cap_fs_read && !auth->has_cap_service_control)
        {
            auth->denied_cap = kCapIdFsRead;
            return kSysErrnoEACCES;
        }
    }

    ckpt::CheckpointSessionRegistry* reg = ctx.reg;
    const ckpt::CheckpointIoOps* ops = ctx.ops;
    CheckpointWorkState* work = ctx.work;
    const UserMemCopyOps* copy = ResolveCopyOps(user_copy);

    switch (op)
    {
    case CheckpointOp::CreateSession:
    {
        u32 effective_pid = req->target_pid;
        if (effective_pid == 0u)
        {
            if (auth->caller_pid == 0ULL)
            {
                if (!auth->has_cap_service_control)
                {
                    auth->denied_cap = kCapIdServiceControl;
                    return kSysErrnoEACCES;
                }
            }
            else
            {
                if (auth->caller_pid > 0xFFFFFFFFULL)
                {
                    return kSysErrnoEINVAL;
                }
                effective_pid = static_cast<u32>(auth->caller_pid);
            }
        }
        else if (static_cast<u64>(effective_pid) != auth->caller_pid)
        {
            if (!auth->has_cap_service_control)
            {
                auth->denied_cap = kCapIdServiceControl;
                return kSysErrnoEACCES;
            }
        }

        // Guarantee bounded NUL termination on untrusted request buffer.
        req->base_path[ckpt::kCheckpointPathCap - 1u] = '\0';
        if (!CheckpointPathAllowed(req->base_path))
        {
            req->status = static_cast<u32>(ckpt::CheckpointIoStatus::InvalidArg);
            return kSysErrnoEINVAL;
        }

        // Bound per-PID slot usage for unprivileged callers so a single PID
        // cannot exhaust the global 8-slot checkpoint registry. CreateSession
        // counts and allocates under one lock hold (RegistryFull -> -ENOMEM),
        // so concurrent creates from one PID cannot both pass the check.
        const u32 pid_quota = auth->has_cap_service_control ? 0u : kCheckpointMaxSessionsPerUnprivPid;
        ckpt::CheckpointSessionHandle handle{};
        const ckpt::CheckpointIoStatus st = ckpt::CreateSession(reg, effective_pid, req->base_path, &handle, pid_quota);
        req->status = static_cast<u32>(st);
        if (st != ckpt::CheckpointIoStatus::Ok)
        {
            return MapCheckpointIoErrno(st);
        }
        req->slot = handle.slot;
        req->generation = handle.generation;
        req->target_pid = effective_pid;
        req->session_state = static_cast<u32>(ckpt::CheckpointSessionState::Created);
        req->active_slot = ckpt::kInvalidSlotId;
        req->staging_slot = ckpt::kInvalidSlotId;
        return 0;
    }

    case CheckpointOp::GetSessionInfo:
    {
        const ckpt::CheckpointSessionHandle handle{req->slot, req->generation};
        ckpt::CheckpointSessionInfo info{};
        const ckpt::CheckpointIoStatus st = ckpt::GetSessionInfo(reg, handle, &info);
        if (st != ckpt::CheckpointIoStatus::Ok)
        {
            if (!auth->has_cap_service_control &&
                (st == ckpt::CheckpointIoStatus::NotFound || st == ckpt::CheckpointIoStatus::StaleGeneration))
            {
                req->status = static_cast<u32>(ckpt::CheckpointIoStatus::NotFound);
                return kSysErrnoENOENT;
            }
            req->status = static_cast<u32>(st);
            return MapCheckpointIoErrno(st);
        }
        // Close cross-PID handle existence oracle: return -ENOENT / NotFound
        // identically to nonexistent handles when caller lacks kCapServiceControl.
        if (!auth->has_cap_service_control &&
            (auth->caller_pid == 0ULL || static_cast<u64>(info.pid) != auth->caller_pid))
        {
            req->status = static_cast<u32>(ckpt::CheckpointIoStatus::NotFound);
            return kSysErrnoENOENT;
        }
        req->status = static_cast<u32>(ckpt::CheckpointIoStatus::Ok);
        req->target_pid = info.pid;
        req->session_state = static_cast<u32>(info.state);
        req->active_slot = info.active_slot;
        req->staging_slot = info.staging_slot;
        req->commit_count = info.commit_count;
        req->committed_bytes = info.committed_bytes;
        req->header_crc32 = info.committed_header_crc32;
        req->payload_crc32 = info.committed_payload_crc32;
        CopyCStrBounded(req->base_path, ckpt::kCheckpointPathCap, info.base_path);
        return 0;
    }

    case CheckpointOp::SaveAndCommitSnapshot:
    {
        // Reject explicit cross-PID target spoofing before touching registry.
        if (req->target_pid != 0u && static_cast<u64>(req->target_pid) != auth->caller_pid &&
            !auth->has_cap_service_control)
        {
            auth->denied_cap = kCapIdServiceControl;
            return kSysErrnoEACCES;
        }
        const ckpt::CheckpointSessionHandle handle{req->slot, req->generation};
        ckpt::CheckpointSessionInfo info{};
        const ckpt::CheckpointIoStatus ist = ckpt::GetSessionInfo(reg, handle, &info);
        if (ist != ckpt::CheckpointIoStatus::Ok)
        {
            if (!auth->has_cap_service_control &&
                (ist == ckpt::CheckpointIoStatus::NotFound || ist == ckpt::CheckpointIoStatus::StaleGeneration))
            {
                req->status = static_cast<u32>(ckpt::CheckpointIoStatus::NotFound);
                return kSysErrnoENOENT;
            }
            req->status = static_cast<u32>(ist);
            return MapCheckpointIoErrno(ist);
        }
        if (!auth->has_cap_service_control &&
            (auth->caller_pid == 0ULL || static_cast<u64>(info.pid) != auth->caller_pid))
        {
            req->status = static_cast<u32>(ckpt::CheckpointIoStatus::NotFound);
            return kSysErrnoENOENT;
        }
        // No register record means "capture the live process", which this
        // syscall cannot do; refuse rather than store made-up process state.
        // GAP: live process capture (registers, VMAs, fds, memory of a running
        // target) - revisit with the Roadmap checkpoint freeze/rehydrate item.
        if (RequestHasNoRegisterRecord(*req))
        {
            req->status = static_cast<u32>(ckpt::CheckpointIoStatus::Unsupported);
            return kSysErrnoENOSYS;
        }
        if (ops == nullptr)
        {
            req->status = static_cast<u32>(ckpt::CheckpointIoStatus::InvalidOps);
            return kSysErrnoENODEV;
        }
        if (req->payload_len > kCheckpointSysMaxPayloadBytes)
        {
            req->status = static_cast<u32>(ckpt::CheckpointIoStatus::BufferTooSmall);
            return kSysErrnoERANGE;
        }

        BusyTokenGuard work_guard(&work->lock, &work->work_busy);
        if (!work_guard.Owned())
        {
            return kSysErrnoEBUSY;
        }

        const u8* payload_ptr = nullptr;
        if (req->payload_len > 0u)
        {
            if (req->payload_user_ptr == 0ULL)
            {
                req->status = static_cast<u32>(ckpt::CheckpointIoStatus::InvalidArg);
                return kSysErrnoEFAULT;
            }
            if (!copy->copy_from_user(work->payload_buf, req->payload_user_ptr, static_cast<u64>(req->payload_len)))
            {
                return kSysErrnoEFAULT;
            }
            payload_ptr = work->payload_buf;
        }

        const u32 snap_pid = (req->target_pid != 0u) ? req->target_pid : info.pid;
        BuildSnapshotFromRequest(&work->snap_work, snap_pid, *req, payload_ptr, req->payload_len);

        ckpt::CheckpointStatus codec_st = ckpt::CheckpointStatus::Ok;
        const ckpt::CheckpointIoStatus st = ckpt::SaveAndCommit(reg, handle, ops, work->snap_work, work->work_buf,
                                                                kCheckpointSysWorkBufBytes, &codec_st);
        req->status = static_cast<u32>(st);
        req->codec_status = static_cast<u32>(codec_st);
        if (st != ckpt::CheckpointIoStatus::Ok)
        {
            return MapCheckpointIoErrno(st);
        }

        if (ckpt::GetSessionInfo(reg, handle, &info) == ckpt::CheckpointIoStatus::Ok)
        {
            req->target_pid = info.pid;
            req->session_state = static_cast<u32>(info.state);
            req->active_slot = info.active_slot;
            req->staging_slot = info.staging_slot;
            req->commit_count = info.commit_count;
            req->committed_bytes = info.committed_bytes;
            req->header_crc32 = info.committed_header_crc32;
            req->payload_crc32 = info.committed_payload_crc32;
        }
        return 0;
    }

    case CheckpointOp::RestoreAndVerifySnapshot:
    {
        const ckpt::CheckpointSessionHandle handle{req->slot, req->generation};
        ckpt::CheckpointSessionInfo info{};
        const ckpt::CheckpointIoStatus ist = ckpt::GetSessionInfo(reg, handle, &info);
        if (ist != ckpt::CheckpointIoStatus::Ok)
        {
            if (!auth->has_cap_service_control &&
                (ist == ckpt::CheckpointIoStatus::NotFound || ist == ckpt::CheckpointIoStatus::StaleGeneration))
            {
                req->status = static_cast<u32>(ckpt::CheckpointIoStatus::NotFound);
                return kSysErrnoENOENT;
            }
            req->status = static_cast<u32>(ist);
            return MapCheckpointIoErrno(ist);
        }
        if (!auth->has_cap_service_control &&
            (auth->caller_pid == 0ULL || static_cast<u64>(info.pid) != auth->caller_pid))
        {
            req->status = static_cast<u32>(ckpt::CheckpointIoStatus::NotFound);
            return kSysErrnoENOENT;
        }
        if (ops == nullptr)
        {
            req->status = static_cast<u32>(ckpt::CheckpointIoStatus::InvalidOps);
            return kSysErrnoENODEV;
        }
        if (req->payload_len > kCheckpointSysMaxPayloadBytes)
        {
            req->status = static_cast<u32>(ckpt::CheckpointIoStatus::BufferTooSmall);
            return kSysErrnoERANGE;
        }
        // Fail closed when caller claims non-zero payload buffer with a null pointer.
        if (req->payload_len > 0u && req->payload_user_ptr == 0ULL)
        {
            req->status = static_cast<u32>(ckpt::CheckpointIoStatus::InvalidArg);
            return kSysErrnoEFAULT;
        }

        BusyTokenGuard work_guard(&work->lock, &work->work_busy);
        if (!work_guard.Owned())
        {
            return kSysErrnoEBUSY;
        }

        const bool verify_expected = (req->flags & kCheckpointOpFlagVerifyExpected) != 0u;
        const ckpt::CheckpointSnapshot* expected_ptr = nullptr;
        if (verify_expected)
        {
            const u8* exp_payload = nullptr;
            if (req->payload_len > 0u)
            {
                if (!copy->copy_from_user(work->payload_buf, req->payload_user_ptr, static_cast<u64>(req->payload_len)))
                {
                    return kSysErrnoEFAULT;
                }
                exp_payload = work->payload_buf;
            }
            const u32 exp_pid = (req->target_pid != 0u) ? req->target_pid : info.pid;
            BuildSnapshotFromRequest(&work->snap_expected, exp_pid, *req, exp_payload, req->payload_len);
            expected_ptr = &work->snap_expected;
        }

        ckpt::CheckpointDiff diff{};
        ckpt::CheckpointStatus codec_st = ckpt::CheckpointStatus::Ok;
        const ckpt::CheckpointIoStatus st =
            ckpt::RestoreSession(reg, handle, ops, work->work_buf, kCheckpointSysWorkBufBytes, &work->snap_work,
                                 expected_ptr, &diff, &codec_st);
        req->status = static_cast<u32>(st);
        req->codec_status = static_cast<u32>(codec_st);
        req->diff_index = diff.index;
        if (st != ckpt::CheckpointIoStatus::Ok)
        {
            return MapCheckpointIoErrno(st);
        }

        req->target_pid = work->snap_work.header.pid;
        req->header_crc32 = work->snap_work.header.header_crc32;
        req->payload_crc32 = work->snap_work.header.payload_crc32;
        req->committed_bytes = static_cast<u64>(ckpt::kCheckpointHeaderWireSize) + work->snap_work.header.payload_bytes;
        req->snap_rip = work->snap_work.regs.rip;
        req->snap_rsp = work->snap_work.regs.rsp;
        req->snap_rbp = work->snap_work.regs.rbp;
        req->snap_rflags = work->snap_work.regs.rflags;
        req->snap_rax = work->snap_work.regs.rax;
        req->snap_rbx = work->snap_work.regs.rbx;

        if (!verify_expected && work->snap_work.header.mem_region_count > 0u &&
            work->snap_work.mem_chunks[0].data != nullptr)
        {
            const u32 chunk_len = work->snap_work.mem_chunks[0].length;
            if (req->payload_len > 0u)
            {
                const u32 to_copy = (req->payload_len < chunk_len) ? req->payload_len : chunk_len;
                if (!copy->copy_to_user(req->payload_user_ptr, work->snap_work.mem_chunks[0].data,
                                        static_cast<u64>(to_copy)))
                {
                    return kSysErrnoEFAULT;
                }
            }
            req->payload_len = chunk_len;
        }
        else if (!verify_expected)
        {
            req->payload_len = 0u;
        }
        return 0;
    }

    case CheckpointOp::RemoveSession:
    {
        const ckpt::CheckpointSessionHandle handle{req->slot, req->generation};
        ckpt::CheckpointSessionInfo info{};
        const ckpt::CheckpointIoStatus ist = ckpt::GetSessionInfo(reg, handle, &info);
        if (ist != ckpt::CheckpointIoStatus::Ok)
        {
            if (!auth->has_cap_service_control &&
                (ist == ckpt::CheckpointIoStatus::NotFound || ist == ckpt::CheckpointIoStatus::StaleGeneration))
            {
                req->status = static_cast<u32>(ckpt::CheckpointIoStatus::NotFound);
                return kSysErrnoENOENT;
            }
            req->status = static_cast<u32>(ist);
            return MapCheckpointIoErrno(ist);
        }
        if (!auth->has_cap_service_control &&
            (auth->caller_pid == 0ULL || static_cast<u64>(info.pid) != auth->caller_pid))
        {
            req->status = static_cast<u32>(ckpt::CheckpointIoStatus::NotFound);
            return kSysErrnoENOENT;
        }
        const ckpt::CheckpointIoStatus st = ckpt::RemoveSession(reg, handle, ops);
        req->status = static_cast<u32>(st);
        return MapCheckpointIoErrno(st);
    }
    }

    return kSysErrnoENOSYS;
}

// ---------------------------------------------------------------------------
// SYS_LIVEPATCH_OP encapsulated static BSS state (prod + isolated selftest)
// ---------------------------------------------------------------------------

struct LivepatchSysState
{
    LocalLock lock{};
    bool busy = false;
    bool initialized = false;
    bool pubkey_set = false;
    u8 trusted_pubkey[crypto::kEd25519PublicKeyBytes] = {};
    u8 bundle_scratch[kLivepatchSysMaxBundleBytes] = {};
    u8 arena_backing[kLivepatchSysArenaBytes] = {};
    u64 active_rips_scratch[kLivepatchSysMaxActiveRips] = {};
    lp::KpatchCodeArena arena{};
    lp::LivePatchLedger ledger{};
    kcfi::KcfiRegistry kcfi{};
    lp::KpatchTransaction last_tx{};
    LivepatchSysConfig config{};
    u32 total_commits = 0u;
    u32 total_reverts = 0u;
};

constinit LivepatchSysState g_lp_state{};

void InitLivepatchStateBody(LivepatchSysState* st, const LivepatchSysConfig* cfg) noexcept
{
    st->kcfi.Reset(kcfi::KcfiMode::Enforce);
    st->ledger.Reset((cfg != nullptr) ? cfg->mem_ops : nullptr);
    st->last_tx = lp::KpatchTransaction{};
    st->total_commits = 0u;
    st->total_reverts = 0u;

    ZeroBytes(st->arena_backing, sizeof(st->arena_backing));
    ZeroBytes(st->bundle_scratch, sizeof(st->bundle_scratch));

    st->config = (cfg != nullptr) ? *cfg : LivepatchSysConfig{};
    st->arena = lp::KpatchCodeArena{};
    st->arena.backing = st->arena_backing;
    st->arena.base_va = (st->config.arena_base_va != 0ULL) ? st->config.arena_base_va : kLivepatchSysDefaultArenaVa;
    st->arena.byte_capacity = kLivepatchSysArenaBytes;
    st->arena.used_bytes = 0u;
    st->arena.prot = lp::KpatchArenaProt::Unmapped;
    st->arena.set_prot = st->config.arena_set_prot;
    st->arena.prot_ctx = st->config.arena_prot_ctx;

    if (st->config.kcfi_exec_window_size != 0ULL)
    {
        (void)st->kcfi.SetExecutableWindow(st->config.kcfi_exec_window_base, st->config.kcfi_exec_window_size);
    }

    if (st->config.trusted_pubkey != nullptr)
    {
        CopyBytes(st->trusted_pubkey, st->config.trusted_pubkey, crypto::kEd25519PublicKeyBytes);
        st->pubkey_set = true;
    }
    else
    {
        ZeroBytes(st->trusted_pubkey, crypto::kEd25519PublicKeyBytes);
        st->pubkey_set = false;
    }

    st->initialized = true;
}

void EnsureLivepatchInitialized(LivepatchSysState* st) noexcept
{
    if (!st->initialized)
    {
        InitLivepatchStateBody(st, nullptr);
    }
}

i64 MapKpatchErrno(lp::KpatchStatus st, lp::LivePatchStatus lp_st = lp::LivePatchStatus::Ok) noexcept
{
    switch (st)
    {
    case lp::KpatchStatus::Ok:
        return 0;
    case lp::KpatchStatus::BadSignature:
    case lp::KpatchStatus::BadPayloadHash:
    case lp::KpatchStatus::KcfiRequired:
    case lp::KpatchStatus::KcfiMismatch:
    case lp::KpatchStatus::TrampolineRejected:
        return kSysErrnoEACCES;
    case lp::KpatchStatus::BundleTooLarge:
    case lp::KpatchStatus::ArenaTooSmall:
        return kSysErrnoERANGE;
    case lp::KpatchStatus::ActiveFrameCollision:
        return kSysErrnoEBUSY;
    case lp::KpatchStatus::NotApplied:
        return kSysErrnoENOENT;
    case lp::KpatchStatus::LedgerCommitFailed:
        return (lp_st == lp::LivePatchStatus::ActiveFrameCollision) ? kSysErrnoEBUSY : kSysErrnoEIO;
    case lp::KpatchStatus::LedgerRollbackFailed:
        return kSysErrnoEIO;
    case lp::KpatchStatus::InvalidArgs:
    case lp::KpatchStatus::BundleTooSmall:
    case lp::KpatchStatus::BadMagic:
    case lp::KpatchStatus::UnsupportedVersion:
    case lp::KpatchStatus::InvalidFlags:
    case lp::KpatchStatus::InvalidPatchCount:
    case lp::KpatchStatus::InvalidSectionBounds:
    case lp::KpatchStatus::OverlappingSections:
    case lp::KpatchStatus::InvalidManifest:
    case lp::KpatchStatus::ElfTooSmall:
    case lp::KpatchStatus::ElfBadHeader:
    case lp::KpatchStatus::ElfNotRelocatable:
    case lp::KpatchStatus::ElfBadMachine:
    case lp::KpatchStatus::ElfBadSectionTable:
    case lp::KpatchStatus::ElfMissingTextPatch:
    case lp::KpatchStatus::ElfWritableExecutable:
    case lp::KpatchStatus::ElfBadSymtab:
    case lp::KpatchStatus::ElfBadRelocSection:
    case lp::KpatchStatus::ElfRelocOutOfBounds:
    case lp::KpatchStatus::ElfUnsupportedReloc:
    case lp::KpatchStatus::ElfRelocOverflow:
    case lp::KpatchStatus::ElfUnalignedSymbol:
    case lp::KpatchStatus::ElfUnresolvedSymbol:
    case lp::KpatchStatus::ArenaNotCanonical:
    case lp::KpatchStatus::ArenaProtFailed:
    case lp::KpatchStatus::KcfiRegisterFailed:
    case lp::KpatchStatus::LedgerStageFailed:
        return kSysErrnoEINVAL;
    }
    return kSysErrnoEINVAL;
}

void FillLivepatchStatusFields(const LivepatchSysState* st, LivepatchOpRequest* req) noexcept
{
    const bool active = st->last_tx.committed && !st->last_tx.reverted;
    req->active_patch_count = active ? st->last_tx.patch_count : 0u;
    req->tx_count = st->total_commits;
    req->revert_count = st->total_reverts;
    req->ledger_state = static_cast<u32>(st->ledger.State());
    req->arena_prot = static_cast<u32>(st->arena.prot);
    req->arena_used_bytes = st->arena.used_bytes;
    req->applied_reloc_count = active ? st->last_tx.applied_reloc_count : 0u;
    req->bundle_patch_count = st->ledger.EntryCount();
}

// Acquire authoritative kernel-sampled quiescence RIPs into `st->active_rips_scratch`.
// Never accepts empty or unverified ring-3 RIP proofs when no kernel quiescence
// sampler is installed (fails closed with `-EBUSY` / ActiveFrameCollision).
// Optional caller-provided RIPs may only add additional conservative constraints.
i64 CollectQuiescenceRips(LivepatchSysState* st, const LivepatchOpRequest* req, const UserMemCopyOps* copy,
                          u32* out_rip_count, lp::KpatchStatus* out_status, lp::LivePatchStatus* out_lp_status)
{
    *out_rip_count = 0u;
    *out_status = lp::KpatchStatus::Ok;
    *out_lp_status = lp::LivePatchStatus::Ok;

    if (req->active_rip_count > kLivepatchSysMaxActiveRips)
    {
        *out_status = lp::KpatchStatus::InvalidArgs;
        return kSysErrnoEINVAL;
    }
    if (req->active_rip_count > 0u && req->active_rips_user_ptr == 0ULL)
    {
        *out_status = lp::KpatchStatus::InvalidArgs;
        return kSysErrnoEFAULT;
    }

    // Kernel quiescence sampler is mandatory: never treat ring-3 `active_rips`
    // (especially `count == 0`) as sufficient proof of kernel quiescence.
    if (st->config.quiescence_sampler == nullptr)
    {
        *out_status = lp::KpatchStatus::ActiveFrameCollision;
        *out_lp_status = lp::LivePatchStatus::ActiveFrameCollision;
        return kSysErrnoEBUSY;
    }

    u32 sampled_count = 0u;
    if (!st->config.quiescence_sampler(st->config.quiescence_ctx, st->active_rips_scratch, kLivepatchSysMaxActiveRips,
                                       &sampled_count) ||
        sampled_count > kLivepatchSysMaxActiveRips)
    {
        *out_status = lp::KpatchStatus::ActiveFrameCollision;
        *out_lp_status = lp::LivePatchStatus::ActiveFrameCollision;
        return kSysErrnoEBUSY;
    }

    // Conservatively append any caller-provided RIPs if room remains (can only
    // make quiescence stricter, never weaker).
    if (req->active_rip_count > 0u)
    {
        if (req->active_rip_count > kLivepatchSysMaxActiveRips - sampled_count)
        {
            *out_status = lp::KpatchStatus::InvalidArgs;
            return kSysErrnoEINVAL;
        }
        const u64 extra_bytes = static_cast<u64>(req->active_rip_count) * sizeof(u64);
        if (!copy->copy_from_user(st->active_rips_scratch + sampled_count, req->active_rips_user_ptr, extra_bytes))
        {
            return kSysErrnoEFAULT;
        }
        sampled_count += req->active_rip_count;
    }

    *out_rip_count = sampled_count;
    return 0;
}

i64 SysLivepatchOpExecuteOn(LivepatchSysState* st, LivepatchOp op, SyscallCallerAuth* auth, LivepatchOpRequest* req,
                            const UserMemCopyOps* user_copy)
{
    if (st == nullptr || auth == nullptr || req == nullptr)
    {
        return kSysErrnoEINVAL;
    }
    auth->denied_cap = 0u;
    req->status = 0u;
    req->ledger_status = 0u;

    // Strict dual-capability gate: caller MUST hold BOTH kCapDiag AND kCapServiceControl.
    if (!auth->has_cap_diag)
    {
        auth->denied_cap = kCapIdDiag;
        return kSysErrnoEACCES;
    }
    if (!auth->has_cap_service_control)
    {
        auth->denied_cap = kCapIdServiceControl;
        return kSysErrnoEACCES;
    }

    // Validate opcode and strict per-opcode flag mask before acquiring state.
    u32 allowed_flags = kLivepatchOpFlagNone;
    switch (op)
    {
    case LivepatchOp::QueryStatus:
    case LivepatchOp::StageAndCommit:
    case LivepatchOp::RevertLast:
        allowed_flags = kLivepatchOpFlagNone;
        break;
    case LivepatchOp::VerifyBundle:
        allowed_flags = kLivepatchOpFlagValidMask;
        break;
    default:
        return kSysErrnoENOSYS;
    }

    if ((req->flags & ~allowed_flags) != 0u)
    {
        req->status = static_cast<u32>(lp::KpatchStatus::InvalidFlags);
        return kSysErrnoEINVAL;
    }

    const UserMemCopyOps* copy = ResolveCopyOps(user_copy);

    BusyTokenGuard guard(&st->lock, &st->busy);
    if (!guard.Owned())
    {
        return kSysErrnoEBUSY;
    }
    EnsureLivepatchInitialized(st);

    switch (op)
    {
    case LivepatchOp::QueryStatus:
    {
        req->status = static_cast<u32>(lp::KpatchStatus::Ok);
        req->ledger_status = static_cast<u32>(st->ledger.LastError());
        FillLivepatchStatusFields(st, req);
        return 0;
    }

    case LivepatchOp::VerifyBundle:
    {
        if (req->bundle_user_ptr == 0ULL || req->bundle_len == 0ULL)
        {
            req->status = static_cast<u32>(lp::KpatchStatus::InvalidArgs);
            return kSysErrnoEINVAL;
        }
        if (req->bundle_len > static_cast<u64>(kLivepatchSysMaxBundleBytes))
        {
            req->status = static_cast<u32>(lp::KpatchStatus::BundleTooLarge);
            return kSysErrnoERANGE;
        }
        const bool custom_pk = (req->flags & kLivepatchOpFlagCustomPubkeyVerifyOnly) != 0u;
        if (!custom_pk && !st->pubkey_set)
        {
            req->status = static_cast<u32>(lp::KpatchStatus::BadSignature);
            return kSysErrnoEACCES;
        }
        if (!copy->copy_from_user(st->bundle_scratch, req->bundle_user_ptr, req->bundle_len))
        {
            return kSysErrnoEFAULT;
        }

        const u8* verify_pk = custom_pk ? req->pubkey : st->trusted_pubkey;
        lp::KpatchVerifiedBundle verified{};
        const lp::KpatchStatus vst = lp::VerifyKpatchBundle(st->bundle_scratch, req->bundle_len, verify_pk, &verified);
        crypto::VolatileZero(st->bundle_scratch, req->bundle_len);

        req->status = static_cast<u32>(vst);
        if (vst == lp::KpatchStatus::Ok)
        {
            req->bundle_patch_count = verified.header.patch_count;
            return 0;
        }
        return MapKpatchErrno(vst);
    }

    case LivepatchOp::StageAndCommit:
    {
        if (st->last_tx.committed && !st->last_tx.reverted)
        {
            req->status = static_cast<u32>(lp::KpatchStatus::LedgerStageFailed);
            return kSysErrnoEBUSY;
        }
        if (!st->pubkey_set)
        {
            req->status = static_cast<u32>(lp::KpatchStatus::BadSignature);
            return kSysErrnoEACCES;
        }
        if (req->bundle_user_ptr == 0ULL || req->bundle_len == 0ULL)
        {
            req->status = static_cast<u32>(lp::KpatchStatus::InvalidArgs);
            return kSysErrnoEINVAL;
        }
        if (req->bundle_len > static_cast<u64>(kLivepatchSysMaxBundleBytes))
        {
            req->status = static_cast<u32>(lp::KpatchStatus::BundleTooLarge);
            return kSysErrnoERANGE;
        }

        u32 total_rips = 0u;
        lp::KpatchStatus q_st = lp::KpatchStatus::Ok;
        lp::LivePatchStatus q_lp_st = lp::LivePatchStatus::Ok;
        const i64 q_rc = CollectQuiescenceRips(st, req, copy, &total_rips, &q_st, &q_lp_st);
        if (q_rc != 0)
        {
            req->status = static_cast<u32>(q_st);
            req->ledger_status = static_cast<u32>(q_lp_st);
            FillLivepatchStatusFields(st, req);
            return q_rc;
        }

        if (!copy->copy_from_user(st->bundle_scratch, req->bundle_user_ptr, req->bundle_len))
        {
            return kSysErrnoEFAULT;
        }

        // The trampoline validator only accepts patch sites inside verified
        // kernel `.text`: re-pin the engine registry's bounds from the
        // boot-time global bounds (KcfiBootSetKernelTextBounds). Unset global
        // bounds clear them, and every trampoline is then refused. (The
        // replacement side is pinned to the staged arena by the apply path.)
        const kcfi::KcfiKernelTextBounds text_bounds = kcfi::KcfiGetKernelTextBounds();
        if (!st->kcfi.SetKernelTextBounds(text_bounds.text_start, text_bounds.text_end))
        {
            (void)st->kcfi.SetKernelTextBounds(0ULL, 0ULL);
        }

        lp::KpatchApplyOptions opts{};
        opts.trusted_pubkey = st->trusted_pubkey;
        opts.mem_ops = st->config.mem_ops;
        opts.target_backings = st->config.target_backings;
        opts.target_backing_count = st->config.target_backing_count;
        opts.active_rips = (total_rips > 0u) ? st->active_rips_scratch : nullptr;
        opts.active_rip_count = total_rips;
        opts.kcfi_module_id = st->config.kcfi_module_id;
        opts.kcfi_reg = &st->kcfi;
        opts.symbol_resolver = st->config.symbol_resolver;
        opts.trampoline_verifier = st->config.trampoline_verifier;

        lp::KpatchTransaction tx{};
        const lp::KpatchStatus cst =
            lp::StageAndCommitKpatchBundle(st->bundle_scratch, req->bundle_len, opts, st->arena, st->ledger, &tx);
        crypto::VolatileZero(st->bundle_scratch, req->bundle_len);

        req->status = static_cast<u32>(cst);
        req->ledger_status = static_cast<u32>(tx.ledger_status);
        if (cst != lp::KpatchStatus::Ok)
        {
            FillLivepatchStatusFields(st, req);
            return MapKpatchErrno(cst, tx.ledger_status);
        }

        st->last_tx = tx;
        ++st->total_commits;
        FillLivepatchStatusFields(st, req);
        return 0;
    }

    case LivepatchOp::RevertLast:
    {
        if (!st->last_tx.committed || st->last_tx.reverted)
        {
            req->status = static_cast<u32>(lp::KpatchStatus::NotApplied);
            FillLivepatchStatusFields(st, req);
            return kSysErrnoENOENT;
        }

        u32 total_rips = 0u;
        lp::KpatchStatus q_st = lp::KpatchStatus::Ok;
        lp::LivePatchStatus q_lp_st = lp::LivePatchStatus::Ok;
        const i64 q_rc = CollectQuiescenceRips(st, req, copy, &total_rips, &q_st, &q_lp_st);
        if (q_rc != 0)
        {
            req->status = static_cast<u32>(q_st);
            req->ledger_status = static_cast<u32>(q_lp_st);
            FillLivepatchStatusFields(st, req);
            return q_rc;
        }

        const u64* rips_ptr = (total_rips > 0u) ? st->active_rips_scratch : nullptr;
        const lp::KpatchStatus rst =
            lp::RevertKpatchBundle(st->last_tx, st->arena, st->ledger, &st->kcfi, rips_ptr, total_rips);
        req->status = static_cast<u32>(rst);
        req->ledger_status = static_cast<u32>(st->last_tx.ledger_status);
        if (rst != lp::KpatchStatus::Ok)
        {
            FillLivepatchStatusFields(st, req);
            return MapKpatchErrno(rst, st->last_tx.ledger_status);
        }

        ++st->total_reverts;
        FillLivepatchStatusFields(st, req);
        return 0;
    }
    }

    return kSysErrnoENOSYS;
}

// ---------------------------------------------------------------------------
// Completely isolated static BSS self-test fixtures (NEVER touch prod globals)
// ---------------------------------------------------------------------------

struct SelfTestMemFile
{
    bool used = false;
    char path[ckpt::kCheckpointPathCap] = {};
    u8 data[4096] = {};
    usize size = 0u;
};

struct SelfTestMockFs
{
    static constexpr u32 kMaxFiles = 4u;
    SelfTestMemFile files[kMaxFiles] = {};

    void Reset() noexcept
    {
        for (u32 i = 0u; i < kMaxFiles; ++i)
        {
            files[i].used = false;
            files[i].path[0] = '\0';
            files[i].size = 0u;
        }
    }

    i32 FindFile(const char* path) const noexcept
    {
        for (u32 i = 0u; i < kMaxFiles; ++i)
        {
            if (files[i].used && StrEq(files[i].path, path))
            {
                return static_cast<i32>(i);
            }
        }
        return -1;
    }

    i32 FindOrCreate(const char* path) noexcept
    {
        const i32 existing = FindFile(path);
        if (existing >= 0)
        {
            return existing;
        }
        for (u32 i = 0u; i < kMaxFiles; ++i)
        {
            if (!files[i].used)
            {
                files[i].used = true;
                CopyCStrBounded(files[i].path, ckpt::kCheckpointPathCap, path);
                files[i].size = 0u;
                return static_cast<i32>(i);
            }
        }
        return -1;
    }
};

i64 StMockWriteAt(void* ctx, const char* path, u64 offset, const u8* data, usize len)
{
    auto* fs = static_cast<SelfTestMockFs*>(ctx);
    if (fs == nullptr || path == nullptr || data == nullptr)
    {
        return -1;
    }
    const i32 idx = fs->FindOrCreate(path);
    if (idx < 0)
    {
        return -2;
    }
    SelfTestMemFile& f = fs->files[static_cast<u32>(idx)];
    if (offset == 0ULL)
    {
        f.size = 0u;
    }
    const usize off = static_cast<usize>(offset);
    if (off > sizeof(f.data) || len > sizeof(f.data) - off)
    {
        return -3;
    }
    CopyBytes(f.data + off, data, len);
    if (off + len > f.size)
    {
        f.size = off + len;
    }
    return static_cast<i64>(len);
}

i64 StMockReadAt(void* ctx, const char* path, u64 offset, u8* out_data, usize len)
{
    auto* fs = static_cast<SelfTestMockFs*>(ctx);
    if (fs == nullptr || path == nullptr || out_data == nullptr)
    {
        return -1;
    }
    const i32 idx = fs->FindFile(path);
    if (idx < 0)
    {
        return -2;
    }
    const SelfTestMemFile& f = fs->files[static_cast<u32>(idx)];
    const usize off = static_cast<usize>(offset);
    if (off >= f.size)
    {
        return 0;
    }
    const usize avail = f.size - off;
    const usize take = (len < avail) ? len : avail;
    CopyBytes(out_data, f.data + off, take);
    return static_cast<i64>(take);
}

bool StMockRemove(void* ctx, const char* path)
{
    auto* fs = static_cast<SelfTestMockFs*>(ctx);
    if (fs == nullptr || path == nullptr)
    {
        return false;
    }
    const i32 idx = fs->FindFile(path);
    if (idx < 0)
    {
        return false;
    }
    fs->files[static_cast<u32>(idx)].used = false;
    fs->files[static_cast<u32>(idx)].path[0] = '\0';
    fs->files[static_cast<u32>(idx)].size = 0u;
    return true;
}

bool StMockFileSize(void* ctx, const char* path, u64* out_size)
{
    auto* fs = static_cast<SelfTestMockFs*>(ctx);
    if (fs == nullptr || path == nullptr || out_size == nullptr)
    {
        return false;
    }
    const i32 idx = fs->FindFile(path);
    if (idx < 0)
    {
        return false;
    }
    *out_size = static_cast<u64>(fs->files[static_cast<u32>(idx)].size);
    return true;
}

// Precomputed RFC 8032 TEST 1 signed `.kpatch` bundle (identical vector to
// `kernel/core/livepatch_elf.cpp`, targeting 0xFFFFFFFF80301000 -> arena 0xFFFFFFFF80310000).
constexpr u8 kStLpPubKey[crypto::kEd25519PublicKeyBytes] = {
    0xD7u, 0x5Au, 0x98u, 0x01u, 0x82u, 0xB1u, 0x0Au, 0xB7u, 0xD5u, 0x4Bu, 0xFEu, 0xD3u, 0xC9u, 0x64u, 0x07u, 0x3Au,
    0x0Eu, 0xE1u, 0x72u, 0xF3u, 0xDAu, 0xA6u, 0x23u, 0x25u, 0xAFu, 0x02u, 0x1Au, 0x68u, 0xF7u, 0x07u, 0x51u, 0x1Au,
};

constexpr u8 kStLpSignedBundle[1016] = {
    0x44u, 0x4Bu, 0x50u, 0x54u, 0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xF8u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x90u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x70u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x1Au, 0x9Eu, 0xE4u, 0x54u, 0x29u, 0xF4u, 0x1Cu, 0xBBu, 0xEAu, 0x1Au, 0xEEu, 0xE6u, 0x59u, 0x5Eu, 0xEAu, 0xA1u,
    0xCCu, 0x40u, 0x9Fu, 0xACu, 0xAFu, 0x0Bu, 0x80u, 0xF3u, 0xEFu, 0x85u, 0xB4u, 0xA4u, 0xCBu, 0xE9u, 0x0Fu, 0x26u,
    0x5Cu, 0xE5u, 0xA8u, 0x22u, 0x7Bu, 0x47u, 0x89u, 0xA7u, 0x18u, 0x6Fu, 0x4Eu, 0xD0u, 0xA3u, 0x29u, 0xE3u, 0x5Au,
    0xCBu, 0x35u, 0x73u, 0xF3u, 0xDAu, 0x64u, 0xC3u, 0x1Cu, 0x7Cu, 0xE7u, 0x44u, 0x49u, 0x0Au, 0x45u, 0x41u, 0x81u,
    0xD9u, 0x65u, 0xA2u, 0x00u, 0x1Cu, 0x04u, 0x5Du, 0x42u, 0x5Au, 0x31u, 0x6Au, 0xECu, 0xDFu, 0x73u, 0x78u, 0x0Cu,
    0x3Cu, 0xDFu, 0xA9u, 0x3Bu, 0xB8u, 0xC7u, 0xA0u, 0x3Au, 0x49u, 0x3Bu, 0x12u, 0xBCu, 0x47u, 0x5Eu, 0x13u, 0x05u,
    0x01u, 0x00u, 0x04u, 0x21u, 0x01u, 0x00u, 0x00u, 0x00u, 0x64u, 0x75u, 0x65u, 0x74u, 0x6Fu, 0x73u, 0x3Au, 0x3Au,
    0x73u, 0x65u, 0x6Cu, 0x66u, 0x74u, 0x65u, 0x73u, 0x74u, 0x3Au, 0x3Au, 0x50u, 0x61u, 0x74u, 0x63u, 0x68u, 0x54u,
    0x61u, 0x72u, 0x67u, 0x65u, 0x74u, 0x30u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x30u, 0x80u, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x7Fu, 0x44u, 0x44u, 0x8Du,
    0x20u, 0x00u, 0x00u, 0x00u, 0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x7Fu, 0x45u, 0x4Cu, 0x46u, 0x02u, 0x01u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x3Eu, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x78u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x40u, 0x00u, 0x06u, 0x00u, 0x01u, 0x00u,
    0x00u, 0x2Eu, 0x73u, 0x68u, 0x73u, 0x74u, 0x72u, 0x74u, 0x61u, 0x62u, 0x00u, 0x2Eu, 0x74u, 0x65u, 0x78u, 0x74u,
    0x2Eu, 0x70u, 0x61u, 0x74u, 0x63u, 0x68u, 0x00u, 0x2Eu, 0x73u, 0x74u, 0x72u, 0x74u, 0x61u, 0x62u, 0x00u, 0x2Eu,
    0x73u, 0x79u, 0x6Du, 0x74u, 0x61u, 0x62u, 0x00u, 0x2Eu, 0x72u, 0x65u, 0x6Cu, 0x61u, 0x2Eu, 0x74u, 0x65u, 0x78u,
    0x74u, 0x2Eu, 0x70u, 0x61u, 0x74u, 0x63u, 0x68u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xE8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0x8Bu, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0xB9u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xC3u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u, 0x90u,
    0x00u, 0x70u, 0x61u, 0x74u, 0x63u, 0x68u, 0x5Fu, 0x65u, 0x6Eu, 0x74u, 0x72u, 0x79u, 0x00u, 0x64u, 0x75u, 0x65u,
    0x74u, 0x6Fu, 0x73u, 0x5Fu, 0x6Cu, 0x70u, 0x5Fu, 0x68u, 0x65u, 0x6Cu, 0x70u, 0x65u, 0x72u, 0x00u, 0x64u, 0x75u,
    0x65u, 0x74u, 0x6Fu, 0x73u, 0x5Fu, 0x6Cu, 0x70u, 0x5Fu, 0x64u, 0x61u, 0x74u, 0x61u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x12u, 0x00u, 0x02u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0Du, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1Eu, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0xFCu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0xFCu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0x0Eu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x38u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0Bu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x80u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x17u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xA0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x2Du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1Fu, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xD0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x60u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x27u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x30u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x04u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
};

constexpr u64 kStLpTargetVa = 0xFFFFFFFF80301000ULL;
constexpr u64 kStLpHelperVa = 0xFFFFFFFF80304000ULL;
constexpr u64 kStLpDataVa = 0xFFFFFFFF80308000ULL;
constexpr u64 kStLpArenaVa = 0xFFFFFFFF80310000ULL;

// Isolated selftest BSS state — serialized by suite guards, never aliased by
// live production syscalls.
constinit LocalLock g_st_ckpt_suite_lock{};
constinit bool g_st_ckpt_suite_busy = false;
constinit ckpt::CheckpointSessionRegistry g_st_ckpt_reg{};
constinit CheckpointWorkState g_st_ckpt_work{};
constinit SelfTestMockFs g_st_mock_fs{};
constinit ckpt::CheckpointIoOps g_st_mock_ops = {
    &StMockWriteAt, &StMockReadAt, &StMockRemove, &StMockFileSize, &g_st_mock_fs,
};
constinit u8 g_st_payload_in[64] = {};
constinit u8 g_st_payload_out[64] = {};

constinit LocalLock g_st_lp_suite_lock{};
constinit bool g_st_lp_suite_busy = false;
constinit LivepatchSysState g_st_lp_state{};
constinit u8 g_st_target_code[16] = {};
constinit u8 g_st_tampered_bundle[sizeof(kStLpSignedBundle)] = {};

struct StQuiesceFixture
{
    u64 rip = 0ULL;
    bool ok = true;
};

bool StSampleQuiescence(void* ctx, u64* out_rips, u32 cap, u32* out_count)
{
    const auto* fx = static_cast<const StQuiesceFixture*>(ctx);
    if (fx == nullptr || !fx->ok || out_rips == nullptr || out_count == nullptr || cap < 1u)
    {
        return false;
    }
    out_rips[0] = fx->rip;
    *out_count = 1u;
    return true;
}

/// Self-test trampoline verifier: the fixture target/arena VAs are not real
/// kernel `.text`, so accept exactly the fixture trampoline (target -> arena)
/// and refuse anything else. The KCFI validator itself is host-tested.
kcfi::KcfiTrampolineVerdict StVerifyTrampoline(void*, u64 patch_site_va, u64 target_va, u32 expected_type_hash) noexcept
{
    if (patch_site_va != kStLpTargetVa || target_va != kStLpArenaVa ||
        expected_type_hash != kcfi::KcfiTypeHashString("i32(u64)"))
    {
        return kcfi::KcfiTrampolineVerdict::PrologueHashMismatch;
    }
    return kcfi::KcfiTrampolineVerdict::Valid;
}

bool StResolveSym(void*, const char* name, u64* out_va) noexcept
{
    if (name == nullptr || out_va == nullptr)
    {
        return false;
    }
    if (StrEq(name, "duetos_lp_helper"))
    {
        *out_va = kStLpHelperVa;
        return true;
    }
    if (StrEq(name, "duetos_lp_data"))
    {
        *out_va = kStLpDataVa;
        return true;
    }
    return false;
}

DUETOS_SYS_CKPT_LP_NOINLINE const char* RunCheckpointSyscallSelfTest() noexcept
{
    BusyTokenGuard suite_guard(&g_st_ckpt_suite_lock, &g_st_ckpt_suite_busy);
    if (!suite_guard.Owned())
    {
        return "ckpt-st-busy";
    }

    ckpt::CheckpointRegistryReset(&g_st_ckpt_reg);
    g_st_mock_fs.Reset();

    const CheckpointSysContext st_ctx{&g_st_ckpt_reg, &g_st_mock_ops, &g_st_ckpt_work};

    auto cleanup = [&]() noexcept
    {
        ckpt::CheckpointRegistryReset(&g_st_ckpt_reg);
        g_st_mock_fs.Reset();
    };

    for (u32 i = 0u; i < static_cast<u32>(sizeof(g_st_payload_in)); ++i)
    {
        g_st_payload_in[i] = static_cast<u8>((i * 9u + 0x25u) & 0xFFu);
        g_st_payload_out[i] = 0u;
    }

    CheckpointOpRequest req{};

    // 0. Sandboxed/cap-less and chroot-jailed callers must fail closed.
    {
        SyscallCallerAuth sandbox_auth{};
        sandbox_auth.caller_pid = 42ULL;
        CopyCStrBounded(req.base_path, ckpt::kCheckpointPathCap, "/run/ckpt/st42");
        if (SysCheckpointOpExecuteWithContext(st_ctx, CheckpointOp::CreateSession, &sandbox_auth, &req,
                                              &kDirectCopyOps) != kSysErrnoEACCES ||
            sandbox_auth.denied_cap != kCapIdFsWrite)
        {
            cleanup();
            return "ckpt-fs-write-deny";
        }

        SyscallCallerAuth jailed_auth{};
        jailed_auth.caller_pid = 42ULL;
        jailed_auth.has_cap_fs_read = true;
        jailed_auth.has_cap_fs_write = true;
        jailed_auth.root_jailed = true;
        if (SysCheckpointOpExecuteWithContext(st_ctx, CheckpointOp::CreateSession, &jailed_auth, &req,
                                              &kDirectCopyOps) != kSysErrnoEACCES ||
            jailed_auth.denied_cap != kCapIdServiceControl)
        {
            cleanup();
            return "ckpt-jail-deny";
        }
    }

    // 1. Self-PID session creation with FS caps (without kCapServiceControl) must succeed.
    SyscallCallerAuth owner_auth{};
    owner_auth.caller_pid = 42ULL;
    owner_auth.has_cap_fs_read = true;
    owner_auth.has_cap_fs_write = true;

    req = CheckpointOpRequest{};
    CopyCStrBounded(req.base_path, ckpt::kCheckpointPathCap, "/run/ckpt/st42");
    if (SysCheckpointOpExecuteWithContext(st_ctx, CheckpointOp::CreateSession, &owner_auth, &req, &kDirectCopyOps) !=
            0 ||
        req.target_pid != 42u || req.generation == 0u)
    {
        cleanup();
        return "ckpt-create-self";
    }
    const u32 slot = req.slot;
    const u32 gen = req.generation;

    // 2. Unprivileged cross-PID access from PID 99 must return -ENOENT / NotFound
    //    identically to a nonexistent handle (no existence oracle).
    SyscallCallerAuth other_auth{};
    other_auth.caller_pid = 99ULL;
    other_auth.has_cap_fs_read = true;
    other_auth.has_cap_fs_write = true;

    req = CheckpointOpRequest{};
    req.slot = slot;
    req.generation = gen;
    if (SysCheckpointOpExecuteWithContext(st_ctx, CheckpointOp::GetSessionInfo, &other_auth, &req, &kDirectCopyOps) !=
            kSysErrnoENOENT ||
        req.status != static_cast<u32>(ckpt::CheckpointIoStatus::NotFound))
    {
        cleanup();
        return "ckpt-cross-oracle";
    }

    // 3. A save without a register record (live-process capture) is refused
    //    with -ENOSYS instead of storing made-up process state; then the owner
    //    saves and commits a register record with payload.
    req = CheckpointOpRequest{};
    req.slot = slot;
    req.generation = gen;
    if (SysCheckpointOpExecuteWithContext(st_ctx, CheckpointOp::SaveAndCommitSnapshot, &owner_auth, &req,
                                          &kDirectCopyOps) != kSysErrnoENOSYS ||
        req.status != static_cast<u32>(ckpt::CheckpointIoStatus::Unsupported))
    {
        cleanup();
        return "ckpt-save-no-regs";
    }

    req = CheckpointOpRequest{};
    req.slot = slot;
    req.generation = gen;
    req.snap_rip = 0x0000000000401000ULL;
    req.snap_rsp = 0x00007FFFFFFFE000ULL;
    req.snap_rax = 0xCAFEBABE12345678ULL;
    req.payload_user_ptr = reinterpret_cast<uptr>(g_st_payload_in);
    req.payload_len = static_cast<u32>(sizeof(g_st_payload_in));
    if (SysCheckpointOpExecuteWithContext(st_ctx, CheckpointOp::SaveAndCommitSnapshot, &owner_auth, &req,
                                          &kDirectCopyOps) != 0 ||
        req.commit_count != 1u || req.committed_bytes == 0ULL)
    {
        cleanup();
        return "ckpt-save";
    }

    // 4. Owner restores and verifies snapshot + payload round-trip.
    req = CheckpointOpRequest{};
    req.slot = slot;
    req.generation = gen;
    req.payload_user_ptr = reinterpret_cast<uptr>(g_st_payload_out);
    req.payload_len = static_cast<u32>(sizeof(g_st_payload_out));
    if (SysCheckpointOpExecuteWithContext(st_ctx, CheckpointOp::RestoreAndVerifySnapshot, &owner_auth, &req,
                                          &kDirectCopyOps) != 0 ||
        req.snap_rax != 0xCAFEBABE12345678ULL ||
        !crypto::ConstTimeEqual(g_st_payload_in, g_st_payload_out, sizeof(g_st_payload_in)))
    {
        cleanup();
        return "ckpt-restore";
    }

    // 5. Privileged service-control caller removes session across PIDs; stale handle rejected.
    SyscallCallerAuth svc_auth{};
    svc_auth.caller_pid = 99ULL;
    svc_auth.has_cap_service_control = true;

    req = CheckpointOpRequest{};
    req.slot = slot;
    req.generation = gen;
    if (SysCheckpointOpExecuteWithContext(st_ctx, CheckpointOp::RemoveSession, &svc_auth, &req, &kDirectCopyOps) != 0)
    {
        cleanup();
        return "ckpt-remove";
    }
    if (SysCheckpointOpExecuteWithContext(st_ctx, CheckpointOp::GetSessionInfo, &svc_auth, &req, &kDirectCopyOps) !=
            kSysErrnoENOENT ||
        req.status != static_cast<u32>(ckpt::CheckpointIoStatus::StaleGeneration))
    {
        cleanup();
        return "ckpt-stale";
    }

    cleanup();
    return nullptr;
}

DUETOS_SYS_CKPT_LP_NOINLINE const char* RunLivepatchSyscallSelfTest() noexcept
{
    BusyTokenGuard suite_guard(&g_st_lp_suite_lock, &g_st_lp_suite_busy);
    if (!suite_guard.Owned())
    {
        return "lp-st-busy";
    }

    LivepatchOpRequest req{};

    // 1. Dual-cap gate checks: must hold BOTH kCapDiag AND kCapServiceControl.
    {
        SyscallCallerAuth only_svc{};
        only_svc.caller_pid = 10ULL;
        only_svc.has_cap_service_control = true;
        if (SysLivepatchOpExecuteOn(&g_st_lp_state, LivepatchOp::QueryStatus, &only_svc, &req, &kDirectCopyOps) !=
                kSysErrnoEACCES ||
            only_svc.denied_cap != kCapIdDiag)
        {
            return "lp-cap-diag";
        }

        SyscallCallerAuth only_diag{};
        only_diag.caller_pid = 10ULL;
        only_diag.has_cap_diag = true;
        if (SysLivepatchOpExecuteOn(&g_st_lp_state, LivepatchOp::QueryStatus, &only_diag, &req, &kDirectCopyOps) !=
                kSysErrnoEACCES ||
            only_diag.denied_cap != kCapIdServiceControl)
        {
            return "lp-cap-svc";
        }
    }

    SyscallCallerAuth admin_auth{};
    admin_auth.caller_pid = 1ULL;
    admin_auth.has_cap_diag = true;
    admin_auth.has_cap_service_control = true;

    const u8 orig_prologue[lp::kLivePatchJmpSize] = {0x0Fu, 0x1Fu, 0x44u, 0x00u, 0x00u};
    for (u32 i = 0u; i < static_cast<u32>(sizeof(g_st_target_code)); ++i)
    {
        g_st_target_code[i] = 0x90u;
    }
    CopyBytes(g_st_target_code, orig_prologue, lp::kLivePatchJmpSize);
    g_st_target_code[5] = 0xC3u;

    StQuiesceFixture q_fx{};
    q_fx.rip = kStLpTargetVa + 8ULL;
    q_fx.ok = true;

    u8* backings[1] = {g_st_target_code};
    LivepatchSysConfig cfg{};
    cfg.trusted_pubkey = kStLpPubKey;
    cfg.arena_base_va = kStLpArenaVa;
    cfg.target_backings = backings;
    cfg.target_backing_count = 1u;
    cfg.symbol_resolver = lp::KpatchSymbolResolver{&StResolveSym, nullptr};
    cfg.kcfi_module_id = lp::kKpatchDefaultKcfiModuleId;
    cfg.kcfi_exec_window_base = 0xFFFFFFFF80300000ULL;
    cfg.kcfi_exec_window_size = 0x00100000ULL;
    cfg.quiescence_sampler = nullptr; // verify fail-closed when sampler absent
    cfg.trampoline_verifier = lp::KpatchTrampolineVerifier{&StVerifyTrampoline, nullptr};

    InitLivepatchStateBody(&g_st_lp_state, &cfg);
    auto cleanup = [&]() noexcept { InitLivepatchStateBody(&g_st_lp_state, nullptr); };

    const u32 target_hash = kcfi::KcfiTypeHashString("i32(u64)");
    if (!g_st_lp_state.kcfi.RegisterTarget(kStLpTargetVa, target_hash, 1u, true))
    {
        cleanup();
        return "lp-kcfi-reg";
    }

    // 2. StageAndCommit with no kernel quiescence sampler must fail closed even
    //    if caller passes active_rip_count == 0.
    req = LivepatchOpRequest{};
    req.bundle_user_ptr = reinterpret_cast<uptr>(kStLpSignedBundle);
    req.bundle_len = sizeof(kStLpSignedBundle);
    if (SysLivepatchOpExecuteOn(&g_st_lp_state, LivepatchOp::StageAndCommit, &admin_auth, &req, &kDirectCopyOps) !=
            kSysErrnoEBUSY ||
        req.status != static_cast<u32>(lp::KpatchStatus::ActiveFrameCollision))
    {
        cleanup();
        return "lp-no-quiesce-sampler";
    }

    // Arm kernel quiescence sampler on isolated selftest state.
    cfg.quiescence_sampler = &StSampleQuiescence;
    cfg.quiescence_ctx = &q_fx;
    InitLivepatchStateBody(&g_st_lp_state, &cfg);
    if (!g_st_lp_state.kcfi.RegisterTarget(kStLpTargetVa, target_hash, 1u, true))
    {
        cleanup();
        return "lp-kcfi-reg2";
    }

    // 3. Tampered signature must fail VerifyBundle.
    CopyBytes(g_st_tampered_bundle, kStLpSignedBundle, sizeof(kStLpSignedBundle));
    g_st_tampered_bundle[80u] ^= 0x01u;
    req = LivepatchOpRequest{};
    req.bundle_user_ptr = reinterpret_cast<uptr>(g_st_tampered_bundle);
    req.bundle_len = sizeof(g_st_tampered_bundle);
    if (SysLivepatchOpExecuteOn(&g_st_lp_state, LivepatchOp::VerifyBundle, &admin_auth, &req, &kDirectCopyOps) !=
            kSysErrnoEACCES ||
        req.status != static_cast<u32>(lp::KpatchStatus::BadSignature))
    {
        cleanup();
        return "lp-verify-tamper";
    }

    // 4. Valid signed bundle passes VerifyBundle.
    req = LivepatchOpRequest{};
    req.bundle_user_ptr = reinterpret_cast<uptr>(kStLpSignedBundle);
    req.bundle_len = sizeof(kStLpSignedBundle);
    if (SysLivepatchOpExecuteOn(&g_st_lp_state, LivepatchOp::VerifyBundle, &admin_auth, &req, &kDirectCopyOps) != 0 ||
        req.bundle_patch_count != 1u)
    {
        cleanup();
        return "lp-verify-ok";
    }

    // 5. Kernel-sampled active-frame collision must fail StageAndCommit and roll back cleanly.
    q_fx.rip = kStLpTargetVa + 8ULL;
    req = LivepatchOpRequest{};
    req.bundle_user_ptr = reinterpret_cast<uptr>(kStLpSignedBundle);
    req.bundle_len = sizeof(kStLpSignedBundle);
    if (SysLivepatchOpExecuteOn(&g_st_lp_state, LivepatchOp::StageAndCommit, &admin_auth, &req, &kDirectCopyOps) !=
            kSysErrnoEBUSY ||
        req.ledger_status != static_cast<u32>(lp::LivePatchStatus::ActiveFrameCollision))
    {
        cleanup();
        return "lp-quiesce-reject";
    }

    // 6. Clean StageAndCommit succeeds when kernel-sampled RIP is quiescent.
    q_fx.rip = kStLpTargetVa + 64ULL;
    req = LivepatchOpRequest{};
    req.bundle_user_ptr = reinterpret_cast<uptr>(kStLpSignedBundle);
    req.bundle_len = sizeof(kStLpSignedBundle);
    if (SysLivepatchOpExecuteOn(&g_st_lp_state, LivepatchOp::StageAndCommit, &admin_auth, &req, &kDirectCopyOps) != 0 ||
        req.active_patch_count != 1u || req.tx_count != 1u ||
        req.arena_prot != static_cast<u32>(lp::KpatchArenaProt::ReadExecute))
    {
        cleanup();
        return "lp-commit";
    }

    // 7. RevertLast rejects kernel-sampled RIP in replacement arena, then succeeds when quiet.
    q_fx.rip = kStLpArenaVa + 4ULL;
    req = LivepatchOpRequest{};
    if (SysLivepatchOpExecuteOn(&g_st_lp_state, LivepatchOp::RevertLast, &admin_auth, &req, &kDirectCopyOps) !=
            kSysErrnoEBUSY ||
        req.status != static_cast<u32>(lp::KpatchStatus::ActiveFrameCollision))
    {
        cleanup();
        return "lp-revert-quiesce";
    }

    q_fx.rip = kStLpTargetVa + 64ULL;
    req = LivepatchOpRequest{};
    if (SysLivepatchOpExecuteOn(&g_st_lp_state, LivepatchOp::RevertLast, &admin_auth, &req, &kDirectCopyOps) != 0 ||
        req.active_patch_count != 0u || req.revert_count != 1u ||
        req.arena_prot != static_cast<u32>(lp::KpatchArenaProt::Unmapped) ||
        !crypto::ConstTimeEqual(g_st_target_code, orig_prologue, lp::kLivePatchJmpSize))
    {
        cleanup();
        return "lp-revert";
    }

    cleanup();
    return nullptr;
}

#if !defined(DUETOS_HOST_TEST)
bool ProcessIsRootJailed(const Process* proc) noexcept
{
    if (proc == nullptr)
    {
        return true;
    }
    const auto flags = ::duetos::sync::SpinLockAcquire(proc->vfs_root_lock);
    bool jailed = false;
    if (proc->has_custom_vfs_root)
    {
        jailed = (proc->root_node.backend != ::duetos::fs::VfsBackend::Ramfs) ||
                 !StrEq(proc->root_node.backend_path, "/") ||
                 (proc->root_node.ramfs != ::duetos::fs::RamfsTrustedRoot());
    }
    else
    {
        jailed = (proc->root != ::duetos::fs::RamfsTrustedRoot());
    }
    ::duetos::sync::SpinLockRelease(proc->vfs_root_lock, flags);
    return jailed;
}

SyscallCallerAuth BuildCallerAuth(const Process* proc) noexcept
{
    SyscallCallerAuth auth{};
    if (proc == nullptr)
    {
        auth.root_jailed = true;
        return auth;
    }
    auth.caller_pid = proc->pid;
    auth.has_cap_service_control = ProcessHasCap(proc, kCapServiceControl);
    auth.has_cap_diag = ProcessHasCap(proc, kCapDiag);
    auth.has_cap_jit_code = ProcessHasCap(proc, kCapJitCode);
    auth.has_cap_fs_read = ProcessHasCap(proc, kCapFsRead);
    auth.has_cap_fs_write = ProcessHasCap(proc, kCapFsWrite);
    auth.root_jailed = ProcessIsRootJailed(proc);
    return auth;
}
#endif

} // namespace

// ---------------------------------------------------------------------------
// Public helpers & configuration
// ---------------------------------------------------------------------------

bool CheckpointPathAllowed(const char* path)
{
    if (path == nullptr)
    {
        return false;
    }
    const u32 len = CStrLenBounded(path, ckpt::kCheckpointPathCap);
    // Must be NUL-terminated, start with '/', have at least one char after '/',
    // not end with '/', and leave 4 bytes for ".s0\0".
    if (len < 2u || len + 4u > ckpt::kCheckpointPathCap || path[0] != '/' || path[len - 1u] == '/')
    {
        return false;
    }
    for (u32 i = 0u; i < len; ++i)
    {
        const u8 ch = static_cast<u8>(path[i]);
        if (ch < 0x20u || ch == 0x7Fu || path[i] == '\\')
        {
            return false;
        }
        // Strictly reject repeated slashes `//`.
        if (path[i] == '/' && i + 1u < len && path[i + 1u] == '/')
        {
            return false;
        }
    }

    // Walk every `/`-separated component and reject empty, `.`, and `..`.
    u32 pos = 1u;
    while (pos < len)
    {
        u32 end = pos;
        while (end < len && path[end] != '/')
        {
            ++end;
        }
        const u32 comp_len = end - pos;
        if (comp_len == 0u)
        {
            return false;
        }
        if (comp_len == 1u && path[pos] == '.')
        {
            return false;
        }
        if (comp_len == 2u && path[pos] == '.' && path[pos + 1u] == '.')
        {
            return false;
        }
        pos = (end < len) ? (end + 1u) : len;
    }

    if (IsKernelPrivatePathPure(path))
    {
        return false;
    }
    return true;
}

const ckpt::CheckpointIoOps* CheckpointActiveIoOps()
{
#if defined(DUETOS_HOST_TEST)
    LocalLockGuard g(&g_ckpt_host_override_lock);
    return g_ckpt_override_ops;
#else
    return &kRamVolCheckpointOps;
#endif
}

#if defined(DUETOS_HOST_TEST)
void CheckpointSetOverrideIoOps(const ckpt::CheckpointIoOps* ops)
{
    LocalLockGuard g(&g_ckpt_host_override_lock);
    g_ckpt_override_ops = ops;
}

void CheckpointSetOverrideRegistry(ckpt::CheckpointSessionRegistry* reg)
{
    LocalLockGuard g(&g_ckpt_host_override_lock);
    g_ckpt_override_reg = reg;
}
#endif

// ---------------------------------------------------------------------------
// SYS_CHECKPOINT_OP (238) public dispatch & teardown
// ---------------------------------------------------------------------------

i64 SysCheckpointOpExecute(CheckpointOp op, SyscallCallerAuth* auth, CheckpointOpRequest* req,
                           const UserMemCopyOps* user_copy)
{
    return SysCheckpointOpExecuteWithContext(MakeProdCheckpointContext(), op, auth, req, user_copy);
}

void CheckpointReapByOwner(u64 owner_pid)
{
    if (owner_pid == 0ULL || owner_pid > 0xFFFFFFFFULL)
    {
        return;
    }
    const u32 target_pid = static_cast<u32>(owner_pid);
    ckpt::CheckpointSessionRegistry* reg = ActiveCheckpointRegistry();
    const ckpt::CheckpointIoOps* ops = CheckpointActiveIoOps();
    if (reg == nullptr)
    {
        return;
    }

    for (u32 slot = 0u; slot < ckpt::kMaxCheckpointSessions; ++slot)
    {
        CheckpointSessionSlotView view{};
        if (LookupSlotOnRegistry(reg, slot, &view) && view.live && view.pid == target_pid)
        {
            (void)ckpt::RemoveSession(reg, ckpt::CheckpointSessionHandle{view.slot, view.generation}, ops);
        }
    }
}

bool CheckpointLookupSlot(u32 slot_id, CheckpointSessionSlotView* out_view)
{
    return LookupSlotOnRegistry(ActiveCheckpointRegistry(), slot_id, out_view);
}

void CheckpointGetRegistrySummary(CheckpointRegistrySummary* out_summary)
{
    if (out_summary == nullptr)
    {
        return;
    }
    *out_summary = CheckpointRegistrySummary{};
    ckpt::CheckpointSessionRegistry* reg = ActiveCheckpointRegistry();
    if (reg == nullptr)
    {
        return;
    }
#if defined(DUETOS_HOST_TEST)
    std::atomic_ref<u32> w(reg->host_lock_word);
    while (w.exchange(1u, std::memory_order_acquire) != 0u)
    {
    }
    out_summary->live_count = reg->live_count;
    out_summary->total_commits = reg->total_commits;
    out_summary->total_restores = reg->total_restores;
    out_summary->total_rollbacks = reg->total_rollbacks;
    out_summary->total_removals = reg->total_removals;
    w.store(0u, std::memory_order_release);
#else
    const auto flags = ::duetos::sync::SpinLockAcquire(reg->lock);
    out_summary->live_count = reg->live_count;
    out_summary->total_commits = reg->total_commits;
    out_summary->total_restores = reg->total_restores;
    out_summary->total_rollbacks = reg->total_rollbacks;
    out_summary->total_removals = reg->total_removals;
    ::duetos::sync::SpinLockRelease(reg->lock, flags);
#endif
}

// ---------------------------------------------------------------------------
// SYS_LIVEPATCH_OP (239) configuration & public dispatcher
// ---------------------------------------------------------------------------

bool LivepatchSysReset(const LivepatchSysConfig* cfg)
{
    BusyTokenGuard guard(&g_lp_state.lock, &g_lp_state.busy);
    if (!guard.Owned())
    {
        return false;
    }
    InitLivepatchStateBody(&g_lp_state, cfg);
    return true;
}

bool LivepatchSysRegisterKcfiTarget(u64 target_va, u32 type_hash, u32 module_id, bool executable)
{
    BusyTokenGuard guard(&g_lp_state.lock, &g_lp_state.busy);
    if (!guard.Owned())
    {
        return false;
    }
    EnsureLivepatchInitialized(&g_lp_state);
    return g_lp_state.kcfi.RegisterTarget(target_va, type_hash, module_id, executable);
}

void LivepatchSysGetStatus(LivepatchStatusSnapshot* out_status)
{
    if (out_status == nullptr)
    {
        return;
    }
    *out_status = LivepatchStatusSnapshot{};
    BusyTokenGuard guard(&g_lp_state.lock, &g_lp_state.busy);
    if (!guard.Owned())
    {
        return;
    }
    EnsureLivepatchInitialized(&g_lp_state);
    const bool active = g_lp_state.last_tx.committed && !g_lp_state.last_tx.reverted;
    out_status->active_patch_count = active ? g_lp_state.last_tx.patch_count : 0u;
    out_status->tx_count = g_lp_state.total_commits;
    out_status->revert_count = g_lp_state.total_reverts;
    out_status->arena_used_bytes = g_lp_state.arena.used_bytes;
    out_status->arena_capacity = g_lp_state.arena.byte_capacity;
    out_status->applied_reloc_count = active ? g_lp_state.last_tx.applied_reloc_count : 0u;
    out_status->ledger_entry_count = g_lp_state.ledger.EntryCount();
    out_status->kcfi_registered_targets = g_lp_state.kcfi.Stats().registered_targets;
    out_status->ledger_state = g_lp_state.ledger.State();
    out_status->last_ledger_error = g_lp_state.ledger.LastError();
    out_status->arena_prot = g_lp_state.arena.prot;
    out_status->kcfi_mode = g_lp_state.kcfi.Mode();
    out_status->trusted_pubkey_configured = g_lp_state.pubkey_set;
    out_status->quiescence_sampler_configured = (g_lp_state.config.quiescence_sampler != nullptr);
}

kcfi::KcfiRegistry* LivepatchSysKcfiRegistry()
{
    return &g_lp_state.kcfi;
}

lp::LivePatchLedger* LivepatchSysLedger()
{
    return &g_lp_state.ledger;
}

lp::KpatchCodeArena* LivepatchSysArena()
{
    return &g_lp_state.arena;
}

const char* KpatchArenaProtName(lp::KpatchArenaProt prot) noexcept
{
    switch (prot)
    {
    case lp::KpatchArenaProt::Unmapped:
        return "Unmapped";
    case lp::KpatchArenaProt::ReadWrite:
        return "ReadWrite";
    case lp::KpatchArenaProt::ReadExecute:
        return "ReadExecute";
    }
    return "Unknown";
}

i64 SysLivepatchOpExecute(LivepatchOp op, SyscallCallerAuth* auth, LivepatchOpRequest* req,
                          const UserMemCopyOps* user_copy)
{
    return SysLivepatchOpExecuteOn(&g_lp_state, op, auth, req, user_copy);
}

// ---------------------------------------------------------------------------
// Kernel trap-frame syscall wrappers (non-host kernel builds)
// ---------------------------------------------------------------------------

#if !defined(DUETOS_HOST_TEST)

void DoCheckpointOp(arch::TrapFrame* frame)
{
    if (frame == nullptr)
    {
        return;
    }
    Process* proc = CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(kSysErrnoEACCES);
        return;
    }
    if ((frame->rdi >> 32u) != 0ULL)
    {
        frame->rax = static_cast<u64>(kSysErrnoENOSYS);
        return;
    }
    if (frame->rsi == 0ULL)
    {
        frame->rax = static_cast<u64>(kSysErrnoEFAULT);
        return;
    }
    if (frame->rdx != sizeof(CheckpointOpRequest))
    {
        frame->rax = static_cast<u64>(kSysErrnoEINVAL);
        return;
    }

    CheckpointOpRequest req{};
    if (!mm::CopyFromUser(&req, reinterpret_cast<const void*>(frame->rsi), sizeof(req)))
    {
        frame->rax = static_cast<u64>(kSysErrnoEFAULT);
        return;
    }

    SyscallCallerAuth auth = BuildCallerAuth(proc);
    const CheckpointOp op = static_cast<CheckpointOp>(static_cast<u32>(frame->rdi));
    const i64 rc = SysCheckpointOpExecute(op, &auth, &req, &kKernelCopyOps);
    if (auth.denied_cap != 0u)
    {
        (void)RecordSandboxDenial(static_cast<Cap>(auth.denied_cap));
    }

    if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rsi), &req, sizeof(req)))
    {
        // Copy-back failed after the op ran. A freshly created session's
        // handle exists only in `req`, so the caller could never reach it and
        // it would pin a per-PID session slot: undo it so -EFAULT means "no
        // effect" (same idea as Linux pipe2() not installing fds it could not
        // report). Save / Remove / Restore effects are durable and observable
        // through GetSessionInfo (commit_count, NotFound); like Linux syscalls
        // whose copy_to_user fails after the action, they still report -EFAULT.
        if (rc == 0 && op == CheckpointOp::CreateSession)
        {
            CheckpointOpRequest undo{};
            undo.slot = req.slot;
            undo.generation = req.generation;
            (void)SysCheckpointOpExecute(CheckpointOp::RemoveSession, &auth, &undo, &kKernelCopyOps);
        }
        frame->rax = static_cast<u64>(kSysErrnoEFAULT);
        return;
    }
    frame->rax = static_cast<u64>(rc);
}

void DoLivepatchOp(arch::TrapFrame* frame)
{
    if (frame == nullptr)
    {
        return;
    }
    Process* proc = CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(kSysErrnoEACCES);
        return;
    }

    // Fail-closed dual-capability gate BEFORE copying any user bundle data.
    if (!ProcessHasCap(proc, kCapDiag))
    {
        (void)RecordSandboxDenial(kCapDiag);
        frame->rax = static_cast<u64>(kSysErrnoEACCES);
        return;
    }
    if (!ProcessHasCap(proc, kCapServiceControl))
    {
        (void)RecordSandboxDenial(kCapServiceControl);
        frame->rax = static_cast<u64>(kSysErrnoEACCES);
        return;
    }

    if ((frame->rdi >> 32u) != 0ULL)
    {
        frame->rax = static_cast<u64>(kSysErrnoENOSYS);
        return;
    }
    if (frame->rsi == 0ULL)
    {
        frame->rax = static_cast<u64>(kSysErrnoEFAULT);
        return;
    }
    if (frame->rdx != sizeof(LivepatchOpRequest))
    {
        frame->rax = static_cast<u64>(kSysErrnoEINVAL);
        return;
    }

    LivepatchOpRequest req{};
    if (!mm::CopyFromUser(&req, reinterpret_cast<const void*>(frame->rsi), sizeof(req)))
    {
        frame->rax = static_cast<u64>(kSysErrnoEFAULT);
        return;
    }

    SyscallCallerAuth auth = BuildCallerAuth(proc);
    const i64 rc =
        SysLivepatchOpExecute(static_cast<LivepatchOp>(static_cast<u32>(frame->rdi)), &auth, &req, &kKernelCopyOps);
    if (auth.denied_cap != 0u)
    {
        (void)RecordSandboxDenial(static_cast<Cap>(auth.denied_cap));
    }

    if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rsi), &req, sizeof(req)))
    {
        // -EFAULT here does NOT mean the op had no effect: a committed or
        // reverted patch is live and is deliberately not unwound because the
        // result buffer was bad (unpatching live code to report an errno is
        // riskier than the lost status). Linux likewise returns -EFAULT when
        // copy_to_user fails after the action; the caller re-reads the truth
        // with LivepatchOp::QueryStatus.
        frame->rax = static_cast<u64>(kSysErrnoEFAULT);
        return;
    }
    frame->rax = static_cast<u64>(rc);
}

#endif // !defined(DUETOS_HOST_TEST)

// ---------------------------------------------------------------------------
// Boot-time / host self-test (completely isolated from live production state)
// ---------------------------------------------------------------------------

void CheckpointLivepatchSyscallSelfTest()
{
    if (const char* ckpt_err = RunCheckpointSyscallSelfTest(); ckpt_err != nullptr)
    {
        arch::SerialWrite("[chkpt-livepatch-sys-selftest] FAIL (");
        arch::SerialWrite(ckpt_err);
        arch::SerialWrite(")\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2206u);
        return;
    }
    if (const char* lp_err = RunLivepatchSyscallSelfTest(); lp_err != nullptr)
    {
        arch::SerialWrite("[chkpt-livepatch-sys-selftest] FAIL (");
        arch::SerialWrite(lp_err);
        arch::SerialWrite(")\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2206u);
        return;
    }
    arch::SerialWrite("[chkpt-livepatch-sys-selftest] PASS (checkpoint-op+livepatch-op+caps+quiesce+revert)\n");
}

} // namespace duetos::core
