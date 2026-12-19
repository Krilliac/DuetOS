#include "proc/checkpoint_io.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "diag/perf_report.h"
#include "diag/profiler.h"

#if defined(DUETOS_HOST_TEST)
#include <atomic>
#endif

namespace duetos::proc::checkpoint
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define DUETOS_CKPTIO_NOINLINE __declspec(noinline)
#else
#define DUETOS_CKPTIO_NOINLINE __attribute__((noinline))
#endif

constinit CheckpointSessionRegistry g_default_registry{};

class RegistryLockGuard
{
  public:
    explicit RegistryLockGuard(CheckpointSessionRegistry* reg) : m_reg(reg)
    {
#if defined(DUETOS_HOST_TEST)
        std::atomic_ref<u32> word(m_reg->host_lock_word);
        while (word.exchange(1u, std::memory_order_acquire) != 0u)
        {
        }
#else
        m_flags = ::duetos::sync::SpinLockAcquire(m_reg->lock);
#endif
    }

    ~RegistryLockGuard()
    {
#if defined(DUETOS_HOST_TEST)
        std::atomic_ref<u32> word(m_reg->host_lock_word);
        word.store(0u, std::memory_order_release);
#else
        ::duetos::sync::SpinLockRelease(m_reg->lock, m_flags);
#endif
    }

    RegistryLockGuard(const RegistryLockGuard&) = delete;
    RegistryLockGuard& operator=(const RegistryLockGuard&) = delete;
    RegistryLockGuard(RegistryLockGuard&&) = delete;
    RegistryLockGuard& operator=(RegistryLockGuard&&) = delete;

  private:
    CheckpointSessionRegistry* m_reg;
#if !defined(DUETOS_HOST_TEST)
    ::duetos::sync::IrqFlags m_flags{};
#endif
};

u32 CStrLenBounded(const char* s, u32 max_len)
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

void CopyCStrBounded(char* dst, u32 dst_limit, const char* src)
{
    if (dst == nullptr || dst_limit == 0u)
    {
        return;
    }
    u32 i = 0u;
    if (src != nullptr)
    {
        for (; i + 1u < dst_limit && src[i] != '\0'; ++i)
        {
            dst[i] = src[i];
        }
    }
    for (; i < dst_limit; ++i)
    {
        dst[i] = '\0';
    }
}

bool CStrEquals(const char* a, const char* b, u32 max_len)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    for (u32 i = 0u; i < max_len; ++i)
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
    return true;
}

void ZeroBytes(u8* buf, usize len)
{
    for (usize i = 0u; i < len; ++i)
    {
        buf[i] = 0u;
    }
}

bool ValidateOps(const CheckpointIoOps* ops)
{
    return ops != nullptr && ops->write_at != nullptr && ops->read_at != nullptr && ops->remove != nullptr &&
           ops->file_size != nullptr;
}

CheckpointIoStatus CheckHandleLocked(const CheckpointSessionRegistry* reg, CheckpointSessionHandle handle)
{
    if (handle.slot >= kMaxCheckpointSessions || handle.generation == 0u)
    {
        return CheckpointIoStatus::InvalidArg;
    }
    const CheckpointSessionEntry& entry = reg->entries[handle.slot];
    if (entry.state == CheckpointSessionState::Free)
    {
        return (entry.generation == 0u) ? CheckpointIoStatus::NotFound : CheckpointIoStatus::StaleGeneration;
    }
    // A Removing entry's handle is already dead; only its pending unlinks keep it.
    if (entry.state == CheckpointSessionState::Removing || entry.generation != handle.generation)
    {
        return CheckpointIoStatus::StaleGeneration;
    }
    return CheckpointIoStatus::Ok;
}

// Caller holds the registry lock. Frees `e` but keeps its generation as a
// tombstone so stale handles keep returning StaleGeneration.
void FinalizeFreeLocked(CheckpointSessionRegistry* reg, CheckpointSessionEntry& e)
{
    const u32 tombstone_gen = e.generation;
    e = CheckpointSessionEntry{};
    e.generation = tombstone_gen;
    e.state = CheckpointSessionState::Free;
    if (reg->live_count > 0u)
    {
        --reg->live_count;
    }
}

// Drops one out-of-lock file pin taken on `reg->entries[slot]` (takes the
// lock). The entry cannot have been freed or reused while the pin was held,
// so `slot` still names the same session. The last pin of a Removing entry
// frees it, which is the first point `base_path` becomes reusable.
void UnpinEntry(CheckpointSessionRegistry* reg, u32 slot)
{
    RegistryLockGuard guard(reg);
    CheckpointSessionEntry& e = reg->entries[slot];
    if (e.io_pins > 0u)
    {
        --e.io_pins;
    }
    if (e.io_pins == 0u && e.state == CheckpointSessionState::Removing)
    {
        FinalizeFreeLocked(reg, e);
    }
}

// Scoped form of UnpinEntry for functions with many exit paths. Must be
// constructed outside (after) any RegistryLockGuard scope: its destructor
// takes the non-recursive registry lock.
class EntryPinRelease
{
  public:
    EntryPinRelease(CheckpointSessionRegistry* reg, u32 slot) : m_reg(reg), m_slot(slot) {}
    ~EntryPinRelease() { UnpinEntry(m_reg, m_slot); }

    EntryPinRelease(const EntryPinRelease&) = delete;
    EntryPinRelease& operator=(const EntryPinRelease&) = delete;
    EntryPinRelease(EntryPinRelease&&) = delete;
    EntryPinRelease& operator=(EntryPinRelease&&) = delete;

  private:
    CheckpointSessionRegistry* m_reg;
    u32 m_slot;
};

bool StreamWriteAll(const CheckpointIoOps* ops, const char* path, const u8* data, usize total_len)
{
    usize offset = 0u;
    while (offset < total_len)
    {
        const usize remaining = total_len - offset;
        const usize chunk = (remaining < static_cast<usize>(kCheckpointIoChunkBytes))
                                ? remaining
                                : static_cast<usize>(kCheckpointIoChunkBytes);
        const i64 rc = ops->write_at(ops->ctx, path, static_cast<u64>(offset), data + offset, chunk);
        if (rc <= 0 || static_cast<usize>(rc) > chunk)
        {
            return false;
        }
        offset += static_cast<usize>(rc);
    }
    return true;
}

bool StreamReadAll(const CheckpointIoOps* ops, const char* path, u8* out_data, usize total_len)
{
    usize offset = 0u;
    while (offset < total_len)
    {
        const usize remaining = total_len - offset;
        const usize chunk = (remaining < static_cast<usize>(kCheckpointIoChunkBytes))
                                ? remaining
                                : static_cast<usize>(kCheckpointIoChunkBytes);
        const i64 rc = ops->read_at(ops->ctx, path, static_cast<u64>(offset), out_data + offset, chunk);
        if (rc <= 0 || static_cast<usize>(rc) > chunk)
        {
            return false;
        }
        offset += static_cast<usize>(rc);
    }
    return true;
}

bool IsCrcFailure(CheckpointStatus st)
{
    return st == CheckpointStatus::HeaderCrcMismatch || st == CheckpointStatus::PayloadCrcMismatch ||
           st == CheckpointStatus::ChunkCrcMismatch;
}

// ---------------------------------------------------------------------------
// Boot / Host Self-Test Helpers (all large buffers in file-scope static BSS).
// ---------------------------------------------------------------------------

struct SelfTestMemFile
{
    bool used = false;
    char path[kCheckpointPathCap] = {};
    u8 data[4096] = {};
    usize size = 0u;
};

struct SelfTestMockFs
{
    static constexpr u32 kMaxFiles = 4u;
    SelfTestMemFile files[kMaxFiles] = {};
    i32 fail_write_after_calls = -1; // -1 = disabled
    i32 write_calls = 0;

    void Reset()
    {
        for (u32 i = 0u; i < kMaxFiles; ++i)
        {
            files[i].used = false;
            files[i].path[0] = '\0';
            files[i].size = 0u;
        }
        fail_write_after_calls = -1;
        write_calls = 0;
    }

    i32 FindFile(const char* path) const
    {
        for (u32 i = 0u; i < kMaxFiles; ++i)
        {
            if (files[i].used && CStrEquals(files[i].path, path, kCheckpointPathCap))
            {
                return static_cast<i32>(i);
            }
        }
        return -1;
    }

    i32 FindOrCreateFile(const char* path)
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
                CopyCStrBounded(files[i].path, kCheckpointPathCap, path);
                files[i].size = 0u;
                return static_cast<i32>(i);
            }
        }
        return -1;
    }
};

i64 MockWriteAt(void* ctx, const char* path, u64 offset, const u8* data, usize len)
{
    auto* fs = static_cast<SelfTestMockFs*>(ctx);
    if (fs == nullptr || path == nullptr || data == nullptr)
    {
        return -1;
    }
    ++fs->write_calls;
    if (fs->fail_write_after_calls >= 0 && fs->write_calls > fs->fail_write_after_calls)
    {
        return -5;
    }
    const i32 idx = fs->FindOrCreateFile(path);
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
    if (off > static_cast<usize>(sizeof(f.data)) || len > static_cast<usize>(sizeof(f.data)) - off)
    {
        return -3;
    }
    for (usize i = 0u; i < len; ++i)
    {
        f.data[off + i] = data[i];
    }
    if (off + len > f.size)
    {
        f.size = off + len;
    }
    return static_cast<i64>(len);
}

i64 MockReadAt(void* ctx, const char* path, u64 offset, u8* out_data, usize len)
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
    for (usize i = 0u; i < take; ++i)
    {
        out_data[i] = f.data[off + i];
    }
    return static_cast<i64>(take);
}

bool MockRemove(void* ctx, const char* path)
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
    SelfTestMemFile& f = fs->files[static_cast<u32>(idx)];
    f.used = false;
    f.path[0] = '\0';
    f.size = 0u;
    return true;
}

bool MockFileSize(void* ctx, const char* path, u64* out_size)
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

bool ContainsSubstr(const char* hay, const char* needle)
{
    if (hay == nullptr || needle == nullptr || needle[0] == '\0')
    {
        return false;
    }
    for (u32 i = 0u; hay[i] != '\0'; ++i)
    {
        u32 j = 0u;
        while (needle[j] != '\0' && hay[i + j] == needle[j])
        {
            ++j;
        }
        if (needle[j] == '\0')
        {
            return true;
        }
    }
    return false;
}

// File-scope static BSS scratch for CheckpointPerfCliSelfTest so kernel stack
// frames remain strictly < 2048 B and zero runtime static-init guards are needed.
constinit ::duetos::diag::profiler::ProfilerSession g_st_prof{};
constinit CheckpointSessionRegistry g_st_reg{};
constinit CheckpointSnapshot g_st_snap1{};
constinit CheckpointSnapshot g_st_snap2{};
constinit CheckpointSnapshot g_st_decoded{};
constinit SelfTestMockFs g_st_fs{};
constinit u8 g_st_work_buf[4096] = {};
constinit u8 g_st_read_buf[4096] = {};
constinit u8 g_st_payload1[256] = {};
constinit u8 g_st_payload2[256] = {};
constinit char g_st_text_buf[2048] = {};

void BuildSelfTestSnapshot(CheckpointSnapshot* out, u32 pid, u64 rax_val, const u8* payload, u32 payload_len)
{
    *out = CheckpointSnapshot{};
    out->header.flags = kCheckpointFlagFrozen | kCheckpointFlagHasMemory;
    out->header.pid = pid;
    out->header.ppid = 1u;
    out->header.uid = 1000u;
    out->header.gid = 1000u;
    out->header.vma_count = 2u;
    out->header.fd_count = 1u;
    out->header.mem_region_count = 1u;

    out->regs.rip = 0x0000000000401000ULL;
    out->regs.rsp = 0x00007FFFFFFFE000ULL;
    out->regs.rbp = 0x00007FFFFFFFE080ULL;
    out->regs.rflags = 0x202ULL;
    out->regs.rax = rax_val;

    out->vmas[0] = {0x0000000000400000ULL, 0x4000ULL, kVmaProtRead | kVmaProtExec, kVmaFlagPrivate};
    out->vmas[1] = {0x00007FFFFFFFC000ULL, 0x4000ULL, kVmaProtRead | kVmaProtWrite,
                    kVmaFlagPrivate | kVmaFlagAnonymous | kVmaFlagStack};

    out->fds[0].fd = 0;
    out->fds[0].kind = static_cast<u32>(FdKind::Console);
    CopyCStrBounded(out->fds[0].path, kCheckpointFdPathCap, "/dev/tty0");

    out->mem_chunks[0].vaddr = 0x00007FFFFFFFE000ULL;
    out->mem_chunks[0].length = payload_len;
    out->mem_chunks[0].flags = kMemChunkFlagRaw;
    out->mem_chunks[0].data = payload;
}

DUETOS_CKPTIO_NOINLINE bool RunPerfReportSelfTest()
{
    using namespace ::duetos::diag::profiler;

    ProfilerSessionReset(&g_st_prof);
    if (!ProfilerRegisterSymbol(&g_st_prof, 0x1000ULL, 0x200ULL, "root_fn") ||
        !ProfilerRegisterSymbol(&g_st_prof, 0x2000ULL, 0x200ULL, "mid_fn") ||
        !ProfilerRegisterSymbol(&g_st_prof, 0x3000ULL, 0x200ULL, "hot_leaf"))
    {
        return false;
    }

    const u64 s_hot[3] = {0x3020ULL, 0x2040ULL, 0x1010ULL};
    const u64 s_mid[2] = {0x2080ULL, 0x1010ULL};
    const u64 s_unk[2] = {0x9990ULL, 0x1010ULL};

    for (u32 i = 0u; i < 6u; ++i)
    {
        if (!ProfilerRecordSample(&g_st_prof, 0u, 10u, static_cast<u64>(i), s_hot, 3u))
        {
            return false;
        }
    }
    for (u32 i = 0u; i < 2u; ++i)
    {
        if (!ProfilerRecordSample(&g_st_prof, 0u, 10u, static_cast<u64>(10u + i), s_mid, 2u))
        {
            return false;
        }
    }
    for (u32 i = 0u; i < 2u; ++i)
    {
        if (!ProfilerRecordSample(&g_st_prof, 0u, 10u, static_cast<u64>(20u + i), s_unk, 2u))
        {
            return false;
        }
    }

    u32 unique = 0u;
    const u32 flen = PerfFormatFoldedFlamegraph(&g_st_prof, g_st_text_buf, static_cast<u32>(sizeof(g_st_text_buf)),
                                                &unique, nullptr);
    if (flen == 0u || unique != 3u)
    {
        return false;
    }
    // Count desc (6 then 2), lex tie-break: "root_fn;0x9990" before "root_fn;mid_fn".
    if (!ContainsSubstr(g_st_text_buf, "root_fn;mid_fn;hot_leaf 6\nroot_fn;0x9990 2\nroot_fn;mid_fn 2\n"))
    {
        return false;
    }

    const u32 tlen =
        PerfFormatTopKReport(&g_st_prof, 2u, g_st_text_buf, static_cast<u32>(sizeof(g_st_text_buf)), nullptr);
    if (tlen == 0u || !ContainsSubstr(g_st_text_buf, "rank  self_hits   self%  incl_hits  symbol\n") ||
        !ContainsSubstr(g_st_text_buf, "60.0%") || !ContainsSubstr(g_st_text_buf, "hot_leaf"))
    {
        return false;
    }

    const u32 hlen =
        PerfFormatHeartbeatLine(&g_st_prof, g_st_text_buf, static_cast<u32>(sizeof(g_st_text_buf)), nullptr);
    if (hlen == 0u ||
        !ContainsSubstr(g_st_text_buf, "[kheartbeat] perf samples=10 total=10 top=hot_leaf(6/10,60.0%)\n"))
    {
        return false;
    }

    ProfilerSessionReset(&g_st_prof);
    return true;
}

DUETOS_CKPTIO_NOINLINE bool RunCheckpointIoSelfTest()
{
    for (u32 i = 0u; i < static_cast<u32>(sizeof(g_st_payload1)); ++i)
    {
        g_st_payload1[i] = static_cast<u8>((i * 5u + 0x11u) & 0xFFu);
        g_st_payload2[i] = static_cast<u8>((i * 7u + 0xA3u) & 0xFFu);
    }

    CheckpointRegistryReset(&g_st_reg);
    g_st_fs.Reset();

    CheckpointIoOps ops{};
    ops.write_at = &MockWriteAt;
    ops.read_at = &MockReadAt;
    ops.remove = &MockRemove;
    ops.file_size = &MockFileSize;
    ops.ctx = &g_st_fs;

    BuildSelfTestSnapshot(&g_st_snap1, 77u, 0x1111222233334444ULL, g_st_payload1,
                          static_cast<u32>(sizeof(g_st_payload1)));
    BuildSelfTestSnapshot(&g_st_snap2, 77u, 0x5555666677778888ULL, g_st_payload2,
                          static_cast<u32>(sizeof(g_st_payload2)));

    CheckpointSessionHandle handle{};
    if (CreateSession(&g_st_reg, 77u, "/ckpt/selftest", &handle) != CheckpointIoStatus::Ok || !handle.Valid())
    {
        return false;
    }

    // 1. Atomic write-then-commit v1 (640 B -> 2 stream chunks).
    if (SaveAndCommit(&g_st_reg, handle, &ops, g_st_snap1, g_st_work_buf, static_cast<usize>(sizeof(g_st_work_buf))) !=
        CheckpointIoStatus::Ok)
    {
        return false;
    }

    // 2. Inject partial write failure on v2 (succeed chunk 1, fail chunk 2):
    //    must delete temp slot .s1, roll back cleanly, and keep v1 (.s0) intact.
    g_st_fs.write_calls = 0;
    g_st_fs.fail_write_after_calls = 1;
    if (SaveAndCommit(&g_st_reg, handle, &ops, g_st_snap2, g_st_work_buf, static_cast<usize>(sizeof(g_st_work_buf))) !=
        CheckpointIoStatus::IoWriteFailed)
    {
        return false;
    }
    g_st_fs.fail_write_after_calls = -1;
    if (g_st_fs.FindFile("/ckpt/selftest.s1") >= 0 || g_st_fs.FindFile("/ckpt/selftest.s0") < 0)
    {
        return false;
    }

    // 3. Restore v1 and verify consistency gate passes against g_st_snap1.
    CheckpointDiff diff{};
    if (RestoreSession(&g_st_reg, handle, &ops, g_st_read_buf, static_cast<usize>(sizeof(g_st_read_buf)), &g_st_decoded,
                       &g_st_snap1, &diff) != CheckpointIoStatus::Ok)
    {
        return false;
    }

    // 4. Corrupt a byte in the committed backing file and verify pre-restore
    //    CRC32 rejects it before restore.
    CheckpointSessionInfo info{};
    if (GetSessionInfo(&g_st_reg, handle, &info) != CheckpointIoStatus::Ok)
    {
        return false;
    }
    char active_path[kCheckpointPathCap] = {};
    if (!CheckpointFormatSlotPath(info.base_path, info.active_slot, active_path, kCheckpointPathCap))
    {
        return false;
    }
    const i32 file_idx = g_st_fs.FindFile(active_path);
    if (file_idx < 0 || g_st_fs.files[static_cast<u32>(file_idx)].size == 0u)
    {
        return false;
    }
    SelfTestMemFile& active_file = g_st_fs.files[static_cast<u32>(file_idx)];
    active_file.data[active_file.size - 1u] ^= 0xFFu;
    if (RestoreSession(&g_st_reg, handle, &ops, g_st_read_buf, static_cast<usize>(sizeof(g_st_read_buf)), &g_st_decoded,
                       &g_st_snap1, &diff) != CheckpointIoStatus::CrcMismatch)
    {
        return false;
    }
    active_file.data[active_file.size - 1u] ^= 0xFFu;

    // 5. Commit v2 cleanly and verify generation-tagged RemoveSession.
    if (SaveAndCommit(&g_st_reg, handle, &ops, g_st_snap2, g_st_work_buf, static_cast<usize>(sizeof(g_st_work_buf))) !=
        CheckpointIoStatus::Ok)
    {
        return false;
    }
    if (RestoreSession(&g_st_reg, handle, &ops, g_st_read_buf, static_cast<usize>(sizeof(g_st_read_buf)), &g_st_decoded,
                       &g_st_snap2, &diff) != CheckpointIoStatus::Ok)
    {
        return false;
    }
    if (RemoveSession(&g_st_reg, handle, &ops) != CheckpointIoStatus::Ok)
    {
        return false;
    }
    if (RemoveSession(&g_st_reg, handle, &ops) != CheckpointIoStatus::StaleGeneration)
    {
        return false;
    }

    CheckpointRegistryReset(&g_st_reg);
    g_st_fs.Reset();
    return true;
}

} // namespace

CheckpointSessionRegistry* CheckpointDefaultSessionRegistry()
{
    return &g_default_registry;
}

void CheckpointRegistryReset(CheckpointSessionRegistry* reg)
{
    if (reg == nullptr)
    {
        return;
    }
    RegistryLockGuard guard(reg);
    for (u32 i = 0u; i < kMaxCheckpointSessions; ++i)
    {
        reg->entries[i] = CheckpointSessionEntry{};
    }
    reg->next_generation = 1u;
    reg->live_count = 0u;
    reg->total_commits = 0u;
    reg->total_restores = 0u;
    reg->total_rollbacks = 0u;
    reg->total_removals = 0u;
}

bool CheckpointFormatSlotPath(const char* base_path, u8 slot_id, char* out_path, u32 out_limit)
{
    if (base_path == nullptr || out_path == nullptr || out_limit == 0u || slot_id > 1u)
    {
        return false;
    }
    out_path[0] = '\0';
    if (out_limit < 5u)
    {
        return false;
    }
    const u32 blen = CStrLenBounded(base_path, out_limit);
    if (blen == 0u || blen > out_limit - 4u)
    {
        return false;
    }
    for (u32 i = 0u; i < blen; ++i)
    {
        out_path[i] = base_path[i];
    }
    out_path[blen] = '.';
    out_path[blen + 1u] = 's';
    out_path[blen + 2u] = (slot_id == 0u) ? '0' : '1';
    out_path[blen + 3u] = '\0';
    return true;
}

CheckpointIoStatus CreateSession(CheckpointSessionRegistry* reg, u32 pid, const char* base_path,
                                 CheckpointSessionHandle* out_handle, u32 max_sessions_for_pid)
{
    if (out_handle != nullptr)
    {
        *out_handle = CheckpointSessionHandle{};
    }
    if (reg == nullptr || base_path == nullptr || out_handle == nullptr)
    {
        return CheckpointIoStatus::InvalidArg;
    }
    const u32 plen = CStrLenBounded(base_path, kCheckpointPathCap);
    if (plen == 0u)
    {
        return CheckpointIoStatus::InvalidArg;
    }
    // Need room for ".s0" + NUL (4 bytes).
    if (plen + 4u > kCheckpointPathCap)
    {
        return CheckpointIoStatus::PathTooLong;
    }

    RegistryLockGuard guard(reg);

    // One scan under one lock hold: per-PID quota, duplicate path (a Removing
    // entry still owns its path) and the free slot are all decided together.
    u32 free_slot = kInvalidSessionSlot;
    u32 pid_sessions = 0u;
    bool duplicate = false;
    for (u32 i = 0u; i < kMaxCheckpointSessions; ++i)
    {
        const CheckpointSessionEntry& e = reg->entries[i];
        if (e.state == CheckpointSessionState::Free)
        {
            if (free_slot == kInvalidSessionSlot)
            {
                free_slot = i;
            }
            continue;
        }
        if (e.pid == pid)
        {
            ++pid_sessions;
        }
        if (CStrEquals(e.base_path, base_path, kCheckpointPathCap))
        {
            duplicate = true;
        }
    }
    if (max_sessions_for_pid != 0u && pid_sessions >= max_sessions_for_pid)
    {
        return CheckpointIoStatus::RegistryFull;
    }
    if (duplicate)
    {
        return CheckpointIoStatus::DuplicatePath;
    }
    if (free_slot == kInvalidSessionSlot)
    {
        return CheckpointIoStatus::RegistryFull;
    }

    CheckpointSessionEntry& slot = reg->entries[free_slot];
    u32 gen = reg->next_generation++;
    if (reg->next_generation == 0u)
    {
        reg->next_generation = 1u;
    }
    if (gen == 0u || gen == slot.generation)
    {
        gen = reg->next_generation++;
        if (reg->next_generation == 0u)
        {
            reg->next_generation = 1u;
        }
    }

    slot = CheckpointSessionEntry{};
    slot.generation = gen;
    slot.pid = pid;
    slot.state = CheckpointSessionState::Created;
    slot.active_slot = kInvalidSlotId;
    slot.staging_slot = kInvalidSlotId;
    CopyCStrBounded(slot.base_path, kCheckpointPathCap, base_path);
    ++reg->live_count;

    out_handle->slot = free_slot;
    out_handle->generation = gen;
    return CheckpointIoStatus::Ok;
}

CheckpointIoStatus GetSessionInfo(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                  CheckpointSessionInfo* out_info)
{
    if (reg == nullptr || out_info == nullptr)
    {
        return CheckpointIoStatus::InvalidArg;
    }
    *out_info = CheckpointSessionInfo{};

    RegistryLockGuard guard(reg);
    const CheckpointIoStatus st = CheckHandleLocked(reg, handle);
    if (st != CheckpointIoStatus::Ok)
    {
        return st;
    }
    const CheckpointSessionEntry& e = reg->entries[handle.slot];
    out_info->generation = e.generation;
    out_info->pid = e.pid;
    out_info->state = e.state;
    out_info->active_slot = e.active_slot;
    out_info->staging_slot = e.staging_slot;
    out_info->commit_count = e.commit_count;
    out_info->committed_bytes = e.committed_bytes;
    out_info->committed_header_crc32 = e.committed_header_crc32;
    out_info->committed_payload_crc32 = e.committed_payload_crc32;
    CopyCStrBounded(out_info->base_path, kCheckpointPathCap, e.base_path);
    return CheckpointIoStatus::Ok;
}

CheckpointIoStatus StageSession(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                const CheckpointIoOps* ops, const CheckpointSnapshot& snap, u8* work_buf,
                                usize work_cap, CheckpointStatus* out_codec_status)
{
    if (out_codec_status != nullptr)
    {
        *out_codec_status = CheckpointStatus::Ok;
    }
    if (reg == nullptr || work_buf == nullptr || work_cap < kCheckpointHeaderWireSize)
    {
        return CheckpointIoStatus::InvalidArg;
    }
    if (!ValidateOps(ops))
    {
        return CheckpointIoStatus::InvalidOps;
    }

    // Reserve staging slot under lock; perform all codec + VFS I/O outside lock.
    char staging_path[kCheckpointPathCap] = {};
    u8 staging_slot = kInvalidSlotId;
    {
        RegistryLockGuard guard(reg);
        const CheckpointIoStatus hst = CheckHandleLocked(reg, handle);
        if (hst != CheckpointIoStatus::Ok)
        {
            return hst;
        }
        CheckpointSessionEntry& e = reg->entries[handle.slot];
        // A pin here is a commit/abort unlink still in flight; its target can
        // be the slot this stage would write, so the new file could be deleted.
        if (e.state == CheckpointSessionState::Staging || e.io_pins != 0u)
        {
            return CheckpointIoStatus::BadState;
        }
        staging_slot = (e.active_slot == 0u) ? 1u : 0u;
        if (!CheckpointFormatSlotPath(e.base_path, staging_slot, staging_path, kCheckpointPathCap))
        {
            return CheckpointIoStatus::PathTooLong;
        }
        e.state = CheckpointSessionState::Staging;
        e.staging_slot = staging_slot;
        e.staged_bytes = 0u;
        e.staged_header_crc32 = 0u;
        e.staged_payload_crc32 = 0u;
        e.staged_pid = 0u;
        ++e.io_pins;
    }
    // Held until every write/unlink of staging_path below is done, so a
    // concurrent RemoveSession cannot release the path to a new session first.
    const EntryPinRelease stage_pin(reg, handle.slot);

    auto rollback = [&](CheckpointIoStatus reason, bool remove_temp) -> CheckpointIoStatus
    {
        if (remove_temp)
        {
            (void)ops->remove(ops->ctx, staging_path);
        }
        RegistryLockGuard guard(reg);
        if (CheckHandleLocked(reg, handle) == CheckpointIoStatus::Ok)
        {
            CheckpointSessionEntry& e = reg->entries[handle.slot];
            e.state = (e.active_slot < 2u) ? CheckpointSessionState::Committed : CheckpointSessionState::Created;
            e.staging_slot = kInvalidSlotId;
            e.staged_bytes = 0u;
            e.staged_header_crc32 = 0u;
            e.staged_payload_crc32 = 0u;
            e.staged_pid = 0u;
            ++reg->total_rollbacks;
        }
        return reason;
    };

    // 1. Encode snapshot into work_buf.
    const u64 needed = CheckpointEncodedSize(snap);
    if (needed == 0ULL)
    {
        if (out_codec_status != nullptr)
        {
            *out_codec_status = CheckpointStatus::CountOutOfBounds;
        }
        return rollback(CheckpointIoStatus::EncodeFailed, false);
    }
    if (needed > static_cast<u64>(work_cap))
    {
        if (out_codec_status != nullptr)
        {
            *out_codec_status = CheckpointStatus::BufferTooSmall;
        }
        return rollback(CheckpointIoStatus::BufferTooSmall, false);
    }

    usize img_len = 0u;
    const CheckpointStatus enc_st = CheckpointEncode(snap, work_buf, work_cap, &img_len);
    if (enc_st != CheckpointStatus::Ok)
    {
        if (out_codec_status != nullptr)
        {
            *out_codec_status = enc_st;
        }
        return rollback((enc_st == CheckpointStatus::BufferTooSmall) ? CheckpointIoStatus::BufferTooSmall
                                                                     : CheckpointIoStatus::EncodeFailed,
                        false);
    }

    CheckpointHeader expected_hdr{};
    const CheckpointStatus pre_st = CheckpointValidate(work_buf, img_len, &expected_hdr);
    if (pre_st != CheckpointStatus::Ok)
    {
        if (out_codec_status != nullptr)
        {
            *out_codec_status = pre_st;
        }
        return rollback(CheckpointIoStatus::ValidationFailed, false);
    }

    // 2. Stream-write temp image to inactive slot.
    if (!StreamWriteAll(ops, staging_path, work_buf, img_len))
    {
        return rollback(CheckpointIoStatus::IoWriteFailed, true);
    }

    // 3. Read back from backing store into a freshly cleared buffer and verify
    //    header + payload CRC32 via CheckpointValidate before allowing commit.
    u64 persisted_size = 0ULL;
    if (!ops->file_size(ops->ctx, staging_path, &persisted_size))
    {
        return rollback(CheckpointIoStatus::IoSizeFailed, true);
    }
    if (persisted_size != static_cast<u64>(img_len))
    {
        return rollback(CheckpointIoStatus::ValidationFailed, true);
    }

    ZeroBytes(work_buf, img_len);
    if (!StreamReadAll(ops, staging_path, work_buf, img_len))
    {
        return rollback(CheckpointIoStatus::IoReadFailed, true);
    }

    CheckpointHeader verify_hdr{};
    const CheckpointStatus val_st = CheckpointValidate(work_buf, img_len, &verify_hdr);
    if (val_st != CheckpointStatus::Ok)
    {
        if (out_codec_status != nullptr)
        {
            *out_codec_status = val_st;
        }
        return rollback(IsCrcFailure(val_st) ? CheckpointIoStatus::CrcMismatch : CheckpointIoStatus::ValidationFailed,
                        true);
    }
    if (verify_hdr.header_crc32 != expected_hdr.header_crc32 || verify_hdr.payload_crc32 != expected_hdr.payload_crc32)
    {
        return rollback(CheckpointIoStatus::CrcMismatch, true);
    }

    // 4. Record validated staged metadata under lock.
    CheckpointIoStatus late_st = CheckpointIoStatus::Ok;
    {
        RegistryLockGuard guard(reg);
        const CheckpointIoStatus hst = CheckHandleLocked(reg, handle);
        if (hst != CheckpointIoStatus::Ok)
        {
            // Removed while staging: the file just written is an orphan.
            late_st = CheckpointIoStatus::StaleGeneration;
        }
        else
        {
            CheckpointSessionEntry& e = reg->entries[handle.slot];
            if (e.state != CheckpointSessionState::Staging || e.staging_slot != staging_slot)
            {
                // AbortStage ran while staging; its unlink may have preceded
                // our write. The inactive slot is referenced by nothing now and
                // no new stage can start while our pin is held.
                late_st = CheckpointIoStatus::BadState;
            }
            else
            {
                e.staged_bytes = static_cast<u64>(img_len);
                e.staged_header_crc32 = verify_hdr.header_crc32;
                e.staged_payload_crc32 = verify_hdr.payload_crc32;
                e.staged_pid = verify_hdr.pid;
                return CheckpointIoStatus::Ok;
            }
        }
    }
    (void)ops->remove(ops->ctx, staging_path);
    return late_st;
}

CheckpointIoStatus CommitSession(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                 const CheckpointIoOps* ops)
{
    if (reg == nullptr)
    {
        return CheckpointIoStatus::InvalidArg;
    }
    if (!ValidateOps(ops))
    {
        return CheckpointIoStatus::InvalidOps;
    }

    char prev_path[kCheckpointPathCap] = {};
    bool remove_prev = false;
    {
        RegistryLockGuard guard(reg);
        const CheckpointIoStatus hst = CheckHandleLocked(reg, handle);
        if (hst != CheckpointIoStatus::Ok)
        {
            return hst;
        }
        CheckpointSessionEntry& e = reg->entries[handle.slot];
        if (e.state != CheckpointSessionState::Staging || e.staging_slot > 1u || e.staged_bytes == 0ULL)
        {
            return CheckpointIoStatus::BadState;
        }

        const u8 prev_slot = e.active_slot;
        const u8 next_slot = e.staging_slot;
        if (prev_slot < 2u && prev_slot != next_slot)
        {
            remove_prev = CheckpointFormatSlotPath(e.base_path, prev_slot, prev_path, kCheckpointPathCap);
        }
        if (remove_prev)
        {
            ++e.io_pins;
        }

        e.active_slot = next_slot;
        e.staging_slot = kInvalidSlotId;
        e.state = CheckpointSessionState::Committed;
        e.pid = e.staged_pid;
        e.committed_bytes = e.staged_bytes;
        e.committed_header_crc32 = e.staged_header_crc32;
        e.committed_payload_crc32 = e.staged_payload_crc32;
        e.staged_bytes = 0u;
        e.staged_header_crc32 = 0u;
        e.staged_payload_crc32 = 0u;
        e.staged_pid = 0u;
        ++e.commit_count;
        ++reg->total_commits;
    }

    // Best-effort cleanup of superseded slot outside any lock; the pin keeps a
    // new stage (which would target this slot) and path reuse out until done.
    if (remove_prev)
    {
        (void)ops->remove(ops->ctx, prev_path);
        UnpinEntry(reg, handle.slot);
    }
    return CheckpointIoStatus::Ok;
}

CheckpointIoStatus AbortStage(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                              const CheckpointIoOps* ops)
{
    if (reg == nullptr)
    {
        return CheckpointIoStatus::InvalidArg;
    }
    if (!ValidateOps(ops))
    {
        return CheckpointIoStatus::InvalidOps;
    }

    char staging_path[kCheckpointPathCap] = {};
    bool have_path = false;
    {
        RegistryLockGuard guard(reg);
        const CheckpointIoStatus hst = CheckHandleLocked(reg, handle);
        if (hst != CheckpointIoStatus::Ok)
        {
            return hst;
        }
        CheckpointSessionEntry& e = reg->entries[handle.slot];
        if (e.state != CheckpointSessionState::Staging || e.staging_slot > 1u)
        {
            return CheckpointIoStatus::BadState;
        }
        have_path = CheckpointFormatSlotPath(e.base_path, e.staging_slot, staging_path, kCheckpointPathCap);
        if (have_path)
        {
            ++e.io_pins;
        }
        e.state = (e.active_slot < 2u) ? CheckpointSessionState::Committed : CheckpointSessionState::Created;
        e.staging_slot = kInvalidSlotId;
        e.staged_bytes = 0u;
        e.staged_header_crc32 = 0u;
        e.staged_payload_crc32 = 0u;
        e.staged_pid = 0u;
        ++reg->total_rollbacks;
    }

    if (have_path)
    {
        (void)ops->remove(ops->ctx, staging_path);
        UnpinEntry(reg, handle.slot);
    }
    return CheckpointIoStatus::Ok;
}

CheckpointIoStatus SaveAndCommit(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                 const CheckpointIoOps* ops, const CheckpointSnapshot& snap, u8* work_buf,
                                 usize work_cap, CheckpointStatus* out_codec_status)
{
    const CheckpointIoStatus stage_st = StageSession(reg, handle, ops, snap, work_buf, work_cap, out_codec_status);
    if (stage_st != CheckpointIoStatus::Ok)
    {
        return stage_st;
    }
    return CommitSession(reg, handle, ops);
}

CheckpointIoStatus RestoreSession(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                  const CheckpointIoOps* ops, u8* image_buf, usize image_cap,
                                  CheckpointSnapshot* out_snap, const CheckpointSnapshot* expected_for_verify,
                                  CheckpointDiff* out_diff, CheckpointStatus* out_codec_status)
{
    if (out_diff != nullptr)
    {
        *out_diff = CheckpointDiff{};
    }
    if (out_codec_status != nullptr)
    {
        *out_codec_status = CheckpointStatus::Ok;
    }
    if (reg == nullptr || image_buf == nullptr || out_snap == nullptr || image_cap < kCheckpointHeaderWireSize)
    {
        return CheckpointIoStatus::InvalidArg;
    }
    if (!ValidateOps(ops))
    {
        return CheckpointIoStatus::InvalidOps;
    }

    char active_path[kCheckpointPathCap] = {};
    u64 expected_bytes = 0ULL;
    u32 expected_header_crc = 0u;
    u32 expected_payload_crc = 0u;
    {
        RegistryLockGuard guard(reg);
        const CheckpointIoStatus hst = CheckHandleLocked(reg, handle);
        if (hst != CheckpointIoStatus::Ok)
        {
            return hst;
        }
        const CheckpointSessionEntry& e = reg->entries[handle.slot];
        if (e.active_slot > 1u || e.committed_bytes == 0ULL)
        {
            return CheckpointIoStatus::BadState;
        }
        if (!CheckpointFormatSlotPath(e.base_path, e.active_slot, active_path, kCheckpointPathCap))
        {
            return CheckpointIoStatus::PathTooLong;
        }
        expected_bytes = e.committed_bytes;
        expected_header_crc = e.committed_header_crc32;
        expected_payload_crc = e.committed_payload_crc32;
    }

    // 1. Query size and stream active slot into image_buf outside lock.
    u64 file_len = 0ULL;
    if (!ops->file_size(ops->ctx, active_path, &file_len))
    {
        return CheckpointIoStatus::IoSizeFailed;
    }
    if (file_len > static_cast<u64>(image_cap))
    {
        return CheckpointIoStatus::BufferTooSmall;
    }
    if (file_len < static_cast<u64>(kCheckpointHeaderWireSize))
    {
        if (out_codec_status != nullptr)
        {
            *out_codec_status = CheckpointStatus::Truncated;
        }
        return CheckpointIoStatus::ValidationFailed;
    }

    const usize img_len = static_cast<usize>(file_len);
    if (!StreamReadAll(ops, active_path, image_buf, img_len))
    {
        return CheckpointIoStatus::IoReadFailed;
    }

    // 2. Pre-restore CRC32 + invariant verification before decoding.
    CheckpointHeader hdr{};
    const CheckpointStatus val_st = CheckpointValidate(image_buf, img_len, &hdr);
    if (val_st != CheckpointStatus::Ok)
    {
        if (out_codec_status != nullptr)
        {
            *out_codec_status = val_st;
        }
        return IsCrcFailure(val_st) ? CheckpointIoStatus::CrcMismatch : CheckpointIoStatus::ValidationFailed;
    }

    if (file_len != expected_bytes || hdr.header_crc32 != expected_header_crc ||
        hdr.payload_crc32 != expected_payload_crc)
    {
        return CheckpointIoStatus::CrcMismatch;
    }

    // 3. Decode into *out_snap (raw chunk pointers alias image_buf).
    const CheckpointStatus dec_st = CheckpointDecode(image_buf, img_len, out_snap);
    if (dec_st != CheckpointStatus::Ok)
    {
        if (out_codec_status != nullptr)
        {
            *out_codec_status = dec_st;
        }
        return CheckpointIoStatus::DecodeFailed;
    }

    // 4. Post-decode consistency verification gate.
    if (expected_for_verify != nullptr)
    {
        const CheckpointStatus cst = CheckpointVerifyRestoreConsistency(*expected_for_verify, *out_snap, out_diff);
        if (cst != CheckpointStatus::Ok)
        {
            if (out_codec_status != nullptr)
            {
                *out_codec_status = cst;
            }
            return CheckpointIoStatus::ConsistencyMismatch;
        }
    }
    else
    {
        const CheckpointStatus vst = CheckpointValidateSnapshot(*out_snap);
        if (vst != CheckpointStatus::Ok)
        {
            if (out_codec_status != nullptr)
            {
                *out_codec_status = vst;
            }
            return CheckpointIoStatus::ConsistencyMismatch;
        }
    }

    {
        RegistryLockGuard guard(reg);
        if (CheckHandleLocked(reg, handle) == CheckpointIoStatus::Ok)
        {
            ++reg->total_restores;
        }
    }
    return CheckpointIoStatus::Ok;
}

CheckpointIoStatus RemoveSession(CheckpointSessionRegistry* reg, CheckpointSessionHandle handle,
                                 const CheckpointIoOps* ops)
{
    if (reg == nullptr)
    {
        return CheckpointIoStatus::InvalidArg;
    }

    char path0[kCheckpointPathCap] = {};
    char path1[kCheckpointPathCap] = {};
    bool remove0 = false;
    bool remove1 = false;
    {
        RegistryLockGuard guard(reg);
        const CheckpointIoStatus hst = CheckHandleLocked(reg, handle);
        if (hst != CheckpointIoStatus::Ok)
        {
            return hst;
        }
        CheckpointSessionEntry& e = reg->entries[handle.slot];
        if (e.active_slot < 2u)
        {
            remove0 = CheckpointFormatSlotPath(e.base_path, e.active_slot, path0, kCheckpointPathCap);
        }
        if (e.staging_slot < 2u && e.staging_slot != e.active_slot)
        {
            remove1 = CheckpointFormatSlotPath(e.base_path, e.staging_slot, path1, kCheckpointPathCap);
        }

        // The handle dies now, but the entry (and its base_path) stays
        // reserved until these unlinks and any in-flight stage/commit/abort
        // unlinks finish: freeing it here would let CreateSession hand the
        // same files to a new session that the unlinks below then delete.
        e.state = CheckpointSessionState::Removing;
        ++e.io_pins;
        ++reg->total_removals;
    }

    if (ops != nullptr && ops->remove != nullptr)
    {
        if (remove0)
        {
            (void)ops->remove(ops->ctx, path0);
        }
        if (remove1)
        {
            (void)ops->remove(ops->ctx, path1);
        }
    }
    UnpinEntry(reg, handle.slot);
    return CheckpointIoStatus::Ok;
}

const char* CheckpointIoStatusName(CheckpointIoStatus status)
{
    switch (status)
    {
    case CheckpointIoStatus::Ok:
        return "Ok";
    case CheckpointIoStatus::InvalidArg:
        return "InvalidArg";
    case CheckpointIoStatus::InvalidOps:
        return "InvalidOps";
    case CheckpointIoStatus::RegistryFull:
        return "RegistryFull";
    case CheckpointIoStatus::NotFound:
        return "NotFound";
    case CheckpointIoStatus::StaleGeneration:
        return "StaleGeneration";
    case CheckpointIoStatus::BadState:
        return "BadState";
    case CheckpointIoStatus::PathTooLong:
        return "PathTooLong";
    case CheckpointIoStatus::DuplicatePath:
        return "DuplicatePath";
    case CheckpointIoStatus::BufferTooSmall:
        return "BufferTooSmall";
    case CheckpointIoStatus::EncodeFailed:
        return "EncodeFailed";
    case CheckpointIoStatus::IoWriteFailed:
        return "IoWriteFailed";
    case CheckpointIoStatus::IoReadFailed:
        return "IoReadFailed";
    case CheckpointIoStatus::IoSizeFailed:
        return "IoSizeFailed";
    case CheckpointIoStatus::ValidationFailed:
        return "ValidationFailed";
    case CheckpointIoStatus::CrcMismatch:
        return "CrcMismatch";
    case CheckpointIoStatus::DecodeFailed:
        return "DecodeFailed";
    case CheckpointIoStatus::ConsistencyMismatch:
        return "ConsistencyMismatch";
    case CheckpointIoStatus::Unsupported:
        return "Unsupported";
    }
    return "Unknown";
}

void CheckpointPerfCliSelfTest()
{
    if (!RunPerfReportSelfTest())
    {
        ::duetos::arch::SerialWrite("[checkpoint-perf-selftest] FAIL (perf-report)\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x2106u);
        return;
    }
    if (!RunCheckpointIoSelfTest())
    {
        ::duetos::arch::SerialWrite("[checkpoint-perf-selftest] FAIL (checkpoint-io)\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x2106u);
        return;
    }
    ::duetos::arch::SerialWrite("[checkpoint-perf-selftest] PASS (perf-report+checkpoint-io)\n");
}

} // namespace duetos::proc::checkpoint
