#include "fs/quota_bridge.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::fs::quota
{

namespace
{

constexpr u64 kU64Max = ~static_cast<u64>(0ull);
constexpr u32 kBridgeSelfTestVolumeId = 0x21020001u;
constexpr u32 kBridgeSelfTestHandle = 0x21020001u;
constexpr u64 kBridgeSelfTestProbeCode = 0x2102u;

constinit QuotaMountBinding g_bindings[kQuotaMaxVolumes] = {};

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
struct BridgeTableLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit BridgeTableLock g_bridge_lock = {};

class BridgeLockGuard
{
  public:
    explicit BridgeLockGuard(BridgeTableLock& lock) : m_lock(lock)
    {
#if defined(_MSC_VER) && !defined(__clang__)
        while (_InterlockedExchange(&m_lock.state, 1) != 0)
        {
            _mm_pause();
        }
#else
        while (__atomic_exchange_n(&m_lock.state, 1u, __ATOMIC_ACQUIRE) != 0u)
        {
#if defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
#endif
    }

    ~BridgeLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    BridgeLockGuard(const BridgeLockGuard&) = delete;
    BridgeLockGuard& operator=(const BridgeLockGuard&) = delete;
    BridgeLockGuard(BridgeLockGuard&&) = delete;
    BridgeLockGuard& operator=(BridgeLockGuard&&) = delete;

  private:
    BridgeTableLock& m_lock;
};
#else
constinit sync::SpinLock g_bridge_lock = {};
using BridgeLockGuard = sync::SpinLockGuard;
#endif

constexpr bool CheckedAddU64(u64 lhs, u64 rhs, u64* out)
{
    if (rhs > kU64Max - lhs)
    {
        return false;
    }
    *out = lhs + rhs;
    return true;
}

class BufWriter
{
  public:
    BufWriter(char* dst, u32 cap) : m_dst(dst), m_cap(cap), m_pos(0u) {}

    void PutChar(char c)
    {
        if (m_dst != nullptr && m_pos + 1u < m_cap)
        {
            m_dst[m_pos++] = c;
        }
    }

    void PutStr(const char* s)
    {
        if (s == nullptr)
        {
            return;
        }
        for (u32 idx = 0u; s[idx] != '\0'; ++idx)
        {
            PutChar(s[idx]);
        }
    }

    void PutU64(u64 value)
    {
        char digits[24];
        u32 count = 0u;
        if (value == 0ull)
        {
            PutChar('0');
            return;
        }
        while (value > 0ull && count < static_cast<u32>(sizeof(digits)))
        {
            digits[count++] = static_cast<char>(static_cast<u32>('0') + static_cast<u32>(value % 10ull));
            value /= 10ull;
        }
        while (count > 0u)
        {
            PutChar(digits[--count]);
        }
    }

    u32 Finish()
    {
        if (m_dst != nullptr && m_cap > 0u)
        {
            m_dst[m_pos] = '\0';
        }
        return m_pos;
    }

  private:
    char* m_dst;
    u32 m_cap;
    u32 m_pos;
};

bool ContainsSubstr(const char* haystack, const char* needle)
{
    if (haystack == nullptr || needle == nullptr)
    {
        return false;
    }
    if (needle[0] == '\0')
    {
        return true;
    }
    for (u32 hi = 0u; haystack[hi] != '\0'; ++hi)
    {
        u32 ni = 0u;
        while (needle[ni] != '\0' && haystack[hi + ni] == needle[ni])
        {
            ++ni;
        }
        if (needle[ni] == '\0')
        {
            return true;
        }
    }
    return false;
}

void ClearBindingLocked(QuotaMountBinding& b)
{
    b.backend = VfsBackend::Invalid;
    b.fs_type = FsType::Ramfs;
    b.handle = 0u;
    b.volume_id = kQuotaInvalidVolumeId;
    b.block_size = 0u;
    b.enforced = false;
    b.in_use = false;
    b.mount_label[0] = '\0';
}

void PopulateMountLabelLocked(QuotaMountBinding& b, const char* label)
{
    BufWriter w(b.mount_label, kQuotaMountLabelMax);
    if (label != nullptr && label[0] != '\0')
    {
        w.PutStr(label);
    }
    else
    {
        w.PutStr(QuotaBackendName(b.backend));
        w.PutChar(':');
        w.PutU64(static_cast<u64>(b.handle));
    }
    (void)w.Finish();
}

QuotaMountBinding* FindBindingByBackendLocked(VfsBackend backend, u32 handle)
{
    for (u32 idx = 0u; idx < kQuotaMaxVolumes; ++idx)
    {
        if (g_bindings[idx].in_use && g_bindings[idx].backend == backend && g_bindings[idx].handle == handle)
        {
            return &g_bindings[idx];
        }
    }
    return nullptr;
}

QuotaMountBinding* FindBindingByVolumeLocked(u32 volume_id)
{
    for (u32 idx = 0u; idx < kQuotaMaxVolumes; ++idx)
    {
        if (g_bindings[idx].in_use && g_bindings[idx].volume_id == volume_id)
        {
            return &g_bindings[idx];
        }
    }
    return nullptr;
}

QuotaMountBinding* AllocBindingSlotLocked()
{
    for (u32 idx = 0u; idx < kQuotaMaxVolumes; ++idx)
    {
        if (!g_bindings[idx].in_use)
        {
            return &g_bindings[idx];
        }
    }
    return nullptr;
}

/// Returns true unless `volume_id` is explicitly registered in the bridge with
/// `enforced == false`. Unbound volumes enforce normally so direct callers
/// operating by `volume_id` retain full quota protection.
bool IsVolumeEnforced(u32 volume_id)
{
    BridgeLockGuard guard(g_bridge_lock);
    const QuotaMountBinding* b = FindBindingByVolumeLocked(volume_id);
    if (b == nullptr)
    {
        return true;
    }
    return b->enforced;
}

QuotaStatus AbortReservation(QuotaReservation* res)
{
    if (res == nullptr)
    {
        return QuotaStatus::InvalidArg;
    }
    if (!res->active)
    {
        return QuotaStatus::Ok;
    }
    if (res->volume_id == kQuotaInvalidVolumeId)
    {
        return QuotaStatus::InvalidArg;
    }
    if (res->reserved_blocks > 0ull || res->reserved_inodes > 0ull)
    {
        const QuotaStatus st = QuotaRelease(res->volume_id, res->uid, res->reserved_blocks, res->reserved_inodes);
        if (st != QuotaStatus::Ok)
        {
            return st;
        }
    }
    res->reserved_blocks = 0ull;
    res->reserved_inodes = 0ull;
    res->active = false;
    return QuotaStatus::Ok;
}

void FormatGraceField(BufWriter& w, bool active, u64 deadline, u64 now_tick)
{
    if (!active)
    {
        w.PutChar('-');
        return;
    }
    if (now_tick >= deadline)
    {
        w.PutStr("expired");
        return;
    }
    w.PutU64(deadline - now_tick);
    w.PutChar('t');
}

void FormatVolumeFsName(u32 volume_id, bool has_binding, const QuotaMountBinding& binding, char* dst, u32 cap)
{
    BufWriter w(dst, cap);
    if (has_binding && binding.mount_label[0] != '\0')
    {
        w.PutStr(binding.mount_label);
    }
    else
    {
        w.PutStr("vol");
        w.PutU64(static_cast<u64>(volume_id));
    }
    (void)w.Finish();
}

} // namespace

bool QuotaBackendFromFsType(FsType fs_type, VfsBackend* out_backend)
{
    if (out_backend == nullptr)
    {
        return false;
    }
    switch (fs_type)
    {
    case FsType::Ramfs:
        *out_backend = VfsBackend::Ramfs;
        return true;
    case FsType::Fat32:
        *out_backend = VfsBackend::Fat32;
        return true;
    case FsType::Ext4:
        *out_backend = VfsBackend::Ext4;
        return true;
    case FsType::Ntfs:
        *out_backend = VfsBackend::Ntfs;
        return true;
    case FsType::DuetFs:
        *out_backend = VfsBackend::DuetFs;
        return true;
    case FsType::RamVol:
        *out_backend = VfsBackend::RamVol;
        return true;
    case FsType::Exfat:
        *out_backend = VfsBackend::Exfat;
        return true;
    case FsType::Smb2:
        *out_backend = VfsBackend::Smb2;
        return true;
    case FsType::Nfs3:
        *out_backend = VfsBackend::Nfs3;
        return true;
    }
    *out_backend = VfsBackend::Invalid;
    return false;
}

bool QuotaFsTypeFromBackend(VfsBackend backend, FsType* out_fs_type)
{
    if (out_fs_type == nullptr)
    {
        return false;
    }
    switch (backend)
    {
    case VfsBackend::Ramfs:
        *out_fs_type = FsType::Ramfs;
        return true;
    case VfsBackend::Fat32:
        *out_fs_type = FsType::Fat32;
        return true;
    case VfsBackend::DuetFs:
        *out_fs_type = FsType::DuetFs;
        return true;
    case VfsBackend::RamVol:
        *out_fs_type = FsType::RamVol;
        return true;
    case VfsBackend::Ext4:
        *out_fs_type = FsType::Ext4;
        return true;
    case VfsBackend::Ntfs:
        *out_fs_type = FsType::Ntfs;
        return true;
    case VfsBackend::Exfat:
        *out_fs_type = FsType::Exfat;
        return true;
    case VfsBackend::Smb2:
        *out_fs_type = FsType::Smb2;
        return true;
    case VfsBackend::Nfs3:
        *out_fs_type = FsType::Nfs3;
        return true;
    case VfsBackend::Invalid:
        return false;
    }
    return false;
}

const char* QuotaBackendName(VfsBackend backend)
{
    switch (backend)
    {
    case VfsBackend::Invalid:
        return "invalid";
    case VfsBackend::Ramfs:
        return "ramfs";
    case VfsBackend::Fat32:
        return "fat32";
    case VfsBackend::DuetFs:
        return "duetfs";
    case VfsBackend::RamVol:
        return "ramvol";
    case VfsBackend::Ext4:
        return "ext4";
    case VfsBackend::Ntfs:
        return "ntfs";
    case VfsBackend::Exfat:
        return "exfat";
    case VfsBackend::Smb2:
        return "smb2";
    case VfsBackend::Nfs3:
        return "nfs3";
    }
    return "unknown";
}

const char* QuotaFsTypeName(FsType fs_type)
{
    VfsBackend backend = VfsBackend::Invalid;
    if (!QuotaBackendFromFsType(fs_type, &backend))
    {
        return "unknown";
    }
    return QuotaBackendName(backend);
}

u64 QuotaBytesToBlocks(u64 bytes, u32 block_size)
{
    if (bytes == 0ull || block_size == 0u)
    {
        return 0ull;
    }
    const u64 bs = static_cast<u64>(block_size);
    const u64 whole = bytes / bs;
    const u64 rem = bytes % bs;
    return whole + ((rem != 0ull) ? 1ull : 0ull);
}

i64 QuotaMapStatusToErr(QuotaStatus status)
{
    switch (status)
    {
    case QuotaStatus::Ok:
        return kQuotaErrOk;
    case QuotaStatus::NotTracked:
        return kQuotaErrNoEnt;
    case QuotaStatus::EdquotHard:
    case QuotaStatus::EdquotGraceExpired:
        return kQuotaErrDquot;
    case QuotaStatus::Enospc:
        return kQuotaErrNoSpc;
    case QuotaStatus::InvalidArg:
        return kQuotaErrInval;
    case QuotaStatus::TableFull:
        return kQuotaErrNoMem;
    case QuotaStatus::UnderflowBlocked:
        return kQuotaErrRange;
    }
    return kQuotaErrIo;
}

QuotaStatus QuotaBridgeRegisterMount(VfsBackend backend, u32 handle, u32 volume_id, u32 block_size, bool enforced,
                                     const char* mount_label)
{
    FsType fs_type = FsType::Ramfs;
    if (!QuotaFsTypeFromBackend(backend, &fs_type) || volume_id == kQuotaInvalidVolumeId || block_size == 0u)
    {
        return QuotaStatus::InvalidArg;
    }

    BridgeLockGuard guard(g_bridge_lock);

    if (FindBindingByBackendLocked(backend, handle) != nullptr || FindBindingByVolumeLocked(volume_id) != nullptr)
    {
        return QuotaStatus::InvalidArg;
    }

    QuotaMountBinding* slot = AllocBindingSlotLocked();
    if (slot == nullptr)
    {
        return QuotaStatus::TableFull;
    }

    ClearBindingLocked(*slot);
    slot->backend = backend;
    slot->fs_type = fs_type;
    slot->handle = handle;
    slot->volume_id = volume_id;
    slot->block_size = block_size;
    slot->enforced = enforced;
    slot->in_use = true;
    PopulateMountLabelLocked(*slot, mount_label);
    return QuotaStatus::Ok;
}

QuotaStatus QuotaBridgeRegisterMount(FsType fs_type, u32 handle, u32 volume_id, u32 block_size, bool enforced,
                                     const char* mount_label)
{
    VfsBackend backend = VfsBackend::Invalid;
    if (!QuotaBackendFromFsType(fs_type, &backend))
    {
        return QuotaStatus::InvalidArg;
    }
    return QuotaBridgeRegisterMount(backend, handle, volume_id, block_size, enforced, mount_label);
}

QuotaStatus QuotaBridgeUnregisterMount(VfsBackend backend, u32 handle)
{
    if (backend == VfsBackend::Invalid)
    {
        return QuotaStatus::InvalidArg;
    }

    BridgeLockGuard guard(g_bridge_lock);
    QuotaMountBinding* slot = FindBindingByBackendLocked(backend, handle);
    if (slot == nullptr)
    {
        return QuotaStatus::NotTracked;
    }
    ClearBindingLocked(*slot);
    return QuotaStatus::Ok;
}

QuotaStatus QuotaBridgeUnregisterMount(FsType fs_type, u32 handle)
{
    VfsBackend backend = VfsBackend::Invalid;
    if (!QuotaBackendFromFsType(fs_type, &backend))
    {
        return QuotaStatus::InvalidArg;
    }
    return QuotaBridgeUnregisterMount(backend, handle);
}

QuotaStatus QuotaBridgeUnregisterVolume(u32 volume_id)
{
    if (volume_id == kQuotaInvalidVolumeId)
    {
        return QuotaStatus::InvalidArg;
    }

    BridgeLockGuard guard(g_bridge_lock);
    QuotaMountBinding* slot = FindBindingByVolumeLocked(volume_id);
    if (slot == nullptr)
    {
        return QuotaStatus::NotTracked;
    }
    ClearBindingLocked(*slot);
    return QuotaStatus::Ok;
}

u32 QuotaBridgeLookupVolumeId(VfsBackend backend, u32 handle, u32* out_block_size, bool* out_enforced)
{
    if (out_block_size != nullptr)
    {
        *out_block_size = 0u;
    }
    if (out_enforced != nullptr)
    {
        *out_enforced = false;
    }
    if (backend == VfsBackend::Invalid)
    {
        return kQuotaInvalidVolumeId;
    }

    BridgeLockGuard guard(g_bridge_lock);
    const QuotaMountBinding* slot = FindBindingByBackendLocked(backend, handle);
    if (slot == nullptr)
    {
        return kQuotaInvalidVolumeId;
    }
    if (out_block_size != nullptr)
    {
        *out_block_size = slot->block_size;
    }
    if (out_enforced != nullptr)
    {
        *out_enforced = slot->enforced;
    }
    return slot->volume_id;
}

u32 QuotaBridgeLookupVolumeId(FsType fs_type, u32 handle, u32* out_block_size, bool* out_enforced)
{
    VfsBackend backend = VfsBackend::Invalid;
    if (!QuotaBackendFromFsType(fs_type, &backend))
    {
        if (out_block_size != nullptr)
        {
            *out_block_size = 0u;
        }
        if (out_enforced != nullptr)
        {
            *out_enforced = false;
        }
        return kQuotaInvalidVolumeId;
    }
    return QuotaBridgeLookupVolumeId(backend, handle, out_block_size, out_enforced);
}

QuotaStatus QuotaBridgeLookupByVolumeId(u32 volume_id, QuotaMountBinding* out)
{
    if (out == nullptr || volume_id == kQuotaInvalidVolumeId)
    {
        return QuotaStatus::InvalidArg;
    }

    BridgeLockGuard guard(g_bridge_lock);
    const QuotaMountBinding* slot = FindBindingByVolumeLocked(volume_id);
    if (slot == nullptr)
    {
        return QuotaStatus::NotTracked;
    }
    *out = *slot;
    return QuotaStatus::Ok;
}

QuotaStatus QuotaBridgeLookupBinding(VfsBackend backend, u32 handle, QuotaMountBinding* out)
{
    if (out == nullptr || backend == VfsBackend::Invalid)
    {
        return QuotaStatus::InvalidArg;
    }

    BridgeLockGuard guard(g_bridge_lock);
    const QuotaMountBinding* slot = FindBindingByBackendLocked(backend, handle);
    if (slot == nullptr)
    {
        return QuotaStatus::NotTracked;
    }
    *out = *slot;
    return QuotaStatus::Ok;
}

QuotaStatus QuotaBridgeSetEnforced(u32 volume_id, bool enforced)
{
    if (volume_id == kQuotaInvalidVolumeId)
    {
        return QuotaStatus::InvalidArg;
    }

    BridgeLockGuard guard(g_bridge_lock);
    QuotaMountBinding* slot = FindBindingByVolumeLocked(volume_id);
    if (slot == nullptr)
    {
        return QuotaStatus::NotTracked;
    }
    slot->enforced = enforced;
    return QuotaStatus::Ok;
}

u32 QuotaBridgeMountCount()
{
    BridgeLockGuard guard(g_bridge_lock);
    u32 count = 0u;
    for (u32 idx = 0u; idx < kQuotaMaxVolumes; ++idx)
    {
        if (g_bindings[idx].in_use)
        {
            ++count;
        }
    }
    return count;
}

void QuotaBridgeResetAll()
{
    BridgeLockGuard guard(g_bridge_lock);
    for (u32 idx = 0u; idx < kQuotaMaxVolumes; ++idx)
    {
        ClearBindingLocked(g_bindings[idx]);
    }
}

QuotaStatus QuotaPreWrite(u32 volume_id, u32 uid, u64 old_size_bytes, u64 new_size_bytes, u32 block_size, u64 now_tick,
                          QuotaReservation* out_res)
{
    if (out_res == nullptr)
    {
        return QuotaStatus::InvalidArg;
    }
    out_res->volume_id = volume_id;
    out_res->uid = uid;
    out_res->reserved_blocks = 0ull;
    out_res->reserved_inodes = 0ull;
    out_res->active = false;

    if (volume_id == kQuotaInvalidVolumeId || block_size == 0u)
    {
        return QuotaStatus::InvalidArg;
    }

    if (!IsVolumeEnforced(volume_id))
    {
        return QuotaStatus::Ok;
    }

    const u64 old_blocks = QuotaBytesToBlocks(old_size_bytes, block_size);
    const u64 new_blocks = QuotaBytesToBlocks(new_size_bytes, block_size);

    if (new_blocks > old_blocks)
    {
        const u64 delta_blocks = new_blocks - old_blocks;
        const QuotaStatus st = QuotaCharge(volume_id, uid, delta_blocks, 0ull, now_tick);
        if (st != QuotaStatus::Ok)
        {
            return st;
        }
        out_res->reserved_blocks = delta_blocks;
        out_res->reserved_inodes = 0ull;
        out_res->active = true;
        return QuotaStatus::Ok;
    }

    // Shrinking or unchanged block count: verify volume is tracked without charging.
    const QuotaStatus st = QuotaCheckAlloc(volume_id, uid, 0ull, 0ull, now_tick);
    if (st != QuotaStatus::Ok)
    {
        return st;
    }
    out_res->active = true;
    return QuotaStatus::Ok;
}

QuotaStatus QuotaCommitWrite(QuotaReservation* res, u64 final_size_bytes, u64 old_size_bytes, u32 block_size,
                             u64 now_tick)
{
    if (res == nullptr || block_size == 0u)
    {
        return QuotaStatus::InvalidArg;
    }
    if (!res->active)
    {
        return QuotaStatus::Ok;
    }
    if (res->volume_id == kQuotaInvalidVolumeId)
    {
        return QuotaStatus::InvalidArg;
    }

    const u64 old_blocks = QuotaBytesToBlocks(old_size_bytes, block_size);
    const u64 final_blocks = QuotaBytesToBlocks(final_size_bytes, block_size);
    const u64 reserved = res->reserved_blocks;
    QuotaStatus st = QuotaStatus::Ok;

    if (final_blocks >= old_blocks)
    {
        const u64 actual_growth = final_blocks - old_blocks;
        if (actual_growth < reserved)
        {
            st = QuotaRelease(res->volume_id, res->uid, reserved - actual_growth, 0ull);
        }
        else if (actual_growth > reserved)
        {
            st = QuotaCharge(res->volume_id, res->uid, actual_growth - reserved, 0ull, now_tick);
        }
    }
    else
    {
        const u64 shrunk_blocks = old_blocks - final_blocks;
        u64 total_release = 0ull;
        if (!CheckedAddU64(reserved, shrunk_blocks, &total_release))
        {
            return QuotaStatus::UnderflowBlocked;
        }
        if (total_release > 0ull)
        {
            st = QuotaRelease(res->volume_id, res->uid, total_release, 0ull);
        }
    }

    if (st != QuotaStatus::Ok)
    {
        return st;
    }

    res->reserved_blocks = 0ull;
    res->reserved_inodes = 0ull;
    res->active = false;
    return QuotaStatus::Ok;
}

QuotaStatus QuotaAbortWrite(QuotaReservation* res)
{
    return AbortReservation(res);
}

QuotaStatus QuotaPreCreate(u32 volume_id, u32 uid, u64 initial_bytes, u32 block_size, u64 now_tick,
                           QuotaReservation* out_res)
{
    if (out_res == nullptr)
    {
        return QuotaStatus::InvalidArg;
    }
    out_res->volume_id = volume_id;
    out_res->uid = uid;
    out_res->reserved_blocks = 0ull;
    out_res->reserved_inodes = 0ull;
    out_res->active = false;

    if (volume_id == kQuotaInvalidVolumeId || block_size == 0u)
    {
        return QuotaStatus::InvalidArg;
    }

    if (!IsVolumeEnforced(volume_id))
    {
        return QuotaStatus::Ok;
    }

    const u64 init_blocks = QuotaBytesToBlocks(initial_bytes, block_size);
    const QuotaStatus st = QuotaCharge(volume_id, uid, init_blocks, 1ull, now_tick);
    if (st != QuotaStatus::Ok)
    {
        return st;
    }

    out_res->reserved_blocks = init_blocks;
    out_res->reserved_inodes = 1ull;
    out_res->active = true;
    return QuotaStatus::Ok;
}

QuotaStatus QuotaCommitCreate(QuotaReservation* res)
{
    if (res == nullptr)
    {
        return QuotaStatus::InvalidArg;
    }
    if (!res->active)
    {
        return QuotaStatus::Ok;
    }
    if (res->volume_id == kQuotaInvalidVolumeId)
    {
        return QuotaStatus::InvalidArg;
    }
    res->reserved_blocks = 0ull;
    res->reserved_inodes = 0ull;
    res->active = false;
    return QuotaStatus::Ok;
}

QuotaStatus QuotaAbortCreate(QuotaReservation* res)
{
    return AbortReservation(res);
}

QuotaStatus QuotaOnUnlink(u32 volume_id, u32 uid, u64 freed_bytes, u32 block_size)
{
    if (volume_id == kQuotaInvalidVolumeId || block_size == 0u)
    {
        return QuotaStatus::InvalidArg;
    }
    if (!IsVolumeEnforced(volume_id))
    {
        return QuotaStatus::Ok;
    }

    const u64 freed_blocks = QuotaBytesToBlocks(freed_bytes, block_size);
    return QuotaRelease(volume_id, uid, freed_blocks, 1ull);
}

QuotaStatus QuotaOnChown(u32 volume_id, u32 old_uid, u32 new_uid, u64 file_bytes, u32 block_size, u64 now_tick)
{
    if (volume_id == kQuotaInvalidVolumeId || block_size == 0u)
    {
        return QuotaStatus::InvalidArg;
    }
    if (!IsVolumeEnforced(volume_id))
    {
        return QuotaStatus::Ok;
    }

    const u64 file_blocks = QuotaBytesToBlocks(file_bytes, block_size);
    return QuotaTransferUid(volume_id, old_uid, new_uid, file_blocks, 1ull, now_tick);
}

u32 QuotaFormatReport(u32 volume_id, u32 uid, bool verbose, char* out_buf, u32 out_cap, u64 now_tick)
{
    if (out_buf == nullptr || out_cap == 0u)
    {
        return 0u;
    }
    out_buf[0] = '\0';
    if (volume_id == kQuotaInvalidVolumeId)
    {
        return 0u;
    }

    QuotaVolume vol{};
    if (QuotaQueryVolume(volume_id, &vol) != QuotaStatus::Ok)
    {
        return 0u;
    }

    QuotaEntry entry{};
    const QuotaStatus qst = QuotaQuery(volume_id, uid, &entry);
    if (qst == QuotaStatus::NotTracked)
    {
        entry = QuotaEntry{};
        entry.volume_id = volume_id;
        entry.uid = uid;
    }
    else if (qst != QuotaStatus::Ok)
    {
        return 0u;
    }

    QuotaMountBinding binding{};
    const bool has_binding = (QuotaBridgeLookupByVolumeId(volume_id, &binding) == QuotaStatus::Ok);

    char fs_name[kQuotaMountLabelMax];
    FormatVolumeFsName(volume_id, has_binding, binding, fs_name, kQuotaMountLabelMax);

    const bool over_soft = QuotaIsOverBlockSoft(entry) || QuotaIsOverInodeSoft(entry);
    const bool block_grace_expired = entry.block_grace_active && (now_tick >= entry.block_grace_deadline);
    const bool inode_grace_expired = entry.inode_grace_active && (now_tick >= entry.inode_grace_deadline);
    const bool grace_expired = block_grace_expired || inode_grace_expired;
    const bool hard_at_limit = (entry.block_hard > 0ull && entry.blocks_used >= entry.block_hard) ||
                               (entry.inode_hard > 0ull && entry.inodes_used >= entry.inode_hard);

    BufWriter w(out_buf, out_cap);
    w.PutStr("Disk quotas for uid ");
    w.PutU64(static_cast<u64>(uid));
    w.PutStr(":\n");
    w.PutStr("Filesystem blocks soft hard grace inodes soft hard grace flags\n");

    w.PutStr(fs_name);
    w.PutChar(' ');
    w.PutU64(entry.blocks_used);
    w.PutChar(' ');
    w.PutU64(entry.block_soft);
    w.PutChar(' ');
    w.PutU64(entry.block_hard);
    w.PutChar(' ');
    FormatGraceField(w, entry.block_grace_active, entry.block_grace_deadline, now_tick);
    w.PutChar(' ');
    w.PutU64(entry.inodes_used);
    w.PutChar(' ');
    w.PutU64(entry.inode_soft);
    w.PutChar(' ');
    w.PutU64(entry.inode_hard);
    w.PutChar(' ');
    FormatGraceField(w, entry.inode_grace_active, entry.inode_grace_deadline, now_tick);
    w.PutChar(' ');

    bool any_flag = false;
    if (over_soft)
    {
        w.PutStr("[OVER_SOFT]");
        any_flag = true;
    }
    if (grace_expired)
    {
        if (any_flag)
        {
            w.PutChar(' ');
        }
        w.PutStr("[GRACE_EXPIRED]");
        any_flag = true;
    }
    if (hard_at_limit)
    {
        if (any_flag)
        {
            w.PutChar(' ');
        }
        w.PutStr("[HARD_AT_LIMIT]");
        any_flag = true;
    }
    if (!any_flag)
    {
        w.PutStr("OK");
    }
    w.PutChar('\n');

    if (verbose)
    {
        w.PutStr("volume=");
        w.PutU64(static_cast<u64>(volume_id));
        w.PutStr(" backend=");
        w.PutStr(has_binding ? QuotaBackendName(binding.backend) : "unbound");
        w.PutStr(" block_size=");
        w.PutU64(has_binding ? static_cast<u64>(binding.block_size) : 0ull);
        w.PutStr(" enforced=");
        w.PutStr((!has_binding || binding.enforced) ? "yes" : "no");
        w.PutStr(" vol_blocks=");
        w.PutU64(vol.used_blocks);
        w.PutChar('/');
        w.PutU64(vol.total_blocks);
        w.PutStr(" vol_inodes=");
        w.PutU64(vol.used_inodes);
        w.PutChar('/');
        w.PutU64(vol.total_inodes);
        w.PutStr(" grace_cfg=");
        w.PutU64(vol.block_grace_ticks);
        w.PutChar('/');
        w.PutU64(vol.inode_grace_ticks);
        w.PutChar('\n');
    }

    return w.Finish();
}

u32 QuotaFormatVolumeSummary(u32 volume_id, char* out_buf, u32 out_cap)
{
    if (out_buf == nullptr || out_cap == 0u)
    {
        return 0u;
    }
    out_buf[0] = '\0';
    if (volume_id == kQuotaInvalidVolumeId)
    {
        return 0u;
    }

    QuotaVolume vol{};
    if (QuotaQueryVolume(volume_id, &vol) != QuotaStatus::Ok)
    {
        return 0u;
    }

    QuotaMountBinding binding{};
    const bool has_binding = (QuotaBridgeLookupByVolumeId(volume_id, &binding) == QuotaStatus::Ok);

    char fs_name[kQuotaMountLabelMax];
    FormatVolumeFsName(volume_id, has_binding, binding, fs_name, kQuotaMountLabelMax);

    BufWriter w(out_buf, out_cap);
    w.PutStr("Filesystem=");
    w.PutStr(fs_name);
    w.PutStr(" volume=");
    w.PutU64(static_cast<u64>(volume_id));
    w.PutStr(" backend=");
    w.PutStr(has_binding ? QuotaBackendName(binding.backend) : "unbound");
    w.PutStr(" block_size=");
    w.PutU64(has_binding ? static_cast<u64>(binding.block_size) : 0ull);
    w.PutStr(" enforced=");
    w.PutStr((!has_binding || binding.enforced) ? "yes" : "no");
    w.PutStr(" blocks=");
    w.PutU64(vol.used_blocks);
    w.PutChar('/');
    w.PutU64(vol.total_blocks);
    w.PutStr(" inodes=");
    w.PutU64(vol.used_inodes);
    w.PutChar('/');
    w.PutU64(vol.total_inodes);
    w.PutStr(" grace=");
    w.PutU64(vol.block_grace_ticks);
    w.PutChar('/');
    w.PutU64(vol.inode_grace_ticks);
    w.PutChar('\n');
    return w.Finish();
}

void QuotaBridgeSelfTest()
{
    bool vol_created = false;
    bool mount_bound = false;
    auto fail = [&](const char* msg)
    {
        if (mount_bound)
        {
            (void)QuotaBridgeUnregisterMount(VfsBackend::DuetFs, kBridgeSelfTestHandle);
            mount_bound = false;
        }
        if (vol_created)
        {
            (void)QuotaRemoveVolume(kBridgeSelfTestVolumeId);
            vol_created = false;
        }
        arch::SerialWrite(msg);
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, kBridgeSelfTestProbeCode);
    };

    // 1. Overflow-safe byte-to-block and errno translation checks.
    if (QuotaBytesToBlocks(0ull, 4096u) != 0ull || QuotaBytesToBlocks(1ull, 4096u) != 1ull ||
        QuotaBytesToBlocks(4096ull, 4096u) != 1ull || QuotaBytesToBlocks(4097ull, 4096u) != 2ull ||
        QuotaBytesToBlocks(kU64Max, 4096u) != 0x0010000000000000ull || QuotaBytesToBlocks(kU64Max, 1u) != kU64Max ||
        QuotaBytesToBlocks(100ull, 0u) != 0ull)
    {
        fail("[quota-bridge-selftest] FAIL (bytes_to_blocks)\n");
        return;
    }

    if (QuotaMapStatusToErr(QuotaStatus::Ok) != 0 || QuotaMapStatusToErr(QuotaStatus::EdquotHard) != kQuotaErrDquot ||
        QuotaMapStatusToErr(QuotaStatus::EdquotGraceExpired) != kQuotaErrDquot ||
        QuotaMapStatusToErr(QuotaStatus::Enospc) != kQuotaErrNoSpc ||
        QuotaMapStatusToErr(QuotaStatus::InvalidArg) != kQuotaErrInval)
    {
        fail("[quota-bridge-selftest] FAIL (errno_map)\n");
        return;
    }

    // 2. Register synthetic volume + mount binding.
    if (QuotaInitVolume(kBridgeSelfTestVolumeId, 100ull, 20ull, 50ull, 50ull) != QuotaStatus::Ok)
    {
        fail("[quota-bridge-selftest] FAIL (init_volume)\n");
        return;
    }
    vol_created = true;

    if (QuotaBridgeRegisterMount(VfsBackend::DuetFs, kBridgeSelfTestHandle, kBridgeSelfTestVolumeId, 4096u, true,
                                 "/selftest") != QuotaStatus::Ok)
    {
        fail("[quota-bridge-selftest] FAIL (register_mount)\n");
        return;
    }
    mount_bound = true;

    u32 looked_bs = 0u;
    bool looked_enforced = false;
    if (QuotaBridgeLookupVolumeId(FsType::DuetFs, kBridgeSelfTestHandle, &looked_bs, &looked_enforced) !=
            kBridgeSelfTestVolumeId ||
        looked_bs != 4096u || !looked_enforced)
    {
        fail("[quota-bridge-selftest] FAIL (lookup_mount)\n");
        return;
    }

    if (QuotaSetLimit(kBridgeSelfTestVolumeId, 2000u, 10ull, 12ull, 5ull, 10ull) != QuotaStatus::Ok ||
        QuotaSetLimit(kBridgeSelfTestVolumeId, 2001u, 4ull, 4ull, 5ull, 10ull) != QuotaStatus::Ok)
    {
        fail("[quota-bridge-selftest] FAIL (set_limit)\n");
        return;
    }

    // 3. Create + abort rollback (zero leaked blocks/inodes) and create + commit.
    QuotaReservation create_res{};
    if (QuotaPreCreate(kBridgeSelfTestVolumeId, 2000u, 8192ull, 4096u, 100ull, &create_res) != QuotaStatus::Ok ||
        !create_res.active || create_res.reserved_blocks != 2ull || create_res.reserved_inodes != 1ull)
    {
        fail("[quota-bridge-selftest] FAIL (pre_create_abort)\n");
        return;
    }
    if (QuotaAbortCreate(&create_res) != QuotaStatus::Ok || create_res.active)
    {
        fail("[quota-bridge-selftest] FAIL (abort_create)\n");
        return;
    }

    QuotaEntry e{};
    if (QuotaQuery(kBridgeSelfTestVolumeId, 2000u, &e) != QuotaStatus::Ok || e.blocks_used != 0ull ||
        e.inodes_used != 0ull)
    {
        fail("[quota-bridge-selftest] FAIL (abort_create_leak)\n");
        return;
    }

    if (QuotaPreCreate(kBridgeSelfTestVolumeId, 2000u, 4096ull, 4096u, 100ull, &create_res) != QuotaStatus::Ok ||
        QuotaCommitCreate(&create_res) != QuotaStatus::Ok || create_res.active)
    {
        fail("[quota-bridge-selftest] FAIL (commit_create)\n");
        return;
    }

    // 4. Write + abort rollback, short write reconcile, and shrink/truncate release.
    QuotaReservation write_res{};
    if (QuotaPreWrite(kBridgeSelfTestVolumeId, 2000u, 4096ull, 20480ull, 4096u, 100ull, &write_res) !=
            QuotaStatus::Ok ||
        write_res.reserved_blocks != 4ull)
    {
        fail("[quota-bridge-selftest] FAIL (pre_write_abort)\n");
        return;
    }
    if (QuotaAbortWrite(&write_res) != QuotaStatus::Ok || write_res.active)
    {
        fail("[quota-bridge-selftest] FAIL (abort_write)\n");
        return;
    }
    if (QuotaQuery(kBridgeSelfTestVolumeId, 2000u, &e) != QuotaStatus::Ok || e.blocks_used != 1ull)
    {
        fail("[quota-bridge-selftest] FAIL (abort_write_leak)\n");
        return;
    }

    // Reserve +11 blocks (total 12 -> hits hard limit and crosses soft=10), commit all 12 blocks.
    if (QuotaPreWrite(kBridgeSelfTestVolumeId, 2000u, 4096ull, 49152ull, 4096u, 100ull, &write_res) !=
            QuotaStatus::Ok ||
        QuotaCommitWrite(&write_res, 49152ull, 4096ull, 4096u, 100ull) != QuotaStatus::Ok)
    {
        fail("[quota-bridge-selftest] FAIL (write_to_hard)\n");
        return;
    }

    // 5. CLI report formatting with [OVER_SOFT], [GRACE_EXPIRED], [HARD_AT_LIMIT].
    char report_buf[512];
    const u32 rlen = QuotaFormatReport(kBridgeSelfTestVolumeId, 2000u, true, report_buf,
                                       static_cast<u32>(sizeof(report_buf)), 160ull);
    if (rlen == 0u || !ContainsSubstr(report_buf, "Filesystem") || !ContainsSubstr(report_buf, "/selftest") ||
        !ContainsSubstr(report_buf, "[OVER_SOFT]") || !ContainsSubstr(report_buf, "[GRACE_EXPIRED]") ||
        !ContainsSubstr(report_buf, "[HARD_AT_LIMIT]"))
    {
        fail("[quota-bridge-selftest] FAIL (format_report)\n");
        return;
    }

    const u32 slen =
        QuotaFormatVolumeSummary(kBridgeSelfTestVolumeId, report_buf, static_cast<u32>(sizeof(report_buf)));
    if (slen == 0u || !ContainsSubstr(report_buf, "Filesystem=/selftest") ||
        !ContainsSubstr(report_buf, "blocks=12/100"))
    {
        fail("[quota-bridge-selftest] FAIL (format_summary)\n");
        return;
    }

    // 6. Shrink from 12 blocks (49152 B) -> 4 blocks (16384 B).
    if (QuotaPreWrite(kBridgeSelfTestVolumeId, 2000u, 49152ull, 16384ull, 4096u, 160ull, &write_res) !=
            QuotaStatus::Ok ||
        write_res.reserved_blocks != 0ull ||
        QuotaCommitWrite(&write_res, 16384ull, 49152ull, 4096u, 160ull) != QuotaStatus::Ok)
    {
        fail("[quota-bridge-selftest] FAIL (shrink_truncate)\n");
        return;
    }
    if (QuotaQuery(kBridgeSelfTestVolumeId, 2000u, &e) != QuotaStatus::Ok || e.blocks_used != 4ull ||
        e.block_grace_active)
    {
        fail("[quota-bridge-selftest] FAIL (shrink_balance)\n");
        return;
    }

    // 7. Chown transfer (4 blocks, 1 inode -> fits uid 2001 hard limit = 4) and unlink.
    if (QuotaOnChown(kBridgeSelfTestVolumeId, 2000u, 2001u, 16384ull, 4096u, 170ull) != QuotaStatus::Ok)
    {
        fail("[quota-bridge-selftest] FAIL (chown)\n");
        return;
    }
    if (QuotaOnUnlink(kBridgeSelfTestVolumeId, 2001u, 16384ull, 4096u) != QuotaStatus::Ok)
    {
        fail("[quota-bridge-selftest] FAIL (unlink)\n");
        return;
    }

    QuotaVolume vol{};
    if (QuotaQueryVolume(kBridgeSelfTestVolumeId, &vol) != QuotaStatus::Ok || vol.used_blocks != 0ull ||
        vol.used_inodes != 0ull)
    {
        fail("[quota-bridge-selftest] FAIL (final_zero)\n");
        return;
    }

    // 8. Clean up isolated synthetic mount and volume.
    if (QuotaBridgeUnregisterMount(VfsBackend::DuetFs, kBridgeSelfTestHandle) != QuotaStatus::Ok)
    {
        mount_bound = false;
        fail("[quota-bridge-selftest] FAIL (unregister_mount)\n");
        return;
    }
    mount_bound = false;

    if (QuotaRemoveVolume(kBridgeSelfTestVolumeId) != QuotaStatus::Ok)
    {
        vol_created = false;
        fail("[quota-bridge-selftest] FAIL (remove_volume)\n");
        return;
    }
    vol_created = false;

    arch::SerialWrite("[quota-bridge-selftest] PASS (bind+write/abort/shrink+create/unlink+chown+report)\n");
}

} // namespace duetos::fs::quota
