#include "drivers/tty/devpts.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::drivers::tty
{

namespace
{

struct DevPtsHandleSlot
{
    bool in_use;
    DevPtsHandleKind kind;
    PtyId pty_id;
    u32 owner_pid;
    u32 refcount;
    u32 generation;
};

struct DevPtsPairMeta
{
    bool active;
    bool master_open;
    bool hangup;
    bool pts_locked;
    bool session_creating;
    u32 owner_pid;
    u32 slave_handle_count;
    DevPtsHandle master_handle;
    video::ConsoleSessionId owned_console_session;
};

constinit DevPtsHandleSlot g_handles[kMaxDevPtsHandles] = {};
constinit DevPtsPairMeta g_pts_meta[kMaxPtyPairs] = {};

#if defined(DUETOS_HOST_TEST) || defined(DUETOS_HOSTED_TEST)
struct DevPtsSpinLock
{
#if defined(_MSC_VER) && !defined(__clang__)
    volatile long state;
#else
    u32 state;
#endif
};

constinit DevPtsSpinLock g_devpts_lock = {};

class DevPtsLockGuard
{
  public:
    explicit DevPtsLockGuard(DevPtsSpinLock& lock) : m_lock(lock)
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

    ~DevPtsLockGuard()
    {
#if defined(_MSC_VER) && !defined(__clang__)
        _InterlockedExchange(&m_lock.state, 0);
#else
        __atomic_store_n(&m_lock.state, 0u, __ATOMIC_RELEASE);
#endif
    }

    DevPtsLockGuard(const DevPtsLockGuard&) = delete;
    DevPtsLockGuard& operator=(const DevPtsLockGuard&) = delete;

  private:
    DevPtsSpinLock& m_lock;
};
#else
constinit sync::SpinLock g_devpts_lock = {};
using DevPtsLockGuard = sync::SpinLockGuard;
#endif

void CopyBytes(void* dst, const void* src, usize len)
{
    auto* d = static_cast<u8*>(dst);
    const auto* s = static_cast<const u8*>(src);
    for (usize i = 0u; i < len; ++i)
    {
        d[i] = s[i];
    }
}

bool BytesEqual(const void* a, const void* b, usize len)
{
    const auto* pa = static_cast<const u8*>(a);
    const auto* pb = static_cast<const u8*>(b);
    for (usize i = 0u; i < len; ++i)
    {
        if (pa[i] != pb[i])
        {
            return false;
        }
    }
    return true;
}

void BumpGenerationLocked(DevPtsHandleSlot& slot)
{
    ++slot.generation;
    if (slot.generation == 0u)
    {
        slot.generation = 1u;
    }
}

void ResetPairMetaLocked(DevPtsPairMeta& meta)
{
    meta.active = false;
    meta.master_open = false;
    meta.hangup = false;
    meta.pts_locked = true;
    meta.session_creating = false;
    meta.owner_pid = 0u;
    meta.slave_handle_count = 0u;
    meta.master_handle = kInvalidDevPtsHandle;
    meta.owned_console_session = video::kConsoleSessionInvalid;
}

void ReleaseHandleSlotLocked(DevPtsHandleSlot& slot)
{
    slot.in_use = false;
    slot.kind = DevPtsHandleKind::None;
    slot.pty_id = kInvalidPtyId;
    slot.owner_pid = 0u;
    slot.refcount = 0u;
    BumpGenerationLocked(slot);
}

DevPtsHandleSlot* LookupLiveSlotLocked(DevPtsHandle handle)
{
    if (!handle.IsValid())
    {
        return nullptr;
    }
    DevPtsHandleSlot& slot = g_handles[handle.slot];
    if (!slot.in_use || slot.generation != handle.generation || slot.refcount == 0u)
    {
        return nullptr;
    }
    return &slot;
}

bool PinHandle(DevPtsHandle handle, DevPtsHandleKind* out_kind, PtyId* out_pty_id)
{
    DevPtsLockGuard guard(g_devpts_lock);
    DevPtsHandleSlot* slot = LookupLiveSlotLocked(handle);
    if (slot == nullptr || slot->pty_id >= kMaxPtyPairs || slot->refcount == 0xFFFFFFFFu)
    {
        return false;
    }
    ++slot->refcount;
    *out_kind = slot->kind;
    *out_pty_id = slot->pty_id;
    return true;
}

u32 CountActivePtysForPidLocked(u32 owner_pid)
{
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxPtyPairs; ++i)
    {
        const DevPtsPairMeta& meta = g_pts_meta[i];
        if (meta.active && meta.master_open && meta.owner_pid == owner_pid)
        {
            ++count;
        }
    }
    return count;
}

class ScopedDevPtsPin
{
  public:
    explicit ScopedDevPtsPin(DevPtsHandle handle) : m_handle(handle) {}
    ~ScopedDevPtsPin()
    {
        if (m_handle.IsValid())
        {
            DevPtsReleaseRef(m_handle);
        }
    }
    ScopedDevPtsPin(const ScopedDevPtsPin&) = delete;
    ScopedDevPtsPin& operator=(const ScopedDevPtsPin&) = delete;

  private:
    DevPtsHandle m_handle;
};

bool ParseStrictUnsignedDecimal(const char* s, u32* out_val)
{
    if (s == nullptr || s[0] == '\0' || out_val == nullptr)
    {
        return false;
    }
    // Reject leading zeros on multi-digit inputs (e.g., "00", "01").
    if (s[0] == '0' && s[1] != '\0')
    {
        return false;
    }

    u32 acc = 0u;
    for (usize i = 0u; s[i] != '\0'; ++i)
    {
        if (i >= 10u)
        {
            return false; // > 10 decimal digits cannot fit in u32
        }
        const char ch = s[i];
        if (ch < '0' || ch > '9')
        {
            return false;
        }
        const u32 digit = static_cast<u32>(static_cast<u8>(ch) - static_cast<u8>('0'));
        if (acc > (0xFFFFFFFFu - digit) / 10u)
        {
            return false;
        }
        acc = (acc * 10u) + digit;
    }
    *out_val = acc;
    return true;
}

void EmitSelfTestFail(const char* stage)
{
    arch::SerialWrite("[devpts-selftest] FAIL (");
    arch::SerialWrite(stage != nullptr ? stage : "unknown");
    arch::SerialWrite(")\n");
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x210Eu);
}

} // namespace

void DevPtsResetAll()
{
    video::ConsoleSessionId sessions_to_close[kMaxPtyPairs] = {};
    u32 slave_closes[kMaxPtyPairs] = {};
    bool master_closes[kMaxPtyPairs] = {};

    for (u32 p = 0u; p < kMaxPtyPairs; ++p)
    {
        sessions_to_close[p] = video::kConsoleSessionInvalid;
    }

    {
        DevPtsLockGuard guard(g_devpts_lock);
        for (u32 p = 0u; p < kMaxPtyPairs; ++p)
        {
            const DevPtsPairMeta& meta = g_pts_meta[p];
            if (meta.active)
            {
                sessions_to_close[p] = meta.owned_console_session;
                master_closes[p] = meta.master_open;
                slave_closes[p] = meta.slave_handle_count;
            }
            ResetPairMetaLocked(g_pts_meta[p]);
        }
        for (u32 i = 0u; i < kMaxDevPtsHandles; ++i)
        {
            g_handles[i].in_use = false;
            g_handles[i].kind = DevPtsHandleKind::None;
            g_handles[i].pty_id = kInvalidPtyId;
            g_handles[i].owner_pid = 0u;
            g_handles[i].refcount = 0u;
            BumpGenerationLocked(g_handles[i]);
        }
    }

    for (u32 p = 0u; p < kMaxPtyPairs; ++p)
    {
        if (sessions_to_close[p] != video::kConsoleSessionInvalid)
        {
            (void)PtyBindConsoleMuxSession(p, video::kConsoleSessionInvalid);
            (void)video::ConsoleMuxCloseSession(sessions_to_close[p]);
        }
        for (u32 s = 0u; s < slave_closes[p]; ++s)
        {
            (void)PtyCloseSlave(p);
        }
        if (master_closes[p])
        {
            (void)PtyCloseMaster(p);
        }
    }
}

i64 DevPtsOpenPtmx(u32 owner_pid, DevPtsHandle* out_master_fd, bool privileged)
{
    if (out_master_fd == nullptr)
    {
        return kDevPtsErrInval;
    }
    *out_master_fd = kInvalidDevPtsHandle;

    if (!privileged)
    {
        DevPtsLockGuard guard(g_devpts_lock);
        if (CountActivePtysForPidLocked(owner_pid) >= kMaxPtysPerPid)
        {
            return kDevPtsErrNfile;
        }
    }

    PtyId pty_id = kInvalidPtyId;
    if (!PtyOpen(&pty_id) || pty_id >= kMaxPtyPairs)
    {
        return kDevPtsErrNospc;
    }

    // PtyOpen seeds slave_open_count = 1 for raw PTY callers; release that
    // implicit slave ref so /dev/pts/<N> starts with 0 open slave handles and
    // stays locked until TIOCSPTLCK(0) unlocks it.
    (void)PtyCloseSlave(pty_id);

    DevPtsHandle allocated = kInvalidDevPtsHandle;
    {
        DevPtsLockGuard guard(g_devpts_lock);
        const bool quota_exceeded = !privileged && (CountActivePtysForPidLocked(owner_pid) >= kMaxPtysPerPid);
        u32 free_idx = kInvalidDevPtsSlot;
        if (!quota_exceeded)
        {
            for (u32 i = 0u; i < kMaxDevPtsHandles; ++i)
            {
                if (!g_handles[i].in_use)
                {
                    free_idx = i;
                    break;
                }
            }
        }
        if (free_idx == kInvalidDevPtsSlot)
        {
            // Release lock before tearing down the PTY pair.
            allocated = kInvalidDevPtsHandle;
        }
        else
        {
            DevPtsHandleSlot& slot = g_handles[free_idx];
            if (slot.generation == 0u)
            {
                slot.generation = 1u;
            }
            slot.in_use = true;
            slot.kind = DevPtsHandleKind::Master;
            slot.pty_id = pty_id;
            slot.owner_pid = owner_pid;
            slot.refcount = 1u;
            allocated = DevPtsHandle{free_idx, slot.generation};

            DevPtsPairMeta& meta = g_pts_meta[pty_id];
            ResetPairMetaLocked(meta);
            meta.active = true;
            meta.master_open = true;
            meta.hangup = false;
            meta.pts_locked = true; // Linux ptmx default: locked until TIOCSPTLCK(0)
            meta.owner_pid = owner_pid;
            meta.slave_handle_count = 0u;
            meta.master_handle = allocated;
            meta.owned_console_session = video::kConsoleSessionInvalid;
        }
    }

    if (!allocated.IsValid())
    {
        (void)PtyCloseMaster(pty_id);
        return kDevPtsErrNfile;
    }

    *out_master_fd = allocated;
    return kDevPtsOk;
}

i64 DevPtsOpenPts(u32 pts_idx, u32 owner_pid, DevPtsHandle* out_slave_fd, bool privileged)
{
    if (out_slave_fd == nullptr)
    {
        return kDevPtsErrInval;
    }
    *out_slave_fd = kInvalidDevPtsHandle;

    if (pts_idx >= kMaxPtyPairs)
    {
        return kDevPtsErrNoent;
    }

    {
        DevPtsLockGuard guard(g_devpts_lock);
        const DevPtsPairMeta& meta = g_pts_meta[pts_idx];
        if (!meta.active)
        {
            return kDevPtsErrNoent;
        }
        if (meta.hangup || !meta.master_open)
        {
            return kDevPtsErrIo;
        }
        if (meta.pts_locked)
        {
            return kDevPtsErrAcces;
        }
        if (!privileged && meta.owner_pid != 0u && owner_pid != meta.owner_pid)
        {
            return kDevPtsErrAcces;
        }
    }

    if (!PtyIsOpen(pts_idx))
    {
        return kDevPtsErrNoent;
    }
    if (PtyIsHangup(pts_idx) || !PtyIsMasterOpen(pts_idx))
    {
        return kDevPtsErrIo;
    }
    if (!PtyOpenSlave(pts_idx))
    {
        return PtyIsOpen(pts_idx) ? kDevPtsErrIo : kDevPtsErrNoent;
    }

    DevPtsHandle allocated = kInvalidDevPtsHandle;
    i64 err = kDevPtsOk;
    {
        DevPtsLockGuard guard(g_devpts_lock);
        DevPtsPairMeta& meta = g_pts_meta[pts_idx];
        if (!meta.active)
        {
            err = kDevPtsErrNoent;
        }
        else if (meta.hangup || !meta.master_open)
        {
            err = kDevPtsErrIo;
        }
        else if (meta.pts_locked || (!privileged && meta.owner_pid != 0u && owner_pid != meta.owner_pid))
        {
            err = kDevPtsErrAcces;
        }
        else
        {
            u32 free_idx = kInvalidDevPtsSlot;
            for (u32 i = 0u; i < kMaxDevPtsHandles; ++i)
            {
                if (!g_handles[i].in_use)
                {
                    free_idx = i;
                    break;
                }
            }
            if (free_idx == kInvalidDevPtsSlot)
            {
                err = kDevPtsErrNfile;
            }
            else
            {
                DevPtsHandleSlot& slot = g_handles[free_idx];
                if (slot.generation == 0u)
                {
                    slot.generation = 1u;
                }
                slot.in_use = true;
                slot.kind = DevPtsHandleKind::Slave;
                slot.pty_id = pts_idx;
                slot.owner_pid = owner_pid;
                slot.refcount = 1u;
                ++meta.slave_handle_count;
                allocated = DevPtsHandle{free_idx, slot.generation};
            }
        }
    }

    if (err != kDevPtsOk)
    {
        (void)PtyCloseSlave(pts_idx);
        return err;
    }

    *out_slave_fd = allocated;
    return kDevPtsOk;
}

bool DevPtsParsePath(const char* subpath, bool* is_dir, u32* out_pts_idx)
{
    if (is_dir != nullptr)
    {
        *is_dir = false;
    }
    if (out_pts_idx != nullptr)
    {
        *out_pts_idx = kInvalidPtyId;
    }
    if (subpath == nullptr || is_dir == nullptr || out_pts_idx == nullptr)
    {
        return false;
    }

    constexpr usize kMaxPathScan = 64u;
    usize len = 0u;
    while (len < kMaxPathScan && subpath[len] != '\0')
    {
        ++len;
    }
    if (len == kMaxPathScan)
    {
        return false;
    }

    const char* tail = subpath;
    constexpr char kPrefix[] = "/dev/pts";
    constexpr usize kPrefixLen = 8u;

    if (len >= kPrefixLen && BytesEqual(subpath, kPrefix, kPrefixLen))
    {
        if (len == kPrefixLen)
        {
            *is_dir = true;
            return true;
        }
        if (subpath[kPrefixLen] != '/')
        {
            return false;
        }
        tail = subpath + kPrefixLen + 1u;
        if (tail[0] == '\0')
        {
            *is_dir = true;
            return true;
        }
    }
    else
    {
        if (tail[0] == '\0')
        {
            *is_dir = true;
            return true;
        }
        if (tail[0] == '/')
        {
            ++tail;
            if (tail[0] == '\0')
            {
                *is_dir = true;
                return true;
            }
        }
    }

    u32 parsed = 0u;
    if (!ParseStrictUnsignedDecimal(tail, &parsed))
    {
        return false;
    }
    *is_dir = false;
    *out_pts_idx = parsed;
    return true;
}

i64 DevPtsListDir(u32* out_ids, u32 cap, u32* out_count)
{
    if (out_count == nullptr)
    {
        return kDevPtsErrInval;
    }
    if (out_ids == nullptr && cap > 0u)
    {
        *out_count = 0u;
        return kDevPtsErrInval;
    }

    u32 total = 0u;
    u32 written = 0u;
    {
        DevPtsLockGuard guard(g_devpts_lock);
        for (u32 i = 0u; i < kMaxPtyPairs; ++i)
        {
            const DevPtsPairMeta& meta = g_pts_meta[i];
            if (meta.active && meta.master_open && !meta.hangup)
            {
                ++total;
                if (out_ids != nullptr && written < cap)
                {
                    out_ids[written++] = i;
                }
            }
        }
    }

    *out_count = (out_ids == nullptr && cap == 0u) ? total : written;
    return kDevPtsOk;
}

i64 DevPtsDupHandle(DevPtsHandle handle, DevPtsHandle* out_dup)
{
    if (out_dup != nullptr)
    {
        *out_dup = kInvalidDevPtsHandle;
    }

    {
        DevPtsLockGuard guard(g_devpts_lock);
        DevPtsHandleSlot* slot = LookupLiveSlotLocked(handle);
        if (slot == nullptr)
        {
            return kDevPtsErrBadf;
        }
        if (slot->refcount == 0xFFFFFFFFu)
        {
            return kDevPtsErrMfile;
        }
        ++slot->refcount;
    }

    if (out_dup != nullptr)
    {
        *out_dup = handle;
    }
    return kDevPtsOk;
}

i64 DevPtsCloseHandle(DevPtsHandle handle)
{
    bool close_pty = false;
    DevPtsHandleKind kind = DevPtsHandleKind::None;
    PtyId pty_id = kInvalidPtyId;
    video::ConsoleSessionId owned_session = video::kConsoleSessionInvalid;

    {
        DevPtsLockGuard guard(g_devpts_lock);
        DevPtsHandleSlot* slot = LookupLiveSlotLocked(handle);
        if (slot == nullptr)
        {
            return kDevPtsErrBadf;
        }

        --slot->refcount;
        if (slot->refcount == 0u)
        {
            close_pty = true;
            kind = slot->kind;
            pty_id = slot->pty_id;
            ReleaseHandleSlotLocked(*slot);

            if (pty_id < kMaxPtyPairs)
            {
                DevPtsPairMeta& meta = g_pts_meta[pty_id];
                if (kind == DevPtsHandleKind::Master)
                {
                    owned_session = meta.owned_console_session;
                    meta.owned_console_session = video::kConsoleSessionInvalid;
                    meta.master_open = false;
                    meta.hangup = true;
                    meta.master_handle = kInvalidDevPtsHandle;
                    if (meta.slave_handle_count == 0u)
                    {
                        ResetPairMetaLocked(meta);
                    }
                }
                else if (kind == DevPtsHandleKind::Slave)
                {
                    if (meta.slave_handle_count > 0u)
                    {
                        --meta.slave_handle_count;
                    }
                    if (!meta.master_open && meta.slave_handle_count == 0u)
                    {
                        ResetPairMetaLocked(meta);
                    }
                }
            }
        }
    }

    if (close_pty && pty_id < kMaxPtyPairs)
    {
        if (kind == DevPtsHandleKind::Master)
        {
            if (owned_session != video::kConsoleSessionInvalid)
            {
                if (PtyGetConsoleMuxSession(pty_id) == owned_session)
                {
                    (void)PtyBindConsoleMuxSession(pty_id, video::kConsoleSessionInvalid);
                }
                (void)video::ConsoleMuxCloseSession(owned_session);
            }
            (void)PtyCloseMaster(pty_id);
        }
        else if (kind == DevPtsHandleKind::Slave)
        {
            (void)PtyCloseSlave(pty_id);
        }
    }

    return kDevPtsOk;
}

bool DevPtsAddRef(DevPtsHandle handle)
{
    return DevPtsDupHandle(handle, nullptr) == kDevPtsOk;
}

void DevPtsReleaseRef(DevPtsHandle handle)
{
    (void)DevPtsCloseHandle(handle);
}

u32 DevPtsPollEvents(DevPtsHandle handle)
{
    DevPtsHandleKind kind = DevPtsHandleKind::None;
    PtyId pty_id = kInvalidPtyId;
    if (!PinHandle(handle, &kind, &pty_id))
    {
        return kDevPtsPollErr | kDevPtsPollHup;
    }
    ScopedDevPtsPin pin(handle);

    PtyStats st{};
    if (!PtyGetStats(pty_id, &st))
    {
        return kDevPtsPollErr | kDevPtsPollHup;
    }

    u32 mask = 0u;
    if (kind == DevPtsHandleKind::Master)
    {
        if (st.master_rx_avail > 0u)
        {
            mask |= kDevPtsPollIn;
        }
        if (st.slave_open_count > 0u && !st.hangup)
        {
            if (st.slave_rx_avail < kPtyRingCapacity)
            {
                mask |= kDevPtsPollOut;
            }
        }
        else
        {
            mask |= kDevPtsPollHup;
        }
        return mask;
    }

    if (kind == DevPtsHandleKind::Slave)
    {
        if (st.slave_rx_avail > 0u || st.eof_pending > 0u)
        {
            mask |= kDevPtsPollIn;
        }
        if (st.master_open && !st.hangup)
        {
            if (st.master_rx_avail < kPtyRingCapacity)
            {
                mask |= kDevPtsPollOut;
            }
        }
        else
        {
            mask |= kDevPtsPollHup;
        }
        return mask;
    }

    return kDevPtsPollErr;
}

i64 DevPtsRead(DevPtsHandle handle, u8* out, usize cap)
{
    DevPtsHandleKind kind = DevPtsHandleKind::None;
    PtyId pty_id = kInvalidPtyId;
    if (!PinHandle(handle, &kind, &pty_id))
    {
        return kDevPtsErrBadf;
    }
    ScopedDevPtsPin pin(handle);

    if (kind == DevPtsHandleKind::Master)
    {
        return PtyMasterRead(pty_id, out, cap);
    }
    if (kind == DevPtsHandleKind::Slave)
    {
        return PtySlaveRead(pty_id, out, cap);
    }
    return kDevPtsErrBadf;
}

i64 DevPtsWrite(DevPtsHandle handle, const u8* data, usize len)
{
    DevPtsHandleKind kind = DevPtsHandleKind::None;
    PtyId pty_id = kInvalidPtyId;
    if (!PinHandle(handle, &kind, &pty_id))
    {
        return kDevPtsErrBadf;
    }
    ScopedDevPtsPin pin(handle);

    if (kind == DevPtsHandleKind::Master)
    {
        return PtyMasterWrite(pty_id, data, len);
    }
    if (kind == DevPtsHandleKind::Slave)
    {
        return PtySlaveWrite(pty_id, data, len);
    }
    return kDevPtsErrBadf;
}

i64 DevPtsIoctl(DevPtsHandle handle, u32 request, void* arg, usize arg_len)
{
    DevPtsHandleKind kind = DevPtsHandleKind::None;
    PtyId pty_id = kInvalidPtyId;
    if (!PinHandle(handle, &kind, &pty_id))
    {
        return kDevPtsErrBadf;
    }
    ScopedDevPtsPin pin(handle);

    switch (request)
    {
    case kIoctlTiocgptn:
    {
        if (kind != DevPtsHandleKind::Master)
        {
            return kDevPtsErrNotty;
        }
        if (arg == nullptr || arg_len < sizeof(u32))
        {
            return kDevPtsErrInval;
        }
        const u32 pts_id = pty_id;
        CopyBytes(arg, &pts_id, sizeof(pts_id));
        return kDevPtsOk;
    }

    case kIoctlTiocsptlck:
    {
        if (kind != DevPtsHandleKind::Master)
        {
            return kDevPtsErrNotty;
        }
        if (arg == nullptr || arg_len < sizeof(u32))
        {
            return kDevPtsErrInval;
        }
        u32 lock_val = 0u;
        CopyBytes(&lock_val, arg, sizeof(lock_val));

        DevPtsLockGuard guard(g_devpts_lock);
        const DevPtsHandleSlot* slot = LookupLiveSlotLocked(handle);
        if (slot == nullptr || slot->kind != DevPtsHandleKind::Master || slot->pty_id >= kMaxPtyPairs)
        {
            return kDevPtsErrBadf;
        }
        DevPtsPairMeta& meta = g_pts_meta[slot->pty_id];
        if (!meta.active || !meta.master_open)
        {
            return kDevPtsErrBadf;
        }
        meta.pts_locked = (lock_val != 0u);
        return kDevPtsOk;
    }

    case kIoctlTiocgwinsz:
    {
        if (arg == nullptr || arg_len < sizeof(DevPtsWinsize))
        {
            return kDevPtsErrInval;
        }
        PtyWinsize ws{};
        if (!PtyGetWinsize(pty_id, &ws))
        {
            return kDevPtsErrBadf;
        }
        const DevPtsWinsize out_ws{ws.rows, ws.cols, ws.xpixel, ws.ypixel};
        CopyBytes(arg, &out_ws, sizeof(out_ws));
        return kDevPtsOk;
    }

    case kIoctlTiocswinsz:
    {
        if (arg == nullptr || arg_len < sizeof(DevPtsWinsize))
        {
            return kDevPtsErrInval;
        }
        DevPtsWinsize in_ws{};
        CopyBytes(&in_ws, arg, sizeof(in_ws));
        if (in_ws.ws_row == static_cast<u16>(0u) || in_ws.ws_col == static_cast<u16>(0u))
        {
            return kDevPtsErrInval;
        }
        const PtyWinsize ws{in_ws.ws_row, in_ws.ws_col, in_ws.ws_xpixel, in_ws.ws_ypixel};
        if (!PtySetWinsize(pty_id, ws))
        {
            return PtyIsOpen(pty_id) ? kDevPtsErrInval : kDevPtsErrBadf;
        }
        return kDevPtsOk;
    }

    case kIoctlTcgets:
    {
        if (arg == nullptr || arg_len < sizeof(PtyTermios))
        {
            return kDevPtsErrInval;
        }
        PtyTermios termios{};
        if (!PtyGetTermios(pty_id, &termios))
        {
            return kDevPtsErrBadf;
        }
        CopyBytes(arg, &termios, sizeof(termios));
        return kDevPtsOk;
    }

    case kIoctlTcsets:
    case kIoctlTcsetsw:
    {
        if (arg == nullptr || arg_len < sizeof(PtyTermios))
        {
            return kDevPtsErrInval;
        }
        PtyTermios termios{};
        CopyBytes(&termios, arg, sizeof(termios));
        if (!PtySetTermios(pty_id, termios))
        {
            return kDevPtsErrBadf;
        }
        return kDevPtsOk;
    }

    case kIoctlTcsetsf:
    {
        if (arg == nullptr || arg_len < sizeof(PtyTermios))
        {
            return kDevPtsErrInval;
        }
        PtyTermios termios{};
        CopyBytes(&termios, arg, sizeof(termios));
        // Flush any uncommitted canonical input into slave_rx, drain unread
        // slave input bytes in a bounded pass, then commit the requested termios.
        PtyTermios flush_t = termios;
        flush_t.lflag &= ~kPtyIcanon;
        if (!PtySetTermios(pty_id, flush_t))
        {
            return kDevPtsErrBadf;
        }
        u8 discard[256];
        constexpr u32 kMaxDrainPasses = static_cast<u32>((kPtyRingCapacity / sizeof(discard)) + 2u);
        for (u32 pass = 0u; pass < kMaxDrainPasses; ++pass)
        {
            if (PtySlaveRead(pty_id, discard, sizeof(discard)) <= 0)
            {
                break;
            }
        }
        if (!PtySetTermios(pty_id, termios))
        {
            return kDevPtsErrBadf;
        }
        return kDevPtsOk;
    }

    case kIoctlFionread:
    {
        if (arg == nullptr || arg_len < sizeof(u32))
        {
            return kDevPtsErrInval;
        }
        const usize avail =
            (kind == DevPtsHandleKind::Master) ? PtyMasterReadableBytes(pty_id) : PtySlaveReadableBytes(pty_id);
        const u32 avail32 = (avail > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : static_cast<u32>(avail);
        CopyBytes(arg, &avail32, sizeof(avail32));
        return kDevPtsOk;
    }

    default:
        return kDevPtsErrNotty;
    }
}

i64 DevPtsCreateTerminalSession(DevPtsHandle master_handle, const char* session_name,
                                video::ConsoleSessionId* out_session_id)
{
    if (out_session_id == nullptr)
    {
        return kDevPtsErrInval;
    }
    *out_session_id = video::kConsoleSessionInvalid;

    PtyId pty_id = kInvalidPtyId;
    {
        DevPtsLockGuard guard(g_devpts_lock);
        DevPtsHandleSlot* slot = LookupLiveSlotLocked(master_handle);
        if (slot == nullptr || slot->pty_id >= kMaxPtyPairs)
        {
            return kDevPtsErrBadf;
        }
        if (slot->kind != DevPtsHandleKind::Master)
        {
            return kDevPtsErrNotty;
        }
        DevPtsPairMeta& meta = g_pts_meta[slot->pty_id];
        if (!meta.active || !meta.master_open || meta.master_handle != master_handle)
        {
            return kDevPtsErrBadf;
        }
        if (meta.owned_console_session != video::kConsoleSessionInvalid || meta.session_creating)
        {
            return kDevPtsErrBusy;
        }
        if (slot->refcount == 0xFFFFFFFFu)
        {
            return kDevPtsErrMfile;
        }
        // Pin the master handle so pty_id cannot be closed or recycled while
        // creating and binding the ConsoleMux session outside g_devpts_lock.
        ++slot->refcount;
        meta.session_creating = true;
        pty_id = slot->pty_id;
    }

    const video::ConsoleSessionId sid = video::ConsoleMuxCreateSession(session_name);
    const bool bind_ok = (sid != video::kConsoleSessionInvalid) && PtyBindConsoleMuxSession(pty_id, sid);

    bool finalize_master_close = false;
    bool need_unbind = false;
    bool need_close_sid = false;
    i64 result = kDevPtsOk;

    {
        DevPtsLockGuard guard(g_devpts_lock);
        DevPtsHandleSlot* slot = LookupLiveSlotLocked(master_handle);
        const bool same_owner = (slot != nullptr && slot->kind == DevPtsHandleKind::Master && slot->pty_id == pty_id &&
                                 g_pts_meta[pty_id].active && g_pts_meta[pty_id].master_handle == master_handle);

        if (!same_owner)
        {
            // Registry was externally reset; never touch pty_id (it may belong to a recycled pair).
            need_close_sid = (sid != video::kConsoleSessionInvalid);
            result = kDevPtsErrBadf;
        }
        else
        {
            DevPtsPairMeta& meta = g_pts_meta[pty_id];
            meta.session_creating = false;

            const bool last_ref = (slot->refcount == 1u);
            if (!bind_ok)
            {
                need_close_sid = (sid != video::kConsoleSessionInvalid);
                result = (sid == video::kConsoleSessionInvalid) ? kDevPtsErrNospc : kDevPtsErrIo;
            }
            else if (last_ref || !meta.master_open)
            {
                // All external references dropped while our pin was held.
                need_unbind = true;
                need_close_sid = true;
                result = kDevPtsErrBadf;
            }
            else
            {
                meta.owned_console_session = sid;
                result = kDevPtsOk;
            }

            --slot->refcount;
            if (slot->refcount == 0u)
            {
                ReleaseHandleSlotLocked(*slot);
                meta.owned_console_session = video::kConsoleSessionInvalid;
                meta.master_open = false;
                meta.hangup = true;
                meta.master_handle = kInvalidDevPtsHandle;
                if (meta.slave_handle_count == 0u)
                {
                    ResetPairMetaLocked(meta);
                }
                finalize_master_close = true;
            }
        }
    }

    if (need_unbind && PtyGetConsoleMuxSession(pty_id) == sid)
    {
        (void)PtyBindConsoleMuxSession(pty_id, video::kConsoleSessionInvalid);
    }
    if (need_close_sid)
    {
        (void)video::ConsoleMuxCloseSession(sid);
    }
    if (finalize_master_close)
    {
        (void)PtyCloseMaster(pty_id);
    }

    if (result == kDevPtsOk)
    {
        *out_session_id = sid;
    }
    return result;
}

i64 DevPtsPumpSessionOutput(DevPtsHandle master_handle)
{
    PtyId pty_id = kInvalidPtyId;
    {
        DevPtsLockGuard guard(g_devpts_lock);
        DevPtsHandleSlot* slot = LookupLiveSlotLocked(master_handle);
        if (slot == nullptr || slot->pty_id >= kMaxPtyPairs)
        {
            return kDevPtsErrBadf;
        }
        if (slot->kind != DevPtsHandleKind::Master)
        {
            return kDevPtsErrNotty;
        }
        if (slot->refcount == 0xFFFFFFFFu)
        {
            return kDevPtsErrMfile;
        }
        const DevPtsPairMeta& meta = g_pts_meta[slot->pty_id];
        if (!meta.active || !meta.master_open)
        {
            return kDevPtsErrBadf;
        }
        if (meta.owned_console_session == video::kConsoleSessionInvalid)
        {
            return kDevPtsErrInval;
        }
        ++slot->refcount;
        pty_id = slot->pty_id;
    }
    ScopedDevPtsPin pin(master_handle);

    return static_cast<i64>(PtyPumpToConsoleMux(pty_id));
}

i64 DevPtsDestroyTerminalSession(DevPtsHandle master_handle)
{
    PtyId pty_id = kInvalidPtyId;
    video::ConsoleSessionId sid = video::kConsoleSessionInvalid;
    {
        DevPtsLockGuard guard(g_devpts_lock);
        const DevPtsHandleSlot* slot = LookupLiveSlotLocked(master_handle);
        if (slot == nullptr || slot->pty_id >= kMaxPtyPairs)
        {
            return kDevPtsErrBadf;
        }
        if (slot->kind != DevPtsHandleKind::Master)
        {
            return kDevPtsErrNotty;
        }
        DevPtsPairMeta& meta = g_pts_meta[slot->pty_id];
        if (meta.owned_console_session == video::kConsoleSessionInvalid)
        {
            return kDevPtsErrNoent;
        }
        pty_id = slot->pty_id;
        sid = meta.owned_console_session;
        meta.owned_console_session = video::kConsoleSessionInvalid;
    }

    if (PtyGetConsoleMuxSession(pty_id) == sid)
    {
        (void)PtyBindConsoleMuxSession(pty_id, video::kConsoleSessionInvalid);
    }
    (void)video::ConsoleMuxCloseSession(sid);
    return kDevPtsOk;
}

u32 DevPtsActiveHandleCount()
{
    DevPtsLockGuard guard(g_devpts_lock);
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxDevPtsHandles; ++i)
    {
        if (g_handles[i].in_use)
        {
            ++count;
        }
    }
    return count;
}

bool DevPtsGetHandleInfo(DevPtsHandle handle, DevPtsHandleInfo* out_info)
{
    if (out_info == nullptr)
    {
        return false;
    }
    DevPtsLockGuard guard(g_devpts_lock);
    const DevPtsHandleSlot* slot = LookupLiveSlotLocked(handle);
    if (slot == nullptr || slot->pty_id >= kMaxPtyPairs)
    {
        return false;
    }
    const DevPtsPairMeta& meta = g_pts_meta[slot->pty_id];
    out_info->kind = slot->kind;
    out_info->pty_id = slot->pty_id;
    out_info->owner_pid = slot->owner_pid;
    out_info->refcount = slot->refcount;
    out_info->pts_locked = meta.pts_locked;
    out_info->hangup = meta.hangup;
    out_info->console_session = meta.owned_console_session;
    return true;
}

bool DevPtsIsLocked(u32 pts_idx)
{
    if (pts_idx >= kMaxPtyPairs)
    {
        return true;
    }
    DevPtsLockGuard guard(g_devpts_lock);
    const DevPtsPairMeta& meta = g_pts_meta[pts_idx];
    return !meta.active || meta.pts_locked;
}

void DevPtsSelfTest()
{
    const u32 base_handles = DevPtsActiveHandleCount();
    const u32 base_ptys = PtyActiveCount();

    DevPtsHandle master_h = kInvalidDevPtsHandle;
    DevPtsHandle slave_h = kInvalidDevPtsHandle;
    u32 extra_slave_refs = 0u;
    bool session_attached = false;

    struct CleanupGuard
    {
        DevPtsHandle* master_ptr;
        DevPtsHandle* slave_ptr;
        u32* extra_refs_ptr;
        bool* attached_ptr;
        ~CleanupGuard()
        {
            if (*attached_ptr && master_ptr->IsValid())
            {
                (void)DevPtsDestroyTerminalSession(*master_ptr);
                *attached_ptr = false;
            }
            if (slave_ptr->IsValid())
            {
                while (*extra_refs_ptr > 0u)
                {
                    (void)DevPtsCloseHandle(*slave_ptr);
                    --(*extra_refs_ptr);
                }
                (void)DevPtsCloseHandle(*slave_ptr);
                *slave_ptr = kInvalidDevPtsHandle;
            }
            if (master_ptr->IsValid())
            {
                (void)DevPtsCloseHandle(*master_ptr);
                *master_ptr = kInvalidDevPtsHandle;
            }
        }
    };
    CleanupGuard cleanup{&master_h, &slave_h, &extra_slave_refs, &session_attached};

    // 1. Strict path parser checks.
    bool is_dir = false;
    u32 parsed_idx = kInvalidPtyId;
    if (!DevPtsParsePath("/dev/pts", &is_dir, &parsed_idx) || !is_dir ||
        !DevPtsParsePath("/dev/pts/0", &is_dir, &parsed_idx) || is_dir || parsed_idx != 0u ||
        !DevPtsParsePath("15", &is_dir, &parsed_idx) || is_dir || parsed_idx != 15u ||
        DevPtsParsePath("/dev/pts/01", &is_dir, &parsed_idx) || DevPtsParsePath("/dev/pts/-1", &is_dir, &parsed_idx) ||
        DevPtsParsePath("/dev/pts/..", &is_dir, &parsed_idx) ||
        DevPtsParsePath("/dev/pts/4294967296", &is_dir, &parsed_idx))
    {
        EmitSelfTestFail("parse");
        return;
    }

    // 2. Open /dev/ptmx, query TIOCGPTN, verify default locked slave rejects open.
    if (DevPtsOpenPtmx(100u, &master_h) != kDevPtsOk || !master_h.IsValid())
    {
        EmitSelfTestFail("open-ptmx");
        return;
    }

    u32 pts_id = kInvalidPtyId;
    if (DevPtsIoctl(master_h, kIoctlTiocgptn, &pts_id, sizeof(pts_id)) != kDevPtsOk || pts_id >= kMaxPtyPairs)
    {
        EmitSelfTestFail("tiocgptn");
        return;
    }

    u32 dir_ids[kMaxPtyPairs] = {};
    u32 dir_count = 0u;
    bool found_in_dir = false;
    if (DevPtsListDir(dir_ids, kMaxPtyPairs, &dir_count) != kDevPtsOk)
    {
        EmitSelfTestFail("list-dir");
        return;
    }
    for (u32 i = 0u; i < dir_count; ++i)
    {
        if (dir_ids[i] == pts_id)
        {
            found_in_dir = true;
            break;
        }
    }
    if (!found_in_dir)
    {
        EmitSelfTestFail("dir-entry");
        return;
    }

    if (DevPtsOpenPts(pts_id, 100u, &slave_h) != kDevPtsErrAcces)
    {
        EmitSelfTestFail("locked-open");
        return;
    }

    // 3. Unlock via TIOCSPTLCK(0), verify unprivileged foreign PID rejected, and open /dev/pts/<N>.
    u32 unlock_val = 0u;
    if (DevPtsIoctl(master_h, kIoctlTiocsptlck, &unlock_val, sizeof(unlock_val)) != kDevPtsOk ||
        DevPtsOpenPts(pts_id, 101u, &slave_h) != kDevPtsErrAcces ||
        DevPtsOpenPts(pts_id, 100u, &slave_h) != kDevPtsOk || !slave_h.IsValid())
    {
        EmitSelfTestFail("unlock-open");
        return;
    }

    // Master-only ioctl must fail with -ENOTTY on a slave handle.
    u32 dummy_pts = 0u;
    if (DevPtsIoctl(slave_h, kIoctlTiocgptn, &dummy_pts, sizeof(dummy_pts)) != kDevPtsErrNotty)
    {
        EmitSelfTestFail("kind-check");
        return;
    }

    // 4. I/O + FIONREAD + TCGETS/TCSETS + TIOCSWINSZ/TIOCGWINSZ (+ SIGWINCH).
    const u8 tx_msg[] = {'h', 'i', '\n'};
    u8 rx_buf[32] = {};
    u32 avail = 0u;
    if (DevPtsWrite(slave_h, tx_msg, sizeof(tx_msg)) != 3 ||
        DevPtsIoctl(master_h, kIoctlFionread, &avail, sizeof(avail)) != kDevPtsOk || avail != 4u ||
        DevPtsRead(master_h, rx_buf, sizeof(rx_buf)) != 4 || !BytesEqual(rx_buf, "hi\r\n", 4u))
    {
        EmitSelfTestFail("io-fionread");
        return;
    }

    PtyTermios saved_termios{};
    PtyTermios raw_termios = PtyMakeRawTermios();
    PtyTermios check_termios{};
    if (DevPtsIoctl(slave_h, kIoctlTcgets, &saved_termios, sizeof(saved_termios)) != kDevPtsOk ||
        DevPtsIoctl(slave_h, kIoctlTcsets, &raw_termios, sizeof(raw_termios)) != kDevPtsOk ||
        DevPtsIoctl(master_h, kIoctlTcgets, &check_termios, sizeof(check_termios)) != kDevPtsOk ||
        check_termios.lflag != 0u ||
        DevPtsIoctl(slave_h, kIoctlTcsets, &saved_termios, sizeof(saved_termios)) != kDevPtsOk)
    {
        EmitSelfTestFail("termios");
        return;
    }

    u32 winch_hits = 0u;
    auto on_winch = [](PtyId, const PtyWinsize&, void* ctx) { ++(*static_cast<u32*>(ctx)); };
    if (!PtyRegisterWinchCallback(pts_id, on_winch, &winch_hits))
    {
        EmitSelfTestFail("winch-reg");
        return;
    }
    DevPtsWinsize ws_set{42u, 132u, 0u, 0u};
    DevPtsWinsize ws_get{};
    if (DevPtsIoctl(master_h, kIoctlTiocswinsz, &ws_set, sizeof(ws_set)) != kDevPtsOk || winch_hits != 1u ||
        DevPtsIoctl(slave_h, kIoctlTiocgwinsz, &ws_get, sizeof(ws_get)) != kDevPtsOk ||
        ws_get.ws_row != static_cast<u16>(42u) || ws_get.ws_col != static_cast<u16>(132u))
    {
        EmitSelfTestFail("winsize");
        return;
    }
    (void)PtyRegisterWinchCallback(pts_id, nullptr, nullptr);

    // 5. Windowed-Terminal ConsoleMux connector.
    video::ConsoleSessionId mux_sid = video::kConsoleSessionInvalid;
    if (DevPtsCreateTerminalSession(master_h, "devpts-st", &mux_sid) != kDevPtsOk ||
        mux_sid == video::kConsoleSessionInvalid)
    {
        EmitSelfTestFail("mux-create");
        return;
    }
    session_attached = true;

    const u8 mux_msg[] = {'o', 'k', '\n'};
    char hist[32] = {};
    if (DevPtsWrite(slave_h, mux_msg, sizeof(mux_msg)) != 3 || DevPtsPumpSessionOutput(master_h) != 4 ||
        video::ConsoleMuxReadHistory(mux_sid, hist, sizeof(hist)) != 4u || !BytesEqual(hist, "ok\r\n", 4u))
    {
        EmitSelfTestFail("mux-pump");
        return;
    }
    if (DevPtsDestroyTerminalSession(master_h) != kDevPtsOk)
    {
        EmitSelfTestFail("mux-destroy");
        return;
    }
    session_attached = false;

    // 6. Dup refcount + last-ref EOF + stale-generation ABA rejection.
    DevPtsHandle dup_slave = kInvalidDevPtsHandle;
    if (DevPtsDupHandle(slave_h, &dup_slave) != kDevPtsOk || dup_slave != slave_h)
    {
        EmitSelfTestFail("dup");
        return;
    }
    extra_slave_refs = 1u;

    if (DevPtsCloseHandle(slave_h) != kDevPtsOk)
    {
        EmitSelfTestFail("close-dup-1");
        return;
    }
    extra_slave_refs = 0u;

    // Still live after first close (refcount == 1).
    if (DevPtsRead(master_h, rx_buf, sizeof(rx_buf)) != kDevPtsErrAgain)
    {
        EmitSelfTestFail("dup-still-live");
        return;
    }

    const DevPtsHandle stale_slave = slave_h;
    if (DevPtsCloseHandle(slave_h) != kDevPtsOk)
    {
        EmitSelfTestFail("close-dup-2");
        return;
    }
    slave_h = kInvalidDevPtsHandle;

    if (DevPtsRead(master_h, rx_buf, sizeof(rx_buf)) != 0 ||
        DevPtsRead(stale_slave, rx_buf, sizeof(rx_buf)) != kDevPtsErrBadf ||
        DevPtsCloseHandle(stale_slave) != kDevPtsErrBadf)
    {
        EmitSelfTestFail("eof-aba");
        return;
    }

    const DevPtsHandle stale_master = master_h;
    if (DevPtsCloseHandle(master_h) != kDevPtsOk)
    {
        EmitSelfTestFail("close-master");
        return;
    }
    master_h = kInvalidDevPtsHandle;

    if (DevPtsCloseHandle(stale_master) != kDevPtsErrBadf || DevPtsActiveHandleCount() != base_handles ||
        PtyActiveCount() != base_ptys)
    {
        EmitSelfTestFail("leak-check");
        return;
    }

    arch::SerialWrite("[devpts-selftest] PASS (ptmx+lock+parse+dir+io+ioctl+dup+aba+mux)\n");
}

} // namespace duetos::drivers::tty
