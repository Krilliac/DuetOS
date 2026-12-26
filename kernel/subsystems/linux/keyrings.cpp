/*
 * Linux kernel keyrings — v0.
 *
 * Real userland callers (sssd, krb5, gpg-agent, systemd's user
 * keyring) probe `add_key` / `request_key` / `keyctl` at startup.
 * v0 ships a minimal in-process keyring (per-Process, 16 slots) so
 * those probes get real keyref returns instead of -ENOSYS.
 *
 * Key model:
 *   - Each Process owns up to 16 keys: { id, type[16], description[64],
 *     payload[256] }.
 *   - id is a per-process serial (1..N), opaque to userland.
 *   - Special keyring sentinels:
 *       KEY_SPEC_THREAD_KEYRING    (-1) → caller's process keyring
 *       KEY_SPEC_PROCESS_KEYRING   (-2) → same
 *       KEY_SPEC_SESSION_KEYRING   (-3) → same
 *       KEY_SPEC_USER_KEYRING      (-4) → same
 *       KEY_SPEC_USER_SESSION      (-5) → same
 *       KEY_SPEC_GROUP_KEYRING     (-6) → same
 *   v0 collapses every keyring identity to "the caller's per-Process
 *   key store" — there's no real user / session / group model.
 *
 * Locking & lifecycle:
 *   - All reads and writes to `g_keyrings[]` serialize on `g_keyring_lock`
 *     (IRQ-save SpinLock). User-memory copies (`CopyFromUser`/`CopyToUser`)
 *     and diagnostic logging (`KLOG`) always happen outside
 *     `g_keyring_lock` using stack staging buffers.
 *   - Process teardown calls `LinuxKeyringReleaseProcess(pid)` from
 *     `TeardownProcessRuntimeResources`, scrubbing key payloads and returning
 *     the side-table slot to the pool.
 *
 * Sub-GAPs:
 *   - Permissions field (KEYCTL_SETPERM) honoured but flat — no
 *     real read-vs-write privilege.
 *   - keyctl_search across foreign keyrings refused.
 *   - Key types: only "user" and "logon" honored; "asymmetric" /
 *     "encrypted" return -EOPNOTSUPP.
 *   - 256-byte payload cap.
 *   - Cross-process key sharing not implemented.
 */

#include "subsystems/linux/syscall_internal.h"

#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sync/spinlock.h"

namespace duetos::subsystems::linux::internal
{

namespace
{

constexpr u32 kKeyringSlots = 16;
constexpr u32 kKeyTypeCap = 16;
constexpr u32 kKeyDescCap = 64;
constexpr u32 kKeyPayloadCap = 256;

// Per-process keyring slot. Lives on Process via a side-table
// (we don't grow Process for v0 — instead, allocate the table
// lazily on first add_key). Indexed by (pid, slot).
struct KeyEntry
{
    bool in_use;
    u8 _pad[3];
    u32 id;   // 1..N, per-process serial
    u32 perm; // POSSESSOR / USER / GROUP / OTHER bits, flat in v0
    u32 _pad2;
    char type[kKeyTypeCap];
    char desc[kKeyDescCap];
    u8 payload[kKeyPayloadCap];
    u32 payload_len;
};

// We don't add a member to Process; instead, use a global keyed-
// by-pid table. 32 entries cap, reclaimed on process teardown via
// LinuxKeyringReleaseProcess().
constexpr u32 kProcKeyringCap = 32;
struct ProcKeyring
{
    bool in_use;
    u8 _pad[3];
    u32 next_id;
    u64 pid;
    KeyEntry slots[kKeyringSlots];
};

ProcKeyring g_keyrings[kProcKeyringCap];
constinit sync::SpinLock g_keyring_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

void ScrubBytes(void* buf, u32 len)
{
    volatile u8* p = static_cast<volatile u8*>(buf);
    for (u32 i = 0; i < len; ++i)
        p[i] = 0;
}

void ScrubKeyEntryLocked(KeyEntry& e)
{
    ScrubBytes(e.payload, sizeof(e.payload));
    ScrubBytes(e.type, sizeof(e.type));
    ScrubBytes(e.desc, sizeof(e.desc));
    e.payload_len = 0;
    e.id = 0;
    e.perm = 0;
    e.in_use = false;
}

ProcKeyring* FindKeyringLocked(u64 pid)
{
    if (pid == 0)
        return nullptr;
    for (u32 i = 0; i < kProcKeyringCap; ++i)
    {
        if (g_keyrings[i].in_use && g_keyrings[i].pid == pid)
            return &g_keyrings[i];
    }
    return nullptr;
}

ProcKeyring* GetOrCreateKeyringLocked(u64 pid)
{
    if (pid == 0)
        return nullptr;
    ProcKeyring* existing = FindKeyringLocked(pid);
    if (existing != nullptr)
        return existing;
    for (u32 i = 0; i < kProcKeyringCap; ++i)
    {
        if (g_keyrings[i].in_use)
            continue;
        ProcKeyring& k = g_keyrings[i];
        k.in_use = true;
        k.next_id = 1;
        k.pid = pid;
        for (u32 j = 0; j < kKeyringSlots; ++j)
            ScrubKeyEntryLocked(k.slots[j]);
        return &k;
    }
    return nullptr;
}

bool TypeEqual(const char* a, const char* b)
{
    while (*a != '\0' && *b != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

void CopyStr(char* dst, u32 cap, const char* src)
{
    u32 i = 0;
    for (; i < cap - 1 && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

} // namespace

void LinuxKeyringReleaseProcess(u64 pid)
{
    if (pid == 0)
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
    for (u32 i = 0; i < kProcKeyringCap; ++i)
    {
        if (g_keyrings[i].in_use && g_keyrings[i].pid == pid)
        {
            for (u32 j = 0; j < kKeyringSlots; ++j)
                ScrubKeyEntryLocked(g_keyrings[i].slots[j]);
            g_keyrings[i].in_use = false;
            g_keyrings[i].pid = 0;
            g_keyrings[i].next_id = 0;
        }
    }
    sync::SpinLockRelease(g_keyring_lock, flags);
}

i64 DoAddKey(u64 user_type, u64 user_desc, u64 user_payload, u64 plen, u64 keyring)
{
    (void)keyring; // collapse all keyring sentinels to the caller's keyring
    char type[kKeyTypeCap]{};
    char desc[kKeyDescCap]{};
    u8 payload[kKeyPayloadCap]{};
    const auto type_copy = mm::CopyUserCString(type, sizeof(type), reinterpret_cast<const void*>(user_type));
    if (type_copy.status == mm::UserStringCopyStatus::Fault ||
        type_copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (type_copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    const auto desc_copy = mm::CopyUserCString(desc, sizeof(desc), reinterpret_cast<const void*>(user_desc));
    if (desc_copy.status == mm::UserStringCopyStatus::Fault ||
        desc_copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (desc_copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    if (plen > kKeyPayloadCap)
        return -7; // -E2BIG
    if (plen > 0)
    {
        if (user_payload == 0 || !mm::CopyFromUser(payload, reinterpret_cast<const void*>(user_payload), plen))
            return kEFAULT;
    }
    if (!TypeEqual(type, "user") && !TypeEqual(type, "logon"))
    {
        ScrubBytes(payload, sizeof(payload));
        return -95; // -EOPNOTSUPP
    }
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
    {
        ScrubBytes(payload, sizeof(payload));
        return kENOMEM;
    }

    bool table_full = false;
    bool inserted = false;
    u32 new_id = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
    ProcKeyring* k = GetOrCreateKeyringLocked(p->pid);
    if (k == nullptr)
    {
        table_full = true;
    }
    else
    {
        for (u32 i = 0; i < kKeyringSlots; ++i)
        {
            if (!k->slots[i].in_use)
            {
                KeyEntry& e = k->slots[i];
                e.in_use = true;
                e.id = k->next_id++;
                e.perm = 0x3F3F3F3F; // permissive default
                CopyStr(e.type, sizeof(e.type), type);
                CopyStr(e.desc, sizeof(e.desc), desc);
                for (u32 j = 0; j < plen; ++j)
                    e.payload[j] = payload[j];
                e.payload_len = static_cast<u32>(plen);
                new_id = e.id;
                inserted = true;
                break;
            }
        }
    }
    sync::SpinLockRelease(g_keyring_lock, flags);
    ScrubBytes(payload, sizeof(payload));

    if (table_full)
    {
        // Per-process keyring slot table saturated. The caller sees ENOMEM;
        // klog gets the first hit outside g_keyring_lock.
        KLOG_ONCE_WARN("subsystems/linux/keyrings", "per-process keyring table full");
        return kENOMEM;
    }
    if (!inserted)
        return -28; // -ENOSPC

    // The id only. add_key needs no capability, and type and description are
    // the caller's bytes: on COM1 a newline in them starts a line that reads
    // like the kernel's own, and a logon key's description names its secret.
    KLOG_DEBUG_V("subsystems/linux/keyrings", "key added, id", new_id);
    return new_id;
}

i64 DoRequestKey(u64 user_type, u64 user_desc, u64 user_callout, u64 dest_keyring)
{
    (void)user_callout;
    (void)dest_keyring;
    char type[kKeyTypeCap]{};
    char desc[kKeyDescCap]{};
    const auto type_copy = mm::CopyUserCString(type, sizeof(type), reinterpret_cast<const void*>(user_type));
    if (type_copy.status == mm::UserStringCopyStatus::Fault ||
        type_copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (type_copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    const auto desc_copy = mm::CopyUserCString(desc, sizeof(desc), reinterpret_cast<const void*>(user_desc));
    if (desc_copy.status == mm::UserStringCopyStatus::Fault ||
        desc_copy.status == mm::UserStringCopyStatus::BadArgument)
        return kEFAULT;
    if (desc_copy.status == mm::UserStringCopyStatus::NoTerminator)
        return kENAMETOOLONG;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return -126; // -ENOKEY

    i64 result = -126;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
    ProcKeyring* k = FindKeyringLocked(p->pid);
    if (k != nullptr)
    {
        for (u32 i = 0; i < kKeyringSlots; ++i)
        {
            if (k->slots[i].in_use && TypeEqual(k->slots[i].type, type) && TypeEqual(k->slots[i].desc, desc))
            {
                result = k->slots[i].id;
                break;
            }
        }
    }
    sync::SpinLockRelease(g_keyring_lock, flags);
    return result;
}

i64 DoKeyctl(u64 op, u64 a2, u64 a3, u64 a4, u64 /*a5*/)
{
    constexpr u64 kKeyctlGetKeyringId = 0;
    constexpr u64 kKeyctlJoinSession = 1;
    constexpr u64 kKeyctlUpdate = 2;
    constexpr u64 kKeyctlRevoke = 3;
    constexpr u64 kKeyctlChown = 4;
    constexpr u64 kKeyctlSetperm = 5;
    constexpr u64 kKeyctlDescribe = 6;
    constexpr u64 kKeyctlClear = 7;
    constexpr u64 kKeyctlLink = 8;
    constexpr u64 kKeyctlUnlink = 9;
    constexpr u64 kKeyctlSearch = 10;
    constexpr u64 kKeyctlRead = 11;
    constexpr u64 kKeyctlInstantiate = 12;
    constexpr u64 kKeyctlNegate = 13;
    constexpr u64 kKeyctlSetReqkey = 14;
    constexpr u64 kKeyctlSetTimeout = 15;
    constexpr u64 kKeyctlInvalidate = 21;
    constexpr u64 kKeyctlGetPersistent = 22;

    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return (op == kKeyctlGetKeyringId) ? kENOMEM : -126;
    const u64 pid = p->pid;

    if (op == kKeyctlGetKeyringId)
    {
        // Always returns a positive keyring id; v0 collapses every
        // sentinel onto a single per-process keyring.
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
        const bool ok = (GetOrCreateKeyringLocked(pid) != nullptr);
        sync::SpinLockRelease(g_keyring_lock, flags);
        if (!ok)
        {
            KLOG_ONCE_WARN("subsystems/linux/keyrings", "per-process keyring table full");
            return kENOMEM;
        }
        return 1;
    }

    if (op == kKeyctlClear)
    {
        i64 result = -126;
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
        ProcKeyring* k = FindKeyringLocked(pid);
        if (k != nullptr)
        {
            for (u32 i = 0; i < kKeyringSlots; ++i)
                ScrubKeyEntryLocked(k->slots[i]);
            result = 0;
        }
        sync::SpinLockRelease(g_keyring_lock, flags);
        return result;
    }

    if (op == kKeyctlInvalidate || op == kKeyctlRevoke || op == kKeyctlUnlink)
    {
        const u32 id = static_cast<u32>(a2);
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
        ProcKeyring* k = FindKeyringLocked(pid);
        i64 result = -126;
        if (k != nullptr)
        {
            for (u32 i = 0; i < kKeyringSlots; ++i)
            {
                if (k->slots[i].in_use && k->slots[i].id == id)
                {
                    ScrubKeyEntryLocked(k->slots[i]);
                    result = 0;
                    break;
                }
            }
        }
        sync::SpinLockRelease(g_keyring_lock, flags);
        return result;
    }

    if (op == kKeyctlRead)
    {
        const u32 id = static_cast<u32>(a2);
        const u64 user_buf = a3;
        const u64 buflen = a4;
        u8 staged[kKeyPayloadCap]{};
        u32 payload_len = 0;
        bool found = false;
        bool denied_logon = false;
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
        ProcKeyring* k = FindKeyringLocked(pid);
        if (k != nullptr)
        {
            for (u32 i = 0; i < kKeyringSlots; ++i)
            {
                if (k->slots[i].in_use && k->slots[i].id == id)
                {
                    const KeyEntry& e = k->slots[i];
                    // Linux "logon" keys are write-only from userspace:
                    // KEYCTL_READ must never disclose their payload (gm:s40:04).
                    if (TypeEqual(e.type, "logon"))
                    {
                        denied_logon = true;
                        break;
                    }
                    payload_len = (e.payload_len <= kKeyPayloadCap) ? e.payload_len : kKeyPayloadCap;
                    for (u32 j = 0; j < payload_len; ++j)
                        staged[j] = e.payload[j];
                    found = true;
                    break;
                }
            }
        }
        sync::SpinLockRelease(g_keyring_lock, flags);
        if (denied_logon)
            return kEACCES;
        if (!found)
            return -126;
        const u64 to_copy = (payload_len < buflen) ? payload_len : buflen;
        bool copy_ok = true;
        if (to_copy > 0 && user_buf != 0)
            copy_ok = mm::CopyToUser(reinterpret_cast<void*>(user_buf), staged, to_copy);
        ScrubBytes(staged, sizeof(staged));
        if (!copy_ok)
            return kEFAULT;
        return payload_len; // returns FULL length even if buffer too small (Linux contract)
    }

    if (op == kKeyctlDescribe)
    {
        const u32 id = static_cast<u32>(a2);
        const u64 user_buf = a3;
        const u64 buflen = a4;
        char out[kKeyDescCap + 32]{};
        u32 oi = 0;
        bool found = false;
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
        ProcKeyring* k = FindKeyringLocked(pid);
        if (k != nullptr)
        {
            for (u32 i = 0; i < kKeyringSlots; ++i)
            {
                if (k->slots[i].in_use && k->slots[i].id == id)
                {
                    // Format: "type;0;0;desc"
                    const KeyEntry& e = k->slots[i];
                    for (u32 j = 0; e.type[j] != '\0' && oi < sizeof(out) - 1; ++j)
                        out[oi++] = e.type[j];
                    if (oi < sizeof(out) - 5)
                    {
                        out[oi++] = ';';
                        out[oi++] = '0';
                        out[oi++] = ';';
                        out[oi++] = '0';
                        out[oi++] = ';';
                    }
                    for (u32 j = 0; e.desc[j] != '\0' && oi < sizeof(out) - 1; ++j)
                        out[oi++] = e.desc[j];
                    out[oi] = '\0';
                    found = true;
                    break;
                }
            }
        }
        sync::SpinLockRelease(g_keyring_lock, flags);
        if (!found)
            return -126;
        const u64 to_copy = (oi + 1 < buflen) ? (oi + 1) : buflen;
        if (to_copy > 0 && user_buf != 0)
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), out, to_copy))
                return kEFAULT;
        return oi + 1;
    }

    if (op == kKeyctlUpdate)
    {
        const u32 id = static_cast<u32>(a2);
        const u64 user_payload = a3;
        const u64 plen = a4;
        if (plen > kKeyPayloadCap)
            return -7;
        u8 buf[kKeyPayloadCap]{};
        if (plen > 0)
        {
            if (user_payload == 0 || !mm::CopyFromUser(buf, reinterpret_cast<const void*>(user_payload), plen))
                return kEFAULT;
        }
        i64 result = -126;
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
        ProcKeyring* k = FindKeyringLocked(pid);
        if (k != nullptr)
        {
            for (u32 i = 0; i < kKeyringSlots; ++i)
            {
                if (k->slots[i].in_use && k->slots[i].id == id)
                {
                    ScrubBytes(k->slots[i].payload, sizeof(k->slots[i].payload));
                    for (u32 j = 0; j < plen; ++j)
                        k->slots[i].payload[j] = buf[j];
                    k->slots[i].payload_len = static_cast<u32>(plen);
                    result = 0;
                    break;
                }
            }
        }
        sync::SpinLockRelease(g_keyring_lock, flags);
        ScrubBytes(buf, sizeof(buf));
        return result;
    }

    if (op == kKeyctlSetperm)
    {
        const u32 id = static_cast<u32>(a2);
        const u32 perm = static_cast<u32>(a3);
        i64 result = -126;
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
        ProcKeyring* k = FindKeyringLocked(pid);
        if (k != nullptr)
        {
            for (u32 i = 0; i < kKeyringSlots; ++i)
            {
                if (k->slots[i].in_use && k->slots[i].id == id)
                {
                    k->slots[i].perm = perm;
                    result = 0;
                    break;
                }
            }
        }
        sync::SpinLockRelease(g_keyring_lock, flags);
        return result;
    }

    if (op == kKeyctlChown || op == kKeyctlLink || op == kKeyctlSetTimeout || op == kKeyctlSetReqkey ||
        op == kKeyctlInstantiate || op == kKeyctlNegate || op == kKeyctlJoinSession || op == kKeyctlGetPersistent)
    {
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
        const bool exists = (FindKeyringLocked(pid) != nullptr);
        sync::SpinLockRelease(g_keyring_lock, flags);
        return exists ? 0 : -126; // accept-as-noop when caller owns a keyring
    }

    if (op == kKeyctlSearch)
    {
        // search a keyring for a key matching (type, desc); v0 only
        // searches the per-process keyring and ignores `keyring` arg.
        char type[kKeyTypeCap]{};
        char desc[kKeyDescCap]{};
        if (a2 != 0)
        {
            const auto type_copy = mm::CopyUserCString(type, sizeof(type), reinterpret_cast<const void*>(a2));
            if (!type_copy.ok())
                return (type_copy.status == mm::UserStringCopyStatus::NoTerminator) ? kENAMETOOLONG : kEFAULT;
        }
        if (a3 != 0)
        {
            const auto desc_copy = mm::CopyUserCString(desc, sizeof(desc), reinterpret_cast<const void*>(a3));
            if (!desc_copy.ok())
                return (desc_copy.status == mm::UserStringCopyStatus::NoTerminator) ? kENAMETOOLONG : kEFAULT;
        }
        i64 result = -126;
        const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
        ProcKeyring* k = FindKeyringLocked(pid);
        if (k != nullptr)
        {
            for (u32 i = 0; i < kKeyringSlots; ++i)
            {
                if (k->slots[i].in_use && TypeEqual(k->slots[i].type, type) && TypeEqual(k->slots[i].desc, desc))
                {
                    result = k->slots[i].id;
                    break;
                }
            }
        }
        sync::SpinLockRelease(g_keyring_lock, flags);
        return result;
    }

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_keyring_lock);
    const bool exists = (FindKeyringLocked(pid) != nullptr);
    sync::SpinLockRelease(g_keyring_lock, flags);
    return exists ? -22 : -126; // -EINVAL / -ENOKEY
}

} // namespace duetos::subsystems::linux::internal
