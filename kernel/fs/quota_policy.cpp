#include "fs/quota_policy.h"

#include "fs/quota_bridge.h"
#include "fs/quota_hooks.h"

#ifndef DUETOS_HOST_TEST
#include "sync/spinlock.h"
#endif

namespace duetos::fs::quota
{

namespace
{

constexpr u32 kPolicyVolumeBase = 0x44510000u;
// The engine wants a volume capacity; the volume's own free space is the real
// ceiling, so these are only "far more than any volume holds".
constexpr u64 kPolicyTotalBlocks = 1ull << 40;
constexpr u64 kPolicyTotalInodes = 1ull << 32;
constexpr u64 kTicksPerSecond = 100u;

struct Slot
{
    QuotaPolicyMount view;
    bool mounted;
    FsType fs_type;
    u32 handle;
    u32 mount_seq; // the registry's id of the mount this describes
};

// Blocks of files that are unlinked but still open, per limited user of one
// FAT32 volume. An attached quota counts them (they take space); the usage kept
// across a detach or a reboot does not, because nothing would refund it then.
struct OpenOrphans
{
    u32 count = 0;
    u32 uid[kQuotaPolicyMaxUsers] = {};
    u64 blocks[kQuotaPolicyMaxUsers] = {};

    u64 Of(u32 who) const
    {
        for (u32 i = 0; i < count; ++i)
        {
            if (uid[i] == who)
            {
                return blocks[i];
            }
        }
        return 0;
    }
};

constinit Slot g_slots[kQuotaPolicyMaxMounts] = {};

#ifndef DUETOS_HOST_TEST
// A spinlock, not a sleeping mutex: the first mounts (/run, /tmp) happen
// before the scheduler has a task to put to sleep. Nothing under it sleeps.
constinit sync::SpinLock g_policy_lock{};
using PolicyGuard = sync::SpinLockGuard;
#define QUOTA_POLICY_GUARD(name) PolicyGuard name(g_policy_lock)
#else
// Host tests drive the policy from one thread.
struct PolicyGuard
{
    PolicyGuard() {}
};
#define QUOTA_POLICY_GUARD(name) PolicyGuard name
#endif

u32 TextLen(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

bool SameText(const char* a, const char* b)
{
    u32 i = 0;
    while (a[i] != '\0' && a[i] == b[i])
    {
        ++i;
    }
    return a[i] == b[i];
}

// A mount point the settings file can hold: absolute, fits, no whitespace.
bool ValidPolicyMount(const char* mp)
{
    if (mp == nullptr || mp[0] != '/')
    {
        return false;
    }
    for (u32 i = 0; i < sizeof(QuotaPolicyMount::mount_point); ++i)
    {
        if (mp[i] == '\0')
        {
            return true;
        }
        if (mp[i] == ' ' || mp[i] == '\n' || mp[i] == '\r' || mp[i] == '\t')
        {
            return false;
        }
    }
    return false;
}

Slot* FindSlot(const char* mp)
{
    for (Slot& s : g_slots)
    {
        if (s.view.mount_point[0] != '\0' && SameText(s.view.mount_point, mp))
        {
            return &s;
        }
    }
    return nullptr;
}

Slot* FindOrAddSlot(const char* mp)
{
    if (Slot* s = FindSlot(mp))
    {
        return s;
    }
    for (Slot& s : g_slots)
    {
        if (s.view.mount_point[0] == '\0')
        {
            s = Slot{};
            const u32 n = TextLen(mp);
            for (u32 i = 0; i <= n; ++i)
            {
                s.view.mount_point[i] = mp[i];
            }
            return &s;
        }
    }
    return nullptr;
}

// A slot with neither a mount nor settings holds nothing worth keeping.
void DropIfIdle(Slot& s)
{
    if (!s.mounted && !s.view.configured)
    {
        s = Slot{};
    }
}

// Policy lock held: the users `CountOrphans` then asks the volume about.
void NoteUsers(const Slot& s, OpenOrphans* out)
{
    out->count = s.view.user_count;
    for (u32 i = 0; i < out->count; ++i)
    {
        out->uid[i] = s.view.users[i].uid;
    }
}

// Policy lock not held: this may wait for the volume lock.
void CountOrphans(u32 fat32_index, OpenOrphans* out)
{
    for (u32 i = 0; i < out->count; ++i)
    {
        out->blocks[i] = QuotaPolicyOrphanBlocks(fat32_index, out->uid[i]);
    }
}

Slot* LookupSlot(const char* mp)
{
    QUOTA_POLICY_GUARD(guard);
    return (mp != nullptr) ? FindSlot(mp) : nullptr;
}

// Policy lock not held. Slots are static, so `s` stays valid; the caller checks
// again what it describes once it holds the lock.
//
// GAP: the count and the caller's lock hold are two steps. When the last handle
// of an unlinked file closes in between, a detach subtracts blocks that were
// refunded already (the kept usage is too low by that file) and an attach
// charges blocks nobody refunds any more (too high). When an open file is
// unlinked in between, a detach keeps its blocks, which nobody refunds later
// (too high) - revisit when usage can be recounted from per-file owners.
OpenOrphans OrphansOn(const Slot* s)
{
    OpenOrphans open{};
    u32 index = 0;
    if (s != nullptr)
    {
        QUOTA_POLICY_GUARD(guard);
        if (s->mounted && s->fs_type == FsType::Fat32)
        {
            NoteUsers(*s, &open);
            index = s->handle;
        }
    }
    CountOrphans(index, &open);
    return open;
}

u64 LessOrphans(u64 blocks, u64 orphans)
{
    return (blocks > orphans) ? blocks - orphans : 0ull;
}

bool Supported(FsType t)
{
    return t == FsType::RamVol || t == FsType::Fat32;
}

u32 VolumeIdOf(const Slot& s)
{
    return kPolicyVolumeBase + static_cast<u32>(&s - g_slots);
}

// The wall-clock second a running grace timer ends, computed once per engine
// deadline so the saved text does not change while nothing happens.
void SyncGrace(bool active, u64 deadline, u64 wall, u64* until, u64* tick)
{
    if (!active)
    {
        *until = 0;
        *tick = 0;
        return;
    }
    if (*until != 0 && *tick == deadline)
    {
        return;
    }
    const u64 now = QuotaPolicyNow();
    *until = wall + (deadline > now ? (deadline - now) / kTicksPerSecond : 0ull);
    *tick = deadline;
}

// A saved wall-clock end as an engine deadline, 0 when none was running.
// Clamped to one period, so a clock set backwards cannot stretch the grace.
u64 GraceDeadline(u64 until, u64 wall, u64 now)
{
    if (until == 0)
    {
        return 0;
    }
    constexpr u64 kPeriod = kQuotaPolicyGraceTicks / kTicksPerSecond;
    u64 left = (until > wall) ? until - wall : 0ull;
    left = (left > kPeriod) ? kPeriod : left;
    const u64 deadline = now + left * kTicksPerSecond;
    return (deadline != 0) ? deadline : 1ull;
}

// The engine's timers do not survive a boot or a detach; put them back.
void RestoreGrace(u32 vid, QuotaPolicyUser& u, u64 wall)
{
    const u64 now = QuotaPolicyNow();
    u.block_grace_tick = GraceDeadline(u.block_grace_until, wall, now);
    u.inode_grace_tick = GraceDeadline(u.inode_grace_until, wall, now);
    (void)QuotaRestoreGrace(vid, u.uid, u.block_grace_tick, u.inode_grace_tick);
}

void SyncUsage(Slot& s, u64 wall)
{
    if (!s.view.attached)
    {
        return;
    }
    for (u32 i = 0; i < s.view.user_count; ++i)
    {
        QuotaPolicyUser& u = s.view.users[i];
        QuotaEntry entry{};
        if (QuotaQuery(s.view.volume_id, u.uid, &entry) == QuotaStatus::Ok)
        {
            u.blocks_used = entry.blocks_used;
            u.inodes_used = entry.inodes_used;
            SyncGrace(entry.block_grace_active, entry.block_grace_deadline, wall, &u.block_grace_until,
                      &u.block_grace_tick);
            SyncGrace(entry.inode_grace_active, entry.inode_grace_deadline, wall, &u.inode_grace_until,
                      &u.inode_grace_tick);
        }
    }
}

bool ApplyLimit(const Slot& s, const QuotaPolicyUser& u)
{
    return QuotaSetLimit(s.view.volume_id, u.uid, u.block_soft, u.block_hard, u.inode_soft, u.inode_hard) ==
           QuotaStatus::Ok;
}

QuotaPolicyStatus Attach(Slot& s, u64 wall, const OpenOrphans& open)
{
    if (!s.view.configured || !s.mounted || s.view.attached)
    {
        return QuotaPolicyStatus::Ok;
    }
    if (!Supported(s.fs_type))
    {
        return QuotaPolicyStatus::Unsupported;
    }
    const u32 vid = VolumeIdOf(s);
    if (QuotaInitVolume(vid, kPolicyTotalBlocks, kPolicyTotalInodes, kQuotaPolicyGraceTicks, kQuotaPolicyGraceTicks) !=
        QuotaStatus::Ok)
    {
        return QuotaPolicyStatus::Full;
    }
    // A RamVol starts empty every boot and at every mount, so only a disk
    // volume's saved usage describes files that still exist.
    if (s.fs_type == FsType::Fat32)
    {
        for (u32 i = 0; i < s.view.user_count; ++i)
        {
            const QuotaPolicyUser& u = s.view.users[i];
            // Charged before the limits go on, so a user already over still
            // gets their usage back.
            const u64 blocks = u.blocks_used + open.Of(u.uid);
            if (QuotaCharge(vid, u.uid, blocks, u.inodes_used, QuotaPolicyNow()) != QuotaStatus::Ok)
            {
                (void)QuotaRemoveVolume(vid);
                return QuotaPolicyStatus::Full;
            }
        }
    }
    s.view.volume_id = vid;
    for (u32 i = 0; i < s.view.user_count; ++i)
    {
        (void)ApplyLimit(s, s.view.users[i]);
        if (s.fs_type == FsType::Fat32)
        {
            RestoreGrace(vid, s.view.users[i], wall);
        }
    }
    // Bound last: nothing is charged against a volume without its limits.
    if (QuotaBridgeRegisterMount(s.fs_type, s.handle, vid, kQuotaDefaultBlockSize, true, s.view.mount_point) !=
        QuotaStatus::Ok)
    {
        (void)QuotaRemoveVolume(vid);
        return QuotaPolicyStatus::Busy;
    }
    s.view.attached = true;
    return QuotaPolicyStatus::Ok;
}

void Detach(Slot& s, u64 wall, const OpenOrphans& open)
{
    if (!s.view.attached)
    {
        return;
    }
    SyncUsage(s, wall);
    for (u32 i = 0; i < s.view.user_count; ++i)
    {
        QuotaPolicyUser& u = s.view.users[i];
        u.blocks_used = LessOrphans(u.blocks_used, open.Of(u.uid));
    }
    (void)QuotaBridgeUnregisterVolume(s.view.volume_id);
    (void)QuotaRemoveVolume(s.view.volume_id);
    s.view.attached = false;
}

// ----- hooks ---------------------------------------------------------------

// Kernel system-file writes (including the quota file itself) are never charged
// or refused. Only a caller holding the volume lock may ask, and only it passes
// `volume` (fs/quota_hooks.h).
bool InSystemWrite(const QuotaHookTarget& target)
{
    return target.volume != nullptr && QuotaPolicySystemWrite(target.volume);
}

// The enforced quota volume behind `target`, or kQuotaInvalidVolumeId.
u32 HookVolume(const QuotaHookTarget& target, u32* out_block_size)
{
    if (QuotaBridgeMountCount() == 0u || InSystemWrite(target))
    {
        return kQuotaInvalidVolumeId;
    }
    const FsType fs = (target.backend == QuotaHookBackend::Fat32) ? FsType::Fat32 : FsType::RamVol;
    const u32 handle = (target.volume != nullptr) ? QuotaPolicyFat32Index(target.volume) : target.handle;
    bool enforced = false;
    const u32 vid = QuotaBridgeLookupVolumeId(fs, handle, out_block_size, &enforced);
    return enforced ? vid : kQuotaInvalidVolumeId;
}

bool HookActive(const QuotaHookTarget& target)
{
    u32 bs = 0u;
    return HookVolume(target, &bs) != kQuotaInvalidVolumeId;
}

bool HookCharge(const QuotaHookTarget& target, u32 inodes, u64 old_bytes, u64 new_bytes, u32* out_uid)
{
    const u32 uid = InSystemWrite(target) ? kQuotaNoUid : QuotaPolicyCallerUid();
    if (out_uid != nullptr)
    {
        *out_uid = uid;
    }
    if (uid == kQuotaNoUid)
    {
        return true; // a kernel task or system write is never charged or refused
    }
    u32 bs = 0u;
    const u32 vid = HookVolume(target, &bs);
    if (vid == kQuotaInvalidVolumeId)
    {
        return true;
    }
    const u64 before = QuotaBytesToBlocks(old_bytes, bs);
    const u64 after = QuotaBytesToBlocks(new_bytes, bs);
    const u64 blocks = (after > before) ? after - before : 0ull;
    if (blocks == 0ull && inodes == 0u)
    {
        return true;
    }
    const QuotaStatus st = QuotaCharge(vid, uid, blocks, inodes, QuotaPolicyNow());
    // NotTracked: the quota was taken off since HookVolume looked it up.
    return st == QuotaStatus::Ok || st == QuotaStatus::NotTracked;
}

void HookRelease(const QuotaHookTarget& target, u32 uid, u32 inodes, u64 old_bytes, u64 new_bytes)
{
    u32 bs = 0u;
    const u32 vid = HookVolume(target, &bs);
    if (vid == kQuotaInvalidVolumeId)
    {
        return;
    }
    if (uid == kQuotaCallerUid)
    {
        uid = QuotaPolicyCallerUid();
    }
    if (uid == kQuotaNoUid)
    {
        return;
    }
    QuotaEntry entry{};
    if (QuotaQuery(vid, uid, &entry) != QuotaStatus::Ok)
    {
        return;
    }
    const u64 before = QuotaBytesToBlocks(old_bytes, bs);
    const u64 after = QuotaBytesToBlocks(new_bytes, bs);
    u64 blocks = (before > after) ? before - after : 0ull;
    // Capped: a file that predates the quota was never charged, and the engine
    // refuses the whole refund on underflow.
    blocks = (blocks < entry.blocks_used) ? blocks : entry.blocks_used;
    const u64 files = (inodes < entry.inodes_used) ? inodes : entry.inodes_used;
    (void)QuotaRelease(vid, uid, blocks, files);
}

constexpr QuotaHookTable kHookTable = {&HookActive, &HookCharge, &HookRelease};

// ----- text format ---------------------------------------------------------

struct TextOut
{
    char* dst;
    u32 cap;
    u32 len;
    bool overflow;

    void Ch(char c)
    {
        if (len < cap)
        {
            dst[len++] = c;
        }
        else
        {
            overflow = true;
        }
    }
    void Str(const char* s)
    {
        while (*s != '\0')
        {
            Ch(*s++);
        }
    }
    void Num(u64 v)
    {
        char digits[20];
        u32 n = 0;
        do
        {
            digits[n++] = static_cast<char>('0' + static_cast<u32>(v % 10ull));
            v /= 10ull;
        } while (v != 0ull);
        Ch(' ');
        while (n != 0u)
        {
            Ch(digits[--n]);
        }
    }
};

// " <decimal>" at text[*pos]. Refuses a missing digit and u64 overflow.
bool ReadNum(const char* text, u32 len, u32* pos, u64* out)
{
    u32 p = *pos;
    if (p >= len || text[p] != ' ')
    {
        return false;
    }
    ++p;
    u64 v = 0;
    bool any = false;
    while (p < len && text[p] >= '0' && text[p] <= '9')
    {
        const u64 d = static_cast<u64>(text[p] - '0');
        if (v > (~0ull - d) / 10ull)
        {
            return false;
        }
        v = v * 10ull + d;
        any = true;
        ++p;
    }
    *pos = p;
    *out = v;
    return any;
}

// Walk the settings text; with `apply` false only validate it.
bool WalkText(const char* text, u32 len, bool apply)
{
    static constexpr char kMagic[] = "DQ1\n";
    constexpr u32 kMagicLen = sizeof(kMagic) - 1u;
    if (text == nullptr || len < kMagicLen)
    {
        return false;
    }
    for (u32 i = 0; i < kMagicLen; ++i)
    {
        if (text[i] != kMagic[i])
        {
            return false;
        }
    }
    u32 pos = kMagicLen;
    u32 mounts = 0;
    u32 users = 0;
    Slot* slot = nullptr;
    while (pos < len)
    {
        const char tag = text[pos++];
        if (tag == 'v')
        {
            char mp[sizeof(QuotaPolicyMount::mount_point)] = {};
            if (pos >= len || text[pos++] != ' ')
            {
                return false;
            }
            u32 n = 0;
            while (pos < len && text[pos] != '\n' && n + 1u < sizeof(mp))
            {
                mp[n++] = text[pos++];
            }
            if (!ValidPolicyMount(mp) || ++mounts > kQuotaPolicyMaxMounts)
            {
                return false;
            }
            users = 0;
            if (apply)
            {
                slot = FindOrAddSlot(mp);
                if (slot != nullptr)
                {
                    slot->view.configured = true;
                    slot->view.user_count = 0;
                }
            }
        }
        else if (tag == 'u')
        {
            u64 f[9] = {};
            for (u64& v : f)
            {
                if (!ReadNum(text, len, &pos, &v))
                {
                    return false;
                }
            }
            const bool soft_over_hard = (f[2] != 0 && f[1] > f[2]) || (f[4] != 0 && f[3] > f[4]);
            if (mounts == 0u || ++users > kQuotaPolicyMaxUsers || f[0] >= kQuotaNoUid || soft_over_hard)
            {
                return false;
            }
            if (apply && slot != nullptr)
            {
                QuotaPolicyUser& u = slot->view.users[slot->view.user_count++];
                u = QuotaPolicyUser{};
                u.uid = static_cast<u32>(f[0]);
                u.block_soft = f[1];
                u.block_hard = f[2];
                u.inode_soft = f[3];
                u.inode_hard = f[4];
                u.blocks_used = f[5];
                u.inodes_used = f[6];
                u.block_grace_until = f[7];
                u.inode_grace_until = f[8];
            }
        }
        else
        {
            return false;
        }
        if (pos >= len || text[pos++] != '\n')
        {
            return false;
        }
    }
    return true;
}

} // namespace

void QuotaPolicyInit()
{
    g_quota_hooks = &kHookTable;
}

QuotaPolicyStatus QuotaPolicyEnable(const char* mount_point)
{
    if (!ValidPolicyMount(mount_point))
    {
        return QuotaPolicyStatus::BadArg;
    }
    QuotaPolicyInit();
    // Before the guard: the RTC is slow, the volume lock sleeps, and the guard
    // is a spinlock.
    const u64 wall = QuotaPolicyWallSeconds();
    const OpenOrphans open = OrphansOn(LookupSlot(mount_point));
    QUOTA_POLICY_GUARD(guard);
    Slot* s = FindOrAddSlot(mount_point);
    if (s == nullptr)
    {
        return QuotaPolicyStatus::Full;
    }
    const bool was_configured = s->view.configured;
    s->view.configured = true;
    const QuotaPolicyStatus st = Attach(*s, wall, open);
    if (st != QuotaPolicyStatus::Ok && !was_configured)
    {
        s->view.configured = false;
        DropIfIdle(*s);
    }
    return st;
}

QuotaPolicyStatus QuotaPolicyDisable(const char* mount_point)
{
    const u64 wall = QuotaPolicyWallSeconds();
    QUOTA_POLICY_GUARD(guard);
    Slot* s = (mount_point != nullptr) ? FindSlot(mount_point) : nullptr;
    if (s == nullptr || !s->view.configured)
    {
        return QuotaPolicyStatus::NotEnabled;
    }
    Detach(*s, wall, OpenOrphans{}); // the usage is forgotten
    s->view.configured = false;
    s->view.user_count = 0;
    DropIfIdle(*s);
    return QuotaPolicyStatus::Ok;
}

QuotaPolicyStatus QuotaPolicySetLimit(const char* mount_point, u32 uid, u64 soft_bytes, u64 hard_bytes, u64 inode_soft,
                                      u64 inode_hard)
{
    const u64 soft = QuotaBytesToBlocks(soft_bytes, kQuotaDefaultBlockSize);
    const u64 hard = QuotaBytesToBlocks(hard_bytes, kQuotaDefaultBlockSize);
    if (uid >= kQuotaNoUid || (hard != 0 && soft > hard) || (inode_hard != 0 && inode_soft > inode_hard))
    {
        return QuotaPolicyStatus::BadArg;
    }
    QUOTA_POLICY_GUARD(guard);
    Slot* s = (mount_point != nullptr) ? FindSlot(mount_point) : nullptr;
    if (s == nullptr || !s->view.configured)
    {
        return QuotaPolicyStatus::NotEnabled;
    }
    QuotaPolicyUser* user = nullptr;
    for (u32 i = 0; i < s->view.user_count; ++i)
    {
        if (s->view.users[i].uid == uid)
        {
            user = &s->view.users[i];
        }
    }
    if (user == nullptr)
    {
        if (s->view.user_count >= kQuotaPolicyMaxUsers)
        {
            return QuotaPolicyStatus::Full;
        }
        user = &s->view.users[s->view.user_count++];
        *user = QuotaPolicyUser{};
        user->uid = uid;
    }
    user->block_soft = soft;
    user->block_hard = hard;
    user->inode_soft = inode_soft;
    user->inode_hard = inode_hard;
    if (s->view.attached && !ApplyLimit(*s, *user))
    {
        return QuotaPolicyStatus::Full;
    }
    return QuotaPolicyStatus::Ok;
}

void QuotaPolicyOnMount(const char* mount_point, FsType fs_type, u32 block_handle, u32 mount_seq)
{
    if (!ValidPolicyMount(mount_point))
    {
        return;
    }
    const u64 wall = QuotaPolicyWallSeconds();
    // Again from the start whenever another report got in between the two holds
    // of the lock; each further round needs one more mount.
    for (;;)
    {
        OpenOrphans open{};
        bool replaces = false;
        u32 replaced_seq = 0;
        {
            QUOTA_POLICY_GUARD(guard);
            if (const Slot* s = FindSlot(mount_point))
            {
                replaces = s->mounted && s->mount_seq != mount_seq;
                replaced_seq = s->mount_seq;
                NoteUsers(*s, &open);
            }
        }
        if (replaces)
        {
            if (static_cast<i32>(mount_seq - replaced_seq) < 0)
            {
                return; // overtaken by a newer mount
            }
            QuotaPolicyOnUmount(mount_point, replaced_seq);
            continue;
        }
        if (fs_type == FsType::Fat32)
        {
            CountOrphans(block_handle, &open);
        }
        QUOTA_POLICY_GUARD(guard);
        Slot* s = FindOrAddSlot(mount_point);
        if (s == nullptr)
        {
            return;
        }
        if (s->mounted && s->mount_seq != mount_seq)
        {
            continue; // reported while the orphans were counted
        }
        s->mounted = true;
        s->fs_type = fs_type;
        s->handle = block_handle;
        s->mount_seq = mount_seq;
        (void)Attach(*s, wall, open);
        return;
    }
}

void QuotaPolicyOnUmount(const char* mount_point, u32 mount_seq)
{
    const u64 wall = QuotaPolicyWallSeconds();
    const OpenOrphans open = OrphansOn(LookupSlot(mount_point));
    QUOTA_POLICY_GUARD(guard);
    Slot* s = (mount_point != nullptr) ? FindSlot(mount_point) : nullptr;
    if (s == nullptr || !s->mounted || s->mount_seq != mount_seq)
    {
        return; // replaced already, or not reported yet (the mount rechecks)
    }
    Detach(*s, wall, open);
    s->mounted = false;
    DropIfIdle(*s);
}

bool QuotaPolicyAnyConfigured()
{
    QUOTA_POLICY_GUARD(guard);
    for (const Slot& s : g_slots)
    {
        if (s.view.configured)
        {
            return true;
        }
    }
    return false;
}

bool QuotaPolicyGet(u32 index, QuotaPolicyMount* out)
{
    if (out == nullptr || !QuotaPolicyAnyConfigured())
    {
        return false; // before the slow clock read
    }
    const u64 wall = QuotaPolicyWallSeconds();
    QUOTA_POLICY_GUARD(guard);
    for (Slot& s : g_slots)
    {
        if (s.view.mount_point[0] == '\0' || !s.view.configured)
        {
            continue;
        }
        if (index == 0u)
        {
            SyncUsage(s, wall);
            *out = s.view;
            return true;
        }
        --index;
    }
    return false;
}

u32 QuotaPolicySerialize(char* out, u32 cap)
{
    if (out == nullptr)
    {
        return 0;
    }
    TextOut w{out, cap, 0, false};
    w.Str("DQ1\n");
    if (!QuotaPolicyAnyConfigured())
    {
        return w.overflow ? 0u : w.len; // before the slow clock read
    }
    const u64 wall = QuotaPolicyWallSeconds();
    for (Slot& s : g_slots)
    {
        // One mount at a time: counting the orphans may sleep, so it happens
        // between two holds of the lock. A file closed in between makes this
        // text a little low until the next flush.
        const OpenOrphans open = OrphansOn(&s);
        QUOTA_POLICY_GUARD(guard);
        if (!s.view.configured)
        {
            continue;
        }
        SyncUsage(s, wall);
        w.Str("v ");
        w.Str(s.view.mount_point);
        w.Ch('\n');
        for (u32 i = 0; i < s.view.user_count; ++i)
        {
            const QuotaPolicyUser& u = s.view.users[i];
            w.Ch('u');
            w.Num(u.uid);
            w.Num(u.block_soft);
            w.Num(u.block_hard);
            w.Num(u.inode_soft);
            w.Num(u.inode_hard);
            w.Num(s.view.attached ? LessOrphans(u.blocks_used, open.Of(u.uid)) : u.blocks_used);
            w.Num(u.inodes_used);
            w.Num(u.block_grace_until);
            w.Num(u.inode_grace_until);
            w.Ch('\n');
        }
    }
    return w.overflow ? 0u : w.len;
}

bool QuotaPolicyParse(const char* text, u32 len)
{
    QuotaPolicyInit();
    const u64 wall = QuotaPolicyWallSeconds();
    QUOTA_POLICY_GUARD(guard);
    if (!WalkText(text, len, false))
    {
        return false;
    }
    for (Slot& s : g_slots)
    {
        Detach(s, wall, OpenOrphans{}); // replaced by the text
        s.view.configured = false;
        s.view.user_count = 0;
        DropIfIdle(s);
    }
    (void)WalkText(text, len, true);
    for (Slot& s : g_slots)
    {
        (void)Attach(s, wall, OpenOrphans{}); // boot: no program has run yet
    }
    return true;
}

void QuotaPolicyResetAll()
{
    QUOTA_POLICY_GUARD(guard);
    for (Slot& s : g_slots)
    {
        Detach(s, 0u, OpenOrphans{}); // the slot is wiped, so no saved time is needed
        s = Slot{};
    }
}

} // namespace duetos::fs::quota
