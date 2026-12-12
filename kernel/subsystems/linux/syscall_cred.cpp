/*
 * DuetOS — Linux ABI: credential handlers.
 *
 * Sibling TU of syscall.cpp. Houses the get/set uid/gid/euid/egid
 * /resuid/resgid/fsuid/fsgid + groups + POSIX capabilities entry
 * points. v0 has no Linux-style user account model: every uid/gid
 * is 0, the group list and the Linux capability sets are empty.
 * Getters report that state. Setters succeed only for requests
 * that leave it unchanged and return -EPERM for anything else, so
 * no caller is told a privilege drop happened when it did not.
 *
 * The dispatcher in syscall.cpp calls these via the
 * `internal::Do*` declarations in syscall_internal.h.
 */

#include "subsystems/linux/syscall_internal.h"

#include "mm/address_space.h"
#include "mm/paging.h"

namespace duetos::subsystems::linux::internal
{

// getuid / getgid / geteuid / getegid: DuetOS doesn't have a user-
// account model yet. Returning 0 satisfies musl's libc.a startup
// without misleading it: programs that check for root will see
// "yes you're root," which is consistent with "there are no
// privilege boundaries here."
i64 DoGetUid()
{
    return 0;
}
i64 DoGetGid()
{
    return 0;
}
i64 DoGetEuid()
{
    return 0;
}
i64 DoGetEgid()
{
    return 0;
}

// setuid / setgid / setreuid / setregid / setresuid / setresgid:
// v0 has no per-task Linux credentials: every id is 0 and nothing
// can store another value. A request that keeps every id at 0 is a
// real no-op and succeeds. Any other request is refused with -EPERM
// instead of reporting a drop that never happened: a privsep daemon
// that calls setuid(65534) and gets 0 believes it shed privilege
// while it still runs with its full DuetOS cap set. -EPERM makes it
// fail closed (the documented setuid failure every caller checks).
namespace
{

// uid_t / gid_t are 32 bits; the kernel ABI passes them in 64-bit
// registers, so only the low half is meaningful.
constexpr u32 kModelledId = 0;
// (uid_t)-1 / (gid_t)-1: "leave this id unchanged" for the
// setre*id / setres*id family.
constexpr u32 kIdUnchanged = 0xFFFFFFFFu;

bool IdRequestIsNoChange(u64 id)
{
    const u32 v = static_cast<u32>(id);
    return v == kModelledId || v == kIdUnchanged;
}

i64 SetSingleId(u64 id)
{
    // Linux setuid(-1) / setgid(-1) is -EINVAL (not a valid id).
    if (static_cast<u32>(id) == kIdUnchanged)
        return kEINVAL;
    return (static_cast<u32>(id) == kModelledId) ? 0 : kEPERM;
}

} // namespace

i64 DoSetuid(u64 uid)
{
    return SetSingleId(uid);
}
i64 DoSetgid(u64 gid)
{
    return SetSingleId(gid);
}
i64 DoSetreuid(u64 ruid, u64 euid)
{
    return (IdRequestIsNoChange(ruid) && IdRequestIsNoChange(euid)) ? 0 : kEPERM;
}
i64 DoSetregid(u64 rgid, u64 egid)
{
    return (IdRequestIsNoChange(rgid) && IdRequestIsNoChange(egid)) ? 0 : kEPERM;
}
i64 DoSetresuid(u64 ruid, u64 euid, u64 suid)
{
    return (IdRequestIsNoChange(ruid) && IdRequestIsNoChange(euid) && IdRequestIsNoChange(suid)) ? 0 : kEPERM;
}
i64 DoSetresgid(u64 rgid, u64 egid, u64 sgid)
{
    return (IdRequestIsNoChange(rgid) && IdRequestIsNoChange(egid) && IdRequestIsNoChange(sgid)) ? 0 : kEPERM;
}

// getresuid / getresgid (id_t* ruid, id_t* euid, id_t* suid):
// write three u32 zeros so the caller sees a consistent uid/gid
// triple. Bad pointers surface as EFAULT.
i64 DoGetresuid(u64 user_r, u64 user_e, u64 user_s)
{
    const u32 zero = 0;
    if (user_r != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_r), &zero, sizeof(zero)))
        return kEFAULT;
    if (user_e != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_e), &zero, sizeof(zero)))
        return kEFAULT;
    if (user_s != 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_s), &zero, sizeof(zero)))
        return kEFAULT;
    return 0;
}
i64 DoGetresgid(u64 user_r, u64 user_e, u64 user_s)
{
    return DoGetresuid(user_r, user_e, user_s);
}

// setfsuid / setfsgid: returns the PREVIOUS fsuid/fsgid, which
// is always 0 in v0.
i64 DoSetfsuid(u64 uid)
{
    (void)uid;
    return 0;
}
i64 DoSetfsgid(u64 gid)
{
    (void)gid;
    return 0;
}

// getgroups(size, list): return the supplementary group list.
// v0 has none; return 0 (count of groups in the list). Linux
// allows size=0 as a "how many groups would there be" probe;
// our answer is still 0.
i64 DoGetgroups(u64 size, u64 user_list)
{
    (void)size;
    (void)user_list;
    return 0;
}
// setgroups(size, list): the supplementary list is always empty and
// cannot hold anything else. setgroups(0, ...) asks for the empty list,
// which is what the caller already has, so it succeeds (the common
// privsep "drop all groups" step). A non-empty list would be a change
// v0 cannot store: -EPERM rather than a silent success. Sizes past
// Linux NGROUPS_MAX (65536) are -EINVAL, as on Linux.
i64 DoSetgroups(u64 size, u64 user_list)
{
    (void)user_list;
    constexpr u32 kNgroupsMax = 65536;
    const u32 count = static_cast<u32>(size); // the ABI argument is an int
    if (count == 0)
        return 0;
    if (count > kNgroupsMax)
        return kEINVAL;
    return kEPERM;
}

// capget / capset: POSIX capabilities. v0 has no Linux-style
// capability model (we have our own CapSet, but it's not the
// same shape). capget reports empty sets; capset accepts only
// the matching all-zero request (see DoCapset).
i64 DoCapget(u64 user_hdr, u64 user_data)
{
    // capget needs at least the header (8 bytes: u32 version +
    // u32 pid). NULL hdr is the canonical Linux -EFAULT case.
    if (user_hdr == 0)
        return kEFAULT;
    struct CapHdr
    {
        u32 version;
        i32 pid;
    } hdr = {};
    if (!mm::CopyFromUser(&hdr, reinterpret_cast<const void*>(user_hdr), sizeof(hdr)))
        return kEFAULT;
    constexpr u32 kCapV3 = 0x20080522;
    constexpr u32 kCapV2 = 0x20071026;
    constexpr u32 kCapV1 = 0x19980330;
    if (hdr.version != kCapV3 && hdr.version != kCapV2 && hdr.version != kCapV1)
    {
        // Linux convention: rewrite header.version to current
        // and return -EINVAL so libcap can probe + retry. The
        // writeback is informational (lets libcap learn which
        // version IS supported on its next call); if the user's
        // header pointer is bad the probe simply doesn't learn
        // the version, but -EINVAL still tells it the call was
        // refused. Returning -EFAULT here instead would break
        // the libcap probe contract.
        const u32 fixed = kCapV3;
        (void)mm::CopyToUser(reinterpret_cast<void*>(user_hdr), &fixed, sizeof(fixed));
        return kEINVAL;
    }
    if (user_data != 0)
    {
        // struct __user_cap_data_struct is three u32 masks
        // (effective / permitted / inheritable). uapi
        // linux/capability.h: _LINUX_CAPABILITY_U32S_1 = 1 for
        // v1, _LINUX_CAPABILITY_U32S_2 = _U32S_3 = 2 for v2 and
        // v3, so v2/v3 callers pass an array of two structs (24
        // bytes) and v1 one (12). Report the empty cap set; v0
        // doesn't model the Linux ABI capability mask.
        u32 zeros[6] = {0, 0, 0, 0, 0, 0};
        const u32 sz = (hdr.version == kCapV1) ? 12 : 24;
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_data), zeros, sz))
            return kEFAULT;
    }
    return 0;
}
i64 DoCapset(u64 user_hdr, u64 user_data)
{
    if (user_hdr == 0 || user_data == 0)
        return kEFAULT;
    struct CapHdr
    {
        u32 version;
        i32 pid;
    } hdr = {};
    if (!mm::CopyFromUser(&hdr, reinterpret_cast<const void*>(user_hdr), sizeof(hdr)))
        return kEFAULT;
    constexpr u32 kCapV3 = 0x20080522;
    constexpr u32 kCapV2 = 0x20071026;
    constexpr u32 kCapV1 = 0x19980330;
    if (hdr.version != kCapV3 && hdr.version != kCapV2 && hdr.version != kCapV1)
    {
        const u32 fixed = kCapV3;
        (void)mm::CopyToUser(reinterpret_cast<void*>(user_hdr), &fixed, sizeof(fixed));
        return kEINVAL;
    }
    // v0 has no mutable Linux-ABI capability mask (DuetOS authority is
    // the locked kCap* set) and capget reports every set as empty. A
    // capset whose effective / permitted / inheritable masks are all
    // zero asks for exactly that state, so it is a real no-op and
    // succeeds. Any set bit is a change v0 cannot apply: -EPERM (the
    // Linux answer for a capset beyond what the task holds) instead of
    // a silent success that leaves the caller believing it is
    // confined. v2 and v3 carry two 32-bit halves per mask (two
    // structs, 24 bytes: _LINUX_CAPABILITY_U32S_2/_3 = 2), v1 one
    // (12 bytes), so bits 32+ are seen for v2 as well as v3.
    u32 sets[6] = {0, 0, 0, 0, 0, 0};
    const u32 sz = (hdr.version == kCapV1) ? 12 : 24;
    if (!mm::CopyFromUser(sets, reinterpret_cast<const void*>(user_data), sz))
        return kEFAULT;
    const u32 words = sz / static_cast<u32>(sizeof(u32));
    for (u32 i = 0; i < words; ++i)
    {
        if (sets[i] != 0)
            return kEPERM;
    }
    return 0;
}

} // namespace duetos::subsystems::linux::internal
