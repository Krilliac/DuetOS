/*
 * Win32 token-privilege adjustment — SYS_TOKEN_ADJUST.
 *
 * See token_syscall.h for the full design rationale and LUID→cap
 * mapping table. This TU is the kernel-side handler: it copies the
 * TOKEN_PRIVILEGES blob in, walks the LUID_AND_ATTRIBUTES array,
 * and switches SeBackup / SeRestore as flags, drops a mapped cap
 * (disable / remove paths) or asks the broker for a cap the caller
 * doesn't hold.
 */

#include "subsystems/win32/token_syscall.h"

#include "arch/x86_64/serial.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "security/broker.h"
#include "security/broker_origin.h"
#include "time/timekeeper.h"

namespace duetos::subsystems::win32
{

namespace
{

// LUID_AND_ATTRIBUTES is a 12-byte struct on x64:
//   [0..4)  LowPart    (u32)
//   [4..8)  HighPart   (i32)  — always 0 for the well-known privileges
//   [8..12) Attributes (u32)  — bitset of SE_PRIVILEGE_*.
constexpr u32 kLuidAndAttrBytes = 12;

// SE_PRIVILEGE_* attribute bits (winnt.h).
constexpr u32 kSePrivEnabledByDefault = 0x1;
constexpr u32 kSePrivEnabled = 0x2;
constexpr u32 kSePrivRemoved = 0x4;

// Hard cap on the privilege count we'll accept in one call. Real
// Windows tokens carry ~30 privileges max; 32 is plenty and bounds
// the on-stack scratch buffer.
constexpr u32 kMaxPrivilegeCount = 32;
constexpr u32 kMaxBlobBytes = 4 + kMaxPrivilegeCount * kLuidAndAttrBytes;

// Bits of Process::win32_privileges_off.
constexpr u8 kTokenBackupOff = 0x1;
constexpr u8 kTokenRestoreOff = 0x2;

// Translate a Win32 privilege LUID-low to a DuetOS cap, or kCapNone
// if the privilege has no observable mapping. For SeBackup / SeRestore this is
// the cap that puts the privilege on the token and that SE_PRIVILEGE_REMOVED
// drops; switching them off or on goes to OwnFlagBit.
core::Cap LuidLowToCap(u32 luid_low)
{
    using core::kCapDebug;
    using core::kCapFsRead;
    using core::kCapFsWrite;
    using core::kCapNone;
    using core::kCapSchedPriority;
    switch (luid_low)
    {
    case 14: // SeIncreaseBasePriorityPrivilege
        return kCapSchedPriority;
    case 17: // SeBackupPrivilege
        return kCapFsRead;
    case 18: // SeRestorePrivilege
        return kCapFsWrite;
    case 20: // SeDebugPrivilege
        return kCapDebug;
    default:
        return kCapNone;
    }
}

// SeBackup and SeRestore only let a backup program past a file's access check;
// ordinary file access does not depend on them. So their on/off state is a flag
// of its own and never touches kCapFsRead / kCapFsWrite. 0 for every other LUID.
u8 OwnFlagBit(u32 luid_low)
{
    switch (luid_low)
    {
    case 17:
        return kTokenBackupOff;
    case 18:
        return kTokenRestoreOff;
    default:
        return 0;
    }
}

// Short, human-readable name for the prompt reason. We don't want to
// surface raw LUID numbers to the user — "SeDebugPrivilege" is what
// a Windows operator would expect to see in a UAC dialog.
const char* LuidLowToPrivilegeName(u32 luid_low)
{
    switch (luid_low)
    {
    case 14:
        return "SeIncreaseBasePriorityPrivilege";
    case 17:
        return "SeBackupPrivilege";
    case 18:
        return "SeRestorePrivilege";
    case 20:
        return "SeDebugPrivilege";
    default:
        return "Win32 privilege";
    }
}

// Build the broker request in one place so the origin and rate-limit wiring
// is testable (TokenAdjustSelfTest). The prompt must say who receives the
// cap: the requester's pid and image name go in the FROM line, copied by the
// broker into its deferred slot, so `origin_buf` only has to outlive the
// call. Guest-originated, so a cancel / failed password throttles this pid.
duetos::security::BrokerRequest BuildElevationRequest(core::Process* caller, core::Cap mapped, u32 luid_low,
                                                      char* origin_buf, u32 origin_cap)
{
    duetos::security::BrokerRequest req{};
    req.proc = caller;
    req.cap = mapped;
    req.reason = LuidLowToPrivilegeName(luid_low);
    duetos::security::BrokerFormatOrigin(origin_buf, origin_cap, caller->pid, caller->name);
    req.origin = origin_buf;
    req.rate_limit = true;
    return req;
}

// `byte_len` is the caller's full 64-bit register: compared before it is
// narrowed, so 0x1'0000'0010 is too long and not 16.
bool LoadBlob(u64 user_blob, u64 byte_len, u8* dst, u32& out_count)
{
    if (byte_len < 4 || byte_len > kMaxBlobBytes)
        return false;
    if (!mm::CopyFromUser(dst, reinterpret_cast<const void*>(user_blob), byte_len))
        return false;
    const u32 count = *reinterpret_cast<const u32*>(dst);
    if (count > kMaxPrivilegeCount)
        return false;
    if (4u + count * kLuidAndAttrBytes > byte_len)
        return false;
    out_count = count;
    return true;
}

u32 PreviousAttributes(core::CapSet before, core::Cap cap)
{
    return core::CapSetHas(before, cap) ? kSePrivEnabled : 0u;
}

u8 PrivilegesOff(const core::Process* process)
{
    return __atomic_load_n(&process->win32_privileges_off, __ATOMIC_ACQUIRE);
}

// Enabled = the cap behind it is live and, for SeBackup / SeRestore, the
// privilege is not switched off.
u32 PreviousPrivilegeAttributes(core::CapSet before, u8 off, u32 luid_low)
{
    return (off & OwnFlagBit(luid_low)) != 0 ? 0u : PreviousAttributes(before, LuidLowToCap(luid_low));
}

core::CapSet ChangeMappedPrivilege(core::Process* process, core::Cap cap, bool permanent_remove)
{
    if (cap == core::kCapNone)
        return core::CapSetEmpty();
    const u64 bit = 1ULL << static_cast<u32>(cap);
    return permanent_remove ? core::ProcessCapsDropMask(process, bit) : core::ProcessCapsDisableMask(process, bit);
}

void DisablePrivilege(core::Process* process, u32 luid_low)
{
    if (const u8 flag = OwnFlagBit(luid_low); flag != 0)
        (void)__atomic_fetch_or(&process->win32_privileges_off, flag, __ATOMIC_ACQ_REL);
    else
        (void)ChangeMappedPrivilege(process, LuidLowToCap(luid_low), false);
}

// Switch a flag privilege on again. False when the file capability behind it is
// not live (never granted, dropped, or removed): the privilege is not on the
// token then, and nothing here brings the capability back or asks for it.
bool EnableOwnFlag(core::Process* process, u32 luid_low, core::CapSet caps)
{
    if (!core::CapSetHas(caps, LuidLowToCap(luid_low)))
        return false;
    (void)__atomic_fetch_and(&process->win32_privileges_off, static_cast<u8>(~OwnFlagBit(luid_low)), __ATOMIC_ACQ_REL);
    return true;
}

} // namespace

i64 SysTokenAdjust(u64 disable_all, u64 user_new, u64 user_new_len, u64 user_prev, u64 user_prev_cap)
{
    core::Process* caller = core::CurrentProcess();
    if (caller == nullptr)
        return -1;

    u8 prev_blob[kMaxBlobBytes];
    for (u32 i = 0; i < sizeof(prev_blob); ++i)
        prev_blob[i] = 0;

    if (disable_all != 0)
    {
        // Switch off every privilege the kernel models: the canonical
        // AdjustTokenPrivileges(disable_all=TRUE) path. PreviousState
        // reports the effective pre-disable snapshot.
        constexpr u32 kLuids[] = {20, 17, 18, 14};
        constexpr u32 kMappedCount = 4;
        constexpr u32 kPreviousBytes = 4u + kMappedCount * kLuidAndAttrBytes;
        if (user_prev != 0 && user_prev_cap < kPreviousBytes)
            return kTokenAdjustPrevTooSmall;

        // PreviousState is written before anything is disabled, so that a
        // buffer that cannot be written fails the call with nothing changed.
        if (user_prev != 0)
        {
            const core::CapSet before = core::ProcessCapsSnapshot(caller);
            const u8 off = PrivilegesOff(caller);
            *reinterpret_cast<u32*>(prev_blob) = kMappedCount;
            for (u32 i = 0; i < kMappedCount; ++i)
            {
                u8* prev_la = prev_blob + 4 + i * kLuidAndAttrBytes;
                *reinterpret_cast<u32*>(prev_la) = kLuids[i];
                *reinterpret_cast<u32*>(prev_la + 4) = 0;
                *reinterpret_cast<u32*>(prev_la + 8) = PreviousPrivilegeAttributes(before, off, kLuids[i]);
            }
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_prev), prev_blob, kPreviousBytes))
                return -1;
        }
        for (const u32 luid : kLuids)
            DisablePrivilege(caller, luid);
        arch::SerialWrite("[win32/token] disable-all: Debug+Backup+Restore+IncreaseBasePriority off\n");
        return 0;
    }

    if (user_new == 0)
        return -1;

    u8 new_blob[kMaxBlobBytes];
    u32 count = 0;
    if (!LoadBlob(user_new, user_new_len, new_blob, count))
        return -1;

    // PreviousState mirrors the input shape and reports every privilege as
    // it was before this call. It is sized and written BEFORE the first
    // change: a buffer that is too small or cannot be written fails the call
    // with no privilege changed and no elevation prompt raised. (Checked only
    // after the walk, the call changed everything and then reported success
    // without the state, or failure with the changes made.)
    const u32 previous_bytes = 4u + count * kLuidAndAttrBytes;
    if (user_prev != 0)
    {
        if (user_prev_cap < previous_bytes)
            return kTokenAdjustPrevTooSmall;
        const core::CapSet before = core::ProcessCapsSnapshot(caller);
        const u8 off = PrivilegesOff(caller);
        *reinterpret_cast<u32*>(prev_blob) = count;
        for (u32 i = 0; i < count; ++i)
        {
            const u8* in_la = new_blob + 4 + i * kLuidAndAttrBytes;
            u8* prev_la = prev_blob + 4 + i * kLuidAndAttrBytes;
            const u32 luid_low = *reinterpret_cast<const u32*>(in_la);
            const u32 luid_high = *reinterpret_cast<const u32*>(in_la + 4);
            // Mirror the LUID (Windows reports the privilege you asked about
            // even on a miss); a forged LUID (HighPart != 0) was never held.
            *reinterpret_cast<u32*>(prev_la) = luid_low;
            *reinterpret_cast<u32*>(prev_la + 4) = luid_high;
            *reinterpret_cast<u32*>(prev_la + 8) =
                luid_high != 0 ? 0u : PreviousPrivilegeAttributes(before, off, luid_low);
        }
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_prev), prev_blob, previous_bytes))
            return -1;
    }

    bool not_all_assigned = false;
    for (u32 i = 0; i < count; ++i)
    {
        const u8* in_la = new_blob + 4 + i * kLuidAndAttrBytes;
        const u32 luid_low = *reinterpret_cast<const u32*>(in_la);
        const u32 luid_high = *reinterpret_cast<const u32*>(in_la + 4);
        const u32 attrs = *reinterpret_cast<const u32*>(in_la + 8);

        if (luid_high != 0)
        {
            // Real Win32 LUIDs all have HighPart = 0; non-zero
            // means the caller forged a LUID. Refuse with a
            // "not assigned" record but keep walking.
            not_all_assigned = true;
            continue;
        }

        const core::Cap mapped = LuidLowToCap(luid_low);

        if ((attrs & kSePrivRemoved) != 0)
        {
            // SE_PRIVILEGE_REMOVED permanently lowers the mapped
            // ceiling and removes live authority idempotently.
            (void)ChangeMappedPrivilege(caller, mapped, true);
            continue;
        }

        if ((attrs & (kSePrivEnabled | kSePrivEnabledByDefault)) != 0)
        {
            const core::CapSet before = core::ProcessCapsSnapshot(caller);
            if (mapped == core::kCapNone)
            {
                // Privilege we don't model — accept silently.
                continue;
            }
            if (OwnFlagBit(luid_low) != 0)
            {
                not_all_assigned = !EnableOwnFlag(caller, luid_low, before) || not_all_assigned;
                continue;
            }
            if (!core::CapSetHas(before, mapped))
            {
                // Caller asked to enable a privilege whose cap
                // isn't on the token. Route through the elevation
                // broker (UAC-style): the broker prompts for the
                // logged-in user's password (deferred-prompt path,
                // since this syscall runs in the PE's task, not
                // the kbd-reader's), checks the role table, and
                // on success installs a deadline-authoritative lease.
                // Failure paths (no role grants
                // this cap, bad password, cancelled, no kbd reader
                // available) report STATUS_NOT_ALL_ASSIGNED — the
                // same shape an unprivileged Windows process sees
                // when the user clicks "No" on a UAC dialog.
                // The prompt names the requester (pid + image name in the FROM
                // line) and the request is guest-originated, so a cancel or
                // failed password throttles this pid (opus-sec-authz:6).
                // `origin` only has to outlive the call: the broker copies it
                // into its deferred slot (kBrokerOriginMax bytes).
                char origin[duetos::security::kBrokerOriginMax];
                const duetos::security::BrokerRequest req =
                    BuildElevationRequest(caller, mapped, luid_low, origin, sizeof(origin));
                const auto outcome = duetos::security::BrokerRequestElevation(req);
                if (outcome == duetos::security::BrokerOutcome::Granted)
                {
                    // PreviousState remains the pre-request snapshot;
                    // the lease changes current state only.
                    continue;
                }
                not_all_assigned = true;
                continue;
            }
            // Cap is already held; nothing to flip.
            continue;
        }

        // Attrs == 0 means "disable" in the AdjustTokenPrivileges
        // contract.
        DisablePrivilege(caller, luid_low);
    }

    return not_all_assigned ? 1 : 0;
}

void TokenAdjustSelfTest()
{
    arch::SerialWrite("[win32/token] self-test: previous-state + reversible-disable\n");

    const auto reset_authorization = [](core::Process& process)
    {
        if (core::AuthorizationContextKeyIsValid(process.authorization) &&
            !core::AuthorizationRelease(&process.authorization))
            core::Panic("win32/token", "self-test: synthetic authorization reset failed");
        if (!core::AuthorizationCreateTrusted(core::CapSetEmpty(), core::CapSetTrusted(), core::kTickBudgetTrusted,
                                              &process.authorization))
            core::Panic("win32/token", "self-test: synthetic authorization create failed");
    };
    const auto release_authorization = [](core::Process& process)
    {
        if (!core::AuthorizationRelease(&process.authorization))
            core::Panic("win32/token", "self-test: synthetic authorization release failed");
    };

    static core::Process disable_all{};
    reset_authorization(disable_all);
    constexpr u32 kMapped[] = {20, 17, 18, 14};
    for (const u32 luid : kMapped)
    {
        if (!core::ProcessCapsGrant(&disable_all, LuidLowToCap(luid)))
            core::Panic("win32/token", "self-test: mapped durable grant failed");
    }
    const core::CapSet disable_all_before = core::ProcessCapsSnapshot(&disable_all);
    for (const u32 luid : kMapped)
    {
        if (PreviousPrivilegeAttributes(disable_all_before, PrivilegesOff(&disable_all), luid) != kSePrivEnabled)
            core::Panic("win32/token", "self-test: disable-all PreviousState lost enabled bit");
        DisablePrivilege(&disable_all, luid);
        if (PreviousPrivilegeAttributes(core::ProcessCapsSnapshot(&disable_all), PrivilegesOff(&disable_all), luid) !=
            0)
            core::Panic("win32/token", "self-test: a disabled privilege still reads as enabled");
    }
    // Backup and Restore are off, the file capabilities behind them are not.
    constexpr u64 kFileCaps =
        (1ULL << static_cast<u32>(core::kCapFsRead)) | (1ULL << static_cast<u32>(core::kCapFsWrite));
    if (core::ProcessCapsSnapshot(&disable_all).bits != kFileCaps ||
        core::ProcessCapCeilingSnapshot(&disable_all).bits != core::CapSetTrusted().bits)
        core::Panic("win32/token", "self-test: disable-all changed file access or the grant ceiling");
    if (!EnableOwnFlag(&disable_all, 17, core::ProcessCapsSnapshot(&disable_all)) ||
        PrivilegesOff(&disable_all) != kTokenRestoreOff)
        core::Panic("win32/token", "self-test: SeBackup did not switch on again");

    static core::Process remove{};
    reset_authorization(remove);
    if (!core::ProcessCapsGrant(&remove, core::kCapFsWrite))
        core::Panic("win32/token", "self-test: remove setup grant failed");
    const core::CapSet remove_before = ChangeMappedPrivilege(&remove, core::kCapFsWrite, true);
    if (PreviousAttributes(remove_before, core::kCapFsWrite) != kSePrivEnabled ||
        core::ProcessCapsGrant(&remove, core::kCapFsWrite))
        core::Panic("win32/token", "self-test: remove PreviousState/ceiling mismatch");
    if (EnableOwnFlag(&remove, 18, core::ProcessCapsSnapshot(&remove)))
        core::Panic("win32/token", "self-test: a removed SeRestore switched on again");

    static core::Process disable{};
    reset_authorization(disable);
    if (!core::ProcessCapsGrant(&disable, core::kCapDebug))
        core::Panic("win32/token", "self-test: disable setup grant failed");
    const core::CapSet disable_before = ChangeMappedPrivilege(&disable, core::kCapDebug, false);
    if (PreviousAttributes(disable_before, core::kCapDebug) != kSePrivEnabled ||
        !core::ProcessCapsGrant(&disable, core::kCapDebug))
        core::Panic("win32/token", "self-test: reversible disable failed");

    if (duetos::time::MonotonicNs() != 0)
    {
        ChangeMappedPrivilege(&disable, core::kCapDebug, false);
        const core::CapSet broker_before = core::ProcessCapsSnapshot(&disable);
        constexpr u64 kBrokerGeneration = 0xB10CE2u;
        const u64 broker_deadline = duetos::time::MonotonicNs() + 1000000000ull;
        if (!core::ProcessCapsGrantLease(&disable, core::kCapDebug, broker_deadline, kBrokerGeneration) ||
            PreviousAttributes(broker_before, core::kCapDebug) != 0)
            core::Panic("win32/token", "self-test: broker-enable PreviousState was not pre-request state");
        if (!core::ProcessCapsRevokeLease(&disable, core::kCapDebug, kBrokerGeneration) ||
            core::ProcessHasCap(&disable, core::kCapDebug))
            core::Panic("win32/token", "self-test: broker lease cleanup failed");

        static core::Process shell_off{};
        reset_authorization(shell_off);
        constexpr u64 kShellGeneration = 0xB10CE3u;
        const u64 shell_deadline = duetos::time::MonotonicNs() + 1000000000ull;
        const u64 fs_write_bit = 1ULL << static_cast<u32>(core::kCapFsWrite);
        if (!core::ProcessCapsGrantLease(&shell_off, core::kCapFsWrite, shell_deadline, kShellGeneration))
            core::Panic("win32/token", "self-test: shell-off lease setup failed");
        core::ProcessCapsDisableMask(&shell_off, fs_write_bit);
        if (core::ProcessHasCap(&shell_off, core::kCapFsWrite) ||
            core::ProcessCapsRevokeLease(&shell_off, core::kCapFsWrite, kShellGeneration) ||
            core::ProcessCapCeilingSnapshot(&shell_off).bits != core::CapSetTrusted().bits)
            core::Panic("win32/token", "self-test: shell-off did not clear lease reversibly");
        release_authorization(shell_off);
    }

    release_authorization(disable);
    release_authorization(remove);
    release_authorization(disable_all);

    // The token path names the requester and opts into rate limiting
    // (opus-sec-authz:6). Unit-level: this proves BuildElevationRequest, the
    // helper the handler calls; it never reaches the broker or a prompt.
    {
        static core::Process origin_probe{};
        origin_probe.pid = 4242;
        char origin_buf[duetos::security::kBrokerOriginMax];
        const duetos::security::BrokerRequest req =
            BuildElevationRequest(&origin_probe, core::kCapDebug, 20, origin_buf, sizeof(origin_buf));
        constexpr const char kPrefix[] = "pid 4242: ";
        bool prefix_ok = req.origin != nullptr;
        for (u32 i = 0; prefix_ok && kPrefix[i] != '\0'; ++i)
            prefix_ok = req.origin[i] == kPrefix[i];
        if (!prefix_ok || !req.rate_limit || req.proc != &origin_probe || req.cap != core::kCapDebug)
            core::Panic("win32/token", "self-test: elevation request does not name the requesting process");
    }

    arch::SerialWrite("[win32/token] self-test: PASS\n");
}

} // namespace duetos::subsystems::win32
