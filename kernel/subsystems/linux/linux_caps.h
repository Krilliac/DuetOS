#pragma once

/*
 * DuetOS — Linux prctl capability & securebits policy (freestanding).
 *
 * Pure, zero-global-state policy engine backing Linux prctl(2) security
 * controls:
 *   - PR_CAPBSET_READ  (23)
 *   - PR_CAPBSET_DROP  (24)
 *   - PR_GET_SECUREBITS (27) / PR_SET_SECUREBITS (28)
 *   - PR_SET_NO_NEW_PRIVS (38) / PR_GET_NO_NEW_PRIVS (39)
 *   - PR_CAP_AMBIENT (47): IS_SET / RAISE / LOWER / CLEAR_ALL
 *
 * Subsystem Isolation contract (wiki/kernel/Subsystem-Isolation.md):
 *   - Linux capability masks NEVER widen DuetOS kernel authority.
 *   - DuetOS `core::Cap` and monotonic `cap_ceiling` remain the sole kernel
 *     authority; Linux bounding-set reads are masked by `cap_ceiling`, and
 *     dropping all Linux caps mapped to a DuetOS cap group emits that DuetOS
 *     cap bit so the caller permanently lowers `cap_ceiling` via
 *     `core::ProcessCapsDropMask`.
 *   - `no_new_privs` is kernel-owned on `core::Process` and enforced by the
 *     elevation broker (`kernel/security/broker.cpp`).
 *
 * Dependency discipline: includes ONLY `util/types.h` so both `proc/process.h`
 * and standalone host unit tests (`tests/host/test_linux_prctl_caps.cpp`) can
 * include it directly without pulling in kernel globals. Bit positions for
 * mapped DuetOS caps are verified by `static_assert` in `syscall_misc.cpp`.
 */

#include "util/types.h"

namespace duetos::subsystems::linux
{

// Negated Linux errno values returned directly by prctl policy helpers.
inline constexpr i64 kLinuxCapEperm = -1;
inline constexpr i64 kLinuxCapEinval = -22;

// Linux prctl(2) option numbers handled by this policy module.
inline constexpr u64 kPrCapbsetRead = 23;
inline constexpr u64 kPrCapbsetDrop = 24;
inline constexpr u64 kPrGetSecurebits = 27;
inline constexpr u64 kPrSetSecurebits = 28;
inline constexpr u64 kPrSetNoNewPrivs = 38;
inline constexpr u64 kPrGetNoNewPrivs = 39;
inline constexpr u64 kPrCapAmbient = 47;

// PR_CAP_AMBIENT sub-operations (uapi/linux/prctl.h).
inline constexpr u64 kPrCapAmbientIsSet = 1;
inline constexpr u64 kPrCapAmbientRaise = 2;
inline constexpr u64 kPrCapAmbientLower = 3;
inline constexpr u64 kPrCapAmbientClearAll = 4;

// Linux capability numbers (uapi/linux/capability.h, Linux 5.9+ CAP_LAST_CAP).
inline constexpr u32 kLinuxCapChown = 0;
inline constexpr u32 kLinuxCapDacOverride = 1;
inline constexpr u32 kLinuxCapDacReadSearch = 2;
inline constexpr u32 kLinuxCapFowner = 3;
inline constexpr u32 kLinuxCapSetpcap = 8;
inline constexpr u32 kLinuxCapNetBindService = 10;
inline constexpr u32 kLinuxCapNetAdmin = 12;
inline constexpr u32 kLinuxCapNetRaw = 13;
inline constexpr u32 kLinuxCapSysPtrace = 19;
inline constexpr u32 kLinuxCapSysAdmin = 21;
inline constexpr u32 kLinuxCapSysNice = 23;
inline constexpr u32 kLinuxCapCheckpointRestore = 40;
inline constexpr u32 kLinuxCapLastCap = kLinuxCapCheckpointRestore;
inline constexpr u64 kLinuxCapAllValidMask = (1ULL << (kLinuxCapLastCap + 1u)) - 1ULL;

// Linux securebits flags (uapi/linux/securebits.h).
inline constexpr u32 kLinuxSecbitNoroot = 1u << 0;
inline constexpr u32 kLinuxSecbitNorootLocked = 1u << 1;
inline constexpr u32 kLinuxSecbitNoSetuidFixup = 1u << 2;
inline constexpr u32 kLinuxSecbitNoSetuidFixupLocked = 1u << 3;
inline constexpr u32 kLinuxSecbitKeepCaps = 1u << 4;
inline constexpr u32 kLinuxSecbitKeepCapsLocked = 1u << 5;
inline constexpr u32 kLinuxSecbitNoCapAmbientRaise = 1u << 6;
inline constexpr u32 kLinuxSecbitNoCapAmbientRaiseLocked = 1u << 7;
inline constexpr u32 kLinuxSecurebitsValidMask = 0xFFu;
inline constexpr u32 kLinuxSecurebitsLockMask = kLinuxSecbitNorootLocked | kLinuxSecbitNoSetuidFixupLocked |
                                                kLinuxSecbitKeepCapsLocked | kLinuxSecbitNoCapAmbientRaiseLocked;

// Exact DuetOS `core::Cap` bit indices (verified by static_assert against
// `kernel/proc/process.h` in `kernel/subsystems/linux/syscall_misc.cpp`).
inline constexpr u32 kDuetCapFsReadBit = 2;
inline constexpr u32 kDuetCapDebugBit = 3;
inline constexpr u32 kDuetCapFsWriteBit = 4;
inline constexpr u32 kDuetCapNetBit = 6;
inline constexpr u32 kDuetCapNetAdminBit = 8;
inline constexpr u32 kDuetCapDiagBit = 9;
inline constexpr u32 kDuetCapSchedPriorityBit = 10;

// Per-process Linux capability & securebits state. Stored on `core::Process`,
// synchronized by `Process::security_state_lock`, inherited on fork/clone, and
// preserved across execve.
struct LinuxCapState
{
    u64 cap_bset;
    u64 cap_permitted;
    u64 cap_inheritable;
    u64 cap_ambient;
    u32 securebits;
    u32 _pad;
};

// Pure deterministic mapping from a Linux capability number to its governing
// DuetOS `core::Cap` bitmask (0 for Linux caps without a DuetOS equivalent).
//
// Group mapping rules:
//   - CAP_DAC_READ_SEARCH (2)             -> kCapFsRead  (1:1)
//   - CAP_DAC_OVERRIDE (1), CAP_FOWNER(3) -> kCapFsWrite (group exhaustion)
//   - CAP_NET_BIND_SERVICE (10),
//     CAP_NET_RAW (13)                    -> kCapNet     (group exhaustion)
//   - CAP_NET_ADMIN (12)                  -> kCapNetAdmin (1:1)
//   - CAP_SYS_PTRACE (19)                 -> kCapDebug   (1:1)
//   - CAP_SYS_ADMIN (21)                  -> kCapDiag    (1:1)
//   - CAP_SYS_NICE (23)                   -> kCapSchedPriority (1:1)
//
// Group exhaustion: for multi-cap groups (e.g. CAP_NET_BIND_SERVICE +
// CAP_NET_RAW -> kCapNet), dropping one member does NOT drop kCapNet while
// another member remains in `cap_bset`. Dropping the last remaining member in
// the group emits `kCapNet` so the caller permanently drops it via
// `core::ProcessCapsDropMask`.
inline constexpr u64 LinuxCapToDuetCap(u32 linux_cap)
{
    switch (linux_cap)
    {
    case kLinuxCapDacReadSearch:
        return 1ULL << kDuetCapFsReadBit;
    case kLinuxCapDacOverride:
    case kLinuxCapFowner:
        return 1ULL << kDuetCapFsWriteBit;
    case kLinuxCapNetBindService:
    case kLinuxCapNetRaw:
        return 1ULL << kDuetCapNetBit;
    case kLinuxCapNetAdmin:
        return 1ULL << kDuetCapNetAdminBit;
    case kLinuxCapSysPtrace:
        return 1ULL << kDuetCapDebugBit;
    case kLinuxCapSysAdmin:
        return 1ULL << kDuetCapDiagBit;
    case kLinuxCapSysNice:
        return 1ULL << kDuetCapSchedPriorityBit;
    default:
        return 0;
    }
}

// Compute the union of all DuetOS cap bits covered by any Linux cap bit set in
// `linux_cap_mask`.
inline constexpr u64 LinuxCapMaskToDuetCaps(u64 linux_cap_mask)
{
    const u64 valid = linux_cap_mask & kLinuxCapAllValidMask;
    u64 duet_mask = 0;
    for (u32 cap = 0; cap <= kLinuxCapLastCap; ++cap)
    {
        if ((valid & (1ULL << cap)) != 0)
        {
            duet_mask |= LinuxCapToDuetCap(cap);
        }
    }
    return duet_mask;
}

// Strip every Linux capability whose mapped DuetOS cap is absent from
// `duet_ceiling`. Unmapped Linux caps (e.g. CAP_SETPCAP) remain intact so a
// process can always voluntarily harden itself.
inline constexpr void LinuxCapStateRestrictToDuetCeiling(LinuxCapState& state, u64 duet_ceiling)
{
    state.cap_bset &= kLinuxCapAllValidMask;
    state.cap_permitted &= kLinuxCapAllValidMask;
    state.cap_inheritable &= kLinuxCapAllValidMask;
    state.cap_ambient &= kLinuxCapAllValidMask;
    for (u32 cap = 0; cap <= kLinuxCapLastCap; ++cap)
    {
        const u64 mapped = LinuxCapToDuetCap(cap);
        if (mapped != 0 && (duet_ceiling & mapped) != mapped)
        {
            const u64 bit = 1ULL << cap;
            state.cap_bset &= ~bit;
            state.cap_permitted &= ~bit;
            state.cap_inheritable &= ~bit;
            state.cap_ambient &= ~bit;
        }
    }
}

// Default Linux capability state for a freshly spawned process bounded by its
// DuetOS `cap_ceiling`.
inline constexpr LinuxCapState LinuxCapStateForDuetCeiling(u64 duet_ceiling)
{
    LinuxCapState state{};
    state.cap_bset = kLinuxCapAllValidMask;
    state.cap_permitted = kLinuxCapAllValidMask;
    state.cap_inheritable = kLinuxCapAllValidMask;
    state.cap_ambient = 0;
    state.securebits = 0;
    state._pad = 0;
    LinuxCapStateRestrictToDuetCeiling(state, duet_ceiling);
    return state;
}

// Inherit Linux capability state across fork/clone, bounded by the child's
// DuetOS `cap_ceiling`.
inline constexpr LinuxCapState LinuxCapStateInheritForFork(const LinuxCapState& parent, u64 child_duet_ceiling)
{
    LinuxCapState child = parent;
    child._pad = 0;
    LinuxCapStateRestrictToDuetCeiling(child, child_duet_ceiling);
    return child;
}

// PR_CAPBSET_READ(cap_num): returns 1 iff `cap_num` is in `cap_bset` AND (if
// mapped to a DuetOS cap) that DuetOS cap is present in `duet_ceiling`; 0 if
// dropped/withheld; -EINVAL if `cap_num > kLinuxCapLastCap`.
inline constexpr i64 PrctlCapBsetRead(const LinuxCapState& state, u64 cap_num, u64 duet_ceiling)
{
    if (cap_num > kLinuxCapLastCap)
        return kLinuxCapEinval;
    const u64 bit = 1ULL << static_cast<u32>(cap_num);
    if ((state.cap_bset & bit) == 0)
        return 0;
    const u64 mapped = LinuxCapToDuetCap(static_cast<u32>(cap_num));
    if (mapped != 0 && (duet_ceiling & mapped) != mapped)
        return 0;
    return 1;
}

// PR_CAPBSET_DROP(cap_num): requires CAP_SETPCAP in `cap_permitted`.
// Monotonically clears `cap_num` from `cap_bset` (and `cap_ambient`). If
// dropping `cap_num` exhausts all Linux caps mapped to a DuetOS cap group, sets
// `*out_duet_drop_mask` to those newly-exhausted DuetOS cap bits so the caller
// permanently lowers `cap_ceiling` via `core::ProcessCapsDropMask`.
inline constexpr i64 PrctlCapBsetDrop(LinuxCapState& state, u64 cap_num, u64* out_duet_drop_mask)
{
    if (out_duet_drop_mask != nullptr)
        *out_duet_drop_mask = 0;
    if (cap_num > kLinuxCapLastCap)
        return kLinuxCapEinval;
    if ((state.cap_permitted & (1ULL << kLinuxCapSetpcap)) == 0)
        return kLinuxCapEperm;

    const u64 bit = 1ULL << static_cast<u32>(cap_num);
    const bool was_set = (state.cap_bset & bit) != 0;
    state.cap_bset &= ~bit;
    state.cap_ambient &= ~bit;

    if (was_set && out_duet_drop_mask != nullptr)
    {
        const u64 mapped = LinuxCapToDuetCap(static_cast<u32>(cap_num));
        if (mapped != 0)
        {
            const u64 remaining = LinuxCapMaskToDuetCaps(state.cap_bset);
            *out_duet_drop_mask = mapped & ~remaining;
        }
    }
    return 0;
}

// PR_GET_SECUREBITS: returns current securebits mask (bits 0..7).
inline constexpr u32 PrctlGetSecurebits(const LinuxCapState& state)
{
    return state.securebits & kLinuxSecurebitsValidMask;
}

// PR_SET_SECUREBITS(val): rejects unknown bits with -EINVAL, requires
// CAP_SETPCAP in `cap_permitted` (-EPERM), and enforces lock-bit immutability:
// once any `*_LOCKED` bit is set, neither that lock bit nor its paired setting
// bit can be altered (-EPERM).
inline constexpr i64 PrctlSetSecurebits(LinuxCapState& state, u64 val)
{
    if ((val & ~static_cast<u64>(kLinuxSecurebitsValidMask)) != 0)
        return kLinuxCapEinval;
    if ((state.cap_permitted & (1ULL << kLinuxCapSetpcap)) == 0)
        return kLinuxCapEperm;

    const u32 current = state.securebits & kLinuxSecurebitsValidMask;
    const u32 desired = static_cast<u32>(val);
    const u32 locked = current & kLinuxSecurebitsLockMask;
    const u32 immutable_mask = locked | (locked >> 1);
    if (((desired ^ current) & immutable_mask) != 0)
        return kLinuxCapEperm;

    state.securebits = desired;
    return 0;
}

// PR_SET_NO_NEW_PRIVS(arg2, arg3, arg4, arg5) argument validation: Linux
// requires arg2 == 1 and arg3 == arg4 == arg5 == 0, else -EINVAL.
inline constexpr i64 PrctlValidateSetNoNewPrivs(u64 arg2, u64 arg3, u64 arg4, u64 arg5)
{
    if (arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0)
        return kLinuxCapEinval;
    return 0;
}

// PR_GET_NO_NEW_PRIVS(arg2, arg3, arg4, arg5): Linux requires
// arg2 == arg3 == arg4 == arg5 == 0, else -EINVAL; returns 1 if latched else 0.
inline constexpr i64 PrctlGetNoNewPrivs(bool current_no_new_privs, u64 arg2, u64 arg3, u64 arg4, u64 arg5)
{
    if (arg2 != 0 || arg3 != 0 || arg4 != 0 || arg5 != 0)
        return kLinuxCapEinval;
    return current_no_new_privs ? 1 : 0;
}

// PR_CAP_AMBIENT(op, cap_num, arg4, arg5):
//   - arg4 and arg5 must be 0 (else -EINVAL).
//   - IS_SET (1): cap_num <= 40, returns 0 or 1.
//   - RAISE (2): cap_num <= 40, -EPERM if SECBIT_NO_CAP_AMBIENT_RAISE is set or
//     cap is missing from (cap_permitted & cap_inheritable & cap_bset).
//   - LOWER (3): cap_num <= 40, clears bit in cap_ambient.
//   - CLEAR_ALL (4): requires cap_num == 0 (else -EINVAL), clears cap_ambient.
inline constexpr i64 PrctlCapAmbient(LinuxCapState& state, u64 op, u64 cap_num, u64 arg4, u64 arg5)
{
    if (arg4 != 0 || arg5 != 0)
        return kLinuxCapEinval;

    switch (op)
    {
    case kPrCapAmbientIsSet:
        if (cap_num > kLinuxCapLastCap)
            return kLinuxCapEinval;
        return ((state.cap_ambient & (1ULL << static_cast<u32>(cap_num))) != 0) ? 1 : 0;

    case kPrCapAmbientRaise:
    {
        if (cap_num > kLinuxCapLastCap)
            return kLinuxCapEinval;
        if ((state.securebits & kLinuxSecbitNoCapAmbientRaise) != 0)
            return kLinuxCapEperm;
        const u64 bit = 1ULL << static_cast<u32>(cap_num);
        if ((state.cap_permitted & state.cap_inheritable & state.cap_bset & bit) == 0)
            return kLinuxCapEperm;
        state.cap_ambient |= bit;
        return 0;
    }

    case kPrCapAmbientLower:
        if (cap_num > kLinuxCapLastCap)
            return kLinuxCapEinval;
        state.cap_ambient &= ~(1ULL << static_cast<u32>(cap_num));
        return 0;

    case kPrCapAmbientClearAll:
        if (cap_num != 0)
            return kLinuxCapEinval;
        state.cap_ambient = 0;
        return 0;

    default:
        return kLinuxCapEinval;
    }
}

} // namespace duetos::subsystems::linux
