// Covers: kernel/subsystems/linux/linux_caps.h (Linux prctl security policy:
// PR_CAPBSET_READ, PR_CAPBSET_DROP + DuetOS cap-group exhaustion,
// PR_GET_SECUREBITS / PR_SET_SECUREBITS + lock-bit immutability,
// PR_SET_NO_NEW_PRIVS / PR_GET_NO_NEW_PRIVS + monotonic ceiling/broker denial,
// PR_CAP_AMBIENT IS_SET / RAISE / LOWER / CLEAR_ALL, and fork inheritance).

#include "host_test_helper.h"
#include "subsystems/linux/linux_caps.h"

namespace
{

using namespace duetos;
using namespace duetos::subsystems::linux;

constexpr u64 kTrustedDuetCeiling = (1ULL << 1) | (1ULL << 2) | (1ULL << 3) | (1ULL << 4) | (1ULL << 5) | (1ULL << 6) |
                                    (1ULL << 7) | (1ULL << 8) | (1ULL << 9) | (1ULL << 10) | (1ULL << 11) |
                                    (1ULL << 12) | (1ULL << 13);

constexpr u64 kUserLaunchDuetCeiling = (1ULL << 1) | (1ULL << kDuetCapFsReadBit) | (1ULL << 5);

void TestDefaultAndCeilingRestriction()
{
    const LinuxCapState trusted = LinuxCapStateForDuetCeiling(kTrustedDuetCeiling);
    EXPECT_EQ(trusted.cap_bset, kLinuxCapAllValidMask);
    EXPECT_EQ(trusted.cap_permitted, kLinuxCapAllValidMask);
    EXPECT_EQ(trusted.cap_inheritable, kLinuxCapAllValidMask);
    EXPECT_EQ(trusted.cap_ambient, 0ULL);
    EXPECT_EQ(trusted.securebits, 0u);

    // Sandboxed process (ceiling == 0) must not hold any DuetOS-mapped Linux cap,
    // while retaining unmapped CAP_SETPCAP for voluntary self-hardening.
    const LinuxCapState sandbox = LinuxCapStateForDuetCeiling(0ULL);
    EXPECT_EQ(PrctlCapBsetRead(sandbox, kLinuxCapDacReadSearch, 0ULL), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(sandbox, kLinuxCapDacOverride, 0ULL), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(sandbox, kLinuxCapFowner, 0ULL), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(sandbox, kLinuxCapNetBindService, 0ULL), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(sandbox, kLinuxCapNetAdmin, 0ULL), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(sandbox, kLinuxCapNetRaw, 0ULL), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(sandbox, kLinuxCapSysPtrace, 0ULL), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(sandbox, kLinuxCapSysAdmin, 0ULL), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(sandbox, kLinuxCapSysNice, 0ULL), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(sandbox, kLinuxCapSetpcap, 0ULL), 1LL);

    // User-launch profile holds kCapFsRead but withholds net/debug/write/diag.
    const LinuxCapState user_launch = LinuxCapStateForDuetCeiling(kUserLaunchDuetCeiling);
    EXPECT_EQ(PrctlCapBsetRead(user_launch, kLinuxCapDacReadSearch, kUserLaunchDuetCeiling), 1LL);
    EXPECT_EQ(PrctlCapBsetRead(user_launch, kLinuxCapDacOverride, kUserLaunchDuetCeiling), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(user_launch, kLinuxCapNetRaw, kUserLaunchDuetCeiling), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(user_launch, kLinuxCapSysPtrace, kUserLaunchDuetCeiling), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(user_launch, kLinuxCapSysAdmin, kUserLaunchDuetCeiling), 0LL);
}

void TestCapBsetReadValidationAndCeilingMasking()
{
    const LinuxCapState st = LinuxCapStateForDuetCeiling(kTrustedDuetCeiling);

    // All valid caps 0..=40 report 1 under a trusted ceiling.
    for (u32 cap = 0; cap <= kLinuxCapLastCap; ++cap)
    {
        EXPECT_EQ(PrctlCapBsetRead(st, cap, kTrustedDuetCeiling), 1LL);
    }

    // Out-of-range caps return -EINVAL.
    EXPECT_EQ(PrctlCapBsetRead(st, kLinuxCapLastCap + 1u, kTrustedDuetCeiling), kLinuxCapEinval);
    EXPECT_EQ(PrctlCapBsetRead(st, 63ULL, kTrustedDuetCeiling), kLinuxCapEinval);
    EXPECT_EQ(PrctlCapBsetRead(st, 64ULL, kTrustedDuetCeiling), kLinuxCapEinval);
    EXPECT_EQ(PrctlCapBsetRead(st, ~0ULL, kTrustedDuetCeiling), kLinuxCapEinval);

    // Even if cap_bset still has CAP_NET_RAW set, a live DuetOS ceiling drop of
    // kCapNet immediately reflects as 0 in PR_CAPBSET_READ.
    const u64 no_net_ceiling = kTrustedDuetCeiling & ~(1ULL << kDuetCapNetBit);
    EXPECT_EQ(PrctlCapBsetRead(st, kLinuxCapNetRaw, no_net_ceiling), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(st, kLinuxCapNetBindService, no_net_ceiling), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(st, kLinuxCapNetAdmin, no_net_ceiling), 1LL);
}

void TestCapBsetDropAndGroupExhaustion()
{
    LinuxCapState st = LinuxCapStateForDuetCeiling(kTrustedDuetCeiling);
    u64 duet_ceiling = kTrustedDuetCeiling;
    u64 drop_mask = 0;

    // Invalid cap numbers return -EINVAL and emit zero drop mask.
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapLastCap + 1u, &drop_mask), kLinuxCapEinval);
    EXPECT_EQ(drop_mask, 0ULL);
    EXPECT_EQ(PrctlCapBsetDrop(st, ~0ULL, &drop_mask), kLinuxCapEinval);
    EXPECT_EQ(drop_mask, 0ULL);

    // Group exhaustion for kCapNet: CAP_NET_RAW + CAP_NET_BIND_SERVICE.
    // Dropping CAP_NET_RAW alone must NOT drop kCapNet.
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapNetRaw, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 0ULL);
    EXPECT_EQ(PrctlCapBsetRead(st, kLinuxCapNetRaw, duet_ceiling), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(st, kLinuxCapNetBindService, duet_ceiling), 1LL);

    // Re-dropping CAP_NET_RAW is idempotent.
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapNetRaw, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 0ULL);

    // Dropping CAP_NET_BIND_SERVICE exhausts the kCapNet group.
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapNetBindService, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 1ULL << kDuetCapNetBit);
    duet_ceiling &= ~drop_mask;
    EXPECT_EQ(PrctlCapBsetRead(st, kLinuxCapNetBindService, duet_ceiling), 0LL);

    // Group exhaustion for kCapFsWrite: CAP_DAC_OVERRIDE + CAP_FOWNER.
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapDacOverride, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 0ULL);
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapFowner, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 1ULL << kDuetCapFsWriteBit);
    duet_ceiling &= ~drop_mask;

    // 1:1 mappings drop their DuetOS cap immediately.
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapSysPtrace, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 1ULL << kDuetCapDebugBit);
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapNetAdmin, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 1ULL << kDuetCapNetAdminBit);
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapDacReadSearch, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 1ULL << kDuetCapFsReadBit);
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapSysAdmin, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 1ULL << kDuetCapDiagBit);
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapSysNice, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 1ULL << kDuetCapSchedPriorityBit);

    // Unmapped Linux cap drops cleanly without touching DuetOS caps.
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapChown, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 0ULL);
    EXPECT_EQ(PrctlCapBsetRead(st, kLinuxCapChown, duet_ceiling), 0LL);

    // Dropping a bounding cap also clears it from cap_ambient.
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientRaise, kLinuxCapCheckpointRestore, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapCheckpointRestore, 0, 0), 1LL);
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapCheckpointRestore, &drop_mask), 0LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapCheckpointRestore, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientRaise, kLinuxCapCheckpointRestore, 0, 0), kLinuxCapEperm);

    // Without CAP_SETPCAP in cap_permitted, PR_CAPBSET_DROP fails with -EPERM.
    st.cap_permitted &= ~(1ULL << kLinuxCapSetpcap);
    const u64 bset_before = st.cap_bset;
    EXPECT_EQ(PrctlCapBsetDrop(st, kLinuxCapSetpcap, &drop_mask), kLinuxCapEperm);
    EXPECT_EQ(st.cap_bset, bset_before);
    EXPECT_EQ(drop_mask, 0ULL);
}

void TestSecurebitsAndLockImmutability()
{
    LinuxCapState st = LinuxCapStateForDuetCeiling(kTrustedDuetCeiling);
    EXPECT_EQ(PrctlGetSecurebits(st), 0u);

    // Unknown bits must be rejected with -EINVAL without mutating state.
    EXPECT_EQ(PrctlSetSecurebits(st, 0x100ULL), kLinuxCapEinval);
    EXPECT_EQ(PrctlSetSecurebits(st, 1ULL << 32), kLinuxCapEinval);
    EXPECT_EQ(PrctlSetSecurebits(st, ~0ULL), kLinuxCapEinval);
    EXPECT_EQ(PrctlGetSecurebits(st), 0u);

    // Unlocked bits can be set and cleared freely.
    EXPECT_EQ(PrctlSetSecurebits(st, kLinuxSecbitNoroot | kLinuxSecbitKeepCaps), 0LL);
    EXPECT_EQ(PrctlGetSecurebits(st), kLinuxSecbitNoroot | kLinuxSecbitKeepCaps);
    EXPECT_EQ(PrctlSetSecurebits(st, 0ULL), 0LL);
    EXPECT_EQ(PrctlGetSecurebits(st), 0u);

    // Verify lock-bit immutability for every (setting, lock) pair.
    struct Pair
    {
        u32 setting;
        u32 lock;
    };
    constexpr Pair kPairs[4] = {
        {kLinuxSecbitNoroot, kLinuxSecbitNorootLocked},
        {kLinuxSecbitNoSetuidFixup, kLinuxSecbitNoSetuidFixupLocked},
        {kLinuxSecbitKeepCaps, kLinuxSecbitKeepCapsLocked},
        {kLinuxSecbitNoCapAmbientRaise, kLinuxSecbitNoCapAmbientRaiseLocked},
    };
    for (const Pair& p : kPairs)
    {
        LinuxCapState s = LinuxCapStateForDuetCeiling(kTrustedDuetCeiling);
        // Set setting + lock together.
        EXPECT_EQ(PrctlSetSecurebits(s, p.setting | p.lock), 0LL);
        EXPECT_EQ(PrctlGetSecurebits(s), p.setting | p.lock);

        // Attempting to clear the setting bit while locked -> -EPERM.
        EXPECT_EQ(PrctlSetSecurebits(s, p.lock), kLinuxCapEperm);
        EXPECT_EQ(PrctlGetSecurebits(s), p.setting | p.lock);

        // Attempting to clear the lock bit -> -EPERM.
        EXPECT_EQ(PrctlSetSecurebits(s, p.setting), kLinuxCapEperm);
        EXPECT_EQ(PrctlGetSecurebits(s), p.setting | p.lock);

        // Attempting to clear both -> -EPERM.
        EXPECT_EQ(PrctlSetSecurebits(s, 0ULL), kLinuxCapEperm);
        EXPECT_EQ(PrctlGetSecurebits(s), p.setting | p.lock);

        // Locking a CLEAR setting bit prevents later setting it.
        LinuxCapState s_clear = LinuxCapStateForDuetCeiling(kTrustedDuetCeiling);
        EXPECT_EQ(PrctlSetSecurebits(s_clear, p.lock), 0LL);
        EXPECT_EQ(PrctlSetSecurebits(s_clear, p.setting | p.lock), kLinuxCapEperm);
        EXPECT_EQ(PrctlGetSecurebits(s_clear), p.lock);
    }

    // Setting unrelated unlocked bits while one pair is locked succeeds.
    EXPECT_EQ(PrctlSetSecurebits(st, kLinuxSecbitNoroot | kLinuxSecbitNorootLocked), 0LL);
    EXPECT_EQ(PrctlSetSecurebits(st, kLinuxSecbitNoroot | kLinuxSecbitNorootLocked | kLinuxSecbitKeepCaps), 0LL);
    EXPECT_EQ(PrctlGetSecurebits(st), kLinuxSecbitNoroot | kLinuxSecbitNorootLocked | kLinuxSecbitKeepCaps);

    // Without CAP_SETPCAP, PR_SET_SECUREBITS returns -EPERM.
    st.cap_permitted &= ~(1ULL << kLinuxCapSetpcap);
    const u32 before = PrctlGetSecurebits(st);
    EXPECT_EQ(PrctlSetSecurebits(st, before | kLinuxSecbitNoSetuidFixup), kLinuxCapEperm);
    EXPECT_EQ(PrctlGetSecurebits(st), before);
}

void TestNoNewPrivsValidationAndMonotonicContract()
{
    // PR_SET_NO_NEW_PRIVS requires arg2 == 1 and arg3 == arg4 == arg5 == 0.
    EXPECT_EQ(PrctlValidateSetNoNewPrivs(1, 0, 0, 0), 0LL);
    EXPECT_EQ(PrctlValidateSetNoNewPrivs(0, 0, 0, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlValidateSetNoNewPrivs(2, 0, 0, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlValidateSetNoNewPrivs(1, 1, 0, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlValidateSetNoNewPrivs(1, 0, 1, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlValidateSetNoNewPrivs(1, 0, 0, 1), kLinuxCapEinval);

    // PR_GET_NO_NEW_PRIVS requires arg2..arg5 == 0 and echoes the kernel latch.
    EXPECT_EQ(PrctlGetNoNewPrivs(false, 0, 0, 0, 0), 0LL);
    EXPECT_EQ(PrctlGetNoNewPrivs(true, 0, 0, 0, 0), 1LL);
    EXPECT_EQ(PrctlGetNoNewPrivs(false, 1, 0, 0, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlGetNoNewPrivs(true, 0, 1, 0, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlGetNoNewPrivs(true, 0, 0, 1, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlGetNoNewPrivs(true, 0, 0, 0, 1), kLinuxCapEinval);

    // Model the kernel-owned ProcessSetNoNewPrivs + BrokerRequestElevation contract:
    // latching no_new_privs drops ceiling to durable_bits and rejects future
    // elevation to any cap outside durable_bits.
    bool proc_nnp = false;
    const u64 durable_bits = kUserLaunchDuetCeiling;
    u64 ceiling_bits = kTrustedDuetCeiling;

    auto broker_allows = [&](u32 cap_bit) -> bool
    {
        const u64 bit = 1ULL << cap_bit;
        if ((ceiling_bits & bit) == 0)
            return false;
        if (proc_nnp && (durable_bits & bit) == 0)
            return false;
        return true;
    };

    // Before PR_SET_NO_NEW_PRIVS: elevation to kCapFsWrite is ceiling-permitted.
    EXPECT_TRUE(broker_allows(kDuetCapFsWriteBit));

    // Latch PR_SET_NO_NEW_PRIVS.
    EXPECT_EQ(PrctlValidateSetNoNewPrivs(1, 0, 0, 0), 0LL);
    proc_nnp = true;
    ceiling_bits &= durable_bits;

    EXPECT_EQ(PrctlGetNoNewPrivs(proc_nnp, 0, 0, 0, 0), 1LL);
    EXPECT_EQ(ceiling_bits, durable_bits);
    // Durable cap still allowed; non-durable cap denied.
    EXPECT_TRUE(broker_allows(kDuetCapFsReadBit));
    EXPECT_FALSE(broker_allows(kDuetCapFsWriteBit));
    EXPECT_FALSE(broker_allows(kDuetCapNetBit));
}

void TestCapAmbientOperations()
{
    LinuxCapState st = LinuxCapStateForDuetCeiling(kTrustedDuetCeiling);

    // Non-zero arg4/arg5 or unknown op -> -EINVAL.
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapNetBindService, 1, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapNetBindService, 0, 1), kLinuxCapEinval);
    EXPECT_EQ(PrctlCapAmbient(st, 0, kLinuxCapNetBindService, 0, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlCapAmbient(st, 5, kLinuxCapNetBindService, 0, 0), kLinuxCapEinval);

    // Out-of-range cap -> -EINVAL.
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapLastCap + 1u, 0, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientRaise, kLinuxCapLastCap + 1u, 0, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientLower, kLinuxCapLastCap + 1u, 0, 0), kLinuxCapEinval);

    // Initial state: ambient is empty.
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapNetBindService, 0, 0), 0LL);

    // Raise + query + lower round-trip.
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientRaise, kLinuxCapNetBindService, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientRaise, kLinuxCapSysNice, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapNetBindService, 0, 0), 1LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapSysNice, 0, 0), 1LL);

    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientLower, kLinuxCapNetBindService, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapNetBindService, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapSysNice, 0, 0), 1LL);

    // CLEAR_ALL requires cap_num == 0.
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientClearAll, 1, 0, 0), kLinuxCapEinval);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapSysNice, 0, 0), 1LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientClearAll, 0, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapSysNice, 0, 0), 0LL);

    // RAISE requires cap in permitted & inheritable & bset.
    st.cap_inheritable &= ~(1ULL << kLinuxCapChown);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientRaise, kLinuxCapChown, 0, 0), kLinuxCapEperm);
    st.cap_inheritable |= (1ULL << kLinuxCapChown);
    st.cap_permitted &= ~(1ULL << kLinuxCapChown);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientRaise, kLinuxCapChown, 0, 0), kLinuxCapEperm);
    st.cap_permitted |= (1ULL << kLinuxCapChown);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientRaise, kLinuxCapChown, 0, 0), 0LL);

    // SECBIT_NO_CAP_AMBIENT_RAISE blocks RAISE with -EPERM (while LOWER/IS_SET still work).
    EXPECT_EQ(PrctlSetSecurebits(st, kLinuxSecbitNoCapAmbientRaise | kLinuxSecbitNoCapAmbientRaiseLocked), 0LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientRaise, kLinuxCapNetBindService, 0, 0), kLinuxCapEperm);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapNetBindService, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapChown, 0, 0), 1LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientLower, kLinuxCapChown, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(st, kPrCapAmbientIsSet, kLinuxCapChown, 0, 0), 0LL);

    // Dropping a DuetOS cap via SYS_DROPCAPS / ProcessSetNoNewPrivs / Win32 token
    // remove + syncing via LinuxCapStateRestrictToDuetCeiling must both clear any
    // previously raised mapped ambient cap and block future PR_CAP_AMBIENT_RAISE.
    LinuxCapState synced = LinuxCapStateForDuetCeiling(kTrustedDuetCeiling);
    EXPECT_EQ(PrctlCapAmbient(synced, kPrCapAmbientRaise, kLinuxCapNetBindService, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(synced, kPrCapAmbientIsSet, kLinuxCapNetBindService, 0, 0), 1LL);
    const u64 dropped_net_ceiling = kTrustedDuetCeiling & ~(1ULL << kDuetCapNetBit);
    LinuxCapStateRestrictToDuetCeiling(synced, dropped_net_ceiling);
    EXPECT_EQ(PrctlCapAmbient(synced, kPrCapAmbientIsSet, kLinuxCapNetBindService, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(synced, kPrCapAmbientRaise, kLinuxCapNetBindService, 0, 0), kLinuxCapEperm);
    EXPECT_EQ(PrctlCapAmbient(synced, kPrCapAmbientRaise, kLinuxCapNetRaw, 0, 0), kLinuxCapEperm);
    // Unrelated mapped caps still present in the ceiling remain raisable.
    EXPECT_EQ(PrctlCapAmbient(synced, kPrCapAmbientRaise, kLinuxCapSysNice, 0, 0), 0LL);
}

void TestForkInheritanceAndIsolation()
{
    LinuxCapState parent = LinuxCapStateForDuetCeiling(kTrustedDuetCeiling);
    u64 drop_mask = 0;

    EXPECT_EQ(PrctlCapBsetDrop(parent, kLinuxCapSysPtrace, &drop_mask), 0LL);
    EXPECT_EQ(drop_mask, 1ULL << kDuetCapDebugBit);
    EXPECT_EQ(PrctlCapAmbient(parent, kPrCapAmbientRaise, kLinuxCapNetBindService, 0, 0), 0LL);
    EXPECT_EQ(PrctlSetSecurebits(parent, kLinuxSecbitNoroot | kLinuxSecbitNorootLocked), 0LL);

    // Same-ceiling fork preserves all state faithfully.
    const u64 parent_ceiling = kTrustedDuetCeiling & ~drop_mask;
    LinuxCapState child = LinuxCapStateInheritForFork(parent, parent_ceiling);
    EXPECT_EQ(PrctlCapBsetRead(child, kLinuxCapSysPtrace, parent_ceiling), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(child, kLinuxCapNetBindService, parent_ceiling), 1LL);
    EXPECT_EQ(PrctlCapAmbient(child, kPrCapAmbientIsSet, kLinuxCapNetBindService, 0, 0), 1LL);
    EXPECT_EQ(PrctlGetSecurebits(child), kLinuxSecbitNoroot | kLinuxSecbitNorootLocked);
    // Locked securebit stays immutable in child.
    EXPECT_EQ(PrctlSetSecurebits(child, 0ULL), kLinuxCapEperm);

    // Mutating child does not affect parent.
    EXPECT_EQ(PrctlCapAmbient(child, kPrCapAmbientClearAll, 0, 0, 0), 0LL);
    EXPECT_EQ(PrctlCapAmbient(parent, kPrCapAmbientIsSet, kLinuxCapNetBindService, 0, 0), 1LL);

    // Narrower-ceiling child strips mapped caps (including ambient) above child_ceiling.
    const u64 narrower_ceiling = parent_ceiling & ~(1ULL << kDuetCapNetBit);
    const LinuxCapState restricted_child = LinuxCapStateInheritForFork(parent, narrower_ceiling);
    EXPECT_EQ(PrctlCapBsetRead(restricted_child, kLinuxCapNetBindService, narrower_ceiling), 0LL);
    EXPECT_EQ(PrctlCapBsetRead(restricted_child, kLinuxCapNetRaw, narrower_ceiling), 0LL);
    EXPECT_EQ((restricted_child.cap_ambient & (1ULL << kLinuxCapNetBindService)), 0ULL);
}

} // namespace

int main()
{
    TestDefaultAndCeilingRestriction();
    TestCapBsetReadValidationAndCeilingMasking();
    TestCapBsetDropAndGroupExhaustion();
    TestSecurebitsAndLockImmutability();
    TestNoNewPrivsValidationAndMonotonicContract();
    TestCapAmbientOperations();
    TestForkInheritanceAndIsolation();
    return ::duetos_host_test::finish_main("linux_prctl_caps");
}
