#include "env/policy_shield.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"

#if defined(_MSC_VER)
#include <atomic> // host-only (MSVC / clang-cl host tests); kernel uses __atomic builtins
#endif

/*
 * Runtime state owner for the autonomic policy shield. The pure config
 * logic (ShieldConfig / ShieldSetMaster / ShieldApply / cmdline parse /
 * pack-unpack) lives in the header and is host-tested
 * (tests/host/test_policy_shield.cpp); this TU owns the live packed atomic
 * state that env-monitor, kselfthink, and shell read/write concurrently,
 * plus the boot self-test.
 *
 * Threading: lock-free single-word acquire/release atomic publication.
 * PolicyMode + all 6 ShieldConfig flags fit in one u32 (`g_policy_packed`),
 * so `PolicyConfigSnapshotGet()` captures a coherent pair in one atomic load,
 * `ShieldMasterSet()` flips all 6 shield bits atomically via CAS without
 * clobbering concurrent `PolicyModeSet()` updates, and `ShieldConfigGet()`
 * returns a by-value snapshot (never a live reference to shared state).
 */

namespace duetos::env
{

namespace
{

constinit u32 g_policy_packed = PolicyConfigPack(PolicyMode::Shadow, kShieldDefaults);

u32 LoadAcquireU32(const u32& v)
{
#if defined(_MSC_VER)
    return std::atomic_ref<u32>(const_cast<u32&>(v)).load(std::memory_order_acquire);
#else
    return __atomic_load_n(&v, __ATOMIC_ACQUIRE);
#endif
}

void StoreReleaseU32(u32& v, u32 val)
{
#if defined(_MSC_VER)
    std::atomic_ref<u32>(v).store(val, std::memory_order_release);
#else
    __atomic_store_n(&v, val, __ATOMIC_RELEASE);
#endif
}

bool CompareExchangeWeakAcqRelU32(u32& v, u32& expected, u32 desired)
{
#if defined(_MSC_VER)
    return std::atomic_ref<u32>(v).compare_exchange_weak(expected, desired, std::memory_order_acq_rel,
                                                         std::memory_order_acquire);
#else
    return __atomic_compare_exchange_n(&v, &expected, desired, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
#endif
}

void Expect(bool cond, const char* what)
{
    if (cond)
    {
        return;
    }
    arch::SerialWrite("[policy-shield] MISMATCH ");
    arch::SerialWrite(what);
    arch::SerialWrite("\n");
    core::PanicWithValue("env/policy_shield", "policy-shield self-test mismatch", 0);
}

} // namespace

PolicyConfigSnapshot PolicyConfigSnapshotGet()
{
    return PolicyConfigUnpack(LoadAcquireU32(g_policy_packed));
}

void PolicyConfigSet(PolicyMode mode, const ShieldConfig& shield)
{
    StoreReleaseU32(g_policy_packed, PolicyConfigPack(mode, shield));
}

ShieldConfig ShieldConfigGet()
{
    return PolicyConfigSnapshotGet().shield;
}

void ShieldMasterSet(bool on)
{
    const u32 shield_bits = on ? kShieldAllBitsMask : 0u;
    u32 cur = LoadAcquireU32(g_policy_packed);
    for (;;)
    {
        const u32 next = (cur & ~kShieldAllBitsMask) | shield_bits;
        if (CompareExchangeWeakAcqRelU32(g_policy_packed, cur, next))
        {
            break;
        }
    }
    if (on)
    {
        KLOG_INFO("policy", "shield master ON — full safety envelope");
    }
    else
    {
        KLOG_WARN("policy", "shield master OFF — raw policy drives actuators (data-collection mode)");
    }
}

PolicyMode PolicyModeGet()
{
    return PolicyConfigSnapshotGet().mode;
}

void PolicyModeSet(PolicyMode m)
{
    const PolicyMode safe_mode =
        (m == PolicyMode::Off || m == PolicyMode::Shadow || m == PolicyMode::Live) ? m : PolicyMode::Shadow;
    const u32 mode_bits = static_cast<u32>(safe_mode) & kPolicyModeBitsMask;
    u32 cur = LoadAcquireU32(g_policy_packed);
    for (;;)
    {
        const u32 next = (cur & ~kPolicyModeBitsMask) | mode_bits;
        if (CompareExchangeWeakAcqRelU32(g_policy_packed, cur, next))
        {
            break;
        }
    }
    KLOG_INFO_S("policy", "mode set", "to", PolicyModeName(safe_mode));
}

const char* PolicyModeName(PolicyMode m)
{
    switch (m)
    {
    case PolicyMode::Off:
        return "off";
    case PolicyMode::Shadow:
        return "shadow";
    case PolicyMode::Live:
        return "live";
    }
    return "?";
}

void PolicyConfigInitFromCmdline(const char* cmdline)
{
    const PolicyMode mode = PolicyModeFromCmdline(cmdline);
    ShieldConfig shield = kShieldDefaults;
    ShieldSetMaster(shield, ShieldsEnabledFromCmdline(cmdline));
    PolicyConfigSet(mode, shield);
    KLOG_INFO_S("policy", "config from cmdline", "mode", PolicyModeName(mode));
    if (!shield.shields_enabled)
    {
        KLOG_WARN("policy", "shields DISABLED via cmdline — un-shielded policy data collection");
    }
}

void PolicyShieldSelfTest()
{
    // Defaults: every safeguard ON.
    Expect(kShieldDefaults.shields_enabled && kShieldDefaults.rule_floor_veto && kShieldDefaults.action_clamp &&
               kShieldDefaults.circuit_breaker && kShieldDefaults.explore_cap && kShieldDefaults.forbidden_actions,
           "defaults all on");

    // Master toggle round-trip — off clears EVERY safeguard, on restores.
    ShieldConfig c = kShieldDefaults;
    ShieldSetMaster(c, false);
    Expect(!c.shields_enabled && !c.rule_floor_veto && !c.action_clamp && !c.circuit_breaker && !c.explore_cap &&
               !c.forbidden_actions,
           "master off clears all");
    ShieldSetMaster(c, true);
    Expect(c.shields_enabled && c.forbidden_actions, "master on restores");

    // Packed snapshot round-trip and invalid-mode fallback to Shadow.
    const PolicyConfigSnapshot packed_live = PolicyConfigUnpack(PolicyConfigPack(PolicyMode::Live, kShieldDefaults));
    Expect(packed_live.mode == PolicyMode::Live && packed_live.shield.shields_enabled &&
               packed_live.shield.rule_floor_veto && packed_live.shield.forbidden_actions,
           "pack/unpack live defaults");
    const PolicyConfigSnapshot packed_bad = PolicyConfigUnpack(0x3u);
    Expect(packed_bad.mode == PolicyMode::Shadow && !packed_bad.shield.shields_enabled, "pack/unpack invalid mode");

    // Cmdline parse contract.
    Expect(PolicyModeFromCmdline("autonomic=live") == PolicyMode::Live, "cmdline mode live");
    Expect(PolicyModeFromCmdline(nullptr) == PolicyMode::Shadow, "cmdline default shadow");
    Expect(!ShieldsEnabledFromCmdline("shields=off"), "cmdline shields off");
    Expect(ShieldsEnabledFromCmdline(nullptr), "cmdline shields default on");

    // ShieldApply: empty net -> rule floor passes through (Slice 1).
    AutoActionSet rules = {};
    rules.count = 1;
    rules.actions[0] = AutoAction::MemReclaim;
    const AutoActionSet net = {};
    const AutoInputs in = {};
    const ShieldConfig live_cfg = PolicyConfigSnapshotGet().shield;
    const AutoActionSet out = ShieldApply(live_cfg, in, rules, net);
    Expect(out.count == 1 && out.actions[0] == AutoAction::MemReclaim, "shieldapply passthrough");

    arch::SerialWrite("[policy-shield] selftest pass\n");
}

} // namespace duetos::env
