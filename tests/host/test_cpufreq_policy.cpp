// test_cpufreq_policy.cpp -- `cpufreq=auto` against recorded CPUID and MSR
// tables: Intel HWP on / off, AMD CPPC, and parts with neither. The fake MSR
// file logs every access, so "no write without the flag" and "only these
// registers are written" are checked, not assumed.

#include "host_test_helper.h"

#include "arch/x86_64/cpufreq_policy.h"

#include <map>
#include <utility>
#include <vector>

using namespace duetos_host_test;
using namespace duetos::arch::cpufreq_policy;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

struct MsrFile
{
    std::map<u32, u64> regs;
    std::vector<std::pair<u32, u64>> writes;
    u32 reads = 0;
    bool hwp_gated = false; // 0x771 / 0x774 fault until IA32_PM_ENABLE is set
    bool refuse_writes = false;
    bool drop_writes = false;

    bool Read(u32 msr, u64* out)
    {
        ++reads;
        const auto it = regs.find(msr);
        if (it == regs.end())
            return false;
        if (hwp_gated && (msr == kMsrHwpCapabilities || msr == kMsrHwpRequest) && (regs[kMsrPmEnable] & 1u) == 0)
            return false;
        *out = it->second;
        return true;
    }
    bool Write(u32 msr, u64 value)
    {
        writes.emplace_back(msr, value);
        if (refuse_writes || regs.find(msr) == regs.end())
            return false;
        if (!drop_writes)
            regs[msr] = value;
        return true;
    }
};

// Comet Lake client: HWP with activity window and energy preference.
constexpr PolicyCpuid kIntelHwp = {.intel = true, .amd = false, .leaf6_eax = 0x000027F7, .leaf80000008_ebx = 0};
// Zen 4: CPPC in MSRs.
constexpr PolicyCpuid kAmdCppc = {.intel = false, .amd = true, .leaf6_eax = 0x4, .leaf80000008_ebx = 0x791EF257};
// Ivy Bridge: no HWP. Zen 2 desktop: no CPPC MSRs. QEMU: neither.
constexpr PolicyCpuid kIntelOld = {.intel = true, .amd = false, .leaf6_eax = 0x77, .leaf80000008_ebx = 0};
constexpr PolicyCpuid kAmdOld = {.intel = false, .amd = true, .leaf6_eax = 0x4, .leaf80000008_ebx = 0x010EB757};
constexpr PolicyCpuid kQemu = {.intel = false, .amd = true, .leaf6_eax = 0x4, .leaf80000008_ebx = 0};

constexpr u64 kHwpResetRequest = 0x8000FF01ull; // min 1, max 255, preference 0x80

MsrFile IntelFile(bool enabled)
{
    MsrFile f;
    f.hwp_gated = true;
    f.regs = {{kMsrPmEnable, enabled ? 1u : 0u}, {kMsrHwpCapabilities, 0x010B1D31}, {kMsrHwpRequest, kHwpResetRequest}};
    return f;
}

MsrFile AmdFile(bool enabled, u64 request)
{
    MsrFile f;
    f.regs = {{kMsrAmdCppcCap1, 0xC47B2A0D}, {kMsrAmdCppcEnable, enabled ? 1u : 0u}, {kMsrAmdCppcRequest, request}};
    return f;
}

bool Allowed(u32 msr)
{
    return msr == kMsrPmEnable || msr == kMsrHwpRequest || msr == kMsrAmdCppcEnable || msr == kMsrAmdCppcRequest;
}

void ExpectOnlyAllowed(const MsrFile& f)
{
    for (const auto& w : f.writes)
        EXPECT_TRUE(Allowed(w.first));
}

void TestNoFlagNoAccess()
{
    for (const PolicyCpuid& c : {kIntelHwp, kAmdCppc, kIntelOld, kAmdOld, kQemu})
    {
        for (MsrFile f : {IntelFile(false), IntelFile(true), AmdFile(false, 0), AmdFile(true, 0)})
        {
            EXPECT_TRUE(PolicyApply(f, c, EnergyPolicy::PowerSave, false) == Outcome::FlagOff);
            EXPECT_EQ(f.writes.size(), size_t(0));
            EXPECT_EQ(f.reads, u32(0));
        }
    }
}

void TestIntelOff()
{
    MsrFile f = IntelFile(false);
    f.regs[kMsrPmEnable] = 0;
    EXPECT_TRUE(PolicyApply(f, kIntelHwp, EnergyPolicy::Performance, true) == Outcome::Applied);
    EXPECT_EQ(f.regs[kMsrPmEnable], u64(1));
    // Only the preference byte moves: window, desired, activity window stay.
    EXPECT_EQ(f.regs[kMsrHwpRequest], u64(0x0000FF01));
    EXPECT_EQ(f.writes.size(), size_t(2));
    ExpectOnlyAllowed(f);
}

void TestIntelOn()
{
    MsrFile f = IntelFile(true);
    f.regs[kMsrHwpRequest] = (1ull << 42) | (0x2A5ull << 32) | 0x8000280Aull;
    EXPECT_TRUE(PolicyApply(f, kIntelHwp, EnergyPolicy::PowerSave, true) == Outcome::Applied);
    EXPECT_EQ(f.regs[kMsrHwpRequest], u64((1ull << 42) | (0x2A5ull << 32) | 0xC000280Aull));
    EXPECT_EQ(f.writes.size(), size_t(1)); // already enabled: not written again
    ExpectOnlyAllowed(f);

    // The same policy again changes nothing, so it writes nothing.
    EXPECT_TRUE(PolicyApply(f, kIntelHwp, EnergyPolicy::PowerSave, true) == Outcome::Applied);
    EXPECT_EQ(f.writes.size(), size_t(1));
    EXPECT_TRUE(PolicyApply(f, kIntelHwp, EnergyPolicy::Balanced, true) == Outcome::Applied);
    EXPECT_EQ((f.regs[kMsrHwpRequest] >> 24) & 0xFF, u64(0x80));
}

void TestAmd()
{
    // Firmware left CPPC off. After reset the request is 0, and a maximum of
    // 0 would hold the core at its slowest: the part's own window goes in.
    MsrFile f = AmdFile(false, 0);
    EXPECT_TRUE(PolicyApply(f, kAmdCppc, EnergyPolicy::Balanced, true) == Outcome::Applied);
    EXPECT_EQ(f.regs[kMsrAmdCppcEnable], u64(1));
    EXPECT_EQ(f.regs[kMsrAmdCppcRequest], u64(0x80000DC4)); // max C4, min 0D, desired 0
    EXPECT_EQ(f.writes.size(), size_t(2));
    ExpectOnlyAllowed(f);

    // Firmware already runs it with a window of its own: only the preference.
    f = AmdFile(true, 0x3F00207B);
    EXPECT_TRUE(PolicyApply(f, kAmdCppc, EnergyPolicy::Performance, true) == Outcome::Applied);
    EXPECT_EQ(f.regs[kMsrAmdCppcRequest], u64(0x0000207B));
    EXPECT_EQ(f.writes.size(), size_t(1));

    // Capabilities that make no sense: refuse before the enable, which cannot
    // be taken back.
    for (const u64 cap : {u64(0), u64(0x0D7B2AC4)})
    {
        f = AmdFile(false, 0);
        f.regs[kMsrAmdCppcCap1] = cap;
        EXPECT_TRUE(PolicyApply(f, kAmdCppc, EnergyPolicy::Balanced, true) == Outcome::ReadFailed);
        EXPECT_EQ(f.writes.size(), size_t(0));
    }
}

void TestUnsupported()
{
    // HWP without the preference field would fault on bits 31:24.
    PolicyCpuid no_epp = kIntelHwp;
    no_epp.leaf6_eax &= ~(1u << 10);
    // The CPPC bit means nothing on another vendor's part, and the reverse.
    PolicyCpuid swapped = kIntelOld;
    swapped.leaf80000008_ebx = kAmdCppc.leaf80000008_ebx;
    PolicyCpuid amd_with_hwp_bits = kAmdOld;
    amd_with_hwp_bits.leaf6_eax = kIntelHwp.leaf6_eax;
    for (const PolicyCpuid& c : {kIntelOld, kAmdOld, kQemu, no_epp, swapped, amd_with_hwp_bits, PolicyCpuid{}})
    {
        for (MsrFile f : {IntelFile(false), AmdFile(false, 0), MsrFile{}})
        {
            EXPECT_TRUE(PolicyApply(f, c, EnergyPolicy::Balanced, true) == Outcome::Unsupported);
            EXPECT_EQ(f.writes.size(), size_t(0));
        }
        EXPECT_TRUE(PolicyMechanism(c) == Mechanism::None);
    }
}

void TestFailures()
{
    // Advertised by CPUID, registers absent (a hypervisor passing bits through).
    MsrFile none;
    EXPECT_TRUE(PolicyApply(none, kIntelHwp, EnergyPolicy::Balanced, true) == Outcome::ReadFailed);
    EXPECT_TRUE(PolicyApply(none, kAmdCppc, EnergyPolicy::Balanced, true) == Outcome::ReadFailed);
    EXPECT_EQ(none.writes.size(), size_t(0));

    MsrFile refuse = IntelFile(false);
    refuse.refuse_writes = true;
    EXPECT_TRUE(PolicyApply(refuse, kIntelHwp, EnergyPolicy::Balanced, true) == Outcome::WriteFailed);
    EXPECT_EQ(refuse.writes.size(), size_t(1)); // stops at the first refusal

    MsrFile drop = AmdFile(false, 0);
    drop.drop_writes = true;
    EXPECT_TRUE(PolicyApply(drop, kAmdCppc, EnergyPolicy::Balanced, true) == Outcome::NotVerified);
}

void TestRead()
{
    MsrFile f = IntelFile(false);
    PolicyState s = PolicyRead(f, kIntelHwp);
    EXPECT_TRUE(s.mechanism == Mechanism::IntelHwp);
    EXPECT_FALSE(s.enabled);
    EXPECT_FALSE(s.readable); // the HWP registers fault until HWP is on

    f = IntelFile(true);
    s = PolicyRead(f, kIntelHwp);
    EXPECT_TRUE(s.enabled);
    EXPECT_TRUE(s.readable);
    EXPECT_EQ(int(s.epp), 0x80);
    EXPECT_EQ(int(s.lowest), 0x01);
    EXPECT_EQ(int(s.highest), 0x31);

    f = AmdFile(false, 0);
    s = PolicyRead(f, kAmdCppc);
    EXPECT_TRUE(s.mechanism == Mechanism::AmdCppc);
    EXPECT_FALSE(s.enabled);
    EXPECT_TRUE(s.readable); // capabilities read before the enable
    EXPECT_EQ(int(s.lowest), 0x0D);
    EXPECT_EQ(int(s.highest), 0xC4);
    EXPECT_EQ(f.writes.size(), size_t(0));

    f = IntelFile(true);
    EXPECT_TRUE(PolicyRead(f, kQemu).mechanism == Mechanism::None);
    EXPECT_EQ(f.reads, u32(0));
}

// The poll's question: did S3 (or anything else) take the setting away?
void TestHolds()
{
    for (const EnergyPolicy want : {EnergyPolicy::Performance, EnergyPolicy::Balanced, EnergyPolicy::PowerSave})
    {
        for (const PolicyCpuid& c : {kIntelHwp, kAmdCppc})
        {
            MsrFile f = c.intel ? IntelFile(false) : AmdFile(false, 0);
            EXPECT_FALSE(PolicyHolds(PolicyRead(f, c), want));
            EXPECT_TRUE(PolicyApply(f, c, want, true) == Outcome::Applied);
            EXPECT_TRUE(PolicyHolds(PolicyRead(f, c), want));

            // Back to the reset values, the enable included.
            f = c.intel ? IntelFile(false) : AmdFile(false, 0);
            EXPECT_FALSE(PolicyHolds(PolicyRead(f, c), want));
        }

        // Firmware turned CPPC back on, but the request is still at reset: a
        // maximum of 0 holds the core at its slowest. Its preference byte, 0,
        // is also the one for Performance.
        MsrFile f = AmdFile(true, 0);
        EXPECT_FALSE(PolicyHolds(PolicyRead(f, kAmdCppc), want));
        EXPECT_TRUE(PolicyApply(f, kAmdCppc, want, true) == Outcome::Applied);
        EXPECT_EQ(f.regs[kMsrAmdCppcRequest] & 0xFFFFFF, u64(0x000DC4));
        EXPECT_TRUE(PolicyHolds(PolicyRead(f, kAmdCppc), want));
    }

    // Intel's low byte is the minimum: 0 there is no reason to write again.
    MsrFile f = IntelFile(true);
    f.regs[kMsrHwpRequest] = 0x0000FF00;
    EXPECT_TRUE(PolicyHolds(PolicyRead(f, kIntelHwp), EnergyPolicy::Performance));
}

} // namespace

int main()
{
    EXPECT_EQ(int(PolicyEpp(EnergyPolicy::Performance)), 0x00);
    EXPECT_EQ(int(PolicyEpp(EnergyPolicy::Balanced)), 0x80);
    EXPECT_EQ(int(PolicyEpp(EnergyPolicy::PowerSave)), 0xC0);
    TestNoFlagNoAccess();
    TestIntelOff();
    TestIntelOn();
    TestAmd();
    TestUnsupported();
    TestFailures();
    TestRead();
    TestHolds();
    return finish_main("cpufreq_policy");
}
