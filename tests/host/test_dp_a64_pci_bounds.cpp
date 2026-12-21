// SPDX-License-Identifier: MIT
//
// Behavioral host regression test for db:s05:01:
// Compiles SizeBar, AssignBars, and ProbeVirtioPci verbatim from
// kernel/arch/aarch64/hw/pci.cpp against a synthetic ECAM + mapped-BAR +
// sentinel-RAM memory model. Proves that hostile PCI capabilities cannot
// redirect register writes past an assigned BAR into mapped RAM, that
// SizeBar never probes BAR5+4 (Cardbus CIS), and that AssignBars rejects
// arithmetic wraparound.

#include "host_test_helper.h"

#include "util/types.h"

#if __has_include("arch/aarch64/hw/pci_bounds.h")
#include "arch/aarch64/hw/pci_bounds.h"
#define DP_A64_HAS_PCI_BOUNDS 1
#endif

#include <cstring>

namespace duetos::arch
{
struct SerialLineGuard
{
    SerialLineGuard() {}
    ~SerialLineGuard() {}
};
} // namespace duetos::arch

namespace duetos::arch::aarch64::hw
{

namespace
{

constexpr u32 kCfgCommand = 0x04;
constexpr u32 kCfgBar0 = 0x10;
constexpr u32 kCfgCapPtr = 0x34;
constexpr u8 kCapIdMsix = 0x11;
constexpr u16 kVirtioRngDevice = 0x1044;
constexpr u32 kStatusCapList = 1u << (16 + 4);
constexpr u32 kCommandMemory = 1u << 1;
constexpr u8 kCapIdVendor = 0x09;
constexpr u64 kMmio32Mapped = 2ULL << 20;

namespace vcc
{
[[maybe_unused]] constexpr u64 kCommonCfgMinProbeBytes = 0x16;
[[maybe_unused]] constexpr u64 kCommonCfgMinVqBytes = 0x38;
} // namespace vcc

struct PlatformInfo
{
    bool gic_its_found = false;
    bool gic_v2m_found = false;
};

struct VirtioCap
{
    bool present;
    u8 bar;
    u32 offset;
    u32 length;
};

struct Window
{
    u64 cpu_pa;
    u64 bus;
    u64 size;
    u64 next;
};

struct FnBars
{
    u64 fva;
    u32 bus;
    u32 dev;
    u32 fn;
    u64 bar_bus[6];
    u64 bar_va[6];
    u64 bar_size[6];
    bool bar_is64[6];
};

constexpr u64 kWinCpuPa = 0x10000000ULL;
constexpr u64 kWinBus = 0x10000000ULL;
constexpr u64 kWinSize = 0x00200000ULL;
[[maybe_unused]] constexpr u64 kBar0Off = 0x0000ULL;
constexpr u64 kSentinelRamOff = 0x2000ULL;
constexpr u64 kSentinelRamBytes = 0x1000ULL;
constexpr u8 kSentinelFill = 0xA5u;

struct PciHostModel
{
    u8 cfg[4096];
    u32 bar_mask[6];
    bool bar_is_sizing[6];
    alignas(4096) u8 mmio_and_ram[0x4000];
    bool cis_written;
    u32 rng_vq_calls;
    u32 mmio_ops;
};

PciHostModel g_pm{};

void ResetPciModel()
{
    std::memset(&g_pm, 0, sizeof(g_pm));
    std::memset(g_pm.mmio_and_ram + kSentinelRamOff, kSentinelFill, kSentinelRamBytes);
}

void PutCfg32(u32 off, u32 val)
{
    std::memcpy(g_pm.cfg + off, &val, sizeof(val));
}

u32 GetCfg32(u32 off)
{
    u32 val = 0;
    std::memcpy(&val, g_pm.cfg + off, sizeof(val));
    return val;
}

void* PhysToVirt(u64 pa)
{
    if (pa >= kWinCpuPa && pa < kWinCpuPa + sizeof(g_pm.mmio_and_ram))
    {
        return g_pm.mmio_and_ram + (pa - kWinCpuPa);
    }
    return g_pm.mmio_and_ram;
}

u64 CfgVa(u32, u32, u32)
{
    return reinterpret_cast<u64>(g_pm.cfg);
}

u32 Cfg32(u64, u32 off)
{
    if (off >= kCfgBar0 && off < kCfgBar0 + 24 && ((off - kCfgBar0) & 3u) == 0u)
    {
        const u32 slot = (off - kCfgBar0) / 4u;
        if (g_pm.bar_is_sizing[slot])
        {
            return g_pm.bar_mask[slot];
        }
    }
    return GetCfg32(off);
}

void CfgW32(u64, u32 off, u32 v)
{
    if (off == 0x28u)
    {
        g_pm.cis_written = true;
    }
    if (off >= kCfgBar0 && off < kCfgBar0 + 24 && ((off - kCfgBar0) & 3u) == 0u)
    {
        const u32 slot = (off - kCfgBar0) / 4u;
        if (v == 0xFFFFFFFFu)
        {
            g_pm.bar_is_sizing[slot] = true;
            return;
        }
        g_pm.bar_is_sizing[slot] = false;
    }
    PutCfg32(off, v);
}

u32 MmioRead32(u64 va)
{
    ++g_pm.mmio_ops;
    u32 v = 0;
    std::memcpy(&v, reinterpret_cast<const void*>(va), sizeof(v));
    return v;
}

void MmioWrite32(u64 va, u32 v)
{
    ++g_pm.mmio_ops;
    std::memcpy(reinterpret_cast<void*>(va), &v, sizeof(v));
}

void ConsoleWrite(const char*) {}
void ConsoleWriteDec(u64) {}
void ConsoleWriteHex(u64) {}
void WriteBdf(u32, u32, u32) {}
void WriteHex16(u32) {}
const char* VirtioName(u16)
{
    return "rng";
}

bool RngVirtqueueTest(const PlatformInfo&, const FnBars&, const VirtioCap*, u32, u32)
{
    ++g_pm.rng_vq_calls;
    return true;
}

#include "dpa64_pci_size_bar.inc"
#include "dpa64_pci_assign_bars.inc"
#include "dpa64_pci_probe_virtio.inc"

bool SentinelRamIntact()
{
    for (u64 i = 0; i < kSentinelRamBytes; ++i)
    {
        if (g_pm.mmio_and_ram[kSentinelRamOff + i] != kSentinelFill)
        {
            return false;
        }
    }
    return true;
}

void SetupCommonCapDevice(u32 cap_off, u8 cap_len, u8 bar, u32 offset, u32 length)
{
    PutCfg32(kCfgCommand, kStatusCapList);
    PutCfg32(kCfgCapPtr, cap_off);
    // BAR0 = 4 KiB 32-bit MMIO
    PutCfg32(kCfgBar0, 0x00000000u);
    g_pm.bar_mask[0] = 0xFFFFF000u;
    // Virtio common-cfg vendor cap (id=0x09, next=0, cap_len, type=1)
    PutCfg32(cap_off + 0, static_cast<u32>(kCapIdVendor) | (static_cast<u32>(cap_len) << 16) | (1u << 24));
    PutCfg32(cap_off + 4, bar);
    PutCfg32(cap_off + 8, offset);
    PutCfg32(cap_off + 12, length);
}

void TestHostileCommonOffsetCannotWriteSentinelRam()
{
    ResetPciModel();
    // BAR0 is 4 KiB (0x0000..0x1000). Offset 0x2000 lands directly in sentinel RAM.
    SetupCommonCapDevice(0x40u, 16u, 0u, static_cast<u32>(kSentinelRamOff), 0x38u);

    PlatformInfo info{};
    Window win{kWinCpuPa, kWinBus, kWinSize, kWinBus};
    const bool ok = ProbeVirtioPci(info, 0, 1, 0, kVirtioRngDevice, &win);

    EXPECT_FALSE(ok);
    EXPECT_TRUE(SentinelRamIntact());
    EXPECT_EQ(g_pm.rng_vq_calls, 0u);
}

void TestStraddlingCommonSpanRejected()
{
    ResetPciModel();
    // BAR0 is 4 KiB; offset 0xFF0 + length 0x38 extends past BAR0 into BAR1/RAM.
    SetupCommonCapDevice(0x40u, 16u, 0u, 0xFF0u, 0x38u);

    PlatformInfo info{};
    Window win{kWinCpuPa, kWinBus, kWinSize, kWinBus};
    const bool ok = ProbeVirtioPci(info, 0, 1, 0, kVirtioRngDevice, &win);

    EXPECT_FALSE(ok);
    EXPECT_EQ(g_pm.rng_vq_calls, 0u);
}

void TestSizeBarRejects64BitBar5CardbusCis()
{
    ResetPciModel();
    // BAR5 advertises 64-bit memory BAR (bits 2:1 == 0b10), which would read/write 0x28 (Cardbus CIS).
    PutCfg32(kCfgBar0 + 5u * 4u, 0x00000004u);
    g_pm.bar_mask[5] = 0xFFFFF004u;
    bool is64 = true;
    const u64 sz = SizeBar(reinterpret_cast<u64>(g_pm.cfg), 5u, &is64);

    EXPECT_EQ(sz, 0ULL);
    EXPECT_FALSE(is64);
    EXPECT_FALSE(g_pm.cis_written);
}

void TestSizeBarRejectsUnimplementedAndNonCanonical32BitBar()
{
    ResetPciModel();
    // Unimplemented 32-bit BAR reads back 0 during sizing -> must return 0 (NOT 4 GiB).
    PutCfg32(kCfgBar0 + 0u * 4u, 0x00000000u);
    g_pm.bar_mask[0] = 0x00000000u;
    bool is64 = true;
    EXPECT_EQ(SizeBar(reinterpret_cast<u64>(g_pm.cfg), 0u, &is64), 0ULL);
    EXPECT_FALSE(is64);

    // Non-canonical 32-bit mask (holes in low bits) must be rejected.
    PutCfg32(kCfgBar0 + 1u * 4u, 0x00000000u);
    g_pm.bar_mask[1] = 0xFFFF00F0u;
    EXPECT_EQ(SizeBar(reinterpret_cast<u64>(g_pm.cfg), 1u, &is64), 0ULL);
    EXPECT_FALSE(is64);

    // Valid 4 KiB 32-bit BAR still sizes properly.
    PutCfg32(kCfgBar0 + 2u * 4u, 0x00000000u);
    g_pm.bar_mask[2] = 0xFFFFF000u;
    EXPECT_EQ(SizeBar(reinterpret_cast<u64>(g_pm.cfg), 2u, &is64), 0x1000ULL);
    EXPECT_FALSE(is64);
}

void TestUnalignedCommonOffsetRejectedBeforeMmio()
{
    const u32 bad_offsets[3] = {1u, 2u, 3u};
    for (u32 off : bad_offsets)
    {
        ResetPciModel();
        SetupCommonCapDevice(0x40u, 16u, 0u, off, 0x38u);
        PlatformInfo info{};
        Window win{kWinCpuPa, kWinBus, kWinSize, kWinBus};
        const bool ok = ProbeVirtioPci(info, 0, 1, 0, kVirtioRngDevice, &win);
        EXPECT_FALSE(ok);
        EXPECT_EQ(g_pm.mmio_ops, 0u);
        EXPECT_EQ(g_pm.rng_vq_calls, 0u);
    }

    // 4-byte-aligned offset inside BAR0 with valid notify/isr caps and VERSION_1 succeeds.
    ResetPciModel();
    PutCfg32(kCfgCommand, kStatusCapList);
    PutCfg32(kCfgCapPtr, 0x40u);
    PutCfg32(kCfgBar0, 0x00000000u);
    g_pm.bar_mask[0] = 0xFFFFF000u;
    // Cap 1: common cfg @ 0x40, next = 0x50, len = 16, type = 1, bar = 0, off = 4, span = 0x38
    PutCfg32(0x40u + 0, static_cast<u32>(kCapIdVendor) | (0x50u << 8) | (16u << 16) | (1u << 24));
    PutCfg32(0x40u + 4, 0u);
    PutCfg32(0x40u + 8, 4u);
    PutCfg32(0x40u + 12, 0x38u);
    // Cap 2: notify cfg @ 0x50, next = 0x64, len = 20, type = 2, bar = 0, off = 0x100, span = 0x100, mult = 4
    PutCfg32(0x50u + 0, static_cast<u32>(kCapIdVendor) | (0x64u << 8) | (20u << 16) | (2u << 24));
    PutCfg32(0x50u + 4, 0u);
    PutCfg32(0x50u + 8, 0x100u);
    PutCfg32(0x50u + 12, 0x100u);
    PutCfg32(0x50u + 16, 4u);
    // Cap 3: isr cfg @ 0x64, next = 0, len = 16, type = 3, bar = 0, off = 0x200, span = 0x10
    PutCfg32(0x64u + 0, static_cast<u32>(kCapIdVendor) | (16u << 16) | (3u << 24));
    PutCfg32(0x64u + 4, 0u);
    PutCfg32(0x64u + 8, 0x200u);
    PutCfg32(0x64u + 12, 0x10u);
    // Populate VIRTIO_F_VERSION_1 (feat_hi bit 0) at cc+0x04 and num_queues=1 at cc+0x12.
    const u32 feat_v1 = 1u;
    const u16 num_q = 1u;
    std::memcpy(g_pm.mmio_and_ram + 4u + 0x04u, &feat_v1, sizeof(feat_v1));
    std::memcpy(g_pm.mmio_and_ram + 4u + 0x12u, &num_q, sizeof(num_q));
    PlatformInfo info{};
    Window win{kWinCpuPa, kWinBus, kWinSize, kWinBus};
    const bool ok = ProbeVirtioPci(info, 0, 1, 0, kVirtioRngDevice, &win);
    EXPECT_TRUE(ok);
    EXPECT_TRUE(g_pm.mmio_ops > 0u);
    EXPECT_EQ(g_pm.rng_vq_calls, 1u);
}

void TestAssignBarsRejectsWraparound()
{
    ResetPciModel();
    PutCfg32(kCfgBar0, 0x00000000u);
    g_pm.bar_mask[0] = 0xFFFFE000u; // 8 KiB

    FnBars fb{};
    fb.fva = reinterpret_cast<u64>(g_pm.cfg);
    // Window near u64 max where (win.next + size - 1) wraps around to 0.
    Window win{kWinCpuPa, ~0ULL - 0xFFFULL, 0x10000ULL, ~0ULL - 0xFFFULL};
    AssignBars(&fb, &win);

    EXPECT_EQ(fb.bar_va[0], 0ULL);
    EXPECT_EQ(fb.bar_size[0], 0ULL);
}

void TestCapPointerIntoHeaderRejected()
{
    ResetPciModel();
    // Cap pointer 0x10 aliases BAR0 in the PCI header instead of cap space >= 0x40.
    PutCfg32(kCfgCommand, kStatusCapList);
    PutCfg32(kCfgCapPtr, 0x10u);
    PutCfg32(0x10u, static_cast<u32>(kCapIdVendor) | (16u << 16) | (1u << 24));
    PutCfg32(0x14u, 0u);
    PutCfg32(0x18u, 0u);
    PutCfg32(0x1Cu, 0x38u);
    g_pm.bar_mask[0] = 0xFFFFF000u;

    PlatformInfo info{};
    Window win{kWinCpuPa, kWinBus, kWinSize, kWinBus};
    EXPECT_FALSE(ProbeVirtioPci(info, 0, 1, 0, kVirtioRngDevice, &win));
}

#ifdef DP_A64_HAS_PCI_BOUNDS
void TestPureBoundsHelpers()
{
    const u64 bar_va = reinterpret_cast<u64>(g_pm.mmio_and_ram + kBar0Off);
    // Common cap bounds + 4-byte alignment (Virtio 1.2 4.1.4.3)
    EXPECT_TRUE(VirtioCapSpanValid(bar_va, 0x1000u, 0x0u, 0x38u, 0x38u, 4ULL));
    EXPECT_TRUE(VirtioCapSpanValid(bar_va, 0x1000u, 0x4u, 0x38u, 0x38u, 4ULL));
    EXPECT_FALSE(VirtioCapSpanValid(bar_va, 0x1000u, 0x1u, 0x38u, 0x38u, 4ULL));
    EXPECT_FALSE(VirtioCapSpanValid(bar_va, 0x1000u, 0x2u, 0x38u, 0x38u, 4ULL));
    EXPECT_FALSE(VirtioCapSpanValid(bar_va, 0x1000u, 0x3u, 0x38u, 0x38u, 4ULL));
    EXPECT_FALSE(VirtioCapSpanValid(bar_va, 0x1000u, 0x1u, 0x10u, 0x2u, 2ULL));
    EXPECT_TRUE(VirtioCapSpanValid(bar_va, 0x1000u, 0x2u, 0x10u, 0x2u, 2ULL));
    EXPECT_FALSE(VirtioCapSpanValid(bar_va, 0x1000u, 0x2000u, 0x38u, 0x16u, 4ULL));
    EXPECT_FALSE(VirtioCapSpanValid(bar_va, 0x1000u, 0xFF0u, 0x38u, 0x16u, 4ULL));
    EXPECT_FALSE(VirtioCapSpanValid(bar_va, 0x1000u, 0xFFFFFFFFu, 0x38u, 0x16u, 4ULL));
    EXPECT_FALSE(VirtioCapSpanValid(bar_va, 0x1000u, 0x0u, 0x14u, 0x16u, 4ULL));

    // MSI-X table bounds
    EXPECT_TRUE(MsixTableSpanValid(bar_va, 0x1000u, 0x0u, 2u));
    EXPECT_FALSE(MsixTableSpanValid(bar_va, 0x1000u, 0x1000u, 1u));
    EXPECT_FALSE(MsixTableSpanValid(bar_va, 0x1000u, 0xFF8u, 1u));
    EXPECT_FALSE(MsixTableSpanValid(bar_va, 0x1000u, 0xFFFFFFF8u, 2u));
    EXPECT_FALSE(MsixTableSpanValid(bar_va, 0x1000u, 0x0u, 0u));

    // Notify address bounds (u16 * u32 must stay inside both cap length and BAR)
    u64 notify_va = 0;
    EXPECT_TRUE(VirtioNotifyVaValid(bar_va, 0x1000u, 0x800u, 0x100u, 4u, 4u, &notify_va));
    EXPECT_EQ(notify_va, bar_va + 0x810u);
    // Exceeds cap length even though inside BAR
    EXPECT_FALSE(VirtioNotifyVaValid(bar_va, 0x1000u, 0x800u, 0x10u, 16u, 4u, &notify_va));
    // Exceeds BAR into sentinel RAM
    EXPECT_FALSE(VirtioNotifyVaValid(bar_va, 0x1000u, 0x800u, 0x100u, 2u, 0x1000u, &notify_va));
    // Unaligned notify address
    EXPECT_FALSE(VirtioNotifyVaValid(bar_va, 0x1000u, 0x801u, 0x100u, 0u, 4u, &notify_va));
    // Huge multiplier product
    EXPECT_FALSE(VirtioNotifyVaValid(bar_va, 0x1000u, 0x0u, 0x1000u, 0xFFFFu, 0xFFFFFFFFu, &notify_va));
}
#endif

} // namespace

} // namespace duetos::arch::aarch64::hw

int main()
{
    using namespace duetos::arch::aarch64::hw;
    TestHostileCommonOffsetCannotWriteSentinelRam();
    TestStraddlingCommonSpanRejected();
    TestSizeBarRejects64BitBar5CardbusCis();
    TestSizeBarRejectsUnimplementedAndNonCanonical32BitBar();
    TestUnalignedCommonOffsetRejectedBeforeMmio();
    TestAssignBarsRejectsWraparound();
    TestCapPointerIntoHeaderRejected();
#ifdef DP_A64_HAS_PCI_BOUNDS
    TestPureBoundsHelpers();
#endif
    return ::duetos_host_test::finish_main("test_dp_a64_pci_bounds");
}
