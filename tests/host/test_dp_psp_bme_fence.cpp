// SPDX-License-Identifier: MIT
//
// Behavioral host regression test for db:s15:02:
// Compiles PspInit verbatim from kernel/drivers/psp/psp.cpp against synthetic
// PCI, IOMMU, MePspGuard, and klog stubs. Verifies:
//   1. Failed BME clear without strict IOMMU isolation surfaces a security
//      failure (KLOG_ERROR + DEGRADED) and NEVER claims "fenced" success.
//   2. Failed BME clear with IommuRequireEffective() fails closed (Panic).
//   3. Failed BME clear WITH strict IOMMU isolation records dma_quarantine=true
//      and logs explicit IOMMU reliance rather than BME clearance.
//   4. Cleared BME reports fenced normally.
//   5. Unprogrammed BAR0 (address == 0) is never passed to MapMmio(0, ...).
//   6. More than kMaxPspDevices (4) PSP devices all still get fenced.

#include "host_test_helper.h"

#include "drivers/pci/pci.h"
#include "drivers/psp/psp.h"
#include "security/me_psp_guard.h"

#include <csetjmp>
#include <cstring>
#include <string>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

struct FakePspPciDev
{
    duetos::drivers::pci::Device dev;
    duetos::drivers::pci::Bar bar0;
    u32 cmd_initial;
    u32 cmd_readback_after_clear;
    u32 config_writes;
};

std::vector<FakePspPciDev> g_pci_devs;
std::vector<duetos::security::FencedDevice> g_registered;
std::vector<std::string> g_klog_info;
std::vector<std::string> g_klog_warn;
std::vector<std::string> g_klog_error;
std::string g_serial;
u32 g_map_mmio_calls = 0;
u32 g_map_mmio_zero_calls = 0;
bool g_iommu_strict = false;
bool g_iommu_require = false;
bool g_expect_panic = false;
bool g_panicked = false;
std::jmp_buf g_panic_jmp;
alignas(4096) u8 g_fake_bar_page[4096];

void ResetPspMocks()
{
    g_pci_devs.clear();
    g_registered.clear();
    g_klog_info.clear();
    g_klog_warn.clear();
    g_klog_error.clear();
    g_serial.clear();
    g_map_mmio_calls = 0;
    g_map_mmio_zero_calls = 0;
    g_iommu_strict = false;
    g_iommu_require = false;
    g_expect_panic = false;
    g_panicked = false;
}

bool ContainsSubstring(const std::vector<std::string>& logs, const char* needle)
{
    for (const auto& s : logs)
    {
        if (s.find(needle) != std::string::npos)
        {
            return true;
        }
    }
    return false;
}

} // namespace

#define KLOG_INFO(sub, msg)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(sub);                                                                                                   \
        g_klog_info.emplace_back(msg);                                                                                 \
    } while (0)
#define KLOG_WARN(sub, msg)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(sub);                                                                                                   \
        g_klog_warn.emplace_back(msg);                                                                                 \
    } while (0)
#define KLOG_ERROR(sub, msg)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(sub);                                                                                                   \
        g_klog_error.emplace_back(msg);                                                                                \
    } while (0)

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    if (s != nullptr)
    {
        g_serial += s;
    }
}
void SerialWriteHex(u64)
{
    g_serial += "0x0";
}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    g_panicked = true;
    if (g_expect_panic)
    {
        std::longjmp(g_panic_jmp, 1);
    }
    std::abort();
}
} // namespace duetos::core

namespace duetos::mm
{
void* MapMmio(u64 phys, u64)
{
    ++g_map_mmio_calls;
    if (phys == 0ULL)
    {
        ++g_map_mmio_zero_calls;
    }
    return g_fake_bar_page;
}
} // namespace duetos::mm

namespace duetos::drivers::iommu
{
bool IommuStrictIsolationActive()
{
    return g_iommu_strict;
}
bool IommuRequireEffective()
{
    return g_iommu_require;
}
} // namespace duetos::drivers::iommu

namespace duetos::security
{
u32 MePspGuardRegister(const FencedDevice& dev)
{
    g_registered.push_back(dev);
    return static_cast<u32>(g_registered.size() - 1u);
}
} // namespace duetos::security

namespace duetos::drivers::pci
{
u64 PciDeviceCount()
{
    return static_cast<u64>(g_pci_devs.size());
}
const Device& PciDevice(u64 idx)
{
    return g_pci_devs[static_cast<std::size_t>(idx)].dev;
}
Bar PciReadBar(DeviceAddress addr, u8)
{
    for (const auto& f : g_pci_devs)
    {
        if (f.dev.addr.bus == addr.bus && f.dev.addr.device == addr.device && f.dev.addr.function == addr.function)
        {
            return f.bar0;
        }
    }
    return Bar{};
}
u32 PciConfigRead32(DeviceAddress addr, u8)
{
    for (const auto& f : g_pci_devs)
    {
        if (f.dev.addr.bus == addr.bus && f.dev.addr.device == addr.device && f.dev.addr.function == addr.function)
        {
            return f.config_writes > 0u ? f.cmd_readback_after_clear : f.cmd_initial;
        }
    }
    return 0u;
}
void PciConfigWrite32(DeviceAddress addr, u8, u32)
{
    for (auto& f : g_pci_devs)
    {
        if (f.dev.addr.bus == addr.bus && f.dev.addr.device == addr.device && f.dev.addr.function == addr.function)
        {
            ++f.config_writes;
            return;
        }
    }
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::psp
{

namespace
{
PspDeviceInfo g_devices[kMaxPspDevices]{};
u32 g_count = 0;
bool g_init_done = false;

PspRole ClassifyDeviceId(u16 did)
{
    switch (did)
    {
    case 0x1456:
    case 0x1468:
    case 0x1486:
    case 0x14CA:
    case 0x15DF:
    case 0x1649:
        return PspRole::Ccp;
    case 0x1537:
        return PspRole::Smu;
    default:
        return PspRole::Unknown;
    }
}

duetos::security::CoProcessor RoleToCoProc(PspRole r)
{
    return (r == PspRole::Smu) ? duetos::security::CoProcessor::AmdSmu : duetos::security::CoProcessor::AmdPspCcp;
}

void ResetPspState()
{
    std::memset(g_devices, 0, sizeof(g_devices));
    g_count = 0;
    g_init_done = false;
}
} // namespace

const char* PspRoleTag(PspRole r)
{
    return (r == PspRole::Smu) ? "amd-smu" : "psp-ccp";
}

#include "dppsp_psp_init.inc"

} // namespace duetos::drivers::psp

namespace
{

FakePspPciDev MakePsp(u8 dev_num, u64 bar_addr, u32 cmd_init, u32 cmd_after)
{
    FakePspPciDev f{};
    f.dev.addr = duetos::drivers::pci::DeviceAddress{.bus = 0, .device = dev_num, .function = 0, ._pad = 0};
    f.dev.vendor_id = duetos::drivers::psp::kVendorAmd;
    f.dev.device_id = 0x14CAu; // Zen 4 PSP
    f.bar0 = duetos::drivers::pci::Bar{bar_addr, 0x1000ULL, false, false, false, false};
    f.cmd_initial = cmd_init;
    f.cmd_readback_after_clear = cmd_after;
    return f;
}

void TestFailedBmeWithoutIommuSurfacesSecurityFailure()
{
    ResetPspMocks();
    duetos::drivers::psp::ResetPspState();
    // Firmware refuses BME clear (bit 2 stays 1) and strict IOMMU is OFF.
    g_pci_devs.push_back(MakePsp(1u, 0xFEC00000ULL, 0x0006u, 0x0006u));
    g_iommu_strict = false;
    g_iommu_require = false;

    duetos::drivers::psp::PspInit();

    // Must still register MMIO/config guard, with dma_quarantine == false.
    EXPECT_EQ(g_registered.size(), 1u);
    if (!g_registered.empty())
    {
        EXPECT_FALSE(g_registered[0].dma_quarantine);
    }
    // Must emit KLOG_ERROR and NEVER claim devices were fenced cleanly.
    EXPECT_TRUE(!g_klog_error.empty());
    EXPECT_FALSE(ContainsSubstring(g_klog_info, "probed and fenced"));
    EXPECT_FALSE(ContainsSubstring(g_klog_warn, "detected -- fenced"));
}

void TestFailedBmeWithIommuRequirePanicsFailClosed()
{
    ResetPspMocks();
    duetos::drivers::psp::ResetPspState();
    g_pci_devs.push_back(MakePsp(1u, 0xFEC00000ULL, 0x0006u, 0x0006u));
    g_iommu_strict = false;
    g_iommu_require = true;
    g_expect_panic = true;

    if (setjmp(g_panic_jmp) == 0)
    {
        duetos::drivers::psp::PspInit();
    }
    EXPECT_TRUE(g_panicked);
}

void TestFailedBmeWithStrictIommuReportsIommuReliance()
{
    ResetPspMocks();
    duetos::drivers::psp::ResetPspState();
    g_pci_devs.push_back(MakePsp(1u, 0xFEC00000ULL, 0x0006u, 0x0006u));
    g_iommu_strict = true;
    g_iommu_require = true;

    duetos::drivers::psp::PspInit();

    EXPECT_FALSE(g_panicked);
    EXPECT_EQ(g_registered.size(), 1u);
    if (!g_registered.empty())
    {
        EXPECT_TRUE(g_registered[0].dma_quarantine);
    }
    EXPECT_TRUE(g_klog_error.empty());
    EXPECT_FALSE(ContainsSubstring(g_klog_info, "probed and fenced"));
    EXPECT_TRUE(ContainsSubstring(g_klog_warn, "IOMMU"));
}

void TestClearedBmeReportsFencedNormally()
{
    ResetPspMocks();
    duetos::drivers::psp::ResetPspState();
    g_pci_devs.push_back(MakePsp(1u, 0xFEC00000ULL, 0x0006u, 0x0002u));
    g_iommu_strict = false;
    g_iommu_require = false;

    duetos::drivers::psp::PspInit();

    EXPECT_EQ(g_registered.size(), 1u);
    EXPECT_TRUE(g_klog_error.empty());
    EXPECT_TRUE(ContainsSubstring(g_klog_info, "probed and fenced"));
}

void TestUnprogrammedBar0NotMappedAndFiveDevicesAllFenced()
{
    ResetPspMocks();
    duetos::drivers::psp::ResetPspState();
    // 5 PSP devices (> kMaxPspDevices == 4); first has unprogrammed BAR0 address == 0.
    g_pci_devs.push_back(MakePsp(1u, 0ULL, 0x0006u, 0x0002u));
    for (u8 i = 2u; i <= 5u; ++i)
    {
        g_pci_devs.push_back(MakePsp(i, 0xFEC00000ULL + static_cast<u64>(i) * 0x1000ULL, 0x0006u, 0x0002u));
    }

    duetos::drivers::psp::PspInit();

    EXPECT_EQ(g_map_mmio_zero_calls, 0u);
    EXPECT_EQ(g_registered.size(), 5u);
}

} // namespace

int main()
{
    TestFailedBmeWithoutIommuSurfacesSecurityFailure();
    TestFailedBmeWithIommuRequirePanicsFailClosed();
    TestFailedBmeWithStrictIommuReportsIommuReliance();
    TestClearedBmeReportsFencedNormally();
    TestUnprogrammedBar0NotMappedAndFiveDevicesAllFenced();
    return ::duetos_host_test::finish_main("test_dp_psp_bme_fence");
}
