// Hosted unit tests for Wave 23 Track 4 (2016-2026 x86_64 CPU coverage,
// multi-source timer calibration, hybrid / dual-CCD Zen-X3D topology,
// multi-segment ACPI MCFG, PCIe Gen1..Gen5 + ReBAR extended capabilities,
// and >4 GiB 64-bit BAR decoding).
//
// Kernel headers covered:
//   - kernel/arch/x86_64/cpu_info.h
//   - kernel/arch/x86_64/timer.h
//   - kernel/cpu/topology.h
//   - kernel/acpi/acpi.h
//   - kernel/drivers/pci/pci.h

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/timer.h"
#include "cpu/topology.h"
#include "drivers/pci/pci.h"

#include <cstring>

namespace acpi = duetos::acpi;
namespace arch = duetos::arch;
namespace cpu = duetos::cpu;
namespace pci = duetos::drivers::pci;

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

void PutLe16(u8* dst, u16 v)
{
    dst[0] = static_cast<u8>(v & 0xFFu);
    dst[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void PutLe32(u8* dst, u32 v)
{
    dst[0] = static_cast<u8>(v & 0xFFu);
    dst[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    dst[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    dst[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void PutLe64(u8* dst, u64 v)
{
    PutLe32(dst, static_cast<u32>(v & 0xFFFFFFFFULL));
    PutLe32(dst + 4, static_cast<u32>((v >> 32u) & 0xFFFFFFFFULL));
}

void WriteMcfgEntry(u8* dst, u64 base, u16 seg, u8 start_bus, u8 end_bus)
{
    PutLe64(dst + 0, base);
    PutLe16(dst + 8, seg);
    dst[10] = start_bus;
    dst[11] = end_bus;
    PutLe32(dst + 12, 0u);
}

void WriteExtCapHeader(u8* ecam, u16 offset, u16 cap_id, u8 version, u16 next_offset)
{
    const u32 word = static_cast<u32>(cap_id) | (static_cast<u32>(version & 0xFu) << 16u) |
                     (static_cast<u32>(next_offset & 0xFFFu) << 20u);
    PutLe32(ecam + offset, word);
}

void TestCpuInfoCoverage()
{
    // Intel 6th-15th Gen / Core Ultra classification.
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0x5Eu), arch::CpuMicroarch::IntelSkylake);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0x9Eu), arch::CpuMicroarch::IntelKabyCoffeeComet);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0xA5u), arch::CpuMicroarch::IntelKabyCoffeeComet);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0x7Eu), arch::CpuMicroarch::IntelIceLake);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0x8Cu), arch::CpuMicroarch::IntelTigerRocketLake);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0xA7u), arch::CpuMicroarch::IntelTigerRocketLake);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0x97u), arch::CpuMicroarch::IntelAlderLake);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0xB7u), arch::CpuMicroarch::IntelRaptorLake);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0xBFu), arch::CpuMicroarch::IntelRaptorLake);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0xAAu), arch::CpuMicroarch::IntelMeteorLake);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0xC6u), arch::CpuMicroarch::IntelArrowLake);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0xBDu), arch::CpuMicroarch::IntelLunarLake);
    EXPECT_EQ(arch::CpuDecodeMicroarch("GenuineIntel", 0x06u, 0x8Fu), arch::CpuMicroarch::IntelXeonScalableNext);

    // AMD Zen 1 through Zen 5 (including Ryzen 7 255 Hawk Point & Ryzen 9 9900X3D Granite Ridge).
    EXPECT_EQ(arch::CpuDecodeMicroarch("AuthenticAMD", 0x17u, 0x01u), arch::CpuMicroarch::AmdZen1);
    EXPECT_EQ(arch::CpuDecodeMicroarch("AuthenticAMD", 0x17u, 0x08u), arch::CpuMicroarch::AmdZenPlus);
    EXPECT_EQ(arch::CpuDecodeMicroarch("AuthenticAMD", 0x17u, 0x71u), arch::CpuMicroarch::AmdZen2);
    EXPECT_EQ(arch::CpuDecodeMicroarch("AuthenticAMD", 0x19u, 0x21u), arch::CpuMicroarch::AmdZen3);
    EXPECT_EQ(arch::CpuDecodeMicroarch("AuthenticAMD", 0x19u, 0x61u), arch::CpuMicroarch::AmdZen4);
    EXPECT_EQ(arch::CpuDecodeMicroarch("AuthenticAMD", 0x19u, 0x75u), arch::CpuMicroarch::AmdZen4); // Hawk Point
    EXPECT_EQ(arch::CpuDecodeMicroarch("AuthenticAMD", 0x1Au, 0x44u), arch::CpuMicroarch::AmdZen5); // Ryzen 9 9900X3D
    EXPECT_EQ(arch::CpuDecodeMicroarch("AuthenticAMD", 0x1Au, 0x24u), arch::CpuMicroarch::AmdZen5); // Strix Point
    EXPECT_EQ(arch::CpuDecodeMicroarch("AuthenticAMD", 0x1Au, 0x02u), arch::CpuMicroarch::AmdZen5); // Turin
    EXPECT_EQ(arch::CpuDecodeMicroarch("UnknownVendr", 0x06u, 0x5Eu), arch::CpuMicroarch::Unknown);
    EXPECT_EQ(arch::CpuDecodeMicroarch(nullptr, 0x1Au, 0x44u), arch::CpuMicroarch::Unknown);
    EXPECT_STREQ(arch::CpuMicroarchName(arch::CpuMicroarch::AmdZen5), "AMD Zen 5");
    EXPECT_STREQ(arch::CpuMicroarchName(arch::CpuMicroarch::IntelArrowLake), "Intel Arrow Lake");

    // CPUID 0x15 crystal * ratio math (explicit crystal + Intel table fallback).
    EXPECT_EQ(arch::CpuComputeTscHzFromCpuid15(2u, 156u, 38'400'000u), 2'995'200'000ULL);
    EXPECT_EQ(arch::CpuComputeTscHzFromCpuid15(2u, 216u, 0u,
                                               arch::CpuIntelDefaultCrystalHz(arch::CpuMicroarch::IntelSkylake, 0x5Eu)),
              2'592'000'000ULL);
    EXPECT_EQ(arch::CpuIntelDefaultCrystalHz(arch::CpuMicroarch::IntelSkylake, 0x55u), 25'000'000u);
    EXPECT_EQ(arch::CpuIntelDefaultCrystalHz(arch::CpuMicroarch::IntelArrowLake, 0xC6u), 38'400'000u);
    EXPECT_EQ(arch::CpuComputeTscHzFromCpuid15(0u, 156u, 38'400'000u), 0ULL);
    EXPECT_EQ(arch::CpuComputeTscHzFromCpuid15(2u, 0u, 38'400'000u), 0ULL);
    EXPECT_EQ(arch::CpuComputeTscHzFromCpuid15(2u, 156u, 0u, 0u), 0ULL);

    // CPUID 0x80000007 Invariant TSC, 0x80000008 MAXPHYADDR/Virt/Zen NC, 0x1A Hybrid.
    EXPECT_TRUE(arch::CpuHasInvariantTsc(0x80000008u, 1u << 8u));
    EXPECT_FALSE(arch::CpuHasInvariantTsc(0x80000008u, 0u));
    EXPECT_FALSE(arch::CpuHasInvariantTsc(0x80000006u, 1u << 8u));

    EXPECT_EQ(arch::CpuMaxPhysAddrBits(0x80000008u, 0x00003030u), 48u); // Zen 4/5: 48-bit phys, 48-bit virt
    EXPECT_EQ(arch::CpuMaxVirtAddrBits(0x80000008u, 0x00003030u), 48u);
    EXPECT_EQ(arch::CpuMaxPhysAddrBits(0x80000008u, 0x00003027u), 39u); // Intel client: 39-bit phys
    EXPECT_EQ(arch::CpuMaxPhysAddrBits(0x80000008u, 0x00003934u), 52u); // 5-level paging server
    EXPECT_EQ(arch::CpuMaxVirtAddrBits(0x80000008u, 0x00003934u), 57u);
    EXPECT_EQ(arch::CpuMaxPhysAddrBits(0x80000007u, 0x00003030u), 36u); // leaf missing -> 36-bit default
    EXPECT_EQ(arch::CpuMaxPhysAddrBits(0x80000008u, 0x00003040u), 52u); // clamp >52

    EXPECT_EQ(arch::CpuAmdCoreThreadCount(0x80000008u, 0x00005017u), 24u); // Ryzen 9 9900X3D (NC=23)
    EXPECT_EQ(arch::CpuAmdCoreThreadCount(0x80000008u, 0x0000400Fu), 16u); // Ryzen 7 255 (NC=15)
    EXPECT_EQ(arch::CpuAmdCoreThreadCount(0x80000007u, 0x00005017u), 0u);

    EXPECT_EQ(arch::CpuHybridCoreType(0x1Au, 1u << 15u, 0x40000001u), arch::kCpuHybridTypeCore);
    EXPECT_EQ(arch::CpuHybridCoreType(0x1Au, 1u << 15u, 0x20000001u), arch::kCpuHybridTypeAtom);
    EXPECT_EQ(arch::CpuHybridCoreType(0x1Au, 0u, 0x40000001u), arch::kCpuHybridTypeNone);
    EXPECT_EQ(arch::CpuHybridCoreType(0x16u, 1u << 15u, 0x40000001u), arch::kCpuHybridTypeNone);
}

void TestMultiSourceTimerCalibration()
{
    // HPET 10 ms tick math.
    EXPECT_EQ(arch::TimerHpetTicksForMs(100'000'000u, 10ULL), 100'000ULL); // 10 MHz HPET
    EXPECT_EQ(arch::TimerHpetTicksForMs(69'841'279u, 10ULL), 143'181ULL);  // 14.318 MHz HPET
    EXPECT_EQ(arch::TimerHpetTicksForMs(0u, 10ULL), 0ULL);                 // invalid period
    EXPECT_EQ(arch::TimerHpetTicksForMs(100'000'001u, 10ULL), 0ULL);       // >100 ns spec ceiling
    EXPECT_EQ(arch::TimerHpetTicksForMs(69'841'279u, 100'000ULL), 0ULL);   // >10 s cap

    // ACPI PM Timer 24-bit & 32-bit wraparound math.
    EXPECT_EQ(arch::TimerPmTimerTicksForMs(10ULL), 35795u);
    EXPECT_EQ(arch::TimerPmTimerDelta(0x00FFFF00u, 0x00000100u, false), 0x200u);
    EXPECT_EQ(arch::TimerPmTimerDelta(0xFFFFFF00u, 0x00000100u, true), 0x200u);
    EXPECT_TRUE(arch::TimerRatesWithinTolerance(625000ULL, 624000ULL, 5u));
    EXPECT_FALSE(arch::TimerRatesWithinTolerance(625000ULL, 500000ULL, 5u));

    // TSC frequency source selection priority.
    arch::TimerCalibSource tsc_src = arch::TimerCalibSource::None;
    EXPECT_EQ(arch::TimerSelectTscHz(3'000'000'000ULL, 3400u, true, 2'999'000'000ULL, 3'001'000'000ULL,
                                     3'002'000'000ULL, &tsc_src),
              3'000'000'000ULL);
    EXPECT_EQ(tsc_src, arch::TimerCalibSource::Cpuid15Crystal);

    // CPUID 0x16 fallback only when InvariantTsc is set.
    EXPECT_EQ(arch::TimerSelectTscHz(0ULL, 4400u, true, 4'398'000'000ULL, 0ULL, 0ULL, &tsc_src), 4'400'000'000ULL);
    EXPECT_EQ(tsc_src, arch::TimerCalibSource::Cpuid16BaseMhz);

    EXPECT_EQ(arch::TimerSelectTscHz(0ULL, 4400u, false, 4'398'000'000ULL, 0ULL, 0ULL, &tsc_src), 4'398'000'000ULL);
    EXPECT_EQ(tsc_src, arch::TimerCalibSource::Hpet);

    EXPECT_EQ(arch::TimerSelectTscHz(0ULL, 0u, false, 0ULL, 3'600'000'000ULL, 3'590'000'000ULL, &tsc_src),
              3'600'000'000ULL);
    EXPECT_EQ(tsc_src, arch::TimerCalibSource::AcpiPmTimer);

    // LAPIC cross-check: HPET + PM Timer agreement (no PIT required on UEFI boards).
    arch::TimerCalibSource lapic_src = arch::TimerCalibSource::None;
    bool agreed = false;
    EXPECT_EQ(arch::TimerSelectLapicTicksPer10Ms(625000u, 624100u, 0u, 0u, 16u, &lapic_src, &agreed), 625000u);
    EXPECT_EQ(lapic_src, arch::TimerCalibSource::Hpet);
    EXPECT_TRUE(agreed);

    // 2-of-3 quorum: HPET drifted, PM Timer and PIT agree -> pick PM Timer.
    EXPECT_EQ(arch::TimerSelectLapicTicksPer10Ms(900000u, 625000u, 624500u, 0u, 16u, &lapic_src, &agreed), 625000u);
    EXPECT_EQ(lapic_src, arch::TimerCalibSource::AcpiPmTimer);
    EXPECT_TRUE(agreed);

    // All hardware timers broken -> CPUID 0x15 crystal/16 fallback (38.4 MHz / 16 / 100 = 24000).
    EXPECT_EQ(arch::TimerSelectLapicTicksPer10Ms(0u, 0u, 0u, 38'400'000u, 16u, &lapic_src, &agreed), 24000u);
    EXPECT_EQ(lapic_src, arch::TimerCalibSource::Cpuid15Crystal);
    EXPECT_FALSE(agreed);

    // Everything absent -> synthetic 62,500 fallback.
    EXPECT_EQ(arch::TimerSelectLapicTicksPer10Ms(0u, 0u, 0u, 0u, 16u, &lapic_src, &agreed), 62500u);
    EXPECT_EQ(lapic_src, arch::TimerCalibSource::FallbackSynthetic);

    // IA32_TSC_DEADLINE capability + rate validation.
    const arch::TscDeadlineValidation ok = arch::TimerValidateTscDeadline(true, true, 4'400'000'000ULL);
    EXPECT_TRUE(ok.cpuid_supported);
    EXPECT_TRUE(ok.invariant_tsc);
    EXPECT_TRUE(ok.rate_valid);
    EXPECT_TRUE(ok.usable);
    EXPECT_EQ(ok.ticks_per_kernel_tick, 44'000'000ULL);

    const arch::TscDeadlineValidation no_inv = arch::TimerValidateTscDeadline(true, false, 4'400'000'000ULL);
    EXPECT_FALSE(no_inv.usable);

    const arch::TscDeadlineValidation bad_rate = arch::TimerValidateTscDeadline(true, true, 50'000'000ULL);
    EXPECT_FALSE(bad_rate.rate_valid);
    EXPECT_FALSE(bad_rate.usable);
}

void TestHybridAndDualCcdTopology()
{
    static_assert(sizeof(cpu::Topology) == 64u, "Topology row must stay exactly one 64-byte cache line");

    // 1) Intel Hybrid Arrow/Raptor Lake CPUID 0x1F with SMT + Core + Module + Tile.
    //    apic_id = 0x53 = 0b01_01_001_1:
    //      bit 0      = smt 1
    //      bits 3:1   = core-in-module 1
    //      bits 5:4   = module 1
    //      bits 6     = tile 1
    //      bits 31:7  = package 0
    const cpu::CpuidLeafRegs intel_1f[] = {
        {1u, 2u, static_cast<u32>(cpu::kTopologyLevelSmt) << 8u, 0x53u},
        {4u, 8u, static_cast<u32>(cpu::kTopologyLevelCore) << 8u, 0x53u},
        {6u, 16u, static_cast<u32>(cpu::kTopologyLevelModule) << 8u, 0x53u},
        {7u, 32u, static_cast<u32>(cpu::kTopologyLevelTile) << 8u, 0x53u},
        {0u, 0u, 0u, 0u},
    };
    const cpu::DecodedExtTopology d_intel = cpu::TopologyDecodeCpuid1FOr0B(intel_1f, 5u, 0u);
    EXPECT_TRUE(d_intel.valid);
    EXPECT_EQ(d_intel.apic_id, 0x53u);
    EXPECT_EQ(d_intel.smt_id, 1u);
    EXPECT_EQ(d_intel.core_id, static_cast<u16>((0x53u >> 1u) & 0x3Fu)); // package-unique physical core ID
    EXPECT_EQ(d_intel.module_id, 1u);
    EXPECT_EQ(d_intel.tile_id, 1u);
    EXPECT_EQ(d_intel.ccd_id, 1u);
    EXPECT_EQ(d_intel.package_id, 0u);

    EXPECT_EQ(cpu::TopologyDecodeHybridCoreClass(true, 0x40000001u), cpu::kCoreClassPerf);
    EXPECT_EQ(cpu::TopologyDecodeHybridCoreClass(true, 0x20000001u), cpu::kCoreClassEff);
    EXPECT_EQ(cpu::TopologyDecodeHybridCoreClass(false, 0x40000001u), cpu::kCoreClassUnknown);

    // Hostile non-monotonic shift in 0x1F must fail closed.
    const cpu::CpuidLeafRegs bad_1f[] = {
        {4u, 8u, static_cast<u32>(cpu::kTopologyLevelSmt) << 8u, 0u},
        {2u, 4u, static_cast<u32>(cpu::kTopologyLevelCore) << 8u, 0u},
    };
    EXPECT_FALSE(cpu::TopologyDecodeCpuid1FOr0B(bad_1f, 2u, 0u).valid);

    // 2) Dual-CCD AMD Ryzen 9 9900X3D (12 cores / 24 threads, NPS=1, 2 CCDs via L3 sharing).
    //    CCD0 (3D V-Cache): APIC IDs 0..11 (cores 0..5, 2 SMT threads each)
    //    CCD1 (standard):   APIC IDs 16..27 (cores 8..13, 2 SMT threads each)
    cpu::Topology zen5_rows[24]{};
    for (u32 i = 0u; i < 24u; ++i)
    {
        const u32 ccd = i / 12u;
        const u32 local_tid = i % 12u;
        const u32 apic_id = ccd * 16u + local_tid;
        const u32 core_unit = ccd * 8u + (local_tid / 2u);
        const cpu::CpuidLeafRegs leaf1e{
            .eax = apic_id,
            .ebx = (1u << 8u) | (core_unit & 0xFFu), // 2 threads/core
            .ecx = 0u,                               // NPS=1: 1 node/pkg, node_id=0
            .edx = 0u,
        };
        const cpu::DecodedAmdTopology amd = cpu::TopologyDecodeAmd1E(leaf1e, 16u);
        EXPECT_TRUE(amd.valid);
        EXPECT_EQ(amd.threads_per_core, 2u);
        EXPECT_EQ(amd.nodes_per_pkg, 1u);
        EXPECT_EQ(amd.ccd_id, static_cast<u16>(ccd));

        zen5_rows[i].cpu_id = i;
        zen5_rows[i].apic_id = amd.apic_id;
        zen5_rows[i].package_id = 0u;
        zen5_rows[i].core_id = amd.compute_unit_id;
        zen5_rows[i].smt_id = static_cast<u8>(local_tid & 1u);
        zen5_rows[i].numa_node = 0u; // UMA NPS=1
        zen5_rows[i].ccd_id = amd.ccd_id;
    }
    const u8 zen5_clusters = cpu::TopologyAssignClustersForRows(zen5_rows, 24u);
    EXPECT_EQ(zen5_clusters, 2u);
    EXPECT_EQ(zen5_rows[0].cluster_id, 0u);
    EXPECT_EQ(zen5_rows[11].cluster_id, 0u);
    EXPECT_EQ(zen5_rows[12].cluster_id, 1u);
    EXPECT_EQ(zen5_rows[23].cluster_id, 1u);

    // 3) Single-CCD AMD Ryzen 7 255 (Hawk Point Zen 4, 8C/16T) collapses cleanly to 1 cluster.
    cpu::Topology hawk_rows[16]{};
    for (u32 i = 0u; i < 16u; ++i)
    {
        const cpu::CpuidLeafRegs leaf1e{
            .eax = i,
            .ebx = (1u << 8u) | ((i / 2u) & 0xFFu),
            .ecx = 0u,
            .edx = 0u,
        };
        const cpu::DecodedAmdTopology amd = cpu::TopologyDecodeAmd1E(leaf1e, 16u);
        EXPECT_TRUE(amd.valid);
        EXPECT_EQ(amd.ccd_id, 0u);

        hawk_rows[i].cpu_id = i;
        hawk_rows[i].package_id = 0u;
        hawk_rows[i].numa_node = 0u;
        hawk_rows[i].ccd_id = amd.ccd_id;
    }
    EXPECT_EQ(cpu::TopologyAssignClustersForRows(hawk_rows, 16u), 1u);
    for (u32 i = 0u; i < 16u; ++i)
    {
        EXPECT_EQ(hawk_rows[i].cluster_id, 0u);
    }

    // 4) SRAT multi-NUMA precedence over CCDs.
    zen5_rows[12].numa_node = 1u;
    EXPECT_EQ(cpu::TopologyAssignClustersForRows(zen5_rows, 24u), 2u);
    EXPECT_EQ(zen5_rows[0].cluster_id, 0u);
    EXPECT_EQ(zen5_rows[12].cluster_id, 1u);
}

void TestMultiSegmentMcfgAndEcam()
{
    // Build synthetic MCFG with 5 raw slots: 3 valid segments + 2 malformed entries (zero base, inverted bus).
    constexpr u32 kTableLen = acpi::kMcfgHeaderBytes + 5u * acpi::kMcfgEntryBytes;
    u8 raw[kTableLen]{};
    raw[0] = 'M';
    raw[1] = 'C';
    raw[2] = 'F';
    raw[3] = 'G';
    PutLe32(raw + 4, kTableLen);

    WriteMcfgEntry(raw + acpi::kMcfgHeaderBytes + 0u * 16u, 0x00000000E0000000ULL, 0u, 0u, 255u);
    WriteMcfgEntry(raw + acpi::kMcfgHeaderBytes + 1u * 16u, 0ULL, 9u, 0u, 15u); // invalid: base == 0
    WriteMcfgEntry(raw + acpi::kMcfgHeaderBytes + 2u * 16u, 0x00000000F0000000ULL, 1u, 0u, 31u);
    WriteMcfgEntry(raw + acpi::kMcfgHeaderBytes + 3u * 16u, 0x0000000100000000ULL, 2u, 20u, 10u); // end < start
    WriteMcfgEntry(raw + acpi::kMcfgHeaderBytes + 4u * 16u, 0x0000000200000000ULL, 2u, 0u, 15u);

    acpi::McfgRecord parsed[acpi::kMaxMcfgEntries]{};
    const u32 count = acpi::AcpiParseMcfgEntries(raw, kTableLen, parsed, acpi::kMaxMcfgEntries);
    EXPECT_EQ(count, 3u);

    EXPECT_EQ(parsed[0].base_address, 0xE0000000ULL);
    EXPECT_EQ(parsed[0].segment_group, 0u);
    EXPECT_EQ(parsed[0].start_bus, 0u);
    EXPECT_EQ(parsed[0].end_bus, 255u);

    EXPECT_EQ(parsed[1].base_address, 0xF0000000ULL);
    EXPECT_EQ(parsed[1].segment_group, 1u);
    EXPECT_EQ(parsed[1].start_bus, 0u);
    EXPECT_EQ(parsed[1].end_bus, 31u);

    EXPECT_EQ(parsed[2].base_address, 0x0000000200000000ULL);
    EXPECT_EQ(parsed[2].segment_group, 2u);
    EXPECT_EQ(parsed[2].start_bus, 0u);
    EXPECT_EQ(parsed[2].end_bus, 15u);

    // Truncated table and output-cap clamping.
    EXPECT_EQ(acpi::AcpiParseMcfgEntries(raw, acpi::kMcfgHeaderBytes, parsed, acpi::kMaxMcfgEntries), 0u);
    EXPECT_EQ(acpi::AcpiParseMcfgEntries(raw, kTableLen, parsed, 2u), 2u);

    // Bounded ECAM window planner: 256-bus segment 0 clamps to 64 buses / 64 MiB.
    const pci::detail::EcamWindowPlan p0 =
        pci::detail::PlanEcamWindow(parsed[0].base_address, parsed[0].segment_group, parsed[0].start_bus,
                                    parsed[0].end_bus, pci::kMaxEcamTotalBytes, pci::kMaxEcamBytesPerEntry);
    EXPECT_TRUE(p0.valid);
    EXPECT_EQ(p0.map_bytes, 64ULL * 1024ULL * 1024ULL);
    EXPECT_EQ(p0.start_bus, 0u);
    EXPECT_EQ(p0.mapped_end_bus, 63u);

    // Segment 1 is parsed but never planned: the enumerator reaches segment 0 only.
    const pci::detail::EcamWindowPlan p1 =
        pci::detail::PlanEcamWindow(parsed[1].base_address, parsed[1].segment_group, parsed[1].start_bus,
                                    parsed[1].end_bus, 32ULL * 1024ULL * 1024ULL);
    EXPECT_FALSE(p1.valid);

    // Budget share: 32 MiB remaining for a 32-bus segment-0 entry fits completely.
    const pci::detail::EcamWindowPlan p1_seg0 = pci::detail::PlanEcamWindow(
        parsed[1].base_address, 0u, parsed[1].start_bus, parsed[1].end_bus, 32ULL * 1024ULL * 1024ULL);
    EXPECT_TRUE(p1_seg0.valid);
    EXPECT_EQ(p1_seg0.map_bytes, 32ULL * 1024ULL * 1024ULL);
    EXPECT_EQ(p1_seg0.mapped_end_bus, 31u);

    // ECAM byte offset math: bus 33 (rel 33), dev 5, fn 2, reg 0x200.
    const pci::DeviceAddress addr{.bus = 33u, .device = 5u, .function = 2u, ._pad = 0u};
    EXPECT_EQ(pci::detail::EcamByteOffset(0u, addr, 0x200u), (33ULL << 20u) | (5ULL << 15u) | (2ULL << 12u) | 0x200ULL);
}

void TestPcieExtCapsLinkRebarAndLargeBars()
{
    static_assert(pci::kMaxDevices == 128u, "PCI device table must hold at least 128 functions");

    // 1) PCIe Extended Capability chain (AER -> ReBAR -> Physical Layer 32 GT/s Gen5).
    u8 ecam[4096]{};
    WriteExtCapHeader(ecam, 0x100u, pci::kPciExtCapAer, 2u, 0x200u);
    WriteExtCapHeader(ecam, 0x200u, pci::kPciExtCapResizableBar, 1u, 0x300u);
    WriteExtCapHeader(ecam, 0x300u, pci::kPciExtCapPhysLayer32Gt, 1u, 0x000u);

    // Resizable BAR entry 0: BAR1 (RTX 5070 Ti-style 16 GiB VRAM), supports 256 MiB..16 GiB (bits 8..14 in mask),
    // current size N=14 (16 GiB), entry_count=2.
    const u32 rebar_cap0 = (0x00007F00u << 4u); // bits 8..14 => 256 MiB .. 16 GiB
    const u32 rebar_ctrl0 = (1u & 0x7u) | (2u << 5u) | (14u << 8u);
    PutLe32(ecam + 0x204u, rebar_cap0);
    PutLe32(ecam + 0x208u, rebar_ctrl0);

    // Resizable BAR entry 1: BAR3 (32 MiB), supports 16 MiB..64 MiB (bits 4..6), current N=5 (32 MiB).
    const u32 rebar_cap1 = (0x00000070u << 4u);
    const u32 rebar_ctrl1 = (3u & 0x7u) | (5u << 8u);
    PutLe32(ecam + 0x20Cu, rebar_cap1);
    PutLe32(ecam + 0x210u, rebar_ctrl1);

    EXPECT_EQ(pci::detail::FindExtCapabilityInConfig(ecam, sizeof(ecam), pci::kPciExtCapAer), 0x100u);
    EXPECT_EQ(pci::detail::FindExtCapabilityInConfig(ecam, sizeof(ecam), pci::kPciExtCapResizableBar), 0x200u);
    EXPECT_EQ(pci::detail::FindExtCapabilityInConfig(ecam, sizeof(ecam), pci::kPciExtCapPhysLayer32Gt), 0x300u);
    EXPECT_EQ(pci::detail::FindExtCapabilityInConfig(ecam, sizeof(ecam), pci::kPciExtCapSriov), 0u);

    const pci::PcieResizableBarInfo rebar = pci::detail::DecodeResizableBarFromConfig(ecam, sizeof(ecam));
    EXPECT_EQ(rebar.ext_cap_offset, 0x200u);
    EXPECT_EQ(rebar.entry_count, 2u);
    EXPECT_EQ(rebar.entries[0].bar_index, 1u);
    EXPECT_EQ(rebar.entries[0].current_size_bytes, 16ULL * 1024ULL * 1024ULL * 1024ULL);
    EXPECT_EQ(rebar.entries[0].max_supported_bytes, 16ULL * 1024ULL * 1024ULL * 1024ULL);
    EXPECT_EQ(rebar.entries[1].bar_index, 3u);
    EXPECT_EQ(rebar.entries[1].current_size_bytes, 32ULL * 1024ULL * 1024ULL);
    EXPECT_EQ(rebar.entries[1].max_supported_bytes, 64ULL * 1024ULL * 1024ULL);

    // Cycle protection in extended capability chain (0x100 -> 0x140 -> 0x100).
    u8 cyclic_ecam[4096]{};
    WriteExtCapHeader(cyclic_ecam, 0x100u, pci::kPciExtCapAer, 1u, 0x140u);
    WriteExtCapHeader(cyclic_ecam, 0x140u, pci::kPciExtCapAcs, 1u, 0x100u);
    EXPECT_EQ(pci::detail::FindExtCapabilityInConfig(cyclic_ecam, sizeof(cyclic_ecam), pci::kPciExtCapResizableBar),
              0u);

    // Empty / all-ones ECAM header terminates cleanly.
    u8 dead_ecam[4096]{};
    PutLe32(dead_ecam + 0x100u, 0xFFFFFFFFu);
    EXPECT_EQ(pci::detail::FindExtCapabilityInConfig(dead_ecam, sizeof(dead_ecam), pci::kPciExtCapAer), 0u);

    // 2) PCIe Link Speed Gen1..Gen5 / Width x1..x16 / MaxPayload decoding.
    //    Gen5 x16 endpoint, MPS supported 512 B (2), MPS active 256 B (1).
    const pci::PcieLinkInfo gen5 =
        pci::detail::DecodePcieLinkInfo(0x70u, 0x0002u, 0x00000002u, 0x0020u, (16u << 4u) | 5u, (16u << 4u) | 5u);
    EXPECT_EQ(gen5.cap_offset, 0x70u);
    EXPECT_EQ(gen5.pcie_version, 2u);
    EXPECT_EQ(gen5.max_link_gen, 5u);
    EXPECT_EQ(gen5.current_link_gen, 5u);
    EXPECT_EQ(gen5.max_link_width, 16u);
    EXPECT_EQ(gen5.current_link_width, 16u);
    EXPECT_EQ(gen5.max_payload_supported_bytes, 512u);
    EXPECT_EQ(gen5.max_payload_bytes, 256u);
    EXPECT_EQ(pci::detail::PcieLinkSpeedMtPerSec(gen5.current_link_gen), 32000u);
    EXPECT_STREQ(pci::detail::PcieLinkGenName(gen5.current_link_gen), "Gen5");

    // Gen4 x4 NVMe, Gen3 x1 NIC, Gen2 x2, Gen1 x1, plus reserved MPS/width fail-closed.
    EXPECT_EQ(pci::detail::PcieLinkSpeedMtPerSec(1u), 2500u);
    EXPECT_EQ(pci::detail::PcieLinkSpeedMtPerSec(2u), 5000u);
    EXPECT_EQ(pci::detail::PcieLinkSpeedMtPerSec(3u), 8000u);
    EXPECT_EQ(pci::detail::PcieLinkSpeedMtPerSec(4u), 16000u);
    EXPECT_EQ(pci::detail::DecodePcieMaxPayloadBytes(0u), 128u);
    EXPECT_EQ(pci::detail::DecodePcieMaxPayloadBytes(5u), 4096u);
    EXPECT_EQ(pci::detail::DecodePcieMaxPayloadBytes(6u), 0u); // reserved

    const pci::PcieLinkInfo bad_link =
        pci::detail::DecodePcieLinkInfo(0x70u, 0x0002u, 0x00000007u, 0x00E0u, (3u << 4u) | 9u, (7u << 4u) | 0u);
    EXPECT_EQ(bad_link.max_link_gen, 0u);
    EXPECT_EQ(bad_link.current_link_gen, 0u);
    EXPECT_EQ(bad_link.max_link_width, 0u);
    EXPECT_EQ(bad_link.current_link_width, 0u);
    EXPECT_EQ(bad_link.max_payload_supported_bytes, 0u);
    EXPECT_EQ(bad_link.max_payload_bytes, 0u);

    // 3) >4 GiB 64-bit BAR decoding (RTX 5070 Ti 16 GiB VRAM, 32 GiB VRAM, 8 GiB BAR).
    {
        // 16 GiB prefetchable 64-bit BAR1 at 0x0000_0040_0000_0000 (256 GiB).
        const pci::Bar bar = pci::detail::DecodeBarProbe(1u, 0x0000000Cu, 0x00000040u, 0x0000000Cu, 0xFFFFFFFCu);
        EXPECT_EQ(bar.address, 0x0000004000000000ULL);
        EXPECT_EQ(bar.size, 16ULL * 1024ULL * 1024ULL * 1024ULL);
        EXPECT_TRUE(bar.is_64bit);
        EXPECT_TRUE(bar.is_prefetchable);
        EXPECT_FALSE(bar.is_io);
        EXPECT_TRUE(pci::detail::BarIsAbove4GiB(bar));
    }
    {
        // 32 GiB prefetchable 64-bit BAR2 at 0x0000_0080_0000_0000 (512 GiB).
        const pci::Bar bar = pci::detail::DecodeBarProbe(2u, 0x0000000Cu, 0x00000080u, 0x0000000Cu, 0xFFFFFFF8u);
        EXPECT_EQ(bar.address, 0x0000008000000000ULL);
        EXPECT_EQ(bar.size, 32ULL * 1024ULL * 1024ULL * 1024ULL);
        EXPECT_TRUE(bar.is_64bit);
        EXPECT_TRUE(pci::detail::BarIsAbove4GiB(bar));
    }
    {
        // 8 GiB non-prefetchable 64-bit BAR0 at 0x0000_0004_0000_0000 (16 GiB).
        const pci::Bar bar = pci::detail::DecodeBarProbe(0u, 0x00000004u, 0x00000004u, 0x00000004u, 0xFFFFFFFEu);
        EXPECT_EQ(bar.address, 0x0000000400000000ULL);
        EXPECT_EQ(bar.size, 8ULL * 1024ULL * 1024ULL * 1024ULL);
        EXPECT_TRUE(bar.is_64bit);
        EXPECT_FALSE(bar.is_prefetchable);
        EXPECT_TRUE(pci::detail::BarIsAbove4GiB(bar));
    }
    {
        // 256 MiB 64-bit BAR ending right at 4 GiB is NOT above 4 GiB; at 4 GiB IS above 4 GiB.
        const pci::Bar below = pci::detail::DecodeBarProbe(0u, 0xF000000Cu, 0x00000000u, 0xF000000Cu, 0xFFFFFFFFu);
        EXPECT_EQ(below.size, 256ULL * 1024ULL * 1024ULL);
        EXPECT_FALSE(pci::detail::BarIsAbove4GiB(below));

        const pci::Bar above = pci::detail::DecodeBarProbe(0u, 0x0000000Cu, 0x00000001u, 0xF000000Cu, 0xFFFFFFFFu);
        EXPECT_EQ(above.address, 0x0000000100000000ULL);
        EXPECT_EQ(above.size, 256ULL * 1024ULL * 1024ULL);
        EXPECT_TRUE(pci::detail::BarIsAbove4GiB(above));
    }
    {
        // Misaligned 16 GiB BAR (base at 264 GiB = 0x42_0000_0000) fails closed.
        const pci::Bar misaligned = pci::detail::DecodeBarProbe(1u, 0x0000000Cu, 0x00000042u, 0x0000000Cu, 0xFFFFFFFCu);
        EXPECT_EQ(misaligned.size, 0ULL);
        EXPECT_FALSE(pci::detail::BarIsAbove4GiB(misaligned));
    }
}

} // namespace

int main()
{
    TestCpuInfoCoverage();
    TestMultiSourceTimerCalibration();
    TestHybridAndDualCcdTopology();
    TestMultiSegmentMcfgAndEcam();
    TestPcieExtCapsLinkRebarAndLargeBars();
    return ::duetos_host_test::finish_main("test_cpu_pci_hw_wave23");
}
