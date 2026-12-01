// test_cpufreq_epp.cpp — hosted unit test for Intel HWP EPP clamping,
// firmware-EPP preservation, and IA32_HWP_REQUEST bitfield composition in
// kernel/arch/x86_64/cpu_sensor_math.h.

#include "host_test_helper.h"

#include "arch/x86_64/cpu_sensor_math.h"

using namespace duetos_host_test;
namespace csm = duetos::arch::cpu_sensor_math;

using duetos::u32;
using duetos::u64;

int main()
{
    // 1. Clamp boundaries for EPP [0..255].
    EXPECT_EQ(static_cast<int>(csm::HwpClampEpp(-500)), 0);
    EXPECT_EQ(static_cast<int>(csm::HwpClampEpp(-1)), 0);
    EXPECT_EQ(static_cast<int>(csm::HwpClampEpp(0)), 0);
    EXPECT_EQ(static_cast<int>(csm::HwpClampEpp(1)), 1);
    EXPECT_EQ(static_cast<int>(csm::HwpClampEpp(0x80)), 0x80);
    EXPECT_EQ(static_cast<int>(csm::HwpClampEpp(255)), 255);
    EXPECT_EQ(static_cast<int>(csm::HwpClampEpp(256)), 255);
    EXPECT_EQ(static_cast<int>(csm::HwpClampEpp(9999)), 255);

    // 2. Preserve firmware EPP (31:24), activity window (41:32), and package
    //    control (42) when EPP override is not requested.
    constexpr u64 kFirmwareBase =
        (1ULL << 42) | (0x2A5ULL << 32) | (0x84ULL << 24) | (0x20ULL << 16) | (0x28ULL << 8) | 0x08ULL;
    const u64 preserved = csm::HwpRequestWithPerfAndEpp(kFirmwareBase, 18, 18, 18, false, 12);
    EXPECT_EQ(csm::HwpRequestDesired(preserved), u32(18));
    EXPECT_EQ(static_cast<u32>(preserved & 0xFFu), u32(18));
    EXPECT_EQ(static_cast<u32>((preserved >> 8) & 0xFFu), u32(18));
    EXPECT_EQ(csm::HwpRequestEpp(preserved), u32(0x84));
    EXPECT_EQ((preserved >> 32), (kFirmwareBase >> 32));

    // Legacy wrapper must match preserve mode identically.
    EXPECT_EQ(csm::HwpRequestWithPerf(kFirmwareBase, 18, 18, 18), preserved);

    // 3. Explicit EPP override clamps out-of-range inputs and preserves bits 63:32.
    const u64 overridden = csm::HwpRequestWithPerfAndEpp(kFirmwareBase, 12, 34, 24, true, 0x40);
    EXPECT_EQ(static_cast<u32>(overridden & 0xFFu), u32(12));
    EXPECT_EQ(static_cast<u32>((overridden >> 8) & 0xFFu), u32(34));
    EXPECT_EQ(csm::HwpRequestDesired(overridden), u32(24));
    EXPECT_EQ(csm::HwpRequestEpp(overridden), u32(0x40));
    EXPECT_EQ((overridden >> 32), (kFirmwareBase >> 32));

    const u64 clamped_hi = csm::HwpRequestWithPerfAndEpp(kFirmwareBase, 10, 30, 20, true, 512);
    EXPECT_EQ(csm::HwpRequestEpp(clamped_hi), u32(255));
    EXPECT_EQ(csm::HwpRequestDesired(clamped_hi), u32(20));
    EXPECT_EQ((clamped_hi >> 32), (kFirmwareBase >> 32));

    const u64 clamped_lo = csm::HwpRequestWithPerfAndEpp(kFirmwareBase, 10, 30, 20, true, -99);
    EXPECT_EQ(csm::HwpRequestEpp(clamped_lo), u32(0));
    EXPECT_EQ(csm::HwpRequestDesired(clamped_lo), u32(20));
    EXPECT_EQ((clamped_lo >> 32), (kFirmwareBase >> 32));

    return finish_main("cpufreq_epp");
}
