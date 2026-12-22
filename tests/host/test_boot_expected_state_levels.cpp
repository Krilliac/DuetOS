// Hosted test (boot-12): a sensor or counter a VM does not provide is expected
// there and logs at Info; on real hardware the same result is a warning. A
// blank disk and the marked scratch disk are expected; any other populated
// LBA 0 without 0x55AA is a warning.
//
// Compiles the real ThermalProbe, CpuFreqProbe and ValidateProtectiveMbr with
// scripted probes; only the log level each one picks is observed.

#include "arch/x86_64/cpu_info.h"
#include "arch/x86_64/cpu_sensor_math.h"
#include "arch/x86_64/cpufreq.h"
#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/thermal.h"
#include "drivers/storage/scratch_disk.h"
#include "host_test_helper.h"
#include "log/klog.h"

#include <cstring>
#include <initializer_list>

namespace
{
bool g_emulator = false;
bool g_has_msr = true;
duetos::u32 g_warns = 0;
duetos::u32 g_infos = 0;

void Count(duetos::core::LogLevel level)
{
    if (level == duetos::core::LogLevel::Warn)
        ++g_warns;
    else if (level == duetos::core::LogLevel::Info)
        ++g_infos;
}
} // namespace

namespace duetos::core
{
void Log(LogLevel level, const char*, const char*, const char*, u32)
{
    Count(level);
}
} // namespace duetos::core

namespace duetos::arch
{
bool IsEmulator()
{
    return g_emulator;
}
bool CpuHas(CpuFeature)
{
    return g_has_msr;
}
const CpuInfo& CpuInfoGet()
{
    static CpuInfo info = {};
    return info;
}
bool CpuVendorIsAmd()
{
    return false;
}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard()
{
    (void)m_flags;
    (void)m_owned;
}

namespace
{
const char* SourceName(ThermalSource)
{
    return "none";
}
} // namespace

ThermalReading ThermalRead()
{
    return ThermalReading{};
}
CpuFreqReading CpuFreqRead()
{
    return CpuFreqReading{};
}
CpuFreqControlCaps CpuFreqControlRead()
{
    return CpuFreqControlCaps{};
}
const char* CpuFreqMechanismName(CpuFreqMechanism)
{
    return "none";
}
bool CpuFreqTuneEnabled()
{
    return false;
}

#include "boot_levels_thermal_probe.inc"
#include "boot_levels_cpufreq_probe.inc"
} // namespace duetos::arch

namespace duetos::fs::gpt
{
#include "boot_levels_protective_mbr.inc"
} // namespace duetos::fs::gpt

namespace
{
void Expect(void (*probe)(), bool emulator)
{
    g_emulator = emulator;
    g_warns = 0;
    g_infos = 0;
    probe();
    EXPECT_EQ(g_warns, emulator ? 0u : 1u);
    EXPECT_EQ(g_infos, emulator ? 1u : 0u);
}
} // namespace

int main()
{
    using namespace duetos;
    for (const bool emulator : {false, true})
    {
        g_has_msr = true;
        Expect(&arch::ThermalProbe, emulator);
        g_has_msr = false;
        Expect(&arch::ThermalProbe, emulator);
        g_has_msr = true;
        Expect(&arch::CpuFreqProbe, emulator);
    }

    u8 sector[512] = {};
    g_warns = 0;
    g_infos = 0;
    EXPECT_FALSE(fs::gpt::ValidateProtectiveMbr(sector, sizeof(sector)));
    EXPECT_EQ(g_warns, 0u);
    EXPECT_EQ(g_infos, 1u);
    sector[0] = 0xEB;
    g_infos = 0;
    EXPECT_FALSE(fs::gpt::ValidateProtectiveMbr(sector, sizeof(sector)));
    EXPECT_EQ(g_warns, 1u);

    // The disk tools/qemu/make-scratch-disk.sh makes: a marker, nothing else.
    const char marker[] = "DUETOS-SCRATCH-DISK-V1";
    std::memcpy(sector, marker, sizeof(marker));
    g_warns = 0;
    g_infos = 0;
    EXPECT_FALSE(fs::gpt::ValidateProtectiveMbr(sector, sizeof(sector)));
    EXPECT_EQ(g_warns, 0u);
    EXPECT_EQ(g_infos, 1u);
    // Only the whole marker counts.
    sector[sizeof(marker) - 2] = '2';
    g_infos = 0;
    EXPECT_FALSE(fs::gpt::ValidateProtectiveMbr(sector, sizeof(sector)));
    EXPECT_EQ(g_warns, 1u);
    EXPECT_EQ(g_infos, 0u);

    return duetos_host_test::finish_main("boot_expected_state_levels");
}
