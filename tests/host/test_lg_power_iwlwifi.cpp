// Regression tests for LG-audio-power-sinks (power.cpp + iwlwifi.cpp compiled verbatim):
//   1. triage-C:B40 / U26: power.cpp periodic ACPI re-probe when boot latched
//      backend_is_stub == true (time cadence + poll-count cadence + rate limiting).
//   2. triage-C:U27: iwlwifi.cpp fails closed on IwlwifiMatches() and keeps
//      driver_online == false / adapters_bound == 0 until firmware loads, parses,
//      and uploads cleanly.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/acpi_power.h"
#include "acpi/ec.h"
#include "arch/x86_64/smbios.h"
#include "arch/x86_64/thermal.h"
#include "crypto_host_shims.h"
#include "diag/cleanroom_trace.h"
#include "drivers/net/iwlwifi.h"
#include "drivers/net/iwlwifi_fw.h"
#include "drivers/net/iwlwifi_upload.h"
#include "drivers/power/power.h"
#include "loader/firmware_loader.h"
#include "net/wireless/wifi_diag.h"
#include "time/timekeeper.h"

#include <atomic>
#include <cstring>

namespace
{

using namespace duetos;
using namespace duetos_host_test;

// Controllable host mock state for power.cpp
struct MockAcpiState
{
    bool laptop_chassis = true;
    bool ec_becomes_present_on_init = false;
    bool ec_present = false;
    u32 ec_init_calls = 0u;
    bool acpi_live = false;
    u32 battery_read_calls = 0u;
    acpi::AcpiBatStatus bat_status = acpi::AcpiBatStatus::Charging;
    u8 bat_percent = 72u;
    bool ac_online = true;
    bool lid_open = true;
    u64 monotonic_ns = 1000000000ULL; // 1 s
};

MockAcpiState g_mock_acpi{};

// Controllable host mock state for iwlwifi.cpp
enum class MockFwMode : u8
{
    Missing = 0,
    CorruptParse = 1,
    UploadFail = 2,
    UploadOk = 3,
};

struct MockIwlState
{
    MockFwMode mode = MockFwMode::Missing;
    u32 release_calls = 0u;
    u8 dummy_blob[128] = {};
};

MockIwlState g_mock_iwl{};

} // namespace

// ===========================================================================
// External kernel shims resolved by power.cpp and iwlwifi.cpp
// ===========================================================================
namespace duetos::time
{
u64 MonotonicNs()
{
    return g_mock_acpi.monotonic_ns;
}
} // namespace duetos::time

namespace duetos::arch
{
bool IsEmulator()
{
    return false;
}

bool SmbiosIsLaptopChassis()
{
    return g_mock_acpi.laptop_chassis;
}
ThermalReading ThermalRead()
{
    ThermalReading r{};
    r.valid = true;
    r.source = ThermalSource::IntelMsr;
    r.core_valid = true;
    r.core_temp_c = 45u;
    return r;
}
} // namespace duetos::arch

namespace duetos::acpi
{
bool AmlContainsName(const char*)
{
    return false;
}
void AcpiEcInit()
{
    ++g_mock_acpi.ec_init_calls;
    if (g_mock_acpi.ec_becomes_present_on_init)
        g_mock_acpi.ec_present = true;
}
bool AcpiEcPresent()
{
    return g_mock_acpi.ec_present;
}
bool AcpiReadBattery(AcpiBatteryReading* out)
{
    ++g_mock_acpi.battery_read_calls;
    if (!g_mock_acpi.acpi_live || out == nullptr)
        return false;
    *out = {};
    out->status = g_mock_acpi.bat_status;
    out->percent = g_mock_acpi.bat_percent;
    out->voltage_mv = 12400u;
    out->design_mwh = 60000u;
    out->full_mwh = 58000u;
    return true;
}
bool AcpiReadAcOnline(bool* out_online)
{
    if (!g_mock_acpi.acpi_live || out_online == nullptr)
        return false;
    *out_online = g_mock_acpi.ac_online;
    return true;
}
bool AcpiReadLid(bool* out_open)
{
    if (!g_mock_acpi.acpi_live || out_open == nullptr)
        return false;
    *out_open = g_mock_acpi.lid_open;
    return true;
}
} // namespace duetos::acpi

namespace duetos::core
{
void CleanroomTraceRecord(const char*, const char*, u64, u64, u64) {}

Result<FwBlob> FwLoad(const FwLoadRequest&)
{
    if (g_mock_iwl.mode == MockFwMode::Missing)
        return Err{ErrorCode::NotFound};
    FwBlob b{};
    b.data = g_mock_iwl.dummy_blob;
    b.size = static_cast<u32>(sizeof(g_mock_iwl.dummy_blob));
    b.verified = true;
    b.handle = 1ULL;
    return b;
}

void FwRelease(const FwBlob&)
{
    ++g_mock_iwl.release_calls;
}
} // namespace duetos::core

namespace duetos::net::wireless::diag
{
void RecordOk(Layer, const char*, u64, u64, u64, const char*) {}
void RecordErr(Layer, const char*, u32, u64, u64, u64, const char*) {}
} // namespace duetos::net::wireless::diag

namespace duetos::drivers::net
{
::duetos::core::Result<void> IwlFirmwareParse(const u8*, u32, IwlFirmwareParsed* parsed)
{
    if (g_mock_iwl.mode == MockFwMode::CorruptParse || parsed == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    *parsed = {};
    parsed->valid = true;
    parsed->ver_packed = 0x002E0001u;
    parsed->total_records = 4u;
    parsed->sec_rt_count = 1u;
    return {};
}

void IwlFirmwareLog(const IwlFirmwareParsed&) {}

::duetos::core::Result<void> IwlUploadDrive(NicInfo&, const IwlFirmwareParsed&, IwlUploadResult* result)
{
    if (result != nullptr)
        *result = {};
    if (g_mock_iwl.mode == MockFwMode::UploadOk)
    {
        if (result != nullptr)
        {
            result->sections_uploaded = 1u;
            result->bytes_uploaded = 128u;
            result->alive_wait_polls = 2u;
        }
        return {};
    }
    return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
}
} // namespace duetos::drivers::net

namespace
{

// ===========================================================================
// 1. triage-C:B40 / U26: PowerInit stub latch recovers via periodic ACPI re-probe
// ===========================================================================
void TestPowerAcpiPeriodicReprobe()
{
    namespace power = duetos::drivers::power;

    // (a) Time-based re-probe recovery after late ACPI/EC bring-up.
    {
        (void)power::PowerShutdown();
        g_mock_acpi = MockAcpiState{};
        g_mock_acpi.acpi_live = false;
        g_mock_acpi.ec_present = false;
        g_mock_acpi.ec_becomes_present_on_init = false;
        g_mock_acpi.monotonic_ns = 1000000000ULL;

        power::PowerInit();
        const power::PowerSnapshot init_snap = power::PowerSnapshotRefresh();
        EXPECT_TRUE(init_snap.backend_is_stub);
        EXPECT_EQ(init_snap.battery.state, power::kBatUnknown);

        // Rate limiting: polling 100 ms later (before 5 s interval and < 16 polls)
        // must not hammer ACPI AML.
        const u32 calls_before = g_mock_acpi.battery_read_calls;
        g_mock_acpi.monotonic_ns += 100ULL * 1000000ULL;
        const power::PowerSnapshot throttled = power::PowerSnapshotRefresh();
        EXPECT_TRUE(throttled.backend_is_stub);
        EXPECT_EQ(g_mock_acpi.battery_read_calls, calls_before);

        // ACPI + EC become available after 6 seconds -> next read transitions out of stub!
        g_mock_acpi.ec_becomes_present_on_init = true;
        g_mock_acpi.acpi_live = true;
        g_mock_acpi.bat_status = acpi::AcpiBatStatus::Charging;
        g_mock_acpi.bat_percent = 72u;
        g_mock_acpi.ac_online = true;
        g_mock_acpi.lid_open = true;
        g_mock_acpi.monotonic_ns += 6ULL * 1000000000ULL;

        const power::PowerSnapshot live = power::PowerSnapshotRefresh();
        EXPECT_FALSE(live.backend_is_stub);
        EXPECT_TRUE(g_mock_acpi.ec_present);
        EXPECT_EQ(live.ac, power::kAcOnline);
        EXPECT_EQ(live.battery.state, power::kBatCharging);
        EXPECT_EQ(live.battery.percent, 72u);
        EXPECT_TRUE(live.lid_present);
        EXPECT_TRUE(live.lid_open);

        // Subsequent polls track changes immediately (no longer stub-throttled).
        g_mock_acpi.bat_status = acpi::AcpiBatStatus::Discharging;
        g_mock_acpi.bat_percent = 65u;
        g_mock_acpi.ac_online = false;
        g_mock_acpi.monotonic_ns += 50ULL * 1000000ULL;
        const power::PowerSnapshot updated = power::PowerSnapshotRefresh();
        EXPECT_FALSE(updated.backend_is_stub);
        EXPECT_EQ(updated.ac, power::kAcOffline);
        EXPECT_EQ(updated.battery.state, power::kBatDischarging);
        EXPECT_EQ(updated.battery.percent, 65u);
    }

    // (b) Poll-count cadence recovery when MonotonicNs() is frozen at 0.
    {
        (void)power::PowerShutdown();
        g_mock_acpi = MockAcpiState{};
        g_mock_acpi.monotonic_ns = 0ULL;
        g_mock_acpi.acpi_live = false;
        power::PowerInit();

        g_mock_acpi.ec_becomes_present_on_init = true;
        g_mock_acpi.acpi_live = true;
        g_mock_acpi.bat_percent = 88u;

        bool recovered = false;
        for (u32 i = 0u; i < 32u; ++i)
        {
            const power::PowerSnapshot s = power::PowerSnapshotRefresh();
            if (!s.backend_is_stub && s.battery.percent == 88u)
            {
                recovered = true;
                break;
            }
        }
        EXPECT_TRUE(recovered);
    }

    (void)power::PowerShutdown();
}

// ===========================================================================
// 2. triage-C:U27: iwlwifi must not set driver_online before firmware upload
// ===========================================================================
void TestIwlwifiDriverOnlineRequiresFirmware()
{
    namespace net = duetos::drivers::net;

    // Admission gate remains strictly fail-closed.
    EXPECT_FALSE(net::IwlwifiMatches(0x8086u, 0x2725u)); // AX210
    EXPECT_FALSE(net::IwlwifiMatches(0x8086u, 0x2723u)); // AX200

    alignas(4) u8 mmio[4096] = {};
    auto write_csr = [&](u32 off, u32 val)
    {
        mmio[off + 0u] = static_cast<u8>(val & 0xFFu);
        mmio[off + 1u] = static_cast<u8>((val >> 8u) & 0xFFu);
        mmio[off + 2u] = static_cast<u8>((val >> 16u) & 0xFFu);
        mmio[off + 3u] = static_cast<u8>((val >> 24u) & 0xFFu);
    };
    write_csr(0x028u, 0x00000370u); // kCsrHwRev: AX210 stepping
    write_csr(0x024u, 0x00000001u); // kCsrGpCntrl

    auto make_nic = [&]()
    {
        net::NicInfo n{};
        n.vendor_id = 0x8086u;
        n.device_id = 0x2725u;
        n.mmio_virt = mmio;
        n.mmio_size = sizeof(mmio);
        return n;
    };

    // Case 1: Firmware missing -> driver_online MUST stay false, adapters_bound == 0, return false.
    {
        net::IwlwifiHostTestResetStats();
        g_mock_iwl = MockIwlState{};
        g_mock_iwl.mode = MockFwMode::Missing;
        auto nic = make_nic();
        EXPECT_FALSE(net::IwlwifiBringUpMatchedForHostTest(nic));
        EXPECT_FALSE(nic.driver_online);
        EXPECT_TRUE(nic.firmware_pending);
        EXPECT_EQ(nic.wireless_fw_state, net::NicInfo::WirelessFwState::Missing);
        EXPECT_EQ(net::IwlwifiStatsRead().adapters_bound, 0u);
    }

    // Case 2: Firmware TLV parse failed -> driver_online MUST stay false.
    {
        net::IwlwifiHostTestResetStats();
        g_mock_iwl = MockIwlState{};
        g_mock_iwl.mode = MockFwMode::CorruptParse;
        auto nic = make_nic();
        EXPECT_FALSE(net::IwlwifiBringUpMatchedForHostTest(nic));
        EXPECT_FALSE(nic.driver_online);
        EXPECT_TRUE(nic.firmware_pending);
        EXPECT_EQ(nic.wireless_fw_state, net::NicInfo::WirelessFwState::Incompatible);
        EXPECT_EQ(net::IwlwifiStatsRead().adapters_bound, 0u);
        EXPECT_EQ(g_mock_iwl.release_calls, 1u);
    }

    // Case 3: Firmware upload failed -> driver_online MUST stay false.
    {
        net::IwlwifiHostTestResetStats();
        g_mock_iwl = MockIwlState{};
        g_mock_iwl.mode = MockFwMode::UploadFail;
        auto nic = make_nic();
        EXPECT_FALSE(net::IwlwifiBringUpMatchedForHostTest(nic));
        EXPECT_FALSE(nic.driver_online);
        EXPECT_TRUE(nic.firmware_pending);
        EXPECT_EQ(nic.wireless_fw_state, net::NicInfo::WirelessFwState::UploadFailed);
        EXPECT_EQ(net::IwlwifiStatsRead().adapters_bound, 0u);
        EXPECT_EQ(g_mock_iwl.release_calls, 1u);
    }

    // Case 4: Firmware loaded, parsed, and uploaded -> driver_online becomes true, adapters_bound == 1.
    {
        net::IwlwifiHostTestResetStats();
        g_mock_iwl = MockIwlState{};
        g_mock_iwl.mode = MockFwMode::UploadOk;
        auto nic = make_nic();
        EXPECT_TRUE(net::IwlwifiBringUpMatchedForHostTest(nic));
        EXPECT_TRUE(nic.driver_online);
        EXPECT_FALSE(nic.firmware_pending);
        EXPECT_EQ(nic.wireless_fw_state, net::NicInfo::WirelessFwState::Ready);
        EXPECT_EQ(net::IwlwifiStatsRead().adapters_bound, 1u);
        EXPECT_EQ(g_mock_iwl.release_calls, 1u);
    }
}

} // namespace

int main()
{
    TestPowerAcpiPeriodicReprobe();
    TestIwlwifiDriverOnlineRequiresFirmware();
    return duetos_host_test::finish_main("lg_power_iwlwifi");
}
