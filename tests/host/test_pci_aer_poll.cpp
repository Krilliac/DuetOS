// Hosted test of the PCIe AER poller (kernel/drivers/pci/pci_aer.cpp), the
// real TU compiled against a fake PCI table and config space. Its Warn and
// Error lines go into klog's own ring and come back out through klog's own
// `dmesg` renderer (both extracted from kernel/log/klog.cpp), so `Dmesg` here
// says what the shell can say, not what serial printed: the ring keeps a
// line's message POINTER and no string value.
//
//   - a report line in the ring names the function, and keeps naming it;
//   - status a PCI rescan left behind is cleared, not counted;
//   - status discarded by a baseline is still visible at DEBUG;
//   - a second uncorrectable type inside a burst is announced;
//   - an HEST that is listed but cannot be used leaves AER alone;
//   - so does a valid HEST that says firmware handles the errors first, while
//     one that does not say so lets the poller run.
//
// The poller keeps state for the life of the process, so the steps in main()
// run in order, and each HEST case is a process of its own, named by argv[1].

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "diag/fma/ereport.h"
#include "drivers/pci/pci_aer.h"
#include "log/klog.h"
#include "security/me_psp_guard.h"
#include "util/saturating.h"

#include <algorithm>
#include <map>
#include <string>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::drivers::pci::DeviceAddress;

// The ring's saturating write cursor reports a clamp here; it never clamps.
namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

// klog.cpp's ring, around the extracted bodies.
namespace duetos::core::klog_ring
{
u64 ElapsedMicros()
{
    return 0;
}
void WriteAtLocationVia(LogTee, const char*, u32) {}

#include "aer_log_entry.inc"

LogEntry g_log_ring[kLogRingCapacity] = {};
util::SatU64 g_log_ring_next = 0;
u64 g_log_ring_count = 0;

#include "aer_level_tag.inc"
#include "aer_push_entry.inc"
#include "aer_dmesg.inc"
} // namespace duetos::core::klog_ring

namespace
{

constexpr u32 kBadTlp = 1u << 6;
constexpr u32 kDlp = 1u << 4;
constexpr u32 kSurpriseDown = 1u << 5;
constexpr u32 kCompTimeout = 1u << 14;
constexpr u32 kUnsupported = 1u << 20;
constexpr u32 kDefaultSeverity = 0x00462030u;
constexpr u16 kAerAt = 0x100;

struct Function
{
    u16 vendor;
    u16 device;
    u32 uncor = 0;
    u32 cor = 0;
};

// Keyed by bus number: one function (device 0, function 0) per bus.
std::map<u8, Function> g_functions = {{u8{1}, {0x8086, 0x10d3}}, {u8{2}, {0x1b36, 0x000c}}};
u64 g_generation = 2; // as after the boot enumeration
u32 g_config_reads = 0;
u32 g_config_writes = 0;
bool g_cycle_starts_under_next_read = false;
duetos::acpi::AcpiTableLookup g_hest = duetos::acpi::AcpiTableLookup::Absent; // no HEST: the OS owns AER
constexpr u64 kHestPhys = 0x7FE1000;
std::vector<u8> g_hest_table; // what AcpiMapTable shows at kHestPhys when g_hest is Found

std::vector<u64> g_debug_values; // the values of the DEBUG lines
std::string g_dmesg;

// The ring holds 64 lines; keeping it to Warn and above (`loglevel w`) lets
// one run hold every report.
void Record(duetos::core::LogLevel level, const char* subsystem, const char* message, u64 value)
{
    if (level == duetos::core::LogLevel::Debug)
    {
        g_debug_values.push_back(value);
    }
    if (level >= duetos::core::LogLevel::Warn)
    {
        duetos::core::klog_ring::PushEntry(level, subsystem, message, value, false, nullptr, 0);
    }
}

void Poll()
{
    duetos::drivers::pci::PciAerPoll();
}

// `dmesg` lines that contain `text`.
u32 Dmesg(const std::string& text)
{
    g_dmesg.clear();
    duetos::core::klog_ring::DumpLogRingToFiltered([](const char* part) { g_dmesg += part; },
                                                   duetos::core::LogLevel::Warn);
    u32 n = 0;
    for (size_t from = 0; from < g_dmesg.size();)
    {
        const size_t end = g_dmesg.find('\n', from);
        if (g_dmesg.substr(from, end - from).find(text) != std::string::npos)
        {
            ++n;
        }
        from = end + 1;
    }
    return n;
}

bool HasDebugValue(u64 value)
{
    return std::find(g_debug_values.begin(), g_debug_values.end(), value) != g_debug_values.end();
}

duetos::drivers::pci::AerCounts Counts(u8 bus)
{
    duetos::drivers::pci::AerCounts c{};
    EXPECT_TRUE(duetos::drivers::pci::PciAerCountsFor(DeviceAddress{bus, 0, 0, 0}, &c));
    return c;
}

} // namespace

namespace duetos::core
{
void Log(LogLevel level, const char* subsystem, const char* message, const char*, u32)
{
    Record(level, subsystem, message, 0);
}
void LogWithValue(LogLevel level, const char* subsystem, const char* message, u64 value, const char*, u32)
{
    Record(level, subsystem, message, value);
}
void LogWithString(LogLevel level, const char* subsystem, const char* message, const char*, const char*, const char*,
                   u32)
{
    Record(level, subsystem, message, 0); // as klog does, the string is not kept
}
} // namespace duetos::core

namespace duetos::drivers::pci
{
u64 PciDeviceCount()
{
    return g_functions.size();
}
bool PciDeviceSnapshot(u64 index, Device* out)
{
    u64 i = 0;
    for (const auto& [bus, f] : g_functions)
    {
        if (i++ == index)
        {
            *out = Device{};
            out->addr = DeviceAddress{bus, 0, 0, 0};
            out->vendor_id = f.vendor;
            out->device_id = f.device;
            return true;
        }
    }
    return false;
}
u64 PciTableGeneration()
{
    return g_generation;
}
u16 PciFindExtCapability(DeviceAddress, u16)
{
    return kAerAt;
}
u32 PciConfigReadExt32(DeviceAddress addr, u16 offset)
{
    ++g_config_reads;
    if (g_cycle_starts_under_next_read)
    {
        g_cycle_starts_under_next_read = false;
        g_generation += 2;
    }
    const Function& f = g_functions.at(addr.bus);
    switch (offset - kAerAt)
    {
    case 0x04:
        return f.uncor;
    case 0x0C:
        return kDefaultSeverity;
    case 0x10:
        return f.cor;
    default:
        return 0;
    }
}
void PciConfigWriteExt32(DeviceAddress addr, u16 offset, u32 value)
{
    ++g_config_writes;
    Function& f = g_functions.at(addr.bus);
    if (offset - kAerAt == 0x04)
    {
        f.uncor &= ~value;
    }
    else if (offset - kAerAt == 0x10)
    {
        f.cor &= ~value;
    }
}
} // namespace duetos::drivers::pci

namespace duetos::acpi
{
AcpiTableLookup AcpiLookupTable(const char* sig4, u64* out_phys, u32* out_len)
{
    EXPECT_EQ(std::string(sig4, 4), std::string("HEST"));
    if (g_hest == AcpiTableLookup::Found)
    {
        *out_phys = kHestPhys;
        *out_len = static_cast<u32>(g_hest_table.size());
    }
    return g_hest;
}
const void* AcpiMapTable(u64 phys, u64 len)
{
    return phys == kHestPhys && len == g_hest_table.size() ? g_hest_table.data() : nullptr;
}
} // namespace duetos::acpi

namespace duetos::diag::fma
{
void EreportPost(EreportClass, EreportSeverity, u64, u64, u64, const char*) {}
} // namespace duetos::diag::fma

namespace duetos::security
{
bool MePspGuardIsForbiddenBdf(u8, u8, u8)
{
    return false;
}
} // namespace duetos::security

namespace
{

constexpr const char* kNic = " 01:00.0 8086:10d3";
constexpr const char* kPort = " 02:00.0 1b36:000c";

void Quiet()
{
    for (u32 i = 0; i < duetos::drivers::pci::aer::kQuietPolls; ++i)
    {
        Poll();
    }
}

void TestBootStatusIsDiscardedButShownAtDebug()
{
    g_functions[1].uncor = kUnsupported;
    g_functions[1].cor = kBadTlp;
    Poll();
    EXPECT_EQ(Dmesg("error:"), 0u);
    EXPECT_EQ(Counts(1).nonfatal + Counts(1).corrected, 0u);
    EXPECT_EQ(g_functions[1].uncor | g_functions[1].cor, 0u);
    EXPECT_TRUE(HasDebugValue(kUnsupported));
    EXPECT_TRUE(HasDebugValue(kBadTlp));
}

void TestTheRingLineNamesTheFunctionAndKeepsNamingIt()
{
    g_functions[1].cor = kBadTlp;
    Poll();
    EXPECT_EQ(Dmesg(std::string("corrected error: Bad TLP") + kNic), 1u);
    g_functions[2].cor = kBadTlp;
    Poll();
    EXPECT_EQ(Dmesg(std::string("corrected error: Bad TLP") + kPort), 1u);
    // The second report must not have rewritten the first one's line.
    EXPECT_EQ(Dmesg(std::string("corrected error: Bad TLP") + kNic), 1u);

    // The next burst of the same error logs the same line again.
    Quiet();
    g_functions[1].cor = kBadTlp;
    Poll();
    EXPECT_EQ(Dmesg(std::string("corrected error: Bad TLP") + kNic), 2u);
}

void TestASecondUncorrectableTypeInABurstIsAnnounced()
{
    g_functions[1].uncor = kDlp;
    Poll();
    g_functions[1].uncor = kSurpriseDown;
    Poll();
    EXPECT_EQ(Dmesg(std::string("fatal error: Data Link Protocol") + kNic), 1u);
    EXPECT_EQ(Dmesg(std::string("fatal error: Surprise Down") + kNic), 1u);
    // A type already announced stays quiet for the rest of the burst.
    g_functions[1].uncor = kDlp | kSurpriseDown;
    Poll();
    EXPECT_EQ(Dmesg("fatal error:"), 2u);
    EXPECT_EQ(Counts(1).fatal, 4u);

    // Two new types in one sample are two lines.
    g_functions[2].uncor = kDlp | kSurpriseDown;
    Poll();
    EXPECT_EQ(Dmesg(std::string("fatal error: Data Link Protocol") + kPort), 1u);
    EXPECT_EQ(Dmesg(std::string("fatal error: Surprise Down") + kPort), 1u);
}

void TestStatusSetByARescanIsClearedNotCounted()
{
    Quiet();
    const u32 lines = Dmesg("error:");
    const auto before = Counts(1);

    // A whole rescan between two polls.
    g_generation += 2;
    g_functions[1].uncor = kUnsupported;
    Poll();
    EXPECT_EQ(g_functions[1].uncor, 0u);
    EXPECT_EQ(Counts(1).nonfatal, before.nonfatal);
    EXPECT_EQ(Counts(1).fatal, before.fatal); // the totals are kept
    EXPECT_EQ(Dmesg("error:"), lines);

    // The baseline is per cycle, not permanent.
    g_functions[1].uncor = kCompTimeout;
    Poll();
    EXPECT_EQ(Counts(1).nonfatal, before.nonfatal + 1u);
    EXPECT_EQ(Dmesg(std::string("non-fatal error: Completion Timeout") + kNic), 1u);
}

void TestARescanInFlightIsNotSampled()
{
    const auto before = Counts(1);

    g_generation += 1; // odd: the table is being rewritten
    g_functions[1].uncor = kUnsupported;
    const u32 reads = g_config_reads;
    Poll();
    EXPECT_EQ(g_config_reads, reads);
    g_generation += 1;
    Poll();
    EXPECT_EQ(Counts(1).nonfatal, before.nonfatal);

    // A cycle that starts while the status is being read.
    g_cycle_starts_under_next_read = true;
    g_functions[1].uncor = kUnsupported;
    Poll();
    Poll();
    EXPECT_EQ(Counts(1).nonfatal, before.nonfatal);
    EXPECT_EQ(Dmesg("Unsupported Request"), 0u);
}

// Firmware may own AER here, and nothing says it does not: its error records
// must stay in the status registers.
void TestUnusableHestLeavesAerAlone(duetos::acpi::AcpiTableLookup hest)
{
    g_hest = hest;
    g_functions[1].uncor = kUnsupported;
    g_functions[2].cor = kBadTlp;
    Poll();
    Poll();
    EXPECT_EQ(g_config_reads, 0u);
    EXPECT_EQ(g_config_writes, 0u);
    EXPECT_EQ(g_functions[1].uncor, kUnsupported);
    EXPECT_EQ(g_functions[2].cor, kBadTlp);
    EXPECT_EQ(Dmesg("HEST unreadable"), 1u);
}

// A well-formed HEST with one PCIe endpoint AER entry (type 7, 44 bytes) and
// this FLAGS byte; bit 0 is FIRMWARE_FIRST.
void UseValidHest(u8 flags)
{
    g_hest_table.assign(40 + 44, 0);
    const char sig[] = {'H', 'E', 'S', 'T'};
    std::copy(sig, sig + 4, g_hest_table.begin());
    g_hest_table[4] = static_cast<u8>(g_hest_table.size());
    g_hest_table[36] = 1; // error source count
    g_hest_table[40] = 7;
    g_hest_table[46] = flags;
    u8 sum = 0;
    for (const u8 b : g_hest_table)
    {
        sum = static_cast<u8>(sum + b);
    }
    g_hest_table[9] = static_cast<u8>(0u - sum);
    g_hest = duetos::acpi::AcpiTableLookup::Found;
}

// The table is fine and names the firmware as owner: not one config access,
// and no warning, because nothing is wrong.
void TestFirmwareFirstHestLeavesAerAlone()
{
    UseValidHest(/*flags=*/1);
    g_functions[1].uncor = kUnsupported;
    g_functions[2].cor = kBadTlp;
    Poll();
    Poll();
    EXPECT_EQ(g_config_reads, 0u);
    EXPECT_EQ(g_config_writes, 0u);
    EXPECT_EQ(g_functions[1].uncor, kUnsupported);
    EXPECT_EQ(g_functions[2].cor, kBadTlp);
    EXPECT_EQ(Dmesg("HEST unreadable"), 0u);
}

// The same table without the flag: the OS owns AER, so the poller works. Shows
// that the case above is decided by the flag and not by a HEST being there.
void TestHestWithoutFirmwareFirstIsPolled()
{
    UseValidHest(/*flags=*/0);
    Poll(); // the baseline
    g_functions[1].cor = kBadTlp;
    Poll();
    EXPECT_EQ(g_functions[1].cor, 0u);
    EXPECT_EQ(Counts(1).corrected, 1u);
}

} // namespace

int main(int argc, char** argv)
{
    if (argc > 1)
    {
        const std::string hest = argv[1];
        if (hest == "hest-unusable")
        {
            TestUnusableHestLeavesAerAlone(duetos::acpi::AcpiTableLookup::Unusable);
        }
        else if (hest == "hest-unreadable")
        {
            TestUnusableHestLeavesAerAlone(duetos::acpi::AcpiTableLookup::Unreadable);
        }
        else if (hest == "hest-firmware-first")
        {
            TestFirmwareFirstHestLeavesAerAlone();
        }
        else if (hest == "hest-os-owned")
        {
            TestHestWithoutFirmwareFirstIsPolled();
        }
        else
        {
            EXPECT_EQ(hest, std::string("a known HEST case"));
        }
        return ::duetos_host_test::finish_main("test_pci_aer_poll (HEST case)");
    }
    TestBootStatusIsDiscardedButShownAtDebug();
    TestTheRingLineNamesTheFunctionAndKeepsNamingIt();
    TestASecondUncorrectableTypeInABurstIsAnnounced();
    TestStatusSetByARescanIsClearedNotCounted();
    TestARescanInFlightIsNotSampled();
    return ::duetos_host_test::finish_main("test_pci_aer_poll");
}
