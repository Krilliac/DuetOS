// Hosted test of the PCIe AER poller (kernel/drivers/pci/pci_aer.cpp), the
// real TU compiled against a fake PCI table, fake config space and a fake log
// ring. The ring keeps what kernel/log/klog.cpp keeps of a line: the level,
// the message POINTER and, for the _V form, the value -- so `Dmesg` here says
// what the shell's `dmesg` can say, not what serial printed.
//
//   - a report line in the ring names the function, and keeps naming it;
//   - status a PCI rescan left behind is cleared, not counted;
//   - status discarded by a baseline is still visible at DEBUG;
//   - a second uncorrectable type inside a burst is announced.
//
// The poller keeps state for the life of the process, so the steps in main()
// run in order.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "diag/fma/ereport.h"
#include "drivers/pci/pci_aer.h"
#include "log/klog.h"
#include "security/me_psp_guard.h"

#include <map>
#include <string>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::drivers::pci::DeviceAddress;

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
bool g_cycle_starts_under_next_read = false;

struct RingEntry
{
    duetos::core::LogLevel level;
    const char* message; // the pointer, as klog's PushEntry stores it
    u64 value;
};
std::vector<RingEntry> g_ring;

void Poll()
{
    duetos::drivers::pci::PciAerPoll();
}

// Ring lines at `level` or above that contain `text`.
u32 Dmesg(const std::string& text, duetos::core::LogLevel level = duetos::core::LogLevel::Warn)
{
    u32 n = 0;
    for (const RingEntry& e : g_ring)
    {
        if (e.level >= level && std::string(e.message).find(text) != std::string::npos)
        {
            ++n;
        }
    }
    return n;
}

bool RingHasDebugValue(u64 value)
{
    for (const RingEntry& e : g_ring)
    {
        if (e.level == duetos::core::LogLevel::Debug && e.value == value)
        {
            return true;
        }
    }
    return false;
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
void Log(LogLevel level, const char*, const char* message, const char*, u32)
{
    g_ring.push_back({level, message, 0});
}
void LogWithValue(LogLevel level, const char*, const char* message, u64 value, const char*, u32)
{
    g_ring.push_back({level, message, value});
}
void LogWithString(LogLevel level, const char*, const char* message, const char*, const char*, const char*, u32)
{
    g_ring.push_back({level, message, 0}); // the string is not kept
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
bool AcpiFindTablePhys(const char*, u64*, u32*)
{
    return false; // no HEST: the OS owns AER
}
const void* AcpiMapTable(u64, u64)
{
    return nullptr;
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
    EXPECT_TRUE(RingHasDebugValue(kUnsupported));
    EXPECT_TRUE(RingHasDebugValue(kBadTlp));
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

} // namespace

int main()
{
    TestBootStatusIsDiscardedButShownAtDebug();
    TestTheRingLineNamesTheFunctionAndKeepsNamingIt();
    TestASecondUncorrectableTypeInABurstIsAnnounced();
    TestStatusSetByARescanIsClearedNotCounted();
    TestARescanInFlightIsNotSampled();
    return ::duetos_host_test::finish_main("test_pci_aer_poll");
}
