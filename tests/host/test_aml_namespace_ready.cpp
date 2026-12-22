// tests/host/test_aml_namespace_ready.cpp
//
// AmlNamespaceReady() tells the PCI layer that the ACPI namespace can be read.
// LoadRootBuses (kernel/drivers/pci/pci.cpp) reads the root buses once, on the
// first cycle that sees it true, and never again: true during the table walk
// would freeze a partial list for the whole boot.
//
// Real code under test: AmlNamespaceBuild, AmlNamespaceShutdown and
// AmlNamespaceReady, lifted out of kernel/acpi/aml.cpp (the file itself needs
// the Rust walker). The walker is a stand-in that looks at the flag.

#include "acpi/acpi.h"
#include "acpi/aml.h"
#include "arch/x86_64/serial.h"
#include "host_test_helper.h"
#include "log/klog.h"

#undef KLOG_TRACE_SCOPE
#define KLOG_TRACE_SCOPE(subsys, name) ((void)0)

using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
u32 g_walks = 0;
u32 g_ready_during_walk = 0;
bool g_have_tables = true;
const u8 g_table[64] = {};
} // namespace

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::acpi
{
u64 DsdtAddress()
{
    return g_have_tables ? 0x1000u : 0u;
}
u32 DsdtLength()
{
    return g_have_tables ? static_cast<u32>(sizeof(g_table)) : 0u;
}
u64 SsdtCount()
{
    return g_have_tables ? 2u : 0u;
}
u64 SsdtAddress(u64)
{
    return 0x2000u;
}
u32 SsdtLength(u64)
{
    return static_cast<u32>(sizeof(g_table));
}
const void* AcpiMapTable(u64, u64)
{
    return g_table;
}
u32 AmlNamespaceCountByKind(AmlObjectKind)
{
    return 0u;
}

namespace
{
// File-local state of aml.cpp the extracted functions use.
inline constexpr u32 kMaxAmlRegions = 256;
inline constexpr u32 kMaxAmlFields = 4096;
u32 g_entry_count = 0;
u32 g_region_count = 0;
u32 g_field_count = 0;
bool g_built = false;
bool g_ready = false;

void WalkTable(const u8*, u32, u8)
{
    ++g_walks;
    ++g_entry_count;
    g_ready_during_walk += AmlNamespaceReady() ? 1u : 0u;
}
} // namespace

#include "anr_build.inc"

#include "anr_shutdown.inc"

#include "anr_ready.inc"
} // namespace duetos::acpi

int main()
{
    namespace acpi = duetos::acpi;
    EXPECT_FALSE(acpi::AmlNamespaceReady());

    // DSDT and two SSDTs: not ready while any of them is walked.
    acpi::AmlNamespaceBuild();
    EXPECT_EQ(g_walks, 3u);
    EXPECT_EQ(g_ready_during_walk, 0u);
    EXPECT_TRUE(acpi::AmlNamespaceReady());

    // A second build changes nothing.
    acpi::AmlNamespaceBuild();
    EXPECT_EQ(g_walks, 3u);
    EXPECT_TRUE(acpi::AmlNamespaceReady());

    // The fault-domain restart: down, then not ready until the new walk is over.
    EXPECT_TRUE(acpi::AmlNamespaceShutdown().has_value());
    EXPECT_FALSE(acpi::AmlNamespaceReady());
    acpi::AmlNamespaceBuild();
    EXPECT_EQ(g_walks, 6u);
    EXPECT_EQ(g_ready_during_walk, 0u);
    EXPECT_TRUE(acpi::AmlNamespaceReady());

    // Firmware without a DSDT: an empty namespace is a finished one.
    EXPECT_TRUE(acpi::AmlNamespaceShutdown().has_value());
    g_have_tables = false;
    acpi::AmlNamespaceBuild();
    EXPECT_EQ(g_walks, 6u);
    EXPECT_TRUE(acpi::AmlNamespaceReady());

    return ::duetos_host_test::finish_main(__FILE__);
}
