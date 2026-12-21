// Covers the recent-dumps ring of kernel/security/domain_dump.cpp.
//
// The shell replay prints a record's body as a C string. A ring slot is
// reused, so a short record written over a long one must still end where the
// short one ends, or triage reads another crash's leftovers as this one's.

#include "security/domain_dump.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "security/module.h"
#include "sync/spinlock.h"
#include "util/symbols.h"

#include "host_test_helper.h"

#include <cstdio>
#include <cstdlib>
#include <string>

using duetos::u32;
using duetos::u64;

namespace
{

std::string g_serial;

duetos::core::FaultDomain MakeDomain()
{
    duetos::core::FaultDomain d{};
    d.name = "selftest";
    return d;
}

const duetos::core::FaultDomain g_domain = MakeDomain();

// The snapshot name appears in every record; its length sets the record's.
std::string g_snapshot_name;

size_t Occurrences(const std::string& haystack, const std::string& needle)
{
    size_t n = 0;
    for (size_t at = haystack.find(needle); at != std::string::npos; at = haystack.find(needle, at + 1))
        ++n;
    return n;
}

void Dump(const std::string& name)
{
    g_snapshot_name = name;
    duetos::security::BeginDomainDump(0, duetos::security::DomainDumpEvidence{});
    duetos::security::EndDomainDump();
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    g_serial += s;
}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
const FaultDomain* FaultDomainGet(FaultDomainId)
{
    return &g_domain;
}
FaultDomainId FaultDomainRegister(const char*, Result<void> (*)(), Result<void> (*)())
{
    return 0;
}
[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64)
{
    std::fprintf(stderr, "PANIC: %s: %s\n", subsystem, message);
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
bool FaultDomainReadStatus(FaultDomainId, FaultDomainStatusSnapshot* out)
{
    *out = FaultDomainStatusSnapshot{};
    out->name = g_snapshot_name.c_str();
    return true;
}
bool ResolveAddress(u64, SymbolResolution*)
{
    return false;
}
LogArea AreaFromSubsystem(const char*)
{
    return LogArea::General;
}
void DumpLogRingFilteredAreaTo(LogTee, u32, u32) {}
} // namespace duetos::core

namespace duetos::diag
{
const char* FaultKindName(FaultKind)
{
    return "unknown";
}
} // namespace duetos::diag

namespace duetos::security
{
::duetos::core::Result<void> ModuleDump(::duetos::core::FaultDomainId)
{
    return {};
}
const char* ModuleStateName(::duetos::core::ModuleState)
{
    return "stopped";
}
} // namespace duetos::security

int main()
{
    const std::string long_name(400, 'L');
    for (u32 i = 0; i < duetos::security::kRecentDumpRingCapacity; ++i)
        Dump(long_name);
    Dump("short"); // reuses the oldest slot

    g_serial.clear();
    duetos::security::DumpRecentDumps(0);

    // Each retained record replays as exactly itself: one END marker each,
    // and the leftover tail of the evicted long record is gone.
    EXPECT_EQ(Occurrences(g_serial, "=== DUETOS DOMAIN DUMP END ==="),
              size_t{duetos::security::kRecentDumpRingCapacity});
    EXPECT_EQ(Occurrences(g_serial, "BEGIN ==="), size_t{duetos::security::kRecentDumpRingCapacity});
    EXPECT_EQ(Occurrences(g_serial, long_name), size_t{duetos::security::kRecentDumpRingCapacity - 1});

    return ::duetos_host_test::finish_main("domain_dump_replay");
}
