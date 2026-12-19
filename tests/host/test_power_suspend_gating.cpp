// Host test: S3 / S0ix gating for controllers with no restore path, and the
// storage flush ahead of driver prepare.
//
// Linked production kernel TUs (with DUETOS_HOST_TEST=1):
//   - kernel/power/suspend.cpp   (VetoScope, PowerSuspendLastRefuser,
//                                 PowerSuspendSetStorageFlush)
//   - kernel/power/s0ix_state.cpp
//   - kernel/power/shutdown.cpp  (PowerFlushStorage as the installed flush)
//
// Checks:
//   1. ClassifyUnmanagedSuspendDevice: xHCI / HDA / display / virtio-blk /
//      SDHCI / USB4 classified (one dedup id each); NVMe, AHCI, virtio-net,
//      EHCI (no driver) not.
//   2. An S3-only veto refuses S3 and names itself (PowerSuspendLastRefuser).
//   3. An S3-only veto does NOT block S0ix; an all-mode veto still does.
//   4. S3 and S0ix entry run the storage flush (Filesystem + BlockFlush
//      hooks, never ControllerOff) BEFORE any participant prepare, and a
//      refusing participant is named.
//   5. A successful S3 cycle clears the refuser.
//   6. A veto the full table drops still refuses (sticky overflow): an
//      all-mode overflow blocks S0ix, an S3-only overflow does not.

#include "host_test_helper.h"

#include "arch/x86_64/acpi_wakeup.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/smp.h"
#include "core/panic.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/input/ps2mouse.h"
#include "log/klog.h"
#include "power/s0ix_state.h"
#include "power/shutdown.h"
#include "power/suspend.h"

#include "acpi/acpi.h"

#include <cstdlib>
#include <cstring>
#include <string>

using namespace duetos_host_test;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::power;

namespace
{

struct MockPlatform
{
    bool has_s3 = false;
    u64 facs_addr = 0ULL;
    bool s3_sleep_succeeds = false;
    u32 s3_enter_calls = 0u;
    duetos::arch::AcpiWakeContext wake_ctx{};
};
MockPlatform g_plat{};

std::string g_trace;
bool g_refuse = false;

void Reset()
{
    g_plat = MockPlatform{};
    g_trace.clear();
    g_refuse = false;
    PowerSuspendResetForHostTest();
    PowerShutdownResetForHostTest();
}

void FsHook(ShutdownKind)
{
    g_trace += 'F';
}
void BlkHook(ShutdownKind)
{
    g_trace += 'B';
}
void CtlHook(ShutdownKind)
{
    g_trace += 'C';
}

SuspendVerdict DiskPrepare()
{
    g_trace += 'P';
    return g_refuse ? SuspendVerdict::Refuse : SuspendVerdict::Ready;
}
void DiskResume()
{
    g_trace += 'R';
}

bool DsmOk(const Lps0DsmCall&, void*)
{
    return true;
}
S0ixIdleWakeResult IdleWakeRtc(const MwaitPlan&, u32, u32, void*)
{
    S0ixIdleWakeResult r{};
    r.elapsed_ns = 1000000ULL;
    r.wake_sources = kS0ixWakeRtc;
    return r;
}
const S0ixPlatformHooks kHooks{&DsmOk, &IdleWakeRtc, nullptr, nullptr};

// Storage hooks + the flush installed exactly as PowerShutdownInit does.
void InstallStorageFlush()
{
    EXPECT_TRUE(PowerShutdownRegister("ctl", ShutdownPhase::ControllerOff, &CtlHook));
    EXPECT_TRUE(PowerShutdownRegister("blk", ShutdownPhase::BlockFlush, &BlkHook));
    EXPECT_TRUE(PowerShutdownRegister("fs", ShutdownPhase::Filesystem, &FsHook));
    PowerSuspendSetStorageFlush(&PowerFlushStorage);
    EXPECT_TRUE(PowerSuspendRegister("disk", &DiskPrepare, &DiskResume));
}

bool NameIs(const UnmanagedSuspendDevice& d, const char* n)
{
    return d.name != nullptr && std::strcmp(d.name, n) == 0;
}

bool StrIs(const char* a, const char* b)
{
    return a != nullptr && std::strcmp(a, b) == 0;
}

static_assert(ClassifyUnmanagedSuspendDevice(0x1B36, 0x000D, 0x0C, 0x03, 0x30).id == 0u, "xhci dedup id");

void TestClassifier()
{
    EXPECT_TRUE(NameIs(ClassifyUnmanagedSuspendDevice(0x1B36, 0x000D, 0x0C, 0x03, 0x30), "xhci"));
    EXPECT_TRUE(ClassifyUnmanagedSuspendDevice(0x8086, 0x293A, 0x0C, 0x03, 0x20).name == nullptr); // EHCI
    EXPECT_TRUE(NameIs(ClassifyUnmanagedSuspendDevice(0x8086, 0x293E, 0x04, 0x03, 0x00), "hda"));
    EXPECT_TRUE(NameIs(ClassifyUnmanagedSuspendDevice(0x1234, 0x1111, 0x03, 0x00, 0x00), "display")); // std VGA
    EXPECT_TRUE(NameIs(ClassifyUnmanagedSuspendDevice(0x1AF4, 0x1050, 0x03, 0x80, 0x00), "display")); // virtio-gpu
    EXPECT_TRUE(NameIs(ClassifyUnmanagedSuspendDevice(0x1AF4, 0x1001, 0x01, 0x00, 0x00), "virtio-blk"));
    EXPECT_TRUE(NameIs(ClassifyUnmanagedSuspendDevice(0x1AF4, 0x1042, 0x01, 0x80, 0x00), "virtio-blk"));
    EXPECT_TRUE(ClassifyUnmanagedSuspendDevice(0x1B36, 0x0010, 0x01, 0x08, 0x02).name == nullptr);  // NVMe
    EXPECT_TRUE(ClassifyUnmanagedSuspendDevice(0x8086, 0x2922, 0x01, 0x06, 0x01).name == nullptr);  // AHCI
    EXPECT_TRUE(ClassifyUnmanagedSuspendDevice(0x1AF4, 0x1000, 0x02, 0x00, 0x00).name == nullptr);  // virtio-net
    EXPECT_TRUE(NameIs(ClassifyUnmanagedSuspendDevice(0x1B36, 0x0007, 0x08, 0x05, 0x01), "sdhci")); // QEMU sdhci-pci
    EXPECT_TRUE(NameIs(ClassifyUnmanagedSuspendDevice(0x8086, 0x9A1B, 0x0C, 0x03, 0x40), "usb4"));  // USB4 NHI
    EXPECT_TRUE(ClassifyUnmanagedSuspendDevice(0x8086, 0x7020, 0x0C, 0x03, 0x00).name == nullptr);  // UHCI
    // Distinct dedup ids, each a valid bit index.
    const u8 ids[] = {
        ClassifyUnmanagedSuspendDevice(0, 0, 0x0C, 0x03, 0x30).id,
        ClassifyUnmanagedSuspendDevice(0, 0, 0x04, 0x03, 0x00).id,
        ClassifyUnmanagedSuspendDevice(0, 0, 0x03, 0x00, 0x00).id,
        ClassifyUnmanagedSuspendDevice(0x1AF4, 0x1001, 0x01, 0x00, 0x00).id,
        ClassifyUnmanagedSuspendDevice(0, 0, 0x08, 0x05, 0x01).id,
        ClassifyUnmanagedSuspendDevice(0, 0, 0x0C, 0x03, 0x40).id,
    };
    constexpr u32 kIds = sizeof(ids) / sizeof(ids[0]);
    for (u32 i = 0; i < kIds; ++i)
    {
        EXPECT_TRUE(ids[i] < 32u);
        for (u32 j = i + 1u; j < kIds; ++j)
            EXPECT_TRUE(ids[i] != ids[j]);
    }
}

void TestS3OnlyVetoBlocksS3AndNamesItself()
{
    Reset();
    g_plat.has_s3 = true;
    g_plat.facs_addr = 0x000F1000ULL;
    EXPECT_EQ(static_cast<int>(PowerSuspendCheck()), static_cast<int>(SuspendOutcome::Cycled));
    EXPECT_TRUE(PowerSuspendVeto("xhci", "test", VetoScope::S3Only));
    EXPECT_EQ(static_cast<int>(PowerSuspendCheck()), static_cast<int>(SuspendOutcome::DeviceRefused));
    EXPECT_EQ(static_cast<int>(PowerSuspendToRam()), static_cast<int>(SuspendOutcome::DeviceRefused));
    EXPECT_TRUE(StrIs(PowerSuspendLastRefuser(), "xhci"));
    EXPECT_EQ(g_plat.s3_enter_calls, 0u);
}

void TestS3OnlyVetoDoesNotBlockS0ix()
{
    Reset();
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable, true);
    EXPECT_TRUE(PowerSuspendVeto("xhci", "test", VetoScope::S3Only));
    const S0ixOutcome o = PowerEnterS0ix(kS0ixWakeRtc, &kHooks);
    EXPECT_TRUE(o != S0ixOutcome::DeviceVetoed);
    EXPECT_EQ(static_cast<int>(o), static_cast<int>(S0ixOutcome::Resumed));
    EXPECT_TRUE(PowerSuspendLastRefuser() == nullptr);
}

void TestAllModesVetoStillBlocksS0ix()
{
    Reset();
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable, true);
    EXPECT_TRUE(PowerSuspendVeto("xhci", "test", VetoScope::S3Only));
    EXPECT_TRUE(PowerSuspendVeto("legacy", "test")); // default scope: AllModes
    EXPECT_EQ(static_cast<int>(PowerEnterS0ix(kS0ixWakeRtc, &kHooks)), static_cast<int>(S0ixOutcome::DeviceVetoed));
    EXPECT_TRUE(StrIs(PowerSuspendLastRefuser(), "legacy")); // the S3-only one is skipped
}

void TestS3FlushRunsBeforePrepare()
{
    Reset();
    g_plat.has_s3 = true;
    g_plat.facs_addr = 0x000F1000ULL;
    InstallStorageFlush();
    g_refuse = true;
    EXPECT_EQ(static_cast<int>(PowerSuspendToRam()), static_cast<int>(SuspendOutcome::DeviceRefused));
    // Flush (FS then block caches) first, then the prepare that refused.
    // ControllerOff hooks never run on a suspend.
    EXPECT_STREQ(g_trace.c_str(), "FBP");
    EXPECT_TRUE(StrIs(PowerSuspendLastRefuser(), "disk"));
    EXPECT_EQ(g_plat.s3_enter_calls, 0u);

    // A full cycle flushes, prepares, sleeps, resumes, and clears the refuser.
    g_trace.clear();
    g_refuse = false;
    g_plat.s3_sleep_succeeds = true;
    EXPECT_EQ(static_cast<int>(PowerSuspendToRam()), static_cast<int>(SuspendOutcome::Cycled));
    EXPECT_STREQ(g_trace.c_str(), "FBPR");
    EXPECT_EQ(g_plat.s3_enter_calls, 1u);
    EXPECT_TRUE(PowerSuspendLastRefuser() == nullptr);
}

void TestS0ixFlushRunsBeforePrepare()
{
    Reset();
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable, true);
    InstallStorageFlush();
    g_refuse = true;
    EXPECT_EQ(static_cast<int>(PowerEnterS0ix(kS0ixWakeRtc, &kHooks)), static_cast<int>(S0ixOutcome::DeviceVetoed));
    EXPECT_STREQ(g_trace.c_str(), "FBP");
    EXPECT_TRUE(StrIs(PowerSuspendLastRefuser(), "disk"));

    g_trace.clear();
    g_refuse = false;
    EXPECT_EQ(static_cast<int>(PowerEnterS0ix(kS0ixWakeRtc, &kHooks)), static_cast<int>(S0ixOutcome::Resumed));
    EXPECT_STREQ(g_trace.c_str(), "FBPR");
}

void FillVetoTable()
{
    // 16 == kMaxVetoes in suspend.cpp; the 17th registration must fail.
    for (u32 i = 0; i < 16u; ++i)
        EXPECT_TRUE(PowerSuspendVeto("filler", "test", VetoScope::S3Only));
}

void TestVetoOverflowFailsClosed()
{
    // A dropped all-mode veto still blocks S0ix and is named.
    Reset();
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable, true);
    FillVetoTable();
    EXPECT_FALSE(PowerSuspendVeto("dropped", "test")); // AllModes, table full
    EXPECT_EQ(static_cast<int>(PowerEnterS0ix(kS0ixWakeRtc, &kHooks)), static_cast<int>(S0ixOutcome::DeviceVetoed));
    EXPECT_TRUE(StrIs(PowerSuspendLastRefuser(), "veto-table-overflow"));
    g_plat.has_s3 = true;
    g_plat.facs_addr = 0x000F1000ULL;
    EXPECT_EQ(static_cast<int>(PowerSuspendCheck()), static_cast<int>(SuspendOutcome::DeviceRefused));
    EXPECT_EQ(g_plat.s3_enter_calls, 0u);

    // A dropped S3-only veto does not block S0ix (its scope is honoured).
    Reset();
    PowerSuspendSetFadtFlagsForHostTest(kFadtFlagLowPowerS0IdleCapable, true);
    FillVetoTable();
    EXPECT_FALSE(PowerSuspendVeto("dropped", "test", VetoScope::S3Only));
    EXPECT_EQ(static_cast<int>(PowerEnterS0ix(kS0ixWakeRtc, &kHooks)), static_cast<int>(S0ixOutcome::Resumed));
}

} // namespace

// ---------------------------------------------------------------------------
// Minimal kernel symbol stubs for the linked production TUs
// ---------------------------------------------------------------------------

namespace duetos::arch
{
void SerialInit() {}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
void LapicResume() {}
void IoApicResume() {}
void HpetResume() {}
u64 TssCurrentRsp0()
{
    return 0xFFFF800000100000ULL;
}
u64 SmpCpusOnline()
{
    return 1ULL;
}
AcpiWakeContext& AcpiWakeContextGet()
{
    return g_plat.wake_ctx;
}
bool AcpiWakeArm()
{
    return true;
}
extern "C" u32 AcpiSuspendEnter(AcpiWakeContext* ctx, void (*enter_sleep)())
{
    ++g_plat.s3_enter_calls;
    if (enter_sleep != nullptr)
        enter_sleep();
    if (g_plat.s3_sleep_succeeds && ctx != nullptr)
    {
        ++ctx->resume_count;
        return 1u;
    }
    return 0u;
}
} // namespace duetos::arch

namespace duetos::drivers::input
{
void Ps2KeyboardResume() {}
void Ps2MouseResume() {}
} // namespace duetos::drivers::input

namespace duetos::acpi
{
bool AcpiSleepTypeFor(u8 state, u8* slp_typa, u8* slp_typb)
{
    if (state != 3u || !g_plat.has_s3)
        return false;
    if (slp_typa != nullptr)
        *slp_typa = 5u;
    if (slp_typb != nullptr)
        *slp_typb = 5u;
    return true;
}
u64 FacsAddress()
{
    return g_plat.facs_addr;
}
u32 AcpiRunSleepPrep(u8)
{
    return 0u;
}
void AcpiSleepWriteControl(u8, u8) {}
} // namespace duetos::acpi

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

int main()
{
    TestClassifier();
    TestS3OnlyVetoBlocksS3AndNamesItself();
    TestS3OnlyVetoDoesNotBlockS0ix();
    TestAllModesVetoStillBlocksS0ix();
    TestS3FlushRunsBeforePrepare();
    TestS0ixFlushRunsBeforePrepare();
    TestVetoOverflowFailsClosed();
    return finish_main("power_suspend_gating");
}
