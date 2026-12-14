// Hosted contract test for S3 ResumePlatform MMIO non-reallocation.
// Covers kernel/power/suspend.cpp, kernel/arch/x86_64/lapic.cpp,
// kernel/arch/x86_64/ioapic.cpp, and kernel/arch/x86_64/hpet.cpp.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "arch/x86_64/acpi_wakeup.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/ioapic.h"
#include "arch/x86_64/lapic.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "power/suspend.h"

#include <array>
#include <cstdint>
#include <cstring>

namespace duetos::arch
{
enum CpuFeature : u32
{
    kCpuFeatX2Apic = 27,
};
void LapicResetForHostTest();
void IoApicResetForHostTest();
void HpetResetForHostTest();
} // namespace duetos::arch

namespace duetos::power
{
void PowerResumePlatformForHostTest();
} // namespace duetos::power

// HpetResume hands the timekeeper the resume point (deep-pass U15); count
// the calls so the wiring is pinned with and without an HPET.
namespace
{
unsigned g_timekeeper_resumes = 0;
} // namespace
namespace duetos::time
{
void TimekeeperResume()
{
    ++g_timekeeper_resumes;
}
} // namespace duetos::time

namespace
{

constexpr duetos::u64 kLapicPhys = 0xFEE00000ULL;
constexpr duetos::u64 kIoApic0Phys = 0xFEC00000ULL;
constexpr duetos::u64 kIoApic1Phys = 0xFEC01000ULL;
constexpr duetos::u64 kHpetPhys = 0xFED00000ULL;

struct FakeIoApicWindow
{
    duetos::u32 reg_sel = 0;
    duetos::u32 version = 0x00170020u; // 24 redir entries (MaxRedirEntry = 23)
    std::array<duetos::u32, 48> redir{};
    std::array<duetos::u32, 0x1000 / 4> mmio{};
};

struct HostHardwareState
{
    bool cpuid_apic = true;
    bool cpuid_x2apic = false;
    bool fail_map_mmio = false;
    duetos::u32 map_mmio_calls = 0;

    duetos::u64 ia32_apic_base = kLapicPhys | (1ULL << 11);
    std::array<duetos::u32, 0x400> lapic_regs{};
    std::array<duetos::u32, 0x100> x2apic_msrs{};

    duetos::u64 ioapic_count = 2;
    std::array<duetos::acpi::IoApicRecord, 2> ioapic_records{{
        {0, static_cast<duetos::u32>(kIoApic0Phys), 0},
        {1, static_cast<duetos::u32>(kIoApic1Phys), 24},
    }};
    std::array<FakeIoApicWindow, 2> ioapics{};

    duetos::u64 hpet_phys = kHpetPhys;
    std::array<duetos::u64, 0x400 / 8> hpet_regs{};

    duetos::u32 timer_init_calls = 0;
    duetos::u32 lapic_timer_start_calls = 0;
    duetos::u32 panic_calls = 0;
} g_hw;

void ResetFakeHardware()
{
    g_hw = HostHardwareState{};
    g_hw.lapic_regs[duetos::arch::kLapicRegId / 4] = 0x01000000u;
    g_hw.lapic_regs[duetos::arch::kLapicRegVersion / 4] = 0x00050014u;
    g_hw.x2apic_msrs[0x02] = 0x00000003u;
    g_hw.x2apic_msrs[0x03] = 0x00050014u;
    // HPET capabilities: 64-bit counter (bit 13), ~14.318 MHz period in upper 32 bits.
    g_hw.hpet_regs[0x00 / 8] = (69841279ULL << 32) | (1ULL << 13);
    duetos::arch::LapicResetForHostTest();
    duetos::arch::IoApicResetForHostTest();
    duetos::arch::HpetResetForHostTest();
}

void SyncIoApicMmioFromState(FakeIoApicWindow& w)
{
    // The real IoApicRead/Write polls reg_sel + reg_win, which works directly on a plain
    // array only if we drive the test via IoApicInit/IoApicResume/IoApicRoute's IOREGSEL/
    // IOWIN writes. Seed IOWIN for the initial version read and verify the written index/data.
    w.mmio[0x10 / 4] = w.version;
}

} // namespace

namespace duetos::mm
{
void* MapMmio(PhysAddr phys, u64 bytes)
{
    ++g_hw.map_mmio_calls;
    if (g_hw.fail_map_mmio)
        return nullptr;
    if (phys == kLapicPhys && bytes == 0x1000)
        return g_hw.lapic_regs.data();
    if (phys == kIoApic0Phys && bytes == 0x1000)
    {
        SyncIoApicMmioFromState(g_hw.ioapics[0]);
        return g_hw.ioapics[0].mmio.data();
    }
    if (phys == kIoApic1Phys && bytes == 0x1000)
    {
        SyncIoApicMmioFromState(g_hw.ioapics[1]);
        return g_hw.ioapics[1].mmio.data();
    }
    if (phys == kHpetPhys && bytes == 0x400)
        return g_hw.hpet_regs.data();
    return nullptr;
}
} // namespace duetos::mm

namespace duetos::arch
{
bool HostTestCpuidApicPresent()
{
    return g_hw.cpuid_apic;
}
void HostTestPause() {}
void HostTestIsrSpurious() {}
bool CpuHas(CpuFeature feature)
{
    return feature == kCpuFeatX2Apic && g_hw.cpuid_x2apic;
}
u64 ReadMsr(u32 msr)
{
    if (msr == 0x1Bu)
        return g_hw.ia32_apic_base;
    if (msr >= 0x800u && msr < 0x900u)
        return g_hw.x2apic_msrs[msr - 0x800u];
    return 0;
}
void WriteMsr(u32 msr, u64 value)
{
    if (msr == 0x1Bu)
        g_hw.ia32_apic_base = value;
    else if (msr >= 0x800u && msr < 0x900u)
        g_hw.x2apic_msrs[msr - 0x800u] = static_cast<duetos::u32>(value);
}
bool WriteMsrSafe(u32 msr, u64 value)
{
    WriteMsr(msr, value);
    return true;
}
void IdtSetGate(u8, u64) {}
void SerialInit() {}
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
AcpiWakeContext g_wake_ctx{};
AcpiWakeContext& AcpiWakeContextGet()
{
    return g_wake_ctx;
}
bool AcpiWakeArm()
{
    return true;
}
u32 AcpiSuspendEnter(AcpiWakeContext*, void (*)())
{
    return 0;
}
u64 TssCurrentRsp0()
{
    return 0;
}
u64 SmpCpusOnline()
{
    return 1;
}
void TimerInit()
{
    ++g_hw.timer_init_calls;
}
void LapicTimerStartOnCurrent()
{
    ++g_hw.lapic_timer_start_calls;
}
} // namespace duetos::arch

namespace duetos::drivers::input
{
void Ps2KeyboardResume() {}
void Ps2MouseResume() {}
} // namespace duetos::drivers::input

namespace duetos::acpi
{
u64 IoApicCount()
{
    return g_hw.ioapic_count;
}
const IoApicRecord& IoApic(u64 i)
{
    return g_hw.ioapic_records[i];
}
u16 IsaIrqFlags(u8)
{
    return 0;
}
u64 HpetAddress()
{
    return g_hw.hpet_phys;
}
u8 HpetTimerCount()
{
    return 3;
}
bool AcpiSleepTypeFor(u8, u8* a, u8* b)
{
    if (a)
        *a = 5;
    if (b)
        *b = 5;
    return true;
}
u64 FacsAddress()
{
    return 0x100000;
}
u32 AcpiRunSleepPrep(u8)
{
    return 0;
}
void AcpiSleepWriteControl(u8, u8) {}
} // namespace duetos::acpi

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    ++g_hw.panic_calls;
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    ++g_hw.panic_calls;
    std::abort();
}
void DebugPanicOrWarn(const char*, const char*) {}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

int main()
{
    using namespace duetos;

    // 1. Calling ResumePlatform BEFORE any Init (unmapped state) must not fault
    //    and must never call mm::MapMmio.
    ResetFakeHardware();
    power::PowerResumePlatformForHostTest();
    EXPECT_EQ(g_hw.map_mmio_calls, 0u);
    EXPECT_FALSE(arch::LapicIsReady());
    EXPECT_EQ(arch::HpetReadCounter(), 0ULL);

    // 2. Boot-time Init maps MMIO exactly once per controller (1 LAPIC + 2 IOAPICs + 1 HPET = 4).
    arch::LapicInit();
    EXPECT_EQ(g_hw.map_mmio_calls, 1u);
    EXPECT_TRUE(arch::LapicIsReady());
    EXPECT_FALSE(arch::LapicIsX2apic());
    EXPECT_EQ(g_hw.lapic_regs[arch::kLapicRegSvr / 4], 0x1FFu);
    EXPECT_EQ(g_hw.lapic_regs[arch::kLapicRegTpr / 4], 0u);

    arch::IoApicInit();
    EXPECT_EQ(g_hw.map_mmio_calls, 3u);

    arch::HpetInit();
    EXPECT_EQ(g_hw.map_mmio_calls, 4u);
    EXPECT_NE(arch::HpetPeriodFemtoseconds(), 0u);
    EXPECT_EQ(g_hw.hpet_regs[0x10 / 8] & 1ULL, 1ULL);

    // 3. Simulate multiple S3 sleep/wake cycles wiping hardware registers in between.
    //    ResumePlatform must re-program everything with ZERO MapMmio calls.
    for (u32 cycle = 0; cycle < 5; ++cycle)
    {
        g_hw.ia32_apic_base = kLapicPhys; // platform reset cleared EN bit
        g_hw.lapic_regs[arch::kLapicRegSvr / 4] = 0;
        g_hw.lapic_regs[arch::kLapicRegTpr / 4] = 0xF0u;

        // Dirty IOAPIC IOWIN to 0 and dirty HPET state.
        g_hw.ioapics[0].mmio[0x10 / 4] = 0;
        g_hw.ioapics[1].mmio[0x10 / 4] = 0;
        g_hw.hpet_regs[0x10 / 8] = 0;
        g_hw.hpet_regs[0xF0 / 8] = 0x12345678ULL;

        const u32 maps_before = g_hw.map_mmio_calls;
        const unsigned resumes_before = g_timekeeper_resumes;
        power::PowerResumePlatformForHostTest();
        EXPECT_EQ(g_hw.map_mmio_calls, maps_before);
        EXPECT_EQ(g_timekeeper_resumes, resumes_before + 1u);

        EXPECT_EQ(g_hw.ia32_apic_base & (1ULL << 11), (1ULL << 11));
        EXPECT_EQ(g_hw.lapic_regs[arch::kLapicRegTpr / 4], 0u);
        EXPECT_EQ(g_hw.lapic_regs[arch::kLapicRegSvr / 4], 0x1FFu);

        // Last IOAPIC pin masked (index = 0x10 + 23*2 = 0x3E, mask bit 16).
        EXPECT_EQ(g_hw.ioapics[0].mmio[0x00 / 4], 0x3Eu);
        EXPECT_EQ(g_hw.ioapics[0].mmio[0x10 / 4], (1u << 16));
        EXPECT_EQ(g_hw.ioapics[1].mmio[0x00 / 4], 0x3Eu);
        EXPECT_EQ(g_hw.ioapics[1].mmio[0x10 / 4], (1u << 16));

        // HPET counter zeroed and ENABLE_CNF restored.
        EXPECT_EQ(g_hw.hpet_regs[0xF0 / 8], 0ULL);
        EXPECT_EQ(g_hw.hpet_regs[0x10 / 8] & 1ULL, 1ULL);
    }
    EXPECT_EQ(g_hw.map_mmio_calls, 4u);

    // 4. x2APIC mode: zero MapMmio calls on both Init and Resume.
    ResetFakeHardware();
    g_hw.cpuid_x2apic = true;
    arch::LapicInit();
    EXPECT_EQ(g_hw.map_mmio_calls, 0u);
    EXPECT_TRUE(arch::LapicIsX2apic());
    g_hw.ia32_apic_base = kLapicPhys;
    g_hw.x2apic_msrs[arch::kLapicRegSvr >> 4] = 0;
    g_hw.x2apic_msrs[arch::kLapicRegTpr >> 4] = 0x40u;
    arch::LapicResume();
    EXPECT_EQ(g_hw.map_mmio_calls, 0u);
    EXPECT_EQ(g_hw.ia32_apic_base & ((1ULL << 11) | (1ULL << 10)), ((1ULL << 11) | (1ULL << 10)));
    EXPECT_EQ(g_hw.x2apic_msrs[arch::kLapicRegTpr >> 4], 0u);
    EXPECT_EQ(g_hw.x2apic_msrs[arch::kLapicRegSvr >> 4], 0x1FFu);

    // 5. Absent HPET or failed MapMmio leaves HpetResume as a safe no-op.
    ResetFakeHardware();
    g_hw.hpet_phys = 0;
    arch::HpetInit();
    EXPECT_EQ(g_hw.map_mmio_calls, 0u);
    const unsigned resumes_no_hpet = g_timekeeper_resumes;
    arch::HpetResume();
    EXPECT_EQ(g_hw.map_mmio_calls, 0u);
    EXPECT_EQ(g_timekeeper_resumes, resumes_no_hpet + 1u); // the TSC restarted too

    ResetFakeHardware();
    g_hw.fail_map_mmio = true;
    arch::HpetInit();
    EXPECT_EQ(g_hw.map_mmio_calls, 1u);
    arch::HpetResume();
    EXPECT_EQ(g_hw.map_mmio_calls, 1u);

    return duetos_host_test::finish_main("s3_resume_mmio");
}
