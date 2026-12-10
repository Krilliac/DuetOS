// Hosted ASan + UBSan tests for the IOAPIC interrupt-remap hook conversion
// (kernel/arch/x86_64/ioapic.cpp IoApicSetRteRemapHook / IoApicRoute and
// ioapic.h IoApicMergeRemappedRte). The hook translates a compatibility RTE
// into the remap-table form; the IOAPIC layer must keep ownership of the
// mask, trigger-mode and polarity bits so a translation can never unmask a
// deliberately masked pin or drop a level / active-low configuration.
//
// The real ioapic.cpp is compiled against a modelled IOREGSEL/IOWIN register
// file (IoApicSetHostRegModelForTest) and stub ACPI / MMIO / log symbols.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "arch/x86_64/ioapic.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/paging.h"

#include <array>
#include <cstdlib>

using namespace duetos;

namespace duetos::arch
{
void IoApicResetForHostTest();
void IoApicSetHostRegModelForTest(u32 (*rd)(u8, u32), void (*wr)(u8, u32, u32));
} // namespace duetos::arch

namespace
{

constexpr u32 kPins = 24;
constexpr u64 kMask = 1ULL << 16;
constexpr u64 kLevel = 1ULL << 15;
constexpr u64 kLow = 1ULL << 13;

struct Model
{
    std::array<u32, 0x10 + 2 * kPins> regs{};
    alignas(16) std::array<u32, 1024> window{};
    acpi::IoApicRecord rec{3, 0xFEC00000u, 0};
    u32 hook_calls = 0;
    u64 last_hook_in = 0;
};
Model g_m;

u32 RegRead(u8, u32 reg)
{
    return reg < g_m.regs.size() ? g_m.regs[reg] : 0u;
}
void RegWrite(u8, u32 reg, u32 v)
{
    if (reg < g_m.regs.size() && reg != 0x01u) // version is read-only
        g_m.regs[reg] = v;
}
u64 Rte(u32 pin)
{
    return (u64{g_m.regs[0x10 + 2 * pin + 1]} << 32) | g_m.regs[0x10 + 2 * pin];
}
void SetRte(u32 pin, u64 v)
{
    g_m.regs[0x10 + 2 * pin] = static_cast<u32>(v);
    g_m.regs[0x10 + 2 * pin + 1] = static_cast<u32>(v >> 32);
}

void Boot()
{
    arch::IoApicResetForHostTest();
    g_m = Model{};
    g_m.regs[0x01] = ((kPins - 1u) << 16) | 0x20u; // MaxRedirEntry, version
    arch::IoApicSetHostRegModelForTest(&RegRead, &RegWrite);
    arch::IoApicInit();
}

// A translation that gets every layer-owned bit wrong: clears the mask, and
// flips trigger + polarity (what a buggy or format-confused hook would emit).
bool HostileHook(u8, u32, u64 compat, u64* out)
{
    ++g_m.hook_calls;
    g_m.last_hook_in = compat;
    *out = (compat ^ (kLevel | kLow)) & ~kMask;
    *out |= 0xABULL << 56; // a hook-owned field (destination / index bits)
    return true;
}

bool IdentityHook(u8, u32, u64 compat, u64* out)
{
    ++g_m.hook_calls;
    *out = compat;
    return true;
}

void TestMergeHelper()
{
    const u64 compat = 0x30u | kLevel | kLow | kMask;
    const u64 hook = (0x7FFFULL << 49) | (1ULL << 48) | 0x30u; // VT-d-shaped, bits 13/15/16 clear
    const u64 m = arch::IoApicMergeRemappedRte(compat, hook);
    EXPECT_EQ(m & arch::kIoApicRteLayerOwnedBits, compat & arch::kIoApicRteLayerOwnedBits);
    EXPECT_EQ(m & ~arch::kIoApicRteLayerOwnedBits, hook);
    EXPECT_EQ(arch::IoApicMergeRemappedRte(0x41u, 0x41u | kMask), 0x41u); // can't mask a routed pin either
}

// Conversion of already-programmed pins (IoApicSetRteRemapHook).
void TestConversionKeepsMaskTriggerPolarity()
{
    Boot();
    // Pin 9: ACPI SCI shape, level + active-low, deliberately MASKED.
    SetRte(9, 0x21u | kLevel | kLow | kMask | (3ULL << 56));
    // Pin 4: edge, active-high, live (unmasked).
    SetRte(4, 0x31u | (1ULL << 56));
    EXPECT_TRUE(arch::IoApicSetRteRemapHook(&HostileHook));
    EXPECT_EQ(g_m.hook_calls, 2u);
    const u64 p9 = Rte(9);
    EXPECT_NE(p9 & kMask, 0u);  // still masked
    EXPECT_NE(p9 & kLevel, 0u); // still level
    EXPECT_NE(p9 & kLow, 0u);   // still active-low
    EXPECT_EQ(p9 >> 56, 0xABu); // hook-owned bits taken from the hook
    const u64 p4 = Rte(4);
    EXPECT_EQ(p4 & kMask, 0u); // live pin stays live
    EXPECT_EQ(p4 & kLevel, 0u);
    EXPECT_EQ(p4 & kLow, 0u);
    // Never-routed pins (vector < 0x10) are not offered to the hook.
    EXPECT_EQ(Rte(5), kMask);
}

// New routes go through the hook too: the route is unmasked by the layer and
// the hook cannot change trigger / polarity.
void TestRouteKeepsTriggerPolarity()
{
    Boot();
    EXPECT_TRUE(arch::IoApicSetRteRemapHook(&HostileHook));
    g_m.hook_calls = 0;
    arch::IoApicRoute(/*gsi=*/7, /*vector=*/0x47, /*lapic_id=*/2, /*isa_irq=*/0xFF);
    EXPECT_EQ(g_m.hook_calls, 1u);
    EXPECT_EQ(g_m.last_hook_in & 0xFFu, 0x47u); // the hook saw the compat route
    const u64 p7 = Rte(7);
    EXPECT_EQ(p7 & kMask, 0u);  // routed => unmasked (layer decision)
    EXPECT_EQ(p7 & kLevel, 0u); // edge (non-ISA default), not the hook's flip
    EXPECT_EQ(p7 & kLow, 0u);
    // Mask / Unmask after conversion still flip only bit 16.
    arch::IoApicMask(7);
    EXPECT_EQ(Rte(7), p7 | kMask);
    arch::IoApicUnmask(7);
    EXPECT_EQ(Rte(7), p7);
}

// A well-behaved hook is unaffected by the merge.
void TestIdentityHookUnchanged()
{
    Boot();
    const u64 e = 0x29u | kLevel | kLow | kMask | (1ULL << 56);
    SetRte(11, e);
    EXPECT_TRUE(arch::IoApicSetRteRemapHook(&IdentityHook));
    EXPECT_EQ(Rte(11), e);
}

} // namespace

// ---- stubs for ioapic.cpp's dependencies ----
namespace duetos::acpi
{
u64 IoApicCount()
{
    return 1;
}
const IoApicRecord& IoApic(u64)
{
    return g_m.rec;
}
u16 IsaIrqFlags(u8)
{
    return 0;
}
} // namespace duetos::acpi

namespace duetos::mm
{
void* MapMmio(PhysAddr, u64)
{
    return g_m.window.data();
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

int main()
{
    TestMergeHelper();
    TestConversionKeepsMaskTriggerPolarity();
    TestRouteKeepsTriggerPolarity();
    TestIdentityHookUnchanged();
    return duetos_host_test::finish_main("ioapic_remap_hook_wave26");
}
