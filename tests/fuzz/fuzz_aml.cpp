// DuetOS — AML bytecode interpreter fuzz harness.
//
// AmlNamespaceBuild (kernel/acpi/aml.cpp) walks the AML byte stream
// of the DSDT and every SSDT to build the ACPI namespace (devices,
// methods, operation regions, field units, _S5 sleep package). Those
// bytes are supplied by platform firmware — and fully attacker-
// controlled on a malicious VM / cloud host that hands the guest a
// crafted DSDT. The recursive TermList decoder (PkgLength, NameString,
// Scope/Device/Method push, Buffer/Package, Field lists) now lives in
// the memory-safe no_std `duetos_aml` Rust crate; aml.cpp is a thin
// FFI caller plus the offset slicers the evaluator drives.
//
// The harness serves the fuzz input as the DSDT. The kernel's AML
// path reaches a table only through the AcpiMapTable / DsdtAddress /
// DsdtLength accessors, so this TU DEFINES those (the linker binds
// aml.cpp's references here, not to the real boot-time ACPI code).
// DsdtAddress() returns a sentinel "physical" 1 whenever an input
// is loaded; AcpiMapTable() hands back the raw input buffer. Then
// we drive the real public AmlNamespaceBuild(), pump the post-walk
// consumers (count/iterate/_S5/method-body) that re-decode bytes,
// and call AmlNamespaceShutdown() to clear the global namespace +
// "built" flag so the next iteration re-walks from clean state.
//
// This drives the real integrated path: a bounds/overflow bug in the
// Rust walker aborts as a libFuzzer crash (panic=abort staticlib
// shim), while ASan/UBSan guard the C++ orchestration + the offset
// slicers (PkgLength / field-width math in AmlMethodBody etc.).

#include "acpi/aml.h"
#ifdef DUETOS_FUZZ_AML_EVAL
#include "acpi/acpi_notify.h"
#include "acpi/aml_eval.h"
#include "mm/page.h"
#endif

#include <cstddef>
#include <cstdint>
#ifdef DUETOS_FUZZ_AML_EVAL
#include <cstdio>
#include <cstring>
#include <initializer_list>
#endif

// The panic=abort Rust staticlib references the unwinder personality
// routine; it is never called under panic=abort, but the symbol must
// resolve at link time. fuzz_aml links no kernel-symbol stub TU, so
// it carries the one-liner itself (as fuzz_acpi does).
extern "C" void rust_eh_personality() {}

namespace
{
const duetos::u8* g_table = nullptr;
duetos::u32 g_table_len = 0;
const duetos::u8* g_ssdt = nullptr;
duetos::u32 g_ssdt_len = 0;
} // namespace

// --- ACPI table accessors the AML walker links against ----------
//
// aml.cpp references these (declared in acpi/acpi.h). On a real
// boot they walk the firmware's mapped tables; here they project
// the fuzz input as the DSDT and, when its header length ends before the
// input does, the rest as one SSDT.
namespace duetos::acpi
{
const void* AcpiMapTable(u64 phys, u64 /*len*/)
{
    // Sentinel addresses: 1 = DSDT, 2 = SSDT. Anything else maps nowhere.
    return phys == 1 ? g_table : (phys == 2 ? g_ssdt : nullptr);
}
u64 DsdtAddress()
{
    return g_table_len >= 36 ? 1 : 0;
}
u32 DsdtLength()
{
    return g_table_len;
}
u64 SsdtCount()
{
    return g_ssdt_len >= 36 ? 1 : 0;
}
u64 SsdtAddress(u64 index)
{
    return index < SsdtCount() ? 2 : 0;
}
u32 SsdtLength(u64 index)
{
    return index < SsdtCount() ? g_ssdt_len : 0;
}
} // namespace duetos::acpi

#ifdef DUETOS_FUZZ_AML_EVAL
// fuzz_aml_eval: also run what the namespace holds through the interpreter
// (acpi/aml_eval.cpp), as the battery, thermal, EC, backlight and sleep code
// does with the methods of the firmware.

namespace duetos::time
{
u64 MonotonicNs()
{
    static u64 now = 0;
    return now += 1000;
}
} // namespace duetos::time

namespace duetos::mm
{
void* PhysToVirt(PhysAddr)
{
    return nullptr;
}
} // namespace duetos::mm

namespace
{
alignas(4096) duetos::u8 g_mmio[4096];

void* MapPage(void*, duetos::u64)
{
    return g_mmio;
}
void* RemapPage(void*, void*, duetos::u64, duetos::u64)
{
    return g_mmio;
}
bool RegionIo(void*, bool write, duetos::u64 address, duetos::u32, duetos::u64* value)
{
    if (!write)
        *value = address * 0x9E3779B97F4A7C15ull;
    return true;
}

// Runs 16 objects, one slow table must not eat the run. `window` says which 16.
void EvaluateSome(duetos::u32 entries, duetos::u32 window)
{
    using namespace duetos::acpi;
    static const bool ready = []
    {
        AmlSetHostMmioHooks(&MapPage, &RemapPage, nullptr);
        AmlSetHostRegionExprHook([](void*, const AmlRegionInfo* ri, const duetos::u8** bytes, duetos::u32* len)
                                 { return AmlRegionExprBytes(ri, bytes, len); }, nullptr);
        for (duetos::u8 space = 1; space < 6; ++space)
            AmlRegisterRegionHandler(static_cast<AmlRegionSpace>(space), &RegionIo, nullptr);
        return true;
    }();
    (void)ready;
    const AmlValue args[2] = {AmlValue::Int(1), AmlValue::Int(3)};
    static AmlValue out;
    duetos::u64 ints[8] = {};
    duetos::u32 count = 0;
    for (duetos::u32 i = 0; i < entries && i < 16; ++i)
    {
        const AmlNamespaceEntry* const e = AmlNamespaceEntryAt((window * 16 + i) % entries);
        if (e == nullptr)
            continue;
        (void)AmlEvaluate(e->path, args, 2, &out);
        (void)AmlEvaluatePackageInts(e->path, ints, 8, &count);
    }
}

// What the EC and PCI bring-up ask Devices for at boot.
void IdentifyDevices(duetos::u32 entries)
{
    using namespace duetos::acpi;
    static AmlValue out;
    for (duetos::u32 i = 0, left = 8; i < entries && left != 0; ++i)
    {
        const AmlNamespaceEntry* const e = AmlNamespaceEntryAt(i);
        if (e == nullptr || e->kind != AmlObjectKind::Device)
            continue;
        --left;
        for (const char* leaf : {"_HID", "_CID", "_CRS"})
        {
            char path[sizeof(e->path) + 8];
            std::snprintf(path, sizeof(path), "%s.%s", e->path, leaf);
            (void)AmlEvaluate(path, nullptr, 0, &out);
            (void)AmlPackageAnyElement(path, [](const AmlValue&) { return false; });
        }
    }
}

// What the interpreter keeps between two evaluations, back to its state at
// boot: a finding has to replay from its own input alone.
void ForgetEvaluations()
{
    duetos::acpi::AmlResetHostNameOverlay();
    duetos::acpi::AmlResetHostMmioCache();
    duetos::acpi::g_acpi_notify_ring = duetos::acpi::AcpiNotifyRing{};
    std::memset(g_mmio, 0, sizeof(g_mmio));
}
} // namespace
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // A whole ACPI table is a 36-byte header + body; below that the
    // walker rejects on the length gate, so there is nothing to
    // exercise. Cap the size so one input can't dwarf the budget.
    if (size < 36 || size > 262144)
        return 0;

    const auto* const bytes = reinterpret_cast<const duetos::u8*>(data);
    const duetos::u32 first = duetos::u32(data[4]) | (duetos::u32(data[5]) << 8) | (duetos::u32(data[6]) << 16);
    const bool two_tables = first >= 36 && first + 36 <= size;
    g_table = bytes;
    g_table_len = two_tables ? first : static_cast<duetos::u32>(size);
    g_ssdt = two_tables ? bytes + first : nullptr;
    g_ssdt_len = two_tables ? static_cast<duetos::u32>(size) - first : 0;

    using namespace duetos::acpi;
    using duetos::u32;
    using duetos::u8;

    // Build the namespace from the fuzzed DSDT — the recursive
    // TermList walk under test.
    AmlNamespaceBuild();

    // Pump the post-walk consumers that re-decode table bytes:
    // every named entry's method body / name value, the region +
    // field indices, and the _S5 sleep-package decoder. These reach
    // AmlMethodBody / AmlNameValue / AmlReadS5 — additional byte
    // parsers layered on the same hostile input.
    const u32 n = AmlNamespaceCount();
    for (u32 i = 0; i < n; ++i)
    {
        const AmlNamespaceEntry* e = AmlNamespaceEntryAt(i);
        if (e == nullptr)
            continue;
        const u8* body = nullptr;
        u32 body_len = 0;
        u8 argc = 0;
        (void)AmlMethodBody(e, &body, &body_len, &argc);
        const u8* nval = nullptr;
        u32 nval_len = 0;
        (void)AmlNameValue(e, &nval, &nval_len);
    }
#ifdef DUETOS_FUZZ_AML_EVAL
    EvaluateSome(n, data[9]); // the header checksum, which nothing here reads
    IdentifyDevices(n);
    ForgetEvaluations();
#endif
    (void)AmlRegionCount();
    (void)AmlFieldCount();

    u8 a = 0;
    u8 b = 0;
    (void)AmlReadS5(&a, &b);

    // Reset global namespace + "built" flag for the next input.
    (void)AmlNamespaceShutdown();

    g_table = nullptr;
    g_table_len = 0;
    g_ssdt = nullptr;
    g_ssdt_len = 0;
    return 0;
}
