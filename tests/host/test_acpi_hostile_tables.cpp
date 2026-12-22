// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass DP-14: a firmware table with odd values
// must not stop the boot or make the kernel write the wrong hardware port.
//
//   A. XSDT / RSDT entries that are null, unmappable or carry a bad length are
//      skipped by every walker (diagnostic dump, FindTable, the SSDT
//      collector, AcpiFindTablePhys) instead of panicking.
//   B. A bad checksum or a short body in an OPTIONAL table (FADT, HPET, MCFG)
//      drops that table instead of panicking.
//   C. FADT I/O blocks that do not fit the 16-bit port space, and a PM1 event
//      block whose length would put the enable register on top of the status
//      register, are dropped.
//   D. AML fields: a zero-length OperationRegion covers nothing, a port range
//      past 0xFFFF or a 64-bit port access is refused, and a write whose
//      read-modify-write read failed is abandoned.
//   E. A DMAR / IVRS that is listed but unusable is not "absent": a
//      DUETOS_IOMMU_REQUIRE boot refuses it, any other boot warns and goes on.
//
// The kernel bodies are compiled verbatim (extraction in CMake) against a fake
// physical memory, fake ports and a fake region backend.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/acpi_fadt_resolve.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/ivrs.h"
#include "log/klog.h"
#include "util/types.h"

#include <cstring>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

using namespace duetos;

namespace duetos::core
{
int g_warnings = 0;
std::string g_warned_text; // every string a WARN carried
LogLevel GetLogThreshold()
{
    return LogLevel::Debug;
}
void Note(LogLevel level, const char* text)
{
    if (level == LogLevel::Warn)
    {
        ++g_warnings;
        g_warned_text += text;
        g_warned_text += '|';
    }
}
void Log(LogLevel l, const char*, const char* m, const char*, u32)
{
    Note(l, m);
}
void LogWithValue(LogLevel l, const char*, const char* m, u64, const char*, u32)
{
    Note(l, m);
}
void LogWithString(LogLevel l, const char*, const char*, const char*, const char* s, const char*, u32)
{
    Note(l, s);
}
void LogWith2Values(LogLevel l, const char*, const char* m, const char*, u64, const char*, u64, const char*, u32)
{
    Note(l, m);
}
} // namespace duetos::core

namespace duetos::arch
{
struct PortOp
{
    char kind; // 'r' or 'w'
    u16 port;
    u32 width;
    u32 value;
};
std::vector<PortOp> g_port_ops;
void SerialWrite(const char*) {}
void Outb(u16 p, u8 v)
{
    g_port_ops.push_back({'w', p, 8, v});
}
void Outw(u16 p, u16 v)
{
    g_port_ops.push_back({'w', p, 16, v});
}
void Outl(u16 p, u32 v)
{
    g_port_ops.push_back({'w', p, 32, v});
}
u8 Inb(u16 p)
{
    g_port_ops.push_back({'r', p, 8, 0});
    return 0;
}
u16 Inw(u16 p)
{
    g_port_ops.push_back({'r', p, 16, 0});
    return 0;
}
u32 Inl(u16 p)
{
    g_port_ops.push_back({'r', p, 32, 0});
    return 0;
}
} // namespace duetos::arch

namespace duetos::acpi::rust
{
struct DuetosAcpiFadt
{
    u8 ok;
    u16 sci_int;
    u32 dsdt;
    u32 pm1a_cnt_blk;
};
bool duetos_acpi_parse_fadt(const u8*, usize, DuetosAcpiFadt*)
{
    return false; // cross-check only; the C++ overlay fills the cache
}
} // namespace duetos::acpi::rust

namespace duetos::acpi
{
namespace
{
#include "aht_struct_rsdp.inc"

#include "aht_struct_sdt.inc"

#include "aht_struct_gas.inc"

#include "aht_struct_fadt.inc"

#include "aht_struct_hpet.inc"

#include "aht_struct_mcfg.inc"

[[maybe_unused]] constexpr u8 kGenericAddrSpaceMemory = 0;
constexpr u8 kGenericAddrSpaceIo = 1;
constexpr u32 kFadtFlagTmrValExt = 1U << 8;
constexpr u32 kFadtFlagResetRegSup = 1U << 10;

#include "aht_fadt_cache.inc"
constinit const Rsdp* g_rsdp = nullptr;
constexpr u64 kMaxSsdts = 16;
constinit u64 g_dsdt_address = 0;
constinit u32 g_dsdt_length = 0;
constinit u64 g_ssdt_address[kMaxSsdts] = {};
constinit u32 g_ssdt_length[kMaxSsdts] = {};
constinit u64 g_ssdt_count = 0;

[[noreturn]] void PanicAcpi(const char* message)
{
    throw std::runtime_error(message);
}

// Fake physical memory: one exact-size allocation per table.
std::map<u64, std::vector<u8>> g_phys;

[[maybe_unused]] void* AcpiTryMapPhys(u64 phys, u64 len)
{
    auto it = g_phys.find(phys);
    if (it == g_phys.end() || len > it->second.size())
        return nullptr;
    return it->second.data();
}
void* AcpiMapPhys(u64 phys, u64 len)
{
    void* v = AcpiTryMapPhys(phys, len);
    if (v == nullptr)
        PanicAcpi("unmappable");
    return v;
}

int g_hpet_parsed = 0;
int g_mcfg_parsed = 0;
void ParseHpet(const HpetTable&)
{
    ++g_hpet_parsed;
}
void ParseMcfg(const McfgTable&)
{
    ++g_mcfg_parsed;
}

#include "aht_trace_step.inc"

#include "aht_bytes_equal.inc"

#include "aht_checksum_ok.inc"

#include "aht_dsdt_valid.inc"

#include "aht_signature_text.inc"

#include "aht_try_header.inc"

#include "aht_header.inc"

#include "aht_xsdt_at.inc"

#include "aht_rsdt_at.inc"

#include "aht_match_entry.inc"

#include "aht_find_table.inc"

#include "aht_diag_dump.inc"

#include "aht_cache_ssdt.inc"

#include "aht_collect_ssdts.inc"

#include "aht_fadt_port_block.inc"

#include "aht_parse_fadt.inc"

// The three optional-table steps of AcpiInit, verbatim.
void InitOptionalTables(const Rsdp* rsdp)
{
#include "aht_init_fadt.inc"
#include "aht_init_hpet.inc"
#include "aht_init_mcfg.inc"
}
} // namespace

#include "aht_lookup_table.inc"

#include "aht_find_phys.inc"

const void* AcpiMapTable(u64 phys, u64 len)
{
    return AcpiMapPhys(phys, len);
}

// ---- aml_eval.cpp region access ---------------------------------------------
namespace
{
struct Arena;
struct RegionHandlerSlot
{
    AmlRegionHandler fn = nullptr;
    void* ctx = nullptr;
};
RegionHandlerSlot g_region_handlers[6];
AmlRegionInfo g_region{};
u64 g_computed_len = 0;

const AmlRegionInfo* AmlRegionFind(const char*)
{
    return &g_region;
}
bool FetchRegionExprBytes(const AmlRegionInfo*, const u8** p, u32* n)
{
    static const u8 b = 0;
    *p = &b;
    *n = 1;
    return true;
}
bool EvalComputedRegionBoundsInArena(const u8*, u32, const char*, Arena*, u8, u64* base, u64* len)
{
    *base = 0x100;
    *len = g_computed_len;
    return true;
}
bool SystemMemoryAccess(bool, u64, u32, u64*)
{
    return false;
}
#undef DUETOS_HOST_TEST // the SystemIO leg is compiled for the kernel only
#include "aht_direct_region.inc"
#define DUETOS_HOST_TEST 1

#include "aht_region_access.inc"

#include "aht_str_len.inc"

#include "aht_derive_scope.inc"

#include "aht_region_bounds.inc"

#include "aht_field_read.inc"

#include "aht_field_write.inc"
} // namespace
} // namespace duetos::acpi

// ---- DmarInit / IvrsInit and the boot verdict, compiled as the kernel does ---
namespace duetos::arch
{
struct SerialLineGuard
{
    SerialLineGuard() {}
};
} // namespace duetos::arch

namespace duetos::drivers::iommu
{
bool g_parser_accepts = true; // the Rust parsers' answer
namespace dmar
{
bool duetos_dmar_parse(const u8*, usize, DuetosDmar* out)
{
    out->ok = g_parser_accepts ? 1 : 0;
    return g_parser_accepts;
}
void duetos_dmar_zero(DuetosDmar* out)
{
    *out = DuetosDmar{};
}
} // namespace dmar
namespace ivrs
{
bool duetos_ivrs_parse(const u8*, usize, DuetosIvrs* out)
{
    out->ok = g_parser_accepts ? 1 : 0;
    return g_parser_accepts;
}
void duetos_ivrs_zero(DuetosIvrs* out)
{
    *out = DuetosIvrs{};
}
} // namespace ivrs

namespace
{
dmar::DuetosDmar g_dmar{};
ivrs::DuetosIvrs g_ivrs{};
IvrsSpecialDevice g_special_devices[kIvrsMaxSpecialDevices];
u32 g_special_device_count = 0;
bool g_dmar_initialized = false;
bool g_dmar_rejected = false;
bool g_dmar_unreadable = false;
bool g_ivrs_initialized = false;
bool g_ivrs_rejected = false;
bool g_ivrs_unreadable = false;
bool g_require = false;
void SerialWriteHex64(u64) {}
void SerialWriteDec(u32) {}
} // namespace

u32 IvrsParseSpecialDevices(const u8*, usize, IvrsSpecialDevice*, u32)
{
    return 0;
}
bool IommuRequireEffective()
{
    return g_require;
}

#undef DUETOS_HOST_TEST
#define g_initialized g_dmar_initialized
#define g_table_rejected g_dmar_rejected
#define g_table_unreadable g_dmar_unreadable
#include "aht_dmar_present.inc"
#include "aht_dmar_max_bits.inc"
#include "aht_dmar_init.inc"
#include "aht_dmar_rejected.inc"
#include "aht_dmar_unreadable.inc"
#undef g_initialized
#undef g_table_rejected
#undef g_table_unreadable
#define g_initialized g_ivrs_initialized
#define g_table_rejected g_ivrs_rejected
#define g_table_unreadable g_ivrs_unreadable
#include "aht_ivrs_present.inc"
#include "aht_ivrs_init.inc"
#include "aht_ivrs_rejected.inc"
#include "aht_ivrs_unreadable.inc"
#undef g_initialized
#undef g_table_rejected
#undef g_table_unreadable
#include "aht_detected_vendor.inc"
#include "aht_maybe_hidden.inc"
#include "aht_table_verdict.inc"
#define DUETOS_HOST_TEST 1

// The condition boot_bringup.cpp panics on, verbatim.
bool BootRefusesFirmwareTables()
{
    return (
#include "aht_boot_verdict.inc"
    ;
}

void ResetTables(bool require)
{
    g_dmar = dmar::DuetosDmar{};
    g_ivrs = ivrs::DuetosIvrs{};
    g_dmar_initialized = g_dmar_rejected = g_dmar_unreadable = false;
    g_ivrs_initialized = g_ivrs_rejected = g_ivrs_unreadable = false;
    g_require = require;
}
} // namespace duetos::drivers::iommu

namespace
{
using namespace duetos::acpi;

constexpr u64 kXsdt = 0x1000;
constexpr u64 kRsdt = 0x2000;

std::vector<u8> MakeTable(const char* sig, std::vector<u8> body)
{
    std::vector<u8> t(36, 0);
    std::memcpy(t.data(), sig, 4);
    t.insert(t.end(), body.begin(), body.end());
    const u32 len = static_cast<u32>(t.size());
    std::memcpy(t.data() + 4, &len, 4);
    u8 sum = 0;
    for (const u8 b : t)
        sum = static_cast<u8>(sum + b);
    t[9] = static_cast<u8>(0 - sum);
    return t;
}

template <typename T> std::vector<u8> Bytes(const std::vector<T>& v)
{
    std::vector<u8> out(v.size() * sizeof(T));
    std::memcpy(out.data(), v.data(), out.size());
    return out;
}

template <typename Fn> std::string PanicText(Fn fn)
{
    try
    {
        fn();
    }
    catch (const std::runtime_error& e)
    {
        return e.what();
    }
    return "";
}
#define EXPECT_NO_PANIC(...)                                                                                           \
    do                                                                                                                 \
    {                                                                                                                  \
        const std::string _p = PanicText([&] { __VA_ARGS__; });                                                        \
        if (!_p.empty())                                                                                               \
            std::fprintf(stderr, "panicked: %s\n", _p.c_str());                                                        \
        EXPECT_TRUE(_p.empty());                                                                                       \
    } while (0)

void TestOddRootEntriesAreSkipped()
{
    // null, unmappable, header length too small, header length past the cap.
    const std::vector<u64> bad = {0, 0xDEAD000, 0x5000, 0x6000};
    g_phys.clear();
    g_phys[0x5000] = MakeTable("BADS", {});
    const u32 tiny = 8;
    std::memcpy(g_phys[0x5000].data() + 4, &tiny, 4);
    g_phys[0x6000] = MakeTable("BADL", {});
    const u32 huge = 0xFFFFFFFFu;
    std::memcpy(g_phys[0x6000].data() + 4, &huge, 4);
    g_phys[0x7000] = MakeTable("SSDT", {1, 2, 3});
    g_phys[0x8000] = MakeTable("DMAR", {4});

    for (const bool xsdt : {true, false})
    {
        Rsdp r{};
        r.revision = xsdt ? 2 : 0;
        if (xsdt)
        {
            std::vector<u64> e = bad;
            e.push_back(0x7000);
            e.push_back(0x8000);
            g_phys[kXsdt] = MakeTable("XSDT", Bytes(e));
            r.xsdt_address = kXsdt;
        }
        else
        {
            std::vector<u32> e(bad.begin(), bad.end());
            e.push_back(0x7000);
            e.push_back(0x8000);
            g_phys[kRsdt] = MakeTable("RSDT", Bytes(e));
            r.rsdt_address = static_cast<u32>(kRsdt);
        }

        EXPECT_NO_PANIC(AcpiDiagDumpRoot("root", xsdt ? kXsdt : kRsdt, xsdt));

        const SdtHeader* found = nullptr;
        EXPECT_NO_PANIC(found = FindTable(r, "DMAR"));
        EXPECT_TRUE(found != nullptr);

        g_ssdt_count = 0;
        EXPECT_NO_PANIC(CollectSsdts(r));
        EXPECT_EQ(g_ssdt_count, 1u);

        g_rsdp = &r;
        u64 phys = 0;
        u32 len = 0;
        bool ok = false;
        EXPECT_NO_PANIC(ok = AcpiFindTablePhys("DMAR", &phys, &len));
        EXPECT_TRUE(ok);
        EXPECT_EQ(phys, 0x8000u);
        g_rsdp = nullptr;
    }
}

// The one-time diagnostic walk names every entry it cannot use.
void TestEverySkippedEntryIsLogged()
{
    g_phys.clear();
    g_phys[0x5000] = MakeTable("BADS", {});
    const u32 tiny = 8;
    std::memcpy(g_phys[0x5000].data() + 4, &tiny, 4);
    g_phys[0x6000] = MakeTable("BADM", {1, 2});
    const u32 long_len = 4096; // in bounds, but only 38 bytes can be mapped
    std::memcpy(g_phys[0x6000].data() + 4, &long_len, 4);
    g_phys[kXsdt] = MakeTable("XSDT", Bytes(std::vector<u64>{0xDEAD000, 0x5000, 0xBEEF000, 0x6000}));
    duetos::core::g_warnings = 0;
    duetos::core::g_warned_text.clear();
    EXPECT_NO_PANIC(AcpiDiagDumpRoot("XSDT", kXsdt, true));
    EXPECT_TRUE(duetos::core::g_warnings >= 4);
    EXPECT_TRUE(duetos::core::g_warned_text.find("BADS") != std::string::npos);
    EXPECT_TRUE(duetos::core::g_warned_text.find("BADM") != std::string::npos);
}

struct IommuBoot
{
    bool refused = false;
    int warnings = 0;
};
// DmarInit + IvrsInit + the boot verdict over an XSDT with these entries.
IommuBoot BootIommu(const std::vector<u64>& entries, bool require)
{
    g_phys[kXsdt] = MakeTable("XSDT", Bytes(entries));
    Rsdp r{};
    r.revision = 2;
    r.xsdt_address = kXsdt;
    g_rsdp = &r;
    duetos::drivers::iommu::ResetTables(require);
    duetos::core::g_warnings = 0;
    EXPECT_NO_PANIC(duetos::drivers::iommu::DmarInit());
    EXPECT_NO_PANIC(duetos::drivers::iommu::IvrsInit());
    const IommuBoot out{duetos::drivers::iommu::BootRefusesFirmwareTables(), duetos::core::g_warnings};
    g_rsdp = nullptr;
    return out;
}

void TestUnusableIommuTableFailsClosed()
{
    g_phys.clear();
    g_phys[0x3000] = MakeTable("FACP", {1});
    for (const char* sig : {"DMAR", "IVRS"})
    {
        // Length 0, below the header, past the cap, and in bounds but unmappable.
        for (const u32 len : {0u, 8u, 0xFFFFFFFFu, 4096u})
        {
            g_phys[0x8000] = MakeTable(sig, {4});
            std::memcpy(g_phys[0x8000].data() + 4, &len, 4);
            const IommuBoot strict = BootIommu({0x3000, 0x8000}, true);
            if (!strict.refused)
                std::fprintf(stderr, "%s length 0x%x: REQUIRE boot went on\n", sig, len);
            EXPECT_TRUE(strict.refused);
            const IommuBoot lax = BootIommu({0x3000, 0x8000}, false);
            EXPECT_FALSE(lax.refused);
            EXPECT_TRUE(lax.warnings > 0);
        }

        // A readable table whose body the parser refuses.
        g_phys[0x8000] = MakeTable(sig, {4});
        duetos::drivers::iommu::g_parser_accepts = false;
        EXPECT_TRUE(BootIommu({0x3000, 0x8000}, true).refused);
        EXPECT_FALSE(BootIommu({0x3000, 0x8000}, false).refused);
        duetos::drivers::iommu::g_parser_accepts = true;

        // An entry whose header cannot be read may be the table we look for.
        g_phys[0x8000] = MakeTable(sig, {4});
        EXPECT_TRUE(BootIommu({0x3000, 0xDEAD000}, true).refused);
        EXPECT_FALSE(BootIommu({0x3000, 0xDEAD000}, false).refused);

        // Controls: a good table is used even next to a stale entry, and a null
        // entry points at no table at all.
        EXPECT_FALSE(BootIommu({0xDEAD000, 0x8000}, true).refused);
        EXPECT_TRUE(duetos::drivers::iommu::IommuDetectedVendor() != duetos::drivers::iommu::IommuVendor::None);
        EXPECT_FALSE(BootIommu({0x3000, 0}, true).refused);
    }
}

Fadt GoodFadt()
{
    Fadt f{};
    std::memcpy(f.header.signature, "FACP", 4);
    f.header.length = sizeof(Fadt);
    f.sci_int = 9;
    f.smi_cmd = 0xB2;
    f.pm1a_evt_blk = 0x600;
    f.pm1_evt_len = 4;
    f.pm1a_cnt_blk = 0x604;
    f.pm1_cnt_len = 2;
    f.pm_tmr_blk = 0x608;
    f.pm_tmr_len = 4;
    f.gpe0_blk = 0x620;
    f.gpe0_blk_len = 16;
    f.flags = kFadtFlagResetRegSup;
    f.reset_reg.address_space_id = kGenericAddrSpaceIo;
    f.reset_reg.address = 0xCF9;
    f.reset_value = 6;
    return f;
}

void ResetFadtCache()
{
    g_reset_supported = false;
    g_pm1a_cnt = g_pm1b_cnt = g_pm1a_evt = g_pm1b_evt = 0;
    g_gpe0_blk = g_gpe1_blk = g_smi_cmd = g_pm_tmr_blk = 0;
    g_pm1_evt_len = g_gpe0_blk_len = g_gpe1_blk_len = 0;
}

void TestOptionalTableDefectsDoNotPanic()
{
    ResetFadtCache();
    const Fadt fadt = GoodFadt();
    std::vector<u8> fadt_body(reinterpret_cast<const u8*>(&fadt) + 36,
                              reinterpret_cast<const u8*>(&fadt) + sizeof(Fadt));
    Rsdp r{};
    r.revision = 2;
    r.xsdt_address = kXsdt;

    auto build = [&](bool corrupt, bool truncated)
    {
        g_phys.clear();
        g_phys[0x3000] = MakeTable("FACP", fadt_body);
        g_phys[0x4000] = MakeTable("HPET", std::vector<u8>(truncated ? 2 : sizeof(HpetTable) - 36, 0));
        g_phys[0x5000] = MakeTable("MCFG", std::vector<u8>(truncated ? 2 : sizeof(McfgTable) - 36, 0));
        if (corrupt)
        {
            for (const u64 p : {0x3000, 0x4000, 0x5000})
                g_phys[p][10] ^= 0x5A; // OEM id byte: the checksum no longer adds up
        }
        g_phys[kXsdt] = MakeTable("XSDT", Bytes(std::vector<u64>{0x3000, 0x4000, 0x5000}));
        g_hpet_parsed = 0;
        g_mcfg_parsed = 0;
    };

    build(true, false);
    EXPECT_NO_PANIC(InitOptionalTables(&r));
    EXPECT_EQ(g_pm1a_evt, 0u); // a corrupt FADT is not used at all
    EXPECT_EQ(g_hpet_parsed + g_mcfg_parsed, 0);

    build(false, true);
    EXPECT_NO_PANIC(InitOptionalTables(&r));
    EXPECT_EQ(g_hpet_parsed + g_mcfg_parsed, 0);

    build(false, false);
    EXPECT_NO_PANIC(InitOptionalTables(&r));
    EXPECT_EQ(g_pm1a_evt, 0x600u);
    EXPECT_EQ(g_hpet_parsed, 1);
    EXPECT_EQ(g_mcfg_parsed, 1);
}

void TestFadtPortBlocksAreValidated()
{
    g_phys.clear();
    // Control: ordinary values pass through.
    ResetFadtCache();
    ParseFadt(GoodFadt());
    EXPECT_EQ(g_pm1a_evt, 0x600u);
    EXPECT_EQ(g_pm1a_cnt, 0x604u);
    EXPECT_EQ(g_gpe0_blk, 0x620u);
    EXPECT_EQ(g_pm_tmr_blk, 0x608u);
    EXPECT_EQ(g_smi_cmd, 0xB2u);
    EXPECT_TRUE(g_reset_supported);

    // PM1_EVT_LEN 2 puts PM1_EN one byte into PM1_STS; odd lengths misplace it.
    for (const u8 len : {u8{0}, u8{2}, u8{3}, u8{5}})
    {
        ResetFadtCache();
        Fadt f = GoodFadt();
        f.pm1b_evt_blk = 0x700;
        f.pm1_evt_len = len;
        ParseFadt(f);
        EXPECT_EQ(g_pm1a_evt, 0u);
        EXPECT_EQ(g_pm1b_evt, 0u);
        EXPECT_EQ(g_pm1a_cnt, 0x604u); // soft-off still works
    }

    // Every block past, or running past, port 0xFFFF is dropped, not wrapped.
    ResetFadtCache();
    Fadt f = GoodFadt();
    f.pm1a_evt_blk = 0x10600;
    f.pm1b_evt_blk = 0xFFFE;
    f.pm1a_cnt_blk = 0x10604;
    f.pm1b_cnt_blk = 0xFFFF;
    f.pm_tmr_blk = 0x10608;
    f.gpe0_blk = 0xFFF8;
    f.gpe1_blk = 0x20000;
    f.gpe1_blk_len = 8;
    f.smi_cmd = 0x100B2;
    f.reset_reg.address = 0x10CF9;
    ParseFadt(f);
    EXPECT_EQ(g_pm1a_evt, 0u);
    EXPECT_EQ(g_pm1b_evt, 0u);
    EXPECT_EQ(g_pm1a_cnt, 0u);
    EXPECT_EQ(g_pm1b_cnt, 0u);
    EXPECT_EQ(g_pm_tmr_blk, 0u);
    EXPECT_EQ(g_gpe0_blk, 0u);
    EXPECT_EQ(g_gpe1_blk, 0u);
    EXPECT_EQ(g_smi_cmd, 0u);
    EXPECT_FALSE(g_reset_supported);
}

AmlFieldInfo Field(u32 bit_offset, u32 bit_width, u8 access_bytes)
{
    AmlFieldInfo fi{};
    fi.bit_offset = bit_offset;
    fi.bit_width = bit_width;
    fi.access_bytes = access_bytes;
    return fi;
}

void SetRegion(AmlRegionSpace space, u64 base, u64 length)
{
    g_region = AmlRegionInfo{};
    g_region.path[0] = '\\';
    g_region.space = space;
    g_region.base = base;
    g_region.length = length;
    duetos::arch::g_port_ops.clear();
}

void TestPortFieldsStayInPortSpace()
{
    u64 v = 0;
    const AmlFieldInfo byte = Field(0, 8, 1);

    SetRegion(AmlRegionSpace::SystemIO, 0x60, 0); // zero-length region
    EXPECT_FALSE(FieldWrite(&byte, 0xFE, nullptr, 0));
    EXPECT_FALSE(FieldRead(&byte, &v, nullptr, 0));
    EXPECT_EQ(duetos::arch::g_port_ops.size(), 0u);

    SetRegion(AmlRegionSpace::SystemIO, 0, 0);
    g_region.computed = 1; // same rule for a computed length
    g_computed_len = 0;
    EXPECT_FALSE(FieldWrite(&byte, 0xFE, nullptr, 0));
    EXPECT_EQ(duetos::arch::g_port_ops.size(), 0u);

    SetRegion(AmlRegionSpace::SystemIO, 0x10060, 1); // would wrap to port 0x60
    EXPECT_FALSE(FieldWrite(&byte, 0xFE, nullptr, 0));
    EXPECT_FALSE(FieldRead(&byte, &v, nullptr, 0));
    EXPECT_EQ(duetos::arch::g_port_ops.size(), 0u);

    const AmlFieldInfo dword = Field(0, 32, 4);
    SetRegion(AmlRegionSpace::SystemIO, 0xFFFE, 4); // runs past 0xFFFF
    EXPECT_FALSE(FieldWrite(&dword, 1, nullptr, 0));
    EXPECT_EQ(duetos::arch::g_port_ops.size(), 0u);

    const AmlFieldInfo qword = Field(0, 64, 8);
    SetRegion(AmlRegionSpace::SystemIO, 0x100, 8); // no 64-bit port access exists
    EXPECT_FALSE(FieldWrite(&qword, 1, nullptr, 0));
    EXPECT_FALSE(FieldRead(&qword, &v, nullptr, 0));
    EXPECT_EQ(duetos::arch::g_port_ops.size(), 0u);

    // Controls: the last port and an ordinary dword register work.
    SetRegion(AmlRegionSpace::SystemIO, 0xFFFF, 1);
    EXPECT_TRUE(FieldWrite(&byte, 0x12, nullptr, 0));
    SetRegion(AmlRegionSpace::SystemIO, 0xCF8, 8);
    EXPECT_TRUE(FieldWrite(&dword, 0x80000000u, nullptr, 0));
    EXPECT_EQ(duetos::arch::g_port_ops.size(), 1u);
    if (!duetos::arch::g_port_ops.empty())
        EXPECT_EQ(duetos::arch::g_port_ops.back().port, 0xCF8);
}

struct FakeEc
{
    bool read_fails = false;
    int writes = 0;
    u64 reg = 0xFF;
};
bool EcHandler(void* ctx, bool write, u64, u32, u64* value)
{
    auto* ec = static_cast<FakeEc*>(ctx);
    if (write)
    {
        ++ec->writes;
        ec->reg = *value;
        return true;
    }
    if (ec->read_fails)
        return false;
    *value = ec->reg;
    return true;
}

void TestFailedReadAbandonsPartialWrite()
{
    FakeEc ec;
    const u8 idx = static_cast<u8>(AmlRegionSpace::EmbeddedControl);
    g_region_handlers[idx] = RegionHandlerSlot{&EcHandler, &ec};
    SetRegion(AmlRegionSpace::EmbeddedControl, 0x10, 1);

    // One bit of an all-ones register: a failed read must not clear the rest.
    const AmlFieldInfo bit = Field(2, 1, 1);
    ec.read_fails = true;
    EXPECT_FALSE(FieldWrite(&bit, 1, nullptr, 0));
    EXPECT_EQ(ec.writes, 0);
    EXPECT_EQ(ec.reg, 0xFFu);

    ec.read_fails = false;
    EXPECT_TRUE(FieldWrite(&bit, 0, nullptr, 0));
    EXPECT_EQ(ec.reg, 0xFBu);

    // A write that covers the whole unit needs no read.
    ec.read_fails = true;
    const AmlFieldInfo whole = Field(0, 8, 1);
    EXPECT_TRUE(FieldWrite(&whole, 0x42, nullptr, 0));
    EXPECT_EQ(ec.reg, 0x42u);
    g_region_handlers[idx] = RegionHandlerSlot{};
}
} // namespace

int main()
{
    TestOddRootEntriesAreSkipped();
    TestEverySkippedEntryIsLogged();
    TestUnusableIommuTableFailsClosed();
    TestOptionalTableDefectsDoNotPanic();
    TestFadtPortBlocksAreValidated();
    TestPortFieldsStayInPortSpace();
    TestFailedReadAbandonsPartialWrite();
    return ::duetos_host_test::finish_main("acpi_hostile_tables");
}
