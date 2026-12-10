// Hosted ASan + UBSan unit tests for Wave 7 Slice 3:
//   - kernel/acpi/acpi_fadt_resolve.h (ACPI 6.5 §5.2.9 X_FIRMWARE_CTRL / X_DSDT
//     resolution, AmlPlanSystemMemoryAccess, AmlMmioPageCache, volatile I/O)
//   - kernel/acpi/aml_eval.cpp (on-demand >1 GiB / >4 GiB SystemMemory OpRegion
//     reads/writes, page-straddling, overflow rejection, LRU cache eviction)

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/acpi_fadt_resolve.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/page.h"
#include "time/timekeeper.h"

#include <array>
#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace duetos::acpi
{
using AmlHostForbiddenMmioFn = bool (*)(void* ctx, u64 phys, u64 bytes);
void AmlSetHostForbiddenMmioHook(AmlHostForbiddenMmioFn fn, void* ctx);
} // namespace duetos::acpi

namespace
{

using namespace duetos;
using namespace duetos::acpi;

// ---------------------------------------------------------------------------
// Compile-time invariants verifying freestanding constexpr evaluation.
// ---------------------------------------------------------------------------

static_assert(kFadtOffsetRevision == 8u);
static_assert(kFadtOffsetFirmwareCtrl == 36u);
static_assert(kFadtOffsetDsdt == 40u);
static_assert(kFadtMinAcpi1Length == 116u);
static_assert(kFadtOffsetXFirmwareCtrl == 132u);
static_assert(kFadtMinXFirmwareCtrlLen == 140u);
static_assert(kFadtOffsetXDsdt == 140u);
static_assert(kFadtMinXDsdtLen == 148u);
static_assert(kMaxPhysAddr == (1ULL << 52));

static_assert(!ResolveFadtPointers(nullptr, 148u).valid);
static_assert(!AmlPlanSystemMemoryAccess(0x1000ULL, 0u).valid);
static_assert(!AmlPlanSystemMemoryAccess(0x1000ULL, 12u).valid);
static_assert(!AmlPlanSystemMemoryAccess(0x1000ULL, 128u).valid);
static_assert(!AmlPlanSystemMemoryAccess(0xFFFFFFFFFFFFFFFCULL, 64u).valid);
static_assert(!AmlPlanSystemMemoryAccess(kMaxPhysAddr, 8u).valid);
static_assert(AmlPlanSystemMemoryAccess(0x1000ULL, 32u).valid);
static_assert(AmlPlanSystemMemoryAccess(0x1000ULL, 32u).use_direct_map);
static_assert(!AmlPlanSystemMemoryAccess(kAmlDirectMapBytes - 2ULL, 32u).use_direct_map);
static_assert(AmlPlanSystemMemoryAccess(kAmlDirectMapBytes - 2ULL, 32u).page_count == 2u);
static_assert(AmlPlanSystemMemoryAccess(0x0000000100000FFEULL, 32u).page_count == 2u);

void PutLe32(u8* dst, u32 v)
{
    dst[0] = static_cast<u8>(v & 0xFFu);
    dst[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    dst[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    dst[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void PutLe64(u8* dst, u64 v)
{
    PutLe32(dst, static_cast<u32>(v & 0xFFFFFFFFULL));
    PutLe32(dst + 4, static_cast<u32>((v >> 32u) & 0xFFFFFFFFULL));
}

void CopyCString(char* dst, usize cap, const char* src)
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    usize i = 0u;
    if (src != nullptr)
    {
        while (src[i] != '\0' && i + 1u < cap)
        {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

// ---------------------------------------------------------------------------
// Simulated ACPI namespace + physical memory fixtures for aml_eval.cpp tests.
// ---------------------------------------------------------------------------

constexpr u64 kLowRamBase = 0x00200000ULL;
constexpr u64 kLowRamSize = 8192ULL;
alignas(4096) std::array<u8, kLowRamSize> g_low_ram{};

struct MockAmlFixture
{
    std::vector<AmlRegionInfo> regions;
    std::vector<AmlFieldInfo> fields;

    // >1 GiB simulated physical pages: each 4 KiB page lives in its own heap
    // allocation so pages are genuinely non-contiguous in host VA space (proving
    // 2-page straddling never overruns page 0 under ASan).
    std::map<u64, std::unique_ptr<std::array<u8, 4096>>> high_pages;
    u64 forbidden_page = kAmlNoPinnedPage;
    u64 map_calls = 0;
    u64 remap_calls = 0;

    void Reset()
    {
        regions.clear();
        fields.clear();
        g_low_ram.fill(0);
        high_pages.clear();
        forbidden_page = kAmlNoPinnedPage;
        map_calls = 0;
        remap_calls = 0;
    }

    u8* GetOrCreateHighPage(u64 phys_page)
    {
        auto it = high_pages.find(phys_page);
        if (it == high_pages.end())
        {
            auto buf = std::make_unique<std::array<u8, 4096>>();
            buf->fill(0);
            u8* ptr = buf->data();
            high_pages.emplace(phys_page, std::move(buf));
            return ptr;
        }
        return it->second->data();
    }

    void AddRegion(const char* path, AmlRegionSpace space, u64 base, u64 length)
    {
        AmlRegionInfo ri{};
        CopyCString(ri.path, sizeof(ri.path), path);
        ri.space = space;
        ri.base = base;
        ri.length = length;
        regions.push_back(ri);
    }

    void AddField(const char* path, const char* region, u32 bit_offset, u32 bit_width, u8 access_bytes)
    {
        AmlFieldInfo fi{};
        CopyCString(fi.path, sizeof(fi.path), path);
        CopyCString(fi.region, sizeof(fi.region), region);
        fi.bit_offset = bit_offset;
        fi.bit_width = bit_width;
        fi.access_bytes = access_bytes;
        fields.push_back(fi);
    }
};

MockAmlFixture g_fixture;

void* HostMapPage(void* ctx, u64 phys_page)
{
    auto* fx = static_cast<MockAmlFixture*>(ctx);
    ++fx->map_calls;
    if (phys_page == fx->forbidden_page)
    {
        return nullptr;
    }
    return fx->GetOrCreateHighPage(phys_page);
}

void* HostRemapPage(void* ctx, void* /*existing_virt_page*/, u64 /*old_phys_page*/, u64 new_phys_page)
{
    auto* fx = static_cast<MockAmlFixture*>(ctx);
    ++fx->remap_calls;
    if (new_phys_page == fx->forbidden_page)
    {
        return nullptr;
    }
    return fx->GetOrCreateHighPage(new_phys_page);
}

// Helper: encode Store(QWordConst(val), \XXXX) + Return(\XXXX) AML bytecode.
std::vector<u8> MakeStoreAndReadFieldAml(const char name4[4], u64 val)
{
    std::vector<u8> aml;
    // Store(QWordPrefix val, \NAME)
    aml.push_back(0x70u); // StoreOp
    aml.push_back(0x0Eu); // QWordPrefix
    for (u32 i = 0; i < 8u; ++i)
    {
        aml.push_back(static_cast<u8>((val >> (i * 8u)) & 0xFFULL));
    }
    aml.push_back(static_cast<u8>('\\'));
    for (u32 i = 0; i < 4u; ++i)
    {
        aml.push_back(static_cast<u8>(name4[i]));
    }
    // Return(\NAME)
    aml.push_back(0xA4u); // ReturnOp
    aml.push_back(static_cast<u8>('\\'));
    for (u32 i = 0; i < 4u; ++i)
    {
        aml.push_back(static_cast<u8>(name4[i]));
    }
    return aml;
}

} // namespace

// ---------------------------------------------------------------------------
// Kernel-symbol stubs required by kernel/acpi/aml_eval.cpp under DUETOS_HOST_TEST.
// ---------------------------------------------------------------------------

namespace duetos::acpi
{

const void* AcpiMapTable(u64, u64)
{
    return nullptr;
}

const AmlNamespaceEntry* AmlNamespaceFind(const char*)
{
    return nullptr;
}

u32 AmlNamespaceCountByKind(AmlObjectKind)
{
    return 0;
}

const AmlRegionInfo* AmlRegionFind(const char* path)
{
    if (path == nullptr)
    {
        return nullptr;
    }
    for (const auto& r : g_fixture.regions)
    {
        if (std::strcmp(r.path, path) == 0)
        {
            return &r;
        }
    }
    return nullptr;
}

const AmlFieldInfo* AmlFieldFind(const char* path)
{
    if (path == nullptr)
    {
        return nullptr;
    }
    for (const auto& f : g_fixture.fields)
    {
        if (std::strcmp(f.path, path) == 0)
        {
            return &f;
        }
    }
    return nullptr;
}

bool AmlMethodBody(const AmlNamespaceEntry*, const u8**, u32*, u8*)
{
    return false;
}

bool AmlNameValue(const AmlNamespaceEntry*, const u8**, u32*)
{
    return false;
}

} // namespace duetos::acpi

namespace duetos::mm
{

void* PhysToVirt(PhysAddr phys)
{
    if (phys >= kLowRamBase && phys < kLowRamBase + kLowRamSize)
    {
        return g_low_ram.data() + (phys - kLowRamBase);
    }
    return nullptr;
}

} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::time
{
u64 MonotonicNs()
{
    return 1'000'000ULL;
}
} // namespace duetos::time

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 val)
{
    std::fprintf(stderr, "PanicWithValue(%s): %s val=0x%llx\n", sub ? sub : "", msg ? msg : "",
                 static_cast<unsigned long long>(val));
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

namespace
{

// ---------------------------------------------------------------------------
// Test 1: ACPI 6.5 §5.2.9 FADT X_FIRMWARE_CTRL & X_DSDT resolution.
// ---------------------------------------------------------------------------

void TestFadtResolution()
{
    // Null and truncated inputs below offset 44 must fail cleanly with no OOB.
    {
        EXPECT_FALSE(ResolveFadtPointers(nullptr, 244u).valid);
        std::vector<u8> tiny(43u, 0xFFu);
        const FadtResolvedPointers r = ResolveFadtPointers(tiny.data(), static_cast<u32>(tiny.size()));
        EXPECT_FALSE(r.valid);
        EXPECT_EQ(r.firmware_ctrl, 0ULL);
        EXPECT_EQ(r.dsdt, 0ULL);
    }

    // Exact 116-byte ACPI 1.0 FADT: ASan enforces no reads past byte 115!
    {
        std::vector<u8> v1(kFadtMinAcpi1Length, 0u);
        v1[kFadtOffsetRevision] = 1u;
        PutLe32(v1.data() + kFadtOffsetFirmwareCtrl, 0x7FE01000u);
        PutLe32(v1.data() + kFadtOffsetDsdt, 0x7FE02000u);

        const FadtResolvedPointers r = ResolveFadtPointers(v1.data(), static_cast<u32>(v1.size()));
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.firmware_ctrl, 0x7FE01000ULL);
        EXPECT_EQ(r.dsdt, 0x7FE02000ULL);
        EXPECT_EQ(r.legacy_firmware_ctrl, 0x7FE01000u);
        EXPECT_EQ(r.legacy_dsdt, 0x7FE02000u);
        EXPECT_EQ(r.x_firmware_ctrl, 0ULL);
        EXPECT_EQ(r.x_dsdt, 0ULL);
        EXPECT_FALSE(r.used_x_firmware_ctrl);
        EXPECT_FALSE(r.used_x_dsdt);
    }

    // Revision 1 with >=148 bytes must ignore offsets 132..147 per ACPI spec.
    {
        std::vector<u8> v1_long(kFadtMinXDsdtLen, 0u);
        v1_long[kFadtOffsetRevision] = 1u;
        PutLe32(v1_long.data() + kFadtOffsetFirmwareCtrl, 0x11110000u);
        PutLe32(v1_long.data() + kFadtOffsetDsdt, 0x22220000u);
        PutLe64(v1_long.data() + kFadtOffsetXFirmwareCtrl, 0x0000000500001000ULL);
        PutLe64(v1_long.data() + kFadtOffsetXDsdt, 0x0000000600002000ULL);

        const FadtResolvedPointers r = ResolveFadtPointers(v1_long.data(), static_cast<u32>(v1_long.size()));
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.firmware_ctrl, 0x11110000ULL);
        EXPECT_EQ(r.dsdt, 0x22220000ULL);
        EXPECT_FALSE(r.used_x_firmware_ctrl);
        EXPECT_FALSE(r.used_x_dsdt);
    }

    // FADT v2+ (rev 6) with >4 GiB X_FIRMWARE_CTRL and X_DSDT overriding legacy.
    {
        std::vector<u8> v6(276u, 0u);
        v6[kFadtOffsetRevision] = 6u;
        PutLe32(v6.data() + kFadtOffsetFirmwareCtrl, 0x33330000u);
        PutLe32(v6.data() + kFadtOffsetDsdt, 0x44440000u);
        PutLe64(v6.data() + kFadtOffsetXFirmwareCtrl, 0x0000000180001000ULL);
        PutLe64(v6.data() + kFadtOffsetXDsdt, 0x0000000240002000ULL);

        const FadtResolvedPointers r = ResolveFadtPointers(v6.data(), static_cast<u32>(v6.size()));
        EXPECT_TRUE(r.valid);
        EXPECT_EQ(r.firmware_ctrl, 0x0000000180001000ULL);
        EXPECT_EQ(r.dsdt, 0x0000000240002000ULL);
        EXPECT_TRUE(r.used_x_firmware_ctrl);
        EXPECT_TRUE(r.used_x_dsdt);
    }

    // FADT v2+ with X_* == 0 must fall back to legacy 32-bit fields; mixed too.
    {
        std::vector<u8> v2(148u, 0u);
        v2[kFadtOffsetRevision] = 2u;
        PutLe32(v2.data() + kFadtOffsetFirmwareCtrl, 0x55550000u);
        PutLe32(v2.data() + kFadtOffsetDsdt, 0x66660000u);

        const FadtResolvedPointers both_zero = ResolveFadtPointers(v2.data(), static_cast<u32>(v2.size()));
        EXPECT_TRUE(both_zero.valid);
        EXPECT_EQ(both_zero.firmware_ctrl, 0x55550000ULL);
        EXPECT_EQ(both_zero.dsdt, 0x66660000ULL);
        EXPECT_FALSE(both_zero.used_x_firmware_ctrl);
        EXPECT_FALSE(both_zero.used_x_dsdt);

        // Only X_FIRMWARE_CTRL populated, X_DSDT == 0.
        PutLe64(v2.data() + kFadtOffsetXFirmwareCtrl, 0x0000000412340000ULL);
        const FadtResolvedPointers only_xfacs = ResolveFadtPointers(v2.data(), static_cast<u32>(v2.size()));
        EXPECT_EQ(only_xfacs.firmware_ctrl, 0x0000000412340000ULL);
        EXPECT_TRUE(only_xfacs.used_x_firmware_ctrl);
        EXPECT_EQ(only_xfacs.dsdt, 0x66660000ULL);
        EXPECT_FALSE(only_xfacs.used_x_dsdt);

        // Only X_DSDT populated, X_FIRMWARE_CTRL == 0.
        PutLe64(v2.data() + kFadtOffsetXFirmwareCtrl, 0ULL);
        PutLe64(v2.data() + kFadtOffsetXDsdt, 0x000000089ABC0000ULL);
        const FadtResolvedPointers only_xdsdt = ResolveFadtPointers(v2.data(), static_cast<u32>(v2.size()));
        EXPECT_EQ(only_xdsdt.firmware_ctrl, 0x55550000ULL);
        EXPECT_FALSE(only_xdsdt.used_x_firmware_ctrl);
        EXPECT_EQ(only_xdsdt.dsdt, 0x000000089ABC0000ULL);
        EXPECT_TRUE(only_xdsdt.used_x_dsdt);
    }

    // Partial FADT boundary lengths (139, 140, 147, 148) — exact heap buffers
    // so ASan immediately flags any 1-byte overread!
    {
        auto make_partial = [](u32 len) -> std::vector<u8>
        {
            std::vector<u8> b(len, 0u);
            b[kFadtOffsetRevision] = 6u;
            PutLe32(b.data() + kFadtOffsetFirmwareCtrl, 0xAAAA0000u);
            PutLe32(b.data() + kFadtOffsetDsdt, 0xBBBB0000u);
            if (len >= 140u)
            {
                PutLe64(b.data() + kFadtOffsetXFirmwareCtrl, 0x0000000100004000ULL);
            }
            if (len >= 148u)
            {
                PutLe64(b.data() + kFadtOffsetXDsdt, 0x0000000100008000ULL);
            }
            return b;
        };

        // 139 bytes: neither X_FIRMWARE_CTRL nor X_DSDT fits.
        {
            auto b = make_partial(139u);
            const FadtResolvedPointers r = ResolveFadtPointers(b.data(), 139u);
            EXPECT_TRUE(r.valid);
            EXPECT_EQ(r.firmware_ctrl, 0xAAAA0000ULL);
            EXPECT_EQ(r.dsdt, 0xBBBB0000ULL);
            EXPECT_FALSE(r.used_x_firmware_ctrl);
            EXPECT_FALSE(r.used_x_dsdt);
        }
        // 140 bytes: X_FIRMWARE_CTRL fits; X_DSDT does NOT.
        {
            auto b = make_partial(140u);
            const FadtResolvedPointers r = ResolveFadtPointers(b.data(), 140u);
            EXPECT_TRUE(r.valid);
            EXPECT_EQ(r.firmware_ctrl, 0x0000000100004000ULL);
            EXPECT_EQ(r.dsdt, 0xBBBB0000ULL);
            EXPECT_TRUE(r.used_x_firmware_ctrl);
            EXPECT_FALSE(r.used_x_dsdt);
        }
        // 147 bytes: X_FIRMWARE_CTRL fits; X_DSDT is 1 byte short -> NOT read.
        {
            auto b = make_partial(147u);
            const FadtResolvedPointers r = ResolveFadtPointers(b.data(), 147u);
            EXPECT_TRUE(r.valid);
            EXPECT_EQ(r.firmware_ctrl, 0x0000000100004000ULL);
            EXPECT_EQ(r.dsdt, 0xBBBB0000ULL);
            EXPECT_TRUE(r.used_x_firmware_ctrl);
            EXPECT_FALSE(r.used_x_dsdt);
        }
        // 148 bytes: both X_FIRMWARE_CTRL and X_DSDT fit.
        {
            auto b = make_partial(148u);
            const FadtResolvedPointers r = ResolveFadtPointers(b.data(), 148u);
            EXPECT_TRUE(r.valid);
            EXPECT_EQ(r.firmware_ctrl, 0x0000000100004000ULL);
            EXPECT_EQ(r.dsdt, 0x0000000100008000ULL);
            EXPECT_TRUE(r.used_x_firmware_ctrl);
            EXPECT_TRUE(r.used_x_dsdt);
        }
    }
}

// ---------------------------------------------------------------------------
// Test 2: AmlPlanSystemMemoryAccess validation & page-span math.
// ---------------------------------------------------------------------------

void TestSystemMemoryPlan()
{
    // <1 GiB direct-map accesses (8, 16, 32, 64-bit).
    for (u32 w : {8u, 16u, 32u, 64u})
    {
        const AmlSystemMemoryPlan p = AmlPlanSystemMemoryAccess(0x00102000ULL, w);
        EXPECT_TRUE(p.valid);
        EXPECT_TRUE(p.use_direct_map);
        EXPECT_EQ(p.width_bytes, static_cast<u8>(w / 8u));
        EXPECT_EQ(p.page_count, 1u);
        EXPECT_EQ(p.page_base, 0x00102000ULL);
        EXPECT_EQ(p.page_offset, 0u);
        EXPECT_EQ(p.second_page_base, 0ULL);
    }

    // Exact top of direct map: [1 GiB - 8, 1 GiB) fits in direct map.
    {
        const AmlSystemMemoryPlan p = AmlPlanSystemMemoryAccess(kAmlDirectMapBytes - 8ULL, 64u);
        EXPECT_TRUE(p.valid);
        EXPECT_TRUE(p.use_direct_map);
        EXPECT_EQ(p.page_count, 1u);
        EXPECT_EQ(p.page_offset, 4088u);
    }

    // Straddling kDirectMapBytes: (1 GiB - 2) with 32-bit access MUST NOT use
    // direct map and must plan 2 pages: [1 GiB - 4 KiB, 1 GiB].
    {
        const AmlSystemMemoryPlan p = AmlPlanSystemMemoryAccess(kAmlDirectMapBytes - 2ULL, 32u);
        EXPECT_TRUE(p.valid);
        EXPECT_FALSE(p.use_direct_map);
        EXPECT_EQ(p.width_bytes, 4u);
        EXPECT_EQ(p.page_count, 2u);
        EXPECT_EQ(p.page_offset, 0xFFEu);
        EXPECT_EQ(p.page_base, kAmlDirectMapBytes - kAmlPageSize);
        EXPECT_EQ(p.second_page_base, kAmlDirectMapBytes);
    }

    // >1 GiB single-page access.
    {
        const AmlSystemMemoryPlan p = AmlPlanSystemMemoryAccess(0x80000124ULL, 32u);
        EXPECT_TRUE(p.valid);
        EXPECT_FALSE(p.use_direct_map);
        EXPECT_EQ(p.page_count, 1u);
        EXPECT_EQ(p.page_base, 0x80000000ULL);
        EXPECT_EQ(p.page_offset, 0x124u);
        EXPECT_EQ(p.second_page_base, 0ULL);
    }

    // >4 GiB page-boundary straddling access: 0x1_0000_0FFE (32-bit -> 2 pages).
    {
        const AmlSystemMemoryPlan p = AmlPlanSystemMemoryAccess(0x0000000100000FFEULL, 32u);
        EXPECT_TRUE(p.valid);
        EXPECT_FALSE(p.use_direct_map);
        EXPECT_EQ(p.width_bytes, 4u);
        EXPECT_EQ(p.page_count, 2u);
        EXPECT_EQ(p.page_offset, 0xFFEu);
        EXPECT_EQ(p.page_base, 0x0000000100000000ULL);
        EXPECT_EQ(p.second_page_base, 0x0000000100001000ULL);
    }

    // >4 GiB 64-bit straddling 1 byte into next page (0x1_0000_0FF9).
    {
        const AmlSystemMemoryPlan p = AmlPlanSystemMemoryAccess(0x0000000100000FF9ULL, 64u);
        EXPECT_TRUE(p.valid);
        EXPECT_FALSE(p.use_direct_map);
        EXPECT_EQ(p.width_bytes, 8u);
        EXPECT_EQ(p.page_count, 2u);
        EXPECT_EQ(p.page_offset, 0xFF9u);
        EXPECT_EQ(p.page_base, 0x0000000100000000ULL);
        EXPECT_EQ(p.second_page_base, 0x0000000100001000ULL);
    }

    // 52-bit physical ceiling boundary checks.
    {
        const AmlSystemMemoryPlan ok = AmlPlanSystemMemoryAccess(kMaxPhysAddr - 8ULL, 64u);
        EXPECT_TRUE(ok.valid);
        EXPECT_FALSE(ok.use_direct_map);
        EXPECT_EQ(ok.page_count, 1u);

        EXPECT_FALSE(AmlPlanSystemMemoryAccess(kMaxPhysAddr - 4ULL, 64u).valid);
        EXPECT_FALSE(AmlPlanSystemMemoryAccess(kMaxPhysAddr - 1ULL, 16u).valid);
        EXPECT_FALSE(AmlPlanSystemMemoryAccess(kMaxPhysAddr, 8u).valid);
        EXPECT_FALSE(AmlPlanSystemMemoryAccess(kMaxPhysAddr + 0x1000ULL, 32u).valid);
    }

    // u64 wraparound / overflow rejection.
    EXPECT_FALSE(AmlPlanSystemMemoryAccess(0xFFFFFFFFFFFFFFFCULL, 64u).valid);
    EXPECT_FALSE(AmlPlanSystemMemoryAccess(0xFFFFFFFFFFFFFFFEULL, 32u).valid);
    EXPECT_FALSE(AmlPlanSystemMemoryAccess(0xFFFFFFFFFFFFFFFFULL, 16u).valid);
    EXPECT_FALSE(AmlPlanSystemMemoryAccess(0xFFFFFFFFFFFFFFF8ULL, 64u).valid);

    // Invalid bit widths rejected.
    for (u32 bad_w : {0u, 1u, 7u, 12u, 15u, 24u, 48u, 65u, 128u, 0xFFFFFFFFu})
    {
        EXPECT_FALSE(AmlPlanSystemMemoryAccess(0x0000000100000000ULL, bad_w).valid);
    }
}

// ---------------------------------------------------------------------------
// Test 3: End-to-end aml_eval.cpp >1 GiB / >4 GiB SystemMemory reads & writes.
// ---------------------------------------------------------------------------

void TestAmlEvalSystemMemoryAccess()
{
    g_fixture.Reset();
    AmlResetHostMmioCache();
    AmlSetHostMmioHooks(&HostMapPage, &HostRemapPage, &g_fixture);

    // 1) Low (<1 GiB) direct-map read/write via PhysToVirt.
    g_fixture.AddRegion("\\LOWR", AmlRegionSpace::SystemMemory, kLowRamBase, 4096u);
    g_fixture.AddField("\\LF32", "\\LOWR", 32u, 32u, 4u); // byte offset 4
    {
        const auto aml = MakeStoreAndReadFieldAml("LF32", 0x12345678ULL);
        AmlValue out{};
        EXPECT_TRUE(AmlEvaluateRaw(aml.data(), static_cast<u32>(aml.size()), nullptr, 0, &out).has_value());
        EXPECT_EQ(out.type, AmlType::Integer);
        EXPECT_EQ(out.integer, 0x12345678ULL);
        EXPECT_EQ(g_fixture.map_calls, 0ULL); // direct map did NOT touch MMIO cache!

        u64 direct_read = 0;
        EXPECT_TRUE(AmlEvaluateInteger("\\LF32", &direct_read));
        EXPECT_EQ(direct_read, 0x12345678ULL);
    }

    // 2) >4 GiB SystemMemory 8 / 16 / 32 / 64-bit reads & writes.
    constexpr u64 kHighBase = 0x0000000120000000ULL;
    g_fixture.AddRegion("\\HIR0", AmlRegionSpace::SystemMemory, kHighBase, 4096u);
    g_fixture.AddField("\\HF08", "\\HIR0", 0u, 8u, 1u);    // byte 0
    g_fixture.AddField("\\HF16", "\\HIR0", 16u, 16u, 2u);  // byte 2
    g_fixture.AddField("\\HF32", "\\HIR0", 32u, 32u, 4u);  // byte 4
    g_fixture.AddField("\\HF64", "\\HIR0", 64u, 64u, 8u);  // byte 8
    g_fixture.AddField("\\HBIT", "\\HIR0", 132u, 12u, 4u); // bitfield inside dword at byte 16

    struct WidthCase
    {
        const char* name4;
        const char* path;
        u64 val;
    };
    const WidthCase width_cases[] = {
        {"HF08", "\\HF08", 0xA5ULL},       {"HF16", "\\HF16", 0xBEEFULL},
        {"HF32", "\\HF32", 0xCAFEBABEULL}, {"HF64", "\\HF64", 0x0123456789ABCDEFULL},
        {"HBIT", "\\HBIT", 0x0D5AULL},
    };
    for (const auto& c : width_cases)
    {
        const auto aml = MakeStoreAndReadFieldAml(c.name4, c.val);
        AmlValue out{};
        EXPECT_TRUE(AmlEvaluateRaw(aml.data(), static_cast<u32>(aml.size()), nullptr, 0, &out).has_value());
        EXPECT_EQ(out.type, AmlType::Integer);
        EXPECT_EQ(out.integer, c.val);

        u64 v = 0;
        EXPECT_TRUE(AmlEvaluateInteger(c.path, &v));
        EXPECT_EQ(v, c.val);
    }

    // All 5 fields live on the exact same >4 GiB page -> 1 fresh map, many hits!
    {
        const AmlHostMmioCacheStats st = AmlGetHostMmioCacheStats();
        EXPECT_EQ(st.fresh_maps, 1ULL);
        EXPECT_EQ(st.live_slots, 1u);
        EXPECT_EQ(st.evictions, 0ULL);
        EXPECT_TRUE(st.hits >= 9ULL);
    }

    // 3) Page-boundary straddling 32-bit and 64-bit accesses above 4 GiB.
    //    0x1_0000_0FFE (32-bit): 2 bytes at end of 0x1_0000_0000 + 2 bytes at start of 0x1_0000_1000.
    //    0x1_0000_2FF9 (64-bit): 7 bytes at end of 0x1_0000_2000 + 1 byte at start of 0x1_0000_3000.
    g_fixture.AddRegion("\\STR4", AmlRegionSpace::SystemMemory, 0x0000000100000FFEULL, 16u);
    g_fixture.AddField("\\SF32", "\\STR4", 0u, 32u, 4u);
    {
        const auto aml = MakeStoreAndReadFieldAml("SF32", 0x44332211ULL);
        AmlValue out{};
        EXPECT_TRUE(AmlEvaluateRaw(aml.data(), static_cast<u32>(aml.size()), nullptr, 0, &out).has_value());
        EXPECT_EQ(out.integer, 0x44332211ULL);

        // Verify exact byte split across the two separate physical pages.
        u8* p0 = g_fixture.GetOrCreateHighPage(0x0000000100000000ULL);
        u8* p1 = g_fixture.GetOrCreateHighPage(0x0000000100001000ULL);
        EXPECT_EQ(p0[0xFFEu], 0x11u);
        EXPECT_EQ(p0[0xFFFu], 0x22u);
        EXPECT_EQ(p1[0x000u], 0x33u);
        EXPECT_EQ(p1[0x001u], 0x44u);
    }

    g_fixture.AddRegion("\\STR8", AmlRegionSpace::SystemMemory, 0x0000000100002FF9ULL, 16u);
    g_fixture.AddField("\\SF64", "\\STR8", 0u, 64u, 8u);
    {
        const u64 pattern = 0x8877665544332211ULL;
        const auto aml = MakeStoreAndReadFieldAml("SF64", pattern);
        AmlValue out{};
        EXPECT_TRUE(AmlEvaluateRaw(aml.data(), static_cast<u32>(aml.size()), nullptr, 0, &out).has_value());
        EXPECT_EQ(out.integer, pattern);

        u8* p0 = g_fixture.GetOrCreateHighPage(0x0000000100002000ULL);
        u8* p1 = g_fixture.GetOrCreateHighPage(0x0000000100003000ULL);
        EXPECT_EQ(p0[0xFF9u], 0x11u);
        EXPECT_EQ(p0[0xFFAu], 0x22u);
        EXPECT_EQ(p0[0xFFBu], 0x33u);
        EXPECT_EQ(p0[0xFFCu], 0x44u);
        EXPECT_EQ(p0[0xFFDu], 0x55u);
        EXPECT_EQ(p0[0xFFEu], 0x66u);
        EXPECT_EQ(p0[0xFFFu], 0x77u);
        EXPECT_EQ(p1[0x000u], 0x88u);
    }

    // 4) Straddling the 1 GiB direct-map boundary (1 GiB - 2, 32-bit): must
    //    NOT use direct map; routes cleanly through the 2-page MMIO cache!
    g_fixture.AddRegion("\\DMBD", AmlRegionSpace::SystemMemory, kAmlDirectMapBytes - 2ULL, 8u);
    g_fixture.AddField("\\DF32", "\\DMBD", 0u, 32u, 4u);
    {
        const auto aml = MakeStoreAndReadFieldAml("DF32", 0xAABBCCDDU);
        AmlValue out{};
        EXPECT_TRUE(AmlEvaluateRaw(aml.data(), static_cast<u32>(aml.size()), nullptr, 0, &out).has_value());
        EXPECT_EQ(out.integer, 0xAABBCCDDU);

        u8* p0 = g_fixture.GetOrCreateHighPage(kAmlDirectMapBytes - kAmlPageSize);
        u8* p1 = g_fixture.GetOrCreateHighPage(kAmlDirectMapBytes);
        EXPECT_EQ(p0[0xFFEu], 0xDDu);
        EXPECT_EQ(p0[0xFFFu], 0xCCu);
        EXPECT_EQ(p1[0x000u], 0xBBu);
        EXPECT_EQ(p1[0x001u], 0xAAu);
    }

    // 5) Overflow, >52-bit PA, and invalid-width fields must fail closed.
    g_fixture.AddRegion("\\OVFR", AmlRegionSpace::SystemMemory, 0xFFFFFFFFFFFFFFFCULL, 16u);
    g_fixture.AddField("\\OVFF", "\\OVFR", 0u, 64u, 8u);
    g_fixture.AddRegion("\\P52R", AmlRegionSpace::SystemMemory, kMaxPhysAddr, 16u);
    g_fixture.AddField("\\P52F", "\\P52R", 0u, 8u, 1u);
    g_fixture.AddRegion("\\BADW", AmlRegionSpace::SystemMemory, 0x0000000140000000ULL, 16u);
    g_fixture.AddField("\\BW3F", "\\BADW", 0u, 24u, 3u); // access_bytes=3 -> 24-bit width invalid

    {
        u64 out_v = 0;
        EXPECT_FALSE(AmlEvaluateInteger("\\OVFF", &out_v));
        EXPECT_FALSE(AmlEvaluateInteger("\\P52F", &out_v));
        EXPECT_FALSE(AmlEvaluateInteger("\\BW3F", &out_v));

        // Inside a method body, a failed field read yields Ones (~0ULL).
        const u8 read_ovf[] = {0xA4u, '\\', 'O', 'V', 'F', 'F'};
        AmlValue r{};
        EXPECT_TRUE(AmlEvaluateRaw(read_ovf, sizeof(read_ovf), nullptr, 0, &r).has_value());
        EXPECT_EQ(r.integer, ~0ULL);
    }
}

// ---------------------------------------------------------------------------
// Test 4: Bounded 16-slot MMIO LRU cache eviction, page-0 pinning, and refusal.
// ---------------------------------------------------------------------------

void TestMmioCacheEvictionAndPinning()
{
    g_fixture.Reset();
    AmlResetHostMmioCache();
    AmlSetHostMmioHooks(&HostMapPage, &HostRemapPage, &g_fixture);

    // Create 24 distinct >4 GiB pages and write/read a unique signature to each.
    constexpr u32 kTotalPages = 24u;
    constexpr u64 kBase = 0x0000000200000000ULL;
    for (u32 i = 0; i < kTotalPages; ++i)
    {
        char rname[8];
        char fname[8];
        char f4[5];
        std::snprintf(rname, sizeof(rname), "\\R%03u", i);
        std::snprintf(fname, sizeof(fname), "\\F%03u", i);
        std::snprintf(f4, sizeof(f4), "F%03u", i);

        g_fixture.AddRegion(rname, AmlRegionSpace::SystemMemory, kBase + static_cast<u64>(i) * 4096ULL, 4096u);
        g_fixture.AddField(fname, rname, 0u, 32u, 4u);

        const u64 sig = 0x5A000000ULL | i;
        const auto aml = MakeStoreAndReadFieldAml(f4, sig);
        AmlValue out{};
        EXPECT_TRUE(AmlEvaluateRaw(aml.data(), static_cast<u32>(aml.size()), nullptr, 0, &out).has_value());
        EXPECT_EQ(out.integer, sig);
    }

    // Bounded at 16 slots: 16 fresh maps + 8 LRU evictions, never > 16 live slots!
    {
        const AmlHostMmioCacheStats st = AmlGetHostMmioCacheStats();
        EXPECT_EQ(st.live_slots, 16u);
        EXPECT_EQ(st.fresh_maps, 16ULL);
        EXPECT_EQ(st.evictions, 8ULL);
        EXPECT_EQ(g_fixture.map_calls, 16ULL);
        EXPECT_EQ(g_fixture.remap_calls, 8ULL);
    }

    // Re-read the 16 hottest pages (indices 8..23): MUST all be cache hits (0 new evictions)!
    {
        const u64 evictions_before = AmlGetHostMmioCacheStats().evictions;
        const u64 hits_before = AmlGetHostMmioCacheStats().hits;
        for (u32 i = 8u; i < kTotalPages; ++i)
        {
            char fname[8];
            std::snprintf(fname, sizeof(fname), "\\F%03u", i);
            u64 v = 0;
            EXPECT_TRUE(AmlEvaluateInteger(fname, &v));
            EXPECT_EQ(v, 0x5A000000ULL | i);
        }
        const AmlHostMmioCacheStats after = AmlGetHostMmioCacheStats();
        EXPECT_EQ(after.evictions, evictions_before);
        EXPECT_EQ(after.hits, hits_before + 16ULL);
    }

    // Verify evicted pages (0..7) still persisted their written data when re-mapped.
    for (u32 i = 0; i < 8u; ++i)
    {
        char fname[8];
        std::snprintf(fname, sizeof(fname), "\\F%03u", i);
        u64 v = 0;
        EXPECT_TRUE(AmlEvaluateInteger(fname, &v));
        EXPECT_EQ(v, 0x5A000000ULL | i);
    }

    // Page-0 pinning test on a 2-slot cache: fill both slots with pageA (LRU)
    // and pageB (MRU), then access straddling pageA + uncached pageC. Acquiring
    // pageC MUST NOT evict pageA (pinned); it must evict pageB instead!
    {
        struct TwoSlotBackend
        {
            std::array<u8, 4096> page_a{};
            std::array<u8, 4096> page_b{};
            std::array<u8, 4096> page_c{};
            u64 last_evicted = 0;

            void* Resolve(u64 phys)
            {
                if (phys == 0x100000000ULL)
                    return page_a.data();
                if (phys == 0x200000000ULL)
                    return page_b.data();
                if (phys == 0x100001000ULL)
                    return page_c.data();
                return nullptr;
            }
            void* MapFreshPage(u64 phys) { return Resolve(phys); }
            void* RemapPage(void*, u64 old_phys, u64 new_phys)
            {
                last_evicted = old_phys;
                return Resolve(new_phys);
            }
        } backend;

        backend.page_a[0xFFEu] = 0x12u;
        backend.page_a[0xFFFu] = 0x34u;
        backend.page_c[0x000u] = 0x56u;
        backend.page_c[0x001u] = 0x78u;

        AmlMmioPageCache<2u> tiny_cache;
        EXPECT_NE(tiny_cache.AcquirePage(backend, 0x100000000ULL), nullptr);
        EXPECT_NE(tiny_cache.AcquirePage(backend, 0x200000000ULL), nullptr);

        // Now page_a is older than page_b, and we map page_a then page_c with page_a pinned.
        const AmlSystemMemoryPlan plan = AmlPlanSystemMemoryAccess(0x100000FFEULL, 32u);
        EXPECT_TRUE(plan.valid);
        EXPECT_EQ(plan.page_count, 2u);
        void* p0 = tiny_cache.AcquirePage(backend, plan.page_base);
        void* p1 = tiny_cache.AcquirePage(backend, plan.second_page_base, plan.page_base);
        EXPECT_NE(p0, nullptr);
        EXPECT_NE(p1, nullptr);
        EXPECT_EQ(backend.last_evicted, 0x200000000ULL); // evicted page_b, NEVER pinned page_a!

        u64 val = 0;
        EXPECT_TRUE(AmlExecuteMappedSystemMemory(plan, p0, p1, false, &val));
        EXPECT_EQ(val, 0x78563412ULL);
    }

    // Refused remap (e.g., ME/PSP fenced page): fails closed and preserves victim slot!
    {
        constexpr u64 kFencedPage = 0x0000000300000000ULL;
        g_fixture.forbidden_page = kFencedPage;
        g_fixture.AddRegion("\\MEIR", AmlRegionSpace::SystemMemory, kFencedPage, 4096u);
        g_fixture.AddField("\\MEIF", "\\MEIR", 0u, 32u, 4u);

        const AmlHostMmioCacheStats before = AmlGetHostMmioCacheStats();
        u64 v = 0;
        EXPECT_FALSE(AmlEvaluateInteger("\\MEIF", &v));
        const AmlHostMmioCacheStats after = AmlGetHostMmioCacheStats();
        EXPECT_EQ(after.evictions, before.evictions);
        EXPECT_EQ(after.live_slots, 16u);
    }

    // Defense-in-depth up-front forbidden-MMIO checks:
    //   1) Direct-map (<1 GiB) page fenced (including page 2 of a low straddle).
    //   2) Pre-cached >1 GiB MMIO page fenced AFTER it was already cached (cached hit refused!).
    {
        struct FenceState
        {
            u64 fenced_page = kAmlNoPinnedPage;
        } fence;

        auto is_forbidden = [](void* ctx, u64 phys, u64 /*bytes*/) -> bool
        {
            const auto* st = static_cast<const FenceState*>(ctx);
            return phys == st->fenced_page;
        };

        AmlSetHostForbiddenMmioHook(is_forbidden, &fence);

        // 1a) Direct-map (<1 GiB) single-page fenced access refused before PhysToVirt.
        g_fixture.AddRegion("\\LOWF", AmlRegionSpace::SystemMemory, kLowRamBase, 8192u);
        g_fixture.AddField("\\LF00", "\\LOWF", 0u, 32u, 4u);
        g_fixture.AddField("\\LFST", "\\LOWF", (4094u * 8u), 32u, 4u); // straddles page 0 -> page 1

        // Seed low RAM while unfenced, verify both read back.
        {
            const auto aml0 = MakeStoreAndReadFieldAml("LF00", 0x11223344ULL);
            AmlValue out{};
            EXPECT_TRUE(AmlEvaluateRaw(aml0.data(), static_cast<u32>(aml0.size()), nullptr, 0, &out).has_value());
            EXPECT_EQ(out.integer, 0x11223344ULL);

            const auto aml1 = MakeStoreAndReadFieldAml("LFST", 0x55667788ULL);
            EXPECT_TRUE(AmlEvaluateRaw(aml1.data(), static_cast<u32>(aml1.size()), nullptr, 0, &out).has_value());
            EXPECT_EQ(out.integer, 0x55667788ULL);
        }

        // Fence low page 0 -> single-page direct-map read & write refused (data untouched).
        fence.fenced_page = kLowRamBase;
        {
            u64 v = 0;
            EXPECT_FALSE(AmlEvaluateInteger("\\LF00", &v));
            const auto aml = MakeStoreAndReadFieldAml("LF00", 0xDEADBEEFULL);
            AmlValue out{};
            EXPECT_TRUE(AmlEvaluateRaw(aml.data(), static_cast<u32>(aml.size()), nullptr, 0, &out).has_value());
            EXPECT_EQ(out.integer, ~0ULL);
        }

        // Fence low page 1 -> direct-map straddle whose page0 is allowed & page1 is fenced MUST fail!
        fence.fenced_page = kLowRamBase + 4096ULL;
        {
            u64 v = 0;
            EXPECT_FALSE(AmlEvaluateInteger("\\LFST", &v));
            // Verify page 0 was NOT corrupted by the refused write above.
            fence.fenced_page = kAmlNoPinnedPage;
            EXPECT_TRUE(AmlEvaluateInteger("\\LF00", &v));
            EXPECT_EQ(v, 0x11223344ULL);
            EXPECT_TRUE(AmlEvaluateInteger("\\LFST", &v));
            EXPECT_EQ(v, 0x55667788ULL);
        }

        // 2) Cached >4 GiB MMIO hit: prime page into the cache, then fence it.
        //    Subsequent read MUST be refused even though the slot is cached, with 0 new cache hits!
        constexpr u64 kCachedPage = 0x0000000200000000ULL; // F000 is already cached from above!
        {
            u64 v = 0;
            EXPECT_TRUE(AmlEvaluateInteger("\\F000", &v));
            EXPECT_EQ(v, 0x5A000000ULL);

            fence.fenced_page = kCachedPage;
            const AmlHostMmioCacheStats before = AmlGetHostMmioCacheStats();
            EXPECT_FALSE(AmlEvaluateInteger("\\F000", &v));
            const AmlHostMmioCacheStats after = AmlGetHostMmioCacheStats();
            EXPECT_EQ(after.hits, before.hits);
            EXPECT_EQ(after.misses, before.misses);
        }

        AmlSetHostForbiddenMmioHook(nullptr, nullptr);
    }

    AmlSetHostMmioHooks(nullptr, nullptr, nullptr);
}

} // namespace

int main()
{
    TestFadtResolution();
    TestSystemMemoryPlan();
    TestAmlEvalSystemMemoryAccess();
    TestMmioCacheEvictionAndPinning();
    return duetos_host_test::finish_main("acpi_wave7");
}
