// The import resolver of kernel/loader/pe_loader.cpp follows forwarder exports
// through every loaded image that carries the module name asked for. Images may
// share one name (the name is in the file, not taken from the file name), so
// the work of ONE lookup has to have a bound of its own. The shipping resolver
// runs whole against synthetic export tables; every table lookup is counted.
#include "host_test_helper.h"

#include "loader/dll_loader.h"
#include "loader/loader_trace.h"
#include "loader/pe_exports.h"
#include "log/klog.h"

#include <map>
#include <string>
#include <vector>

namespace
{
using namespace duetos;

struct FakeImage
{
    std::string module;
    std::map<std::string, std::string> forwarders; // export name -> target
    std::map<std::string, u32> code;               // export name -> RVA
    std::map<u32, std::string> ordinals;           // ordinal -> forwarder, "" for code at 0x1100
};
std::vector<FakeImage> g_images;
u64 g_lookups = 0;
u64 g_gave_up = 0;  // debug lines: a search that was cut off says so
u64 g_warnings = 0; // a program can repeat that, so there is one warning per boot

const FakeImage& ImageOf(const core::PeExports& e)
{
    return g_images[static_cast<std::size_t>(e.base_ordinal)];
}
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void LogAWithString(LogLevel level, LogArea, const char*, const char*, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Debug)
        ++g_gave_up;
    else
        ++g_warnings;
}
void Log(LogLevel, const char*, const char*, const char*, u32)
{
    ++g_warnings;
}
const char* PeExportsDllName(const PeExports& e)
{
    return ImageOf(e).module.c_str();
}
bool PeExportLookupName(const PeExports& e, const char* name, PeExport& out)
{
    ++g_lookups;
    out = {};
    const FakeImage& img = ImageOf(e);
    if (const auto f = img.forwarders.find(name); f != img.forwarders.end())
    {
        out.is_forwarder = true;
        out.forwarder = f->second.c_str();
        return true;
    }
    if (const auto c = img.code.find(name); c != img.code.end())
    {
        out.rva = c->second;
        return true;
    }
    return false;
}
bool PeExportLookupOrdinal(const PeExports& e, u32 ordinal, PeExport& out)
{
    ++g_lookups;
    out = {};
    const FakeImage& img = ImageOf(e);
    const auto it = img.ordinals.find(ordinal);
    if (it == img.ordinals.end())
        return false;
    out.is_forwarder = !it->second.empty();
    out.forwarder = it->second.c_str();
    out.rva = 0x1100;
    return true;
}
const char* CanonicalizeDllAlias(const char* name)
{
    return std::string(name) == "alias.dll" ? "x.dll" : name;
}

namespace
{
#include "pfb_ascii_to_lower.inc"
#include "pfb_name_base_len.inc"
#include "pfb_name_eq.inc"
#include "pfb_forwarder_types.inc"
#include "pfb_parse_forwarder.inc"
#include "pfb_resolver.inc"
} // namespace
} // namespace duetos::core

namespace
{

std::vector<core::DllImage> Images()
{
    std::vector<core::DllImage> out(g_images.size());
    for (std::size_t i = 0; i < out.size(); ++i)
    {
        out[i].has_exports = true;
        out[i].exports.base_ordinal = static_cast<u32>(i); // which FakeImage
        out[i].exports.name_hash = core::PeDllNameHash(g_images[i].module.c_str());
        out[i].base_va = 0x10000000ull + i * 0x100000ull;
        out[i].size = 0x10000;
    }
    return out;
}

// Linear in the number of images: four lookups for each and a few hops.
constexpr u64 MostLookups(u32 images)
{
    return u64{images} * 4 + 64;
}

// N images of one module name; the export of each points at that name again.
void TestSameNamedForwardersDoNotMultiply()
{
    // 48 is the most side-by-side DLLs of one program, 96 its most images.
    for (const u32 n : {1u, 2u, 11u, 48u, 96u})
    {
        const u64 kMostLookups = MostLookups(n);
        g_images.assign(n, FakeImage{"x.dll", {{"f", "x.f"}, {"g", "x.#7"}}, {}, {{7u, "x.g"}}});
        const std::vector<core::DllImage> dlls = Images();
        u64 va = 0;
        for (const char* dll : {"x.dll", "alias.dll"})
        {
            g_lookups = 0;
            EXPECT_FALSE(core::TryResolveViaPreloadedDlls(dll, "f", dlls.data(), n, &va));
            EXPECT_TRUE(g_lookups <= kMostLookups);
            g_lookups = 0;
            EXPECT_FALSE(core::TryResolveViaPreloadedDlls(dll, "g", dlls.data(), n, &va));
            EXPECT_TRUE(g_lookups <= kMostLookups);
            g_lookups = 0;
            EXPECT_FALSE(core::TryResolveViaPreloadedDllsByOrdinal(dll, 7, dlls.data(), n, &va));
            EXPECT_TRUE(g_lookups <= kMostLookups);
        }
        // The search that ignores the module name asks once per image.
        g_lookups = 0;
        g_gave_up = 0;
        EXPECT_FALSE(core::TryResolveViaPreloadedDllsAnyName("f", dlls.data(), n, &va));
        EXPECT_TRUE(g_lookups <= kMostLookups);
        // A search that was cut off says so once; one that ended by itself does not.
        EXPECT_EQ(g_gave_up, n >= 11u ? 1u : 0u);
    }
}

// What a real program needs keeps working: a chain through several modules,
// the last of many images of one name, a second image behind a dead forwarder.
void TestHonestLookupsStillResolve()
{
    g_gave_up = 0;
    g_images = {FakeImage{"a.dll", {{"f", "b.f"}}, {}, {}}, FakeImage{"b.dll", {{"f", "c.#7"}}, {}, {}},
                FakeImage{"c.dll", {}, {}, {{7u, "d.f"}}}, FakeImage{"d.dll", {{"f", "e.f"}}, {}, {}},
                FakeImage{"e.dll", {}, {{"f", 0x1234}}, {}}};
    std::vector<core::DllImage> dlls = Images();
    u64 va = 0;
    EXPECT_TRUE(core::TryResolveViaPreloadedDlls("A.DLL", "f", dlls.data(), dlls.size(), &va));
    EXPECT_EQ(va, dlls[4].base_va + 0x1234);
    // One hop more than the depth limit.
    g_images.insert(g_images.begin(), FakeImage{"z.dll", {{"f", "a.f"}}, {}, {}});
    dlls = Images();
    EXPECT_FALSE(core::TryResolveViaPreloadedDlls("z.dll", "f", dlls.data(), dlls.size(), &va));

    g_images.assign(48, FakeImage{"x.dll", {}, {}, {}});
    g_images.back().code["f"] = 0x1100;
    dlls = Images();
    EXPECT_TRUE(core::TryResolveViaPreloadedDlls("x.dll", "f", dlls.data(), dlls.size(), &va));
    EXPECT_EQ(va, dlls.back().base_va + 0x1100);

    g_images = {FakeImage{"x.dll", {{"f", "gone.f"}}, {}, {}}, FakeImage{"x.dll", {}, {{"f", 0x1100}}, {}}};
    dlls = Images();
    EXPECT_TRUE(core::TryResolveViaPreloadedDlls("x.dll", "f", dlls.data(), dlls.size(), &va));
    EXPECT_EQ(va, dlls[1].base_va + 0x1100);

    // A full process: 96 different modules, the export is in the last.
    g_images.clear();
    for (u32 i = 0; i < 96; ++i)
        g_images.push_back(FakeImage{"m" + std::to_string(i) + ".dll", {}, {}, {}});
    g_images.back().code["f"] = 0x1100;
    dlls = Images();
    EXPECT_TRUE(core::TryResolveViaPreloadedDllsAnyName("f", dlls.data(), dlls.size(), &va));
    EXPECT_EQ(va, dlls.back().base_va + 0x1100);
    EXPECT_EQ(g_gave_up, 0u);
}

} // namespace

int main()
{
    TestSameNamedForwardersDoNotMultiply();
    TestHonestLookupsStillResolve();
    EXPECT_EQ(g_warnings, 1u);
    return duetos_host_test::finish_main("pe_forwarder_budget");
}
