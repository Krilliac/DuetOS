// Hosted tests for the launch-time DLL trim (kernel/proc/dll_preload_policy.h
// and the row policy in kernel/proc/spawn.h):
//   - a real PC trims exactly as an emulator does; only `dll-preload=full` maps
//     the whole table;
//   - whatever an image imports is mapped, under its own name, an alias or an
//     API-set contract, including the customdll fixtures;
//   - what a mapped image needs is mapped too, at launch and for a DLL loaded at
//     run time: its imports, its forwarder targets, and what those need;
//   - a side-by-side image cannot make the search for forwarders expensive.

#include "host_test_helper.h"

#include "proc/dll_preload_policy.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// apiset_static.cpp is linked for the real contract table; its boot self-test
// needs these.
namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 v)
{
    std::fprintf(stderr, "Panic(%s): %s 0x%llx\n", sub, msg, static_cast<unsigned long long>(v));
    std::abort();
}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

// A fake image: `file` points at one of these. The three loader calls the
// closure makes read it, so the test decides what each DLL imports.
struct FakeDll
{
    const char* name;
    std::vector<const char*> imports;
    std::vector<const char*> forwarders;
};

namespace duetos::core
{
u32 PeEnumImportDlls(const u8* file, u64, PeImportDllFn fn, void* ctx)
{
    u32 seen = 0;
    for (const char* name : reinterpret_cast<const FakeDll*>(file)->imports)
    {
        ++seen;
        if (!fn(name, ctx))
            break;
    }
    return seen;
}
const char* PeExportsDllName(const PeExports& exports)
{
    return reinterpret_cast<const FakeDll*>(exports.file)->name;
}
u32 g_export_lookups = 0;
bool PeExportLookupOrdinal(const PeExports& exports, u32 ordinal, PeExport& out)
{
    ++g_export_lookups;
    const auto& forwarders = reinterpret_cast<const FakeDll*>(exports.file)->forwarders;
    if (ordinal < exports.base_ordinal || ordinal - exports.base_ordinal >= forwarders.size())
        return false;
    out = PeExport{};
    out.forwarder = forwarders[ordinal - exports.base_ordinal];
    out.is_forwarder = out.forwarder != nullptr;
    return true;
}
bool IsApiSetContract(const char* dll_name)
{
    return std::strncmp(dll_name, "api-ms-win-", 11) == 0;
}
namespace
{
bool DllNameEqCI(const char* a, const char* b)
{
    return detail::DllNameStemEqCi(a, b);
}
#include "dll_preload_policy_delay_hmod.inc"
} // namespace
} // namespace duetos::core

namespace
{

using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::core;

constexpr u8 kBlob[1] = {0};
constexpr PreloadEntry kTable[] = {
    {"kernel32.dll", kBlob, 1, true},   {"opengl32.dll", kBlob, 1, false},  {"dnsapi.dll", kBlob, 1, false},
    {"xinput1_4.dll", kBlob, 1, false}, {"customdll.dll", kBlob, 1, false}, {"steam_api64.dll", kBlob, 1, false},
    {"shcore.dll", kBlob, 1, false},
};
constexpr u64 kCount = sizeof(kTable) / sizeof(kTable[0]);

void TestTrimIsNotAnEmulatorPrivilege()
{
    EXPECT_TRUE(DllPreloadTrims(/*full_list=*/false));
    EXPECT_FALSE(DllPreloadTrims(/*full_list=*/true));
}

void TestImportNamesReachTheirRow()
{
    bool wanted[kCount] = {};
    EXPECT_EQ(MarkPreloadRowsForImport(kTable, kCount, "OPENGL32", wanted), 1U); // case, no suffix
    EXPECT_TRUE(wanted[1]);
    EXPECT_EQ(MarkPreloadRowsForImport(kTable, kCount, "opengl32.dll", wanted), 0U);    // already marked
    EXPECT_EQ(MarkPreloadRowsForImport(kTable, kCount, "xinput9_1_0.dll", wanted), 1U); // alias
    EXPECT_TRUE(wanted[3]);
    EXPECT_EQ(MarkPreloadRowsForImport(kTable, kCount, "api-ms-win-shcore-scaling-l1-1-1.dll", wanted), 1U);
    EXPECT_TRUE(wanted[6]);
    EXPECT_EQ(MarkPreloadRowsForImport(kTable, kCount, "nosuch.dll", wanted), 0U);
    EXPECT_FALSE(wanted[2]);
    EXPECT_EQ(MarkPreloadRowsForImport(kTable, kCount, nullptr, wanted), 0U);
}

void TestForwarderModule()
{
    char out[16];
    EXPECT_TRUE(ForwarderModule("OPENGL32.wglCreateContext", out, sizeof(out)));
    EXPECT_TRUE(detail::DllNameStemEqCi(out, "opengl32.dll"));
    EXPECT_TRUE(ForwarderModule("hid.#12", out, sizeof(out)));
    EXPECT_TRUE(detail::DllNameStemEqCi(out, "hid"));
    EXPECT_FALSE(ForwarderModule("nodot", out, sizeof(out)));
    EXPECT_FALSE(ForwarderModule(".Func", out, sizeof(out)));
    EXPECT_FALSE(ForwarderModule("a-module-name-over-the-cap.Func", out, sizeof(out)));
    EXPECT_FALSE(ForwarderModule(nullptr, out, sizeof(out)));
}

void TestImportedRowsAreMapped()
{
    // Trimmed: essential rows and direct imports before side-by-side, every
    // other import after it. The fixtures are ordinary rows.
    for (const PreloadEntry& row : kTable)
    {
        if (IsSteamShimDllName(row.name))
            continue; // own policy, pinned by test_jit_wx_steam_mui
        EXPECT_EQ(ShouldPreloadCuratedEntryBeforeSxs(row.name, row.essential, true, false, false), row.essential);
        EXPECT_TRUE(ShouldPreloadCuratedEntryBeforeSxs(row.name, row.essential, true, false, true));
        EXPECT_EQ(ShouldDemandLoadCuratedEntryPostSxs(row.name, row.essential, true, false, false, false, true),
                  !row.essential);
        EXPECT_FALSE(ShouldDemandLoadCuratedEntryPostSxs(row.name, row.essential, true, false, true, false, true));
        // Full list: everything before side-by-side, nothing left for later.
        EXPECT_TRUE(ShouldPreloadCuratedEntryBeforeSxs(row.name, row.essential, false, false, false));
        EXPECT_FALSE(ShouldDemandLoadCuratedEntryPostSxs(row.name, row.essential, false, false, false, false, true));
    }
}

void TestFindBuiltinDll()
{
    const auto name_of = [](const char* name)
    {
        const PreloadEntry* row = FindBuiltinDll(kTable, kCount, name);
        return std::string(row != nullptr ? row->name : "");
    };
    EXPECT_TRUE(name_of("OpenGL32") == "opengl32.dll");
    EXPECT_TRUE(name_of("xinput9_1_0.dll") == "xinput1_4.dll");                   // alias
    EXPECT_TRUE(name_of("api-ms-win-shcore-scaling-l1-1-1.dll") == "shcore.dll"); // API set
    EXPECT_TRUE(name_of("nosuch.dll").empty());
    EXPECT_TRUE(name_of("api-ms-win-nosuch-l1-1-0.dll").empty());
    EXPECT_TRUE(FindBuiltinDll(kTable, kCount, nullptr) == nullptr);
    constexpr PreloadEntry kEmpty[] = {{"gdiplus.dll", kBlob, 0, false}}; // blob not built
    EXPECT_TRUE(FindBuiltinDll(kEmpty, 1, "gdiplus.dll") == nullptr);
}

void TestBuiltinDllComesFirst()
{
    const BuiltinDllNames names{kTable, kCount, /*steam_shim_preferred=*/false};
    EXPECT_TRUE(BuiltinDllComesFirst("DNSAPI", &names));
    EXPECT_TRUE(BuiltinDllComesFirst("kernel32.dll", &names));
    EXPECT_FALSE(BuiltinDllComesFirst("nosuch.dll", &names));
    EXPECT_FALSE(BuiltinDllComesFirst("xinput9_1_0.dll", &names)); // an alias: the program's file is the real one
    EXPECT_FALSE(BuiltinDllComesFirst("steam_api64.dll", &names));
    const BuiltinDllNames steam{kTable, kCount, /*steam_shim_preferred=*/true};
    EXPECT_TRUE(BuiltinDllComesFirst("steam_api64.dll", &steam));
    constexpr PreloadEntry kEmpty[] = {{"gdiplus.dll", kBlob, 0, false}}; // blob not built
    const BuiltinDllNames empty{kEmpty, 1, false};
    EXPECT_FALSE(BuiltinDllComesFirst("gdiplus.dll", &empty));
    EXPECT_FALSE(BuiltinDllComesFirst(nullptr, &names));
    EXPECT_FALSE(BuiltinDllComesFirst("dnsapi.dll", nullptr));
}

// The images of one process, and a loader that knows a FakeDll per table row.
struct FakeProcess
{
    DllImage images[8] = {};
    u64 count = 0;
    std::vector<std::string> mapped;

    void Add(const FakeDll& dll)
    {
        DllImage& image = images[count++];
        image.file = reinterpret_cast<const u8*>(&dll);
        image.file_len = 1;
        image.has_exports = true;
        image.exports.file = image.file;
        image.exports.base_ordinal = 5;
        image.exports.num_funcs = static_cast<u32>(dll.forwarders.size());
    }

    bool MapNeeded(const std::vector<FakeDll>& builtins, u64 first, const char* broken = "")
    {
        PreloadRows rows{};
        return MapNeededBuiltinDlls(kTable, kCount, images, count, first, rows,
                                    [&](u64 row)
                                    {
                                        mapped.push_back(kTable[row].name);
                                        if (std::strcmp(kTable[row].name, broken) == 0)
                                            return false;
                                        for (const FakeDll& dll : builtins)
                                        {
                                            if (std::strcmp(dll.name, kTable[row].name) == 0)
                                                Add(dll);
                                        }
                                        return true;
                                    });
    }
};

void TestRuntimeLoadMapsWhatThePluginNeeds()
{
    const std::vector<FakeDll> builtins = {
        {"opengl32.dll", {"kernel32.dll", "dnsapi.dll"}, {}}, // needs another row the launch left out
        {"dnsapi.dll", {"KERNEL32.dll"}, {nullptr, "xinput1_4.XInputGetState"}},
        {"xinput1_4.dll", {"opengl32.dll"}, {}}, // a cycle ends
        {"shcore.dll", {}, {}},
    };
    const FakeDll kernel32{"KERNEL32.dll", {}, {}};
    const FakeDll host_only{"other.dll", {"shcore.dll"}, {}};
    const FakeDll plugin{"plugin.dll", {"kernel32.dll", "OPENGL32", "unknown.dll"}, {}};

    FakeProcess process;
    process.Add(kernel32);
    process.Add(host_only);
    process.Add(plugin);
    EXPECT_TRUE(process.MapNeeded(builtins, /*first=*/2));
    // Each once, kernel32 not again, and nothing for the image before `first`.
    EXPECT_TRUE(process.mapped == (std::vector<std::string>{"opengl32.dll", "dnsapi.dll", "xinput1_4.dll"}));
    EXPECT_EQ(process.count, 6U);

    // A dependency that cannot be mapped ends the load.
    FakeProcess failing;
    failing.Add(kernel32);
    failing.Add(plugin);
    EXPECT_FALSE(failing.MapNeeded(builtins, /*first=*/1, "dnsapi.dll"));
    EXPECT_TRUE(failing.mapped == (std::vector<std::string>{"opengl32.dll", "dnsapi.dll"}));

    // A plugin that needs nothing new maps nothing.
    FakeProcess plain;
    plain.Add(kernel32);
    plain.Add(kernel32);
    EXPECT_TRUE(plain.MapNeeded(builtins, /*first=*/1));
    EXPECT_TRUE(plain.mapped.empty());
}

void TestAnUnloadingDllIsNotPresent()
{
    // A plugin's DLL_PROCESS_DETACH loads another plugin that needs the same
    // built-in DLL. The mapped copy is about to be unmapped and the binder
    // skips it, so a new one has to be mapped.
    const std::vector<FakeDll> builtins = {{"dnsapi.dll", {}, {}}};
    const FakeDll plugin{"plugin.dll", {"dnsapi.dll"}, {}};
    FakeProcess process;
    process.Add(builtins[0]);
    process.Add(plugin);
    process.images[0].state = DllLifecycleState::Unloading;
    EXPECT_TRUE(process.MapNeeded(builtins, /*first=*/1));
    EXPECT_TRUE(process.mapped == (std::vector<std::string>{"dnsapi.dll"}));
    EXPECT_EQ(process.count, 3U);

    // The new copy counts from then on.
    process.mapped.clear();
    process.Add(plugin);
    EXPECT_TRUE(process.MapNeeded(builtins, /*first=*/3));
    EXPECT_TRUE(process.mapped.empty());

    // The handle a delay-load import keeps is the new copy's too.
    process.images[0].base_va = 0x1000000;
    process.images[2].base_va = 0x2000000;
    EXPECT_EQ(FindPreloadedDllBaseForDelayHmod("dnsapi.dll", process.images, process.count), 0x2000000ULL);
}

void TestForwarderWalkIsBounded()
{
    // Resolving one forwarder reads up to every section header. The largest
    // export table with the 96 sections Windows accepts is followed to its end.
    FakeDll proxy{"proxy.dll", {}, std::vector<const char*>(duetos::core::kPeExportsMax, nullptr)};
    proxy.forwarders.back() = "dnsapi.DnsQuery_A";
    FakeProcess process;
    process.Add(proxy);
    process.images[0].exports.section_count = 96;
    PreloadRows rows{};
    MarkPreloadRowsForImage(kTable, kCount, process.images[0], rows);
    EXPECT_TRUE(rows.wanted[2]);

    // One built to be slow is not.
    process.images[0].exports.section_count = 0xFFFF;
    g_export_lookups = 0;
    MarkPreloadRowsForImage(kTable, kCount, process.images[0], rows);
    EXPECT_TRUE(g_export_lookups != 0 && g_export_lookups <= 256U);
}

// Each name is compared with every row, so a file cannot ask for that once per
// export. Runs of one name cost one comparison and are followed to their end.
void TestForwarderNamesAreBounded()
{
    const auto dnsapi_wanted = [](const FakeDll& dll)
    {
        FakeProcess process;
        process.Add(dll);
        PreloadRows rows{};
        MarkPreloadRowsForImage(kTable, kCount, process.images[0], rows);
        return rows.wanted[2];
    };
    std::vector<const char*> same(duetos::core::kPeExportsMax, "NTDLL.RtlFoo");
    same.back() = "dnsapi.DnsQuery_A";
    EXPECT_TRUE(dnsapi_wanted({"same.dll", {}, same}));

    std::vector<const char*> alternating;
    while (alternating.size() < duetos::core::kPeExportsMax)
        alternating.push_back(alternating.size() % 2 == 0 ? "NTDLL.RtlFoo" : "USER32.Bar");
    // The last name within the bound counts, the first one past it does not.
    alternating[duetos::core::kMaxForwarderNames - 1] = "dnsapi.DnsQuery_A";
    EXPECT_TRUE(dnsapi_wanted({"proxy.dll", {}, alternating}));
    alternating[duetos::core::kMaxForwarderNames - 1] = "KERNEL32.Baz";
    alternating[duetos::core::kMaxForwarderNames] = "dnsapi.DnsQuery_A";
    EXPECT_FALSE(dnsapi_wanted({"slow.dll", {}, alternating}));
}

} // namespace

int main()
{
    TestTrimIsNotAnEmulatorPrivilege();
    TestImportNamesReachTheirRow();
    TestForwarderModule();
    TestImportedRowsAreMapped();
    TestFindBuiltinDll();
    TestBuiltinDllComesFirst();
    TestForwarderWalkIsBounded();
    TestForwarderNamesAreBounded();
    TestRuntimeLoadMapsWhatThePluginNeeds();
    TestAnUnloadingDllIsNotPresent();
    return ::duetos_host_test::finish_main("dll_preload_policy");
}
