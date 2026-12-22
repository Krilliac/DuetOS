// Security guard, PE import check (kernel/security/guard.cpp CheckPeImports).
//
// A program over 16 MiB is loaded with only its first 64 KiB in memory. The
// verdict must come from the import directory of the whole file, not from the
// text that happens to lie in that prefix: a normally linked program is
// allowed, and padding a file does not hide its injection imports.
//
// The function under test is taken verbatim from guard.cpp; the images are
// built here, with .text in front of the import data as linkers place it.
#include "host_test_helper.h"

#include "mm/kheap.h"
#include "security/guard.h"
#if __has_include("security/guard_pe_imports.h")
#include "security/guard_pe_imports.h"
#define HAVE_IMPORT_SUMMARY 1
#else
#define HAVE_IMPORT_SUMMARY 0
#endif
#include "util/string.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::security::ImageDescriptor;
using duetos::security::ImageKind;
using duetos::security::Report;
using duetos::security::Verdict;

namespace
{
bool g_no_memory = false;
int g_live_allocs = 0;
} // namespace

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    if (g_no_memory)
        return nullptr;
    ++g_live_allocs;
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    --g_live_allocs;
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::security
{
using duetos::core::StrLen;
namespace
{
#include "gpi_apis.inc"
#include "gpi_bytes_contain.inc"
#include "gpi_append_finding.inc"
#include "gpi_check_pe_imports.inc"
} // namespace
#include "gpi_summarize.inc"
} // namespace duetos::security

namespace
{

constexpr u64 kPrefix = 64 * 1024;
constexpr u32 kTextRva = 0x1000;

struct Dll
{
    std::string name;
    std::vector<std::string> functions;
};

struct Spec
{
    bool pe32 = false;
    bool dll_image = false;
    u32 text_bytes = 0x200;
    std::vector<Dll> imports;
    std::vector<Dll> delay_imports;
    std::string text_note; // placed at the start of .text, inside the prefix
    bool only_first_thunk = false;
    bool names_descending = false; // the first function's name lies last
    u32 split_names = 0;           // every other name lies this many bytes further on
    u32 share_first = 0;           // this many more descriptors name the first DLL's table
};

void Put16(std::vector<u8>& f, u64 off, u32 v)
{
    f[off] = static_cast<u8>(v);
    f[off + 1] = static_cast<u8>(v >> 8);
}
void Put32(std::vector<u8>& f, u64 off, u32 v)
{
    Put16(f, off, v & 0xFFFF);
    Put16(f, off + 2, v >> 16);
}
u32 AlignUp(u32 v, u32 a)
{
    return (v + a - 1) & ~(a - 1);
}

constexpr u64 kOpt = 0x80 + 24;

u64 DirEntry(const Spec& spec, u32 index)
{
    return kOpt + (spec.pe32 ? 96 : 112) + index * 8;
}
u64 SectionHeader(const Spec& spec, u32 index)
{
    return kOpt + (spec.pe32 ? 0xE0 : 0xF0) + index * 40;
}

// Import data at `rva`: descriptors, thunk arrays, names.
std::vector<u8> BuildTable(const Spec& spec, const std::vector<Dll>& dlls, u32 rva, bool delay, u32* dir_size)
{
    const u32 stride = delay ? 32 : 20;
    const u32 ent = spec.pe32 ? 4 : 8;
    std::vector<u8> out((dlls.size() + spec.share_first + 1) * stride);
    *dir_size = static_cast<u32>(out.size());
    for (std::size_t d = 0; d < dlls.size(); ++d)
    {
        const u32 name_at = static_cast<u32>(out.size());
        out.insert(out.end(), dlls[d].name.begin(), dlls[d].name.end());
        out.push_back(0);
        out.resize(AlignUp(static_cast<u32>(out.size()), 8));
        const u32 thunks_at = static_cast<u32>(out.size());
        const std::size_t count = dlls[d].functions.size();
        out.resize(out.size() + (count + 1) * ent);
        std::vector<std::size_t> order; // of the names in the file
        for (std::size_t i = 0; i < count; ++i)
            order.push_back(spec.names_descending ? count - 1 - i : i);
        if (spec.split_names != 0)
            std::stable_partition(order.begin(), order.end(), [](std::size_t i) { return i % 2 == 0; });
        for (std::size_t n = 0; n < count; ++n)
        {
            const std::size_t i = order[n];
            if (spec.split_names != 0 && n == (count + 1) / 2)
                out.resize(out.size() + spec.split_names);
            const std::string& fn = dlls[d].functions[i];
            if (fn[0] == '#') // by ordinal
            {
                Put32(out, thunks_at + i * ent,
                      static_cast<u32>(std::atoi(fn.c_str() + 1)) | (ent == 4 ? 0x80000000u : 0));
                if (ent == 8)
                    Put32(out, thunks_at + i * ent + 4, 0x80000000u);
                continue;
            }
            Put32(out, thunks_at + i * ent, rva + static_cast<u32>(out.size()));
            out.push_back(0); // hint
            out.push_back(0);
            out.insert(out.end(), fn.begin(), fn.end());
            out.push_back(0);
            if ((out.size() & 1) != 0)
                out.push_back(0);
        }
        const u64 at = d * stride;
        if (delay)
        {
            Put32(out, at, 1); // RVA form
            Put32(out, at + 4, rva + name_at);
            Put32(out, at + 12, rva + thunks_at); // IAT
            Put32(out, at + 16, rva + thunks_at); // INT
        }
        else
        {
            Put32(out, at, spec.only_first_thunk ? 0 : rva + thunks_at);
            Put32(out, at + 12, rva + name_at);
            Put32(out, at + 16, rva + thunks_at);
        }
    }
    for (u32 i = 0; i < spec.share_first; ++i)
        std::memcpy(out.data() + (dlls.size() + i) * stride, out.data(), stride);
    return out;
}

std::vector<u8> Build(const Spec& spec)
{
    const u32 text_raw = AlignUp(spec.text_bytes, 0x200);
    const u32 data_rva = kTextRva + AlignUp(text_raw, 0x1000);
    std::vector<u8> data(0x20, 0);
    u32 imp_size = 0;
    u32 delay_size = 0;
    u32 imp_rva = 0;
    u32 delay_rva = 0;
    if (!spec.imports.empty())
    {
        imp_rva = data_rva + static_cast<u32>(data.size());
        const std::vector<u8> t = BuildTable(spec, spec.imports, imp_rva, false, &imp_size);
        data.insert(data.end(), t.begin(), t.end());
        data.resize(AlignUp(static_cast<u32>(data.size()), 16));
    }
    if (!spec.delay_imports.empty())
    {
        delay_rva = data_rva + static_cast<u32>(data.size());
        const std::vector<u8> t = BuildTable(spec, spec.delay_imports, delay_rva, true, &delay_size);
        data.insert(data.end(), t.begin(), t.end());
    }
    data.resize(AlignUp(static_cast<u32>(data.size()), 0x200));

    std::vector<u8> f(0x400 + text_raw, 0);
    f[0] = 'M';
    f[1] = 'Z';
    Put32(f, 0x3C, 0x80);
    f[0x80] = 'P';
    f[0x81] = 'E';
    Put16(f, 0x84, spec.pe32 ? 0x14C : 0x8664);
    Put16(f, 0x86, 2);
    Put16(f, 0x94, spec.pe32 ? 0xE0 : 0xF0);
    Put16(f, 0x96, spec.dll_image ? 0x2022 : 0x0022);
    Put16(f, kOpt, spec.pe32 ? 0x10B : 0x20B);
    Put32(f, kOpt + (spec.pe32 ? 28 : 24), 0x400000);
    Put32(f, kOpt + 56, data_rva + AlignUp(static_cast<u32>(data.size()), 0x1000));
    Put32(f, kOpt + 60, 0x400);
    Put32(f, kOpt + (spec.pe32 ? 92 : 108), 16);
    Put32(f, DirEntry(spec, 1), imp_rva);
    Put32(f, DirEntry(spec, 1) + 4, imp_size);
    Put32(f, DirEntry(spec, 13), delay_rva);
    Put32(f, DirEntry(spec, 13) + 4, delay_size);
    const u32 sections[2][4] = {
        {text_raw, kTextRva, text_raw, 0x400},
        {static_cast<u32>(data.size()), data_rva, static_cast<u32>(data.size()), 0x400 + text_raw}};
    for (u32 i = 0; i < 2; ++i)
        for (u32 w = 0; w < 4; ++w)
            Put32(f, SectionHeader(spec, i) + 8 + w * 4, sections[i][w]);
    std::memcpy(f.data() + 0x400, spec.text_note.data(), spec.text_note.size());
    f.insert(f.end(), data.begin(), data.end());
    return f;
}

// Cut the section that holds the import data in two at `at`: the second part
// becomes a section of its own at the next address. The mapped image is the
// same, but in the file `gap` other bytes lie between the parts.
std::vector<u8> SplitDataSection(const Spec& spec, std::vector<u8> f, u32 at, u32 gap)
{
    const u32 text_raw = AlignUp(spec.text_bytes, 0x200);
    const u32 data_rva = kTextRva + AlignUp(text_raw, 0x1000);
    const u32 data_off = 0x400 + text_raw;
    const u32 rest = static_cast<u32>(f.size()) - data_off - at;
    f.insert(f.begin() + data_off + at, gap, u8{'x'});
    Put16(f, 0x86, 3);
    Put32(f, SectionHeader(spec, 1) + 8, at);
    Put32(f, SectionHeader(spec, 1) + 16, at);
    const u32 second[4] = {rest, data_rva + at, rest, data_off + at + gap};
    for (u32 w = 0; w < 4; ++w)
        Put32(f, SectionHeader(spec, 2) + 8 + w * 4, second[w]);
    return f;
}

struct File
{
    const std::vector<u8>* bytes;
    u64 bytes_read = 0;
    u64 fail_from = ~u64{0};
};

bool ReadFile(void* ctx, u64 offset, void* dst, u64 len)
{
    auto* f = static_cast<File*>(ctx);
    if (offset >= f->fail_from || offset > f->bytes->size() || len > f->bytes->size() - offset)
        return false;
    f->bytes_read += len;
    std::memcpy(dst, f->bytes->data() + offset, len);
    return true;
}

Verdict GateWhole(const std::vector<u8>& f)
{
    const ImageDescriptor desc{ImageKind::WindowsPE, "small.exe", f.data(), f.size()};
    Report r{};
    return duetos::security::CheckPeImports(desc, r);
}

// As the loader gates a streamed image: a 64 KiB prefix and a way to read the
// rest. An older guard knows only the prefix.
Verdict GateStreamed(const std::vector<u8>& f, u64* bytes_read = nullptr, u64 fail_from = ~u64{0})
{
    const std::vector<u8> prefix(f.begin(), f.begin() + static_cast<long>(f.size() < kPrefix ? f.size() : kPrefix));
    File file{&f, 0, fail_from};
    ImageDescriptor desc{ImageKind::WindowsPE, "big.exe", prefix.data(), prefix.size()};
#if HAVE_IMPORT_SUMMARY
    duetos::security::PeImportSummary summary{};
    duetos::security::GuardSummarizePeImports(prefix.data(), prefix.size(), f.size(), &ReadFile, &file, &summary);
    desc.pe_imports = &summary;
#endif
    Report r{};
    const Verdict v = duetos::security::CheckPeImports(desc, r);
    if (bytes_read != nullptr)
        *bytes_read = file.bytes_read;
    EXPECT_EQ(g_live_allocs, 0);
    return v;
}

const std::vector<Dll> kOrdinary = {{"KERNEL32.dll", {"ExitProcess", "#7", "CreateFileW"}},
                                    {"USER32.dll", {"MessageBoxW"}}};
const std::vector<Dll> kInjection = {{"USER32.dll", {"MessageBoxW"}},
                                     {"KERNEL32.dll", {"OpenProcess", "WriteProcessMemory", "CreateRemoteThread"}}};

void TestStreamedOrdinaryProgram()
{
    for (const bool pe32 : {false, true})
        for (const bool only_iat : {false, true})
        {
            Spec s{};
            s.pe32 = pe32;
            s.only_first_thunk = only_iat;
            s.text_bytes = 1024 * 1024;
            s.imports = kOrdinary;
            EXPECT_TRUE(GateStreamed(Build(s)) == Verdict::Allow);
        }
}

void TestStreamedInjectionImports()
{
    for (const bool pe32 : {false, true})
        for (const char* note : {"", "kernel32.dll"})
        {
            Spec s{};
            s.pe32 = pe32;
            s.text_bytes = 1024 * 1024;
            s.imports = kInjection;
            s.text_note = note;
            EXPECT_TRUE(GateStreamed(Build(s)) == Verdict::Deny);

            // The same through the delay-import table.
            s.imports = kOrdinary;
            s.delay_imports = kInjection;
            EXPECT_TRUE(GateStreamed(Build(s)) == Verdict::Deny);

            // Two of the family, not the pair.
            s.delay_imports.clear();
            s.imports = {{"KERNEL32.dll", {"VirtualAllocEx", "ExitProcess", "SetThreadContext"}}};
            EXPECT_TRUE(GateStreamed(Build(s)) == Verdict::Warn);
            // The A/W forms count as the family name, as the text search has it.
            s.imports = {{"USER32.dll", {"SetWindowsHookExW"}}, {"KERNEL32.dll", {"QueueUserAPC"}}};
            EXPECT_TRUE(GateStreamed(Build(s)) == Verdict::Warn);
        }
}

Dll ManyFunctions(const std::string& name, int count, const std::string& prefix)
{
    Dll dll{name, {}};
    for (int i = 0; i < count; ++i)
        dll.functions.push_back(prefix + std::to_string(i));
    return dll;
}

// The check reads a 150 MiB file's import data, not the file, whichever way
// round the linker laid the names out.
void TestStreamedReadVolume()
{
    for (const bool descending : {false, true})
    {
        Spec s{};
        s.text_bytes = 8 * 1024 * 1024;
        s.names_descending = descending;
        for (int d = 0; d < 20; ++d)
            s.imports.push_back(ManyFunctions("library" + std::to_string(d) + ".dll", 400, "SomeExportedFunctionName"));
        u64 bytes_read = 0;
        EXPECT_TRUE(GateStreamed(Build(s), &bytes_read) == Verdict::Allow);
        EXPECT_TRUE(bytes_read < 4 * 1024 * 1024);
    }
}

// Qt programs import more than 2048 functions from one DLL. The verdict is
// the same whether the file is held whole or streamed.
void TestManyFunctionsFromOneDll()
{
    for (const bool pe32 : {false, true})
        for (const bool delay : {false, true})
            for (const int count : {2054, 9000})
            {
                Spec s{};
                s.pe32 = pe32;
                s.text_bytes = 1024 * 1024;
                s.imports = kOrdinary;
                (delay ? s.delay_imports : s.imports).push_back(ManyFunctions("Qt6Widgets.dll", count, "f"));
                const std::vector<u8> f = Build(s);
                EXPECT_TRUE(GateWhole(f) == Verdict::Allow);
                EXPECT_TRUE(GateStreamed(f) == Verdict::Allow);
            }
}

// A crafted file cannot buy unbounded work in front of the guard's decision.
// Every way to do so ends as "cannot be read": Warn, never Allow.
void TestCraftedTablesAreBounded()
{
    // 127 descriptors share one table whose names alternate between two
    // places, further apart than any read-ahead covers.
    Spec s{};
    s.text_bytes = 1024 * 1024;
    s.imports = {ManyFunctions("a.dll", 2047, "f")};
    s.split_names = 256 * 1024;
    s.share_first = 126;
    u64 bytes_read = 0;
    EXPECT_TRUE(GateStreamed(Build(s), &bytes_read) == Verdict::Warn);
    EXPECT_TRUE(bytes_read <= 16 * 1024 * 1024);

    // The same with the names together: little to read, 260000 names to look at.
    s.split_names = 0;
    EXPECT_TRUE(GateStreamed(Build(s), &bytes_read) == Verdict::Warn);
    EXPECT_TRUE(bytes_read <= 16 * 1024 * 1024);

    // 1500 section headers to search for every name.
    s.share_first = 0;
    std::vector<u8> f = Build(s);
    EXPECT_TRUE(GateStreamed(f) == Verdict::Allow);
    Put16(f, 0x86, 1500);
    EXPECT_TRUE(GateStreamed(f) == Verdict::Warn);
}

// The offset of `name` in the section that holds the import data.
u32 NameInData(const Spec& spec, const std::vector<u8>& f, const std::string& name)
{
    const auto found = std::search(f.begin(), f.end(), name.begin(), name.end());
    EXPECT_TRUE(found != f.end());
    return static_cast<u32>(found - f.begin()) - 0x400 - AlignUp(spec.text_bytes, 0x200);
}

// The loader reads a name from the mapped image, where the next section
// follows without a gap. A name that runs from one section into the next must
// not be judged by its first half.
void TestNameAcrossTwoSections()
{
    for (const bool pe32 : {false, true})
    {
        Spec s{};
        s.pe32 = pe32;
        s.text_bytes = 1024 * 1024;
        s.imports = kInjection;
        const std::vector<u8> f = Build(s);
        const u32 name_at = NameInData(s, f, "CreateRemoteThread");
        for (u32 letters = 0; letters < 24; ++letters)
        {
            const bool split = letters > 0 && letters < 19; // 18 letters and the NUL
            std::vector<u8> cut = SplitDataSection(s, f, name_at + letters, 0x200);
            EXPECT_TRUE(GateStreamed(cut) == (split ? Verdict::Warn : Verdict::Deny));

            // The first section has file data for the rest of the name too,
            // but the second one lies over it.
            Put32(cut, SectionHeader(s, 1) + 8, name_at + letters + 0x100);
            Put32(cut, SectionHeader(s, 1) + 16, name_at + letters + 0x100);
            EXPECT_TRUE(GateStreamed(cut) == (letters < 19 ? Verdict::Warn : Verdict::Deny));
        }
    }
}

// The file data of a section may end with the last letter of a name: memory
// is zero behind it, so the name is complete there.
void TestNameAtTheEndOfTheFileData()
{
    Spec s{};
    s.text_bytes = 1024 * 1024;
    s.imports = {{"KERNEL32.dll", {"WriteProcessMemory", "CreateRemoteThread"}}};
    std::vector<u8> f = Build(s);
    Put32(f, SectionHeader(s, 1) + 16, NameInData(s, f, "CreateRemoteThread") + 18);
    EXPECT_TRUE(GateStreamed(f) == Verdict::Deny);

    s.imports = {{"KERNEL32.dll", {"WriteProcessMemory", "ExitProcess"}}};
    f = Build(s);
    Put32(f, SectionHeader(s, 1) + 16, NameInData(s, f, "ExitProcess") + 11);
    EXPECT_TRUE(GateStreamed(f) == Verdict::Allow);
}

// Import data that cannot be read is never "nothing suspicious".
void TestUnreadableImportData()
{
    Spec s{};
    s.imports = kOrdinary;
    s.text_note = "kernel32.dll";
    for (const u32 text : {0x200u, 1024u * 1024u})
    {
        s.text_bytes = text;
        const std::vector<u8> good = Build(s);

        std::vector<u8> f = good;
        Put32(f, DirEntry(s, 1), 0x7F000000); // directory outside every section
        EXPECT_TRUE(GateStreamed(f) == Verdict::Warn);
        EXPECT_TRUE(GateWhole(f) == Verdict::Warn);

        f = good;
        f.resize(f.size() - 0x200); // section data cut off
        EXPECT_TRUE(GateStreamed(f) == Verdict::Warn);
        EXPECT_TRUE(GateWhole(f) == Verdict::Warn);

        f = good;
        Put32(f, SectionHeader(s, 0) + 8, 0x7000000); // .text now covers the import data's addresses too
        EXPECT_TRUE(GateStreamed(f) == Verdict::Warn);

        f = good;
        Put32(f, 0x3C, 0xFFFFFFF0); // no PE header
        EXPECT_TRUE(GateWhole(f) == Verdict::Warn);
    }
    s.text_bytes = 1024 * 1024;
    const std::vector<u8> f = Build(s);
    EXPECT_TRUE(GateStreamed(f, nullptr, kPrefix) == Verdict::Warn); // read error
    g_no_memory = true;
    EXPECT_TRUE(GateStreamed(f) == Verdict::Warn);
    g_no_memory = false;
}

void TestWholeImages()
{
    Spec s{};
    s.imports = {{"KERNEL32.DLL", {"ExitProcess"}}};
    EXPECT_TRUE(GateWhole(Build(s)) == Verdict::Allow);
    s.imports = {{"mylib", {"#1"}}}; // a name without an extension is still an import
    EXPECT_TRUE(GateWhole(Build(s)) == Verdict::Allow);

    // No import directory: text that says ".dll" is not an import.
    s.imports.clear();
    s.text_note = "kernel32.dll";
    EXPECT_TRUE(GateWhole(Build(s)) == Verdict::Warn);

    // A leaf DLL has no imports and is ordinary. The old text rule stays the
    // test there: its own export name is in the file.
    s.dll_image = true;
    EXPECT_TRUE(GateWhole(Build(s)) == Verdict::Allow);
    s.text_note = "";
    EXPECT_TRUE(GateWhole(Build(s)) == Verdict::Warn);

    // The text search stays for whole images: it also sees names a program
    // passes to GetProcAddress.
    s.dll_image = false;
    s.imports = kOrdinary;
    s.text_note = "CreateRemoteThread WriteProcessMemory";
    EXPECT_TRUE(GateWhole(Build(s)) == Verdict::Deny);
    s.text_note = "";
    s.imports = kInjection;
    EXPECT_TRUE(GateWhole(Build(s)) == Verdict::Deny);
}

// Damaged headers and tables: ASan and UBSan watch, and the walk must end.
void TestDamagedImages()
{
    u32 rng = 0x1234567;
    for (int round = 0; round < 4000; ++round)
    {
        Spec s{};
        s.pe32 = (round & 1) != 0;
        s.text_bytes = (round & 2) != 0 ? 0x200 : 0x20000;
        s.imports = kInjection;
        s.delay_imports = kOrdinary;
        std::vector<u8> f = Build(s);
        const u64 data = f.size() - 0x400;
        for (int k = 0; k < 6; ++k)
        {
            rng = rng * 1664525u + 1013904223u;
            const u64 at = (rng >> 28) < 8 ? (rng >> 8) % 0x400 : data + (rng >> 8) % 0x400;
            f[at] = static_cast<u8>((rng & 4) != 0 ? 0xFF : rng >> 3);
        }
        if ((round & 0x1C) == 0)
            f.resize(f.size() - (rng >> 8) % f.size());
        (void)GateWhole(f);
        (void)GateStreamed(f);
    }
}

} // namespace

int main()
{
    TestStreamedOrdinaryProgram();
    TestStreamedInjectionImports();
    TestStreamedReadVolume();
    TestManyFunctionsFromOneDll();
    TestCraftedTablesAreBounded();
    TestNameAcrossTwoSections();
    TestNameAtTheEndOfTheFileData();
    TestUnreadableImportData();
    TestWholeImages();
    TestDamagedImages();
    return ::duetos_host_test::finish_main("guard_pe_imports");
}
