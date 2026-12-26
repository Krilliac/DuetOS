// The export lookup of kernel/loader/pe_exports.cpp over a name table with
// entries that point nowhere. GetProcAddress runs hundreds of lookups under a
// spinlock and the file is the program's own, so a damaged table may not cost
// more than a sound one; one bad entry must not hide the others either.
#include "host_test_helper.h"

#include "loader/pe_exports.h"
#include "log/klog.h"

#include <cstdio>
#include <cstring>
#include <memory>
#include <set>
#include <vector>

using namespace duetos;

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace
{
void Put16(std::vector<u8>& f, std::size_t at, u32 v)
{
    f[at] = static_cast<u8>(v);
    f[at + 1] = static_cast<u8>(v >> 8);
}
void Put32(std::vector<u8>& f, std::size_t at, u32 v)
{
    Put16(f, at, v & 0xFFFFu);
    Put16(f, at + 2, v >> 16);
}

constexpr u32 kCodeRva = 0x1000;
constexpr u32 kBadRva = 0xFFFFF000u; // in no section
constexpr std::size_t kNameBytes = 8;

// A DLL that exports "n00000", "n00001", ... in order, each at its own RVA,
// whose one section maps file offsets to equal RVAs. The names in `bad` have
// an RVA that points nowhere.
struct Dll
{
    std::unique_ptr<u8[]> file;
    core::PeExports exports{};

    Dll(u32 names, const std::set<u32>& bad)
    {
        constexpr u32 kDir = 0x400;
        const u32 funcs = 0x800;
        const u32 name_table = funcs + names * 4;
        const u32 ordinals = name_table + names * 4;
        const u32 strings = ordinals + names * 2;
        const u32 size = strings + names * static_cast<u32>(kNameBytes) + 16;
        std::vector<u8> f(size, 0);
        f[0] = 'M';
        f[1] = 'Z';
        Put32(f, 0x3C, 0x80);
        f[0x80] = 'P';
        f[0x81] = 'E';
        Put16(f, 0x84, 0x8664);
        Put16(f, 0x86, 1);      // one section
        Put16(f, 0x94, 240);    // SizeOfOptionalHeader
        Put16(f, 0x96, 0x2022); // DLL
        const std::size_t opt = 0x98;
        Put16(f, opt, 0x20B);
        Put32(f, opt + 32, 0x1000); // SectionAlignment
        Put32(f, opt + 36, 0x200);  // FileAlignment
        Put32(f, opt + 56, 0x1000000);
        Put32(f, opt + 60, 0x200);
        Put32(f, opt + 108, 16);
        Put32(f, opt + 112, kDir);
        Put32(f, opt + 116, 40);
        const std::size_t sec = opt + 240;
        std::memcpy(&f[sec], ".rdata", 6);
        Put32(f, sec + 8, size - 0x200);
        Put32(f, sec + 12, 0x200);
        Put32(f, sec + 16, size - 0x200);
        Put32(f, sec + 20, 0x200);
        Put32(f, kDir + 16, 1); // ordinal base
        Put32(f, kDir + 20, names);
        Put32(f, kDir + 24, names);
        Put32(f, kDir + 28, funcs);
        Put32(f, kDir + 32, name_table);
        Put32(f, kDir + 36, ordinals);
        for (u32 i = 0; i < names; ++i)
        {
            char name[kNameBytes];
            (void)std::snprintf(name, sizeof(name), "n%05u", i);
            std::memcpy(&f[strings + i * kNameBytes], name, sizeof(name));
            Put32(f, funcs + i * 4, kCodeRva + i);
            Put32(f, name_table + i * 4, bad.count(i) != 0 ? kBadRva : strings + i * static_cast<u32>(kNameBytes));
            Put16(f, ordinals + i * 2, i);
        }
        file.reset(new u8[size]);
        std::memcpy(file.get(), f.data(), size);
        EXPECT_TRUE(core::PeParseExports(file.get(), size, exports) == core::PeExportStatus::Ok);
    }
    // The RVA that name number `i` resolves to, 0 for "not found".
    u32 Find(u32 i) const
    {
        char name[kNameBytes];
        (void)std::snprintf(name, sizeof(name), "n%05u", i);
        core::PeExport e{};
        return core::PeExportLookupName(exports, name, e) ? e.rva : 0;
    }
};

// Up to a few unreadable names, anywhere: all the others are still found.
void TestBadNamesHideNothing()
{
    for (const u32 names : {1u, 2u, 3u, 7u, 8u, 100u})
    {
        std::vector<std::set<u32>> cases = {
            {}, {0u}, {names / 2}, {names - 1}, {names / 2, names / 2 + 1}, {0u, names - 1}};
        std::set<u32> run;
        for (u32 i = 30; i < 60; ++i)
            run.insert(i);
        if (names == 100u)
            cases.push_back(run);
        for (const std::set<u32>& bad : cases)
        {
            const Dll dll(names, bad);
            u32 wrong = 0;
            for (u32 i = 0; i < names; ++i)
                wrong += dll.Find(i) == (bad.count(i) != 0 ? 0u : kCodeRva + i) ? 0u : 1u;
            EXPECT_EQ(wrong, 0u);
            EXPECT_EQ(dll.Find(names), 0u);
            EXPECT_EQ(dll.Find(99999), 0u);
        }
    }
}

// A table of the largest size in which almost every name is unreadable: the
// lookup gives up instead of looking at all 65536.
void TestAHostileTableIsGivenUpOn()
{
    constexpr u32 kNames = 65536;
    std::set<u32> bad;
    for (u32 i = 1; i + 1 < kNames; ++i)
        bad.insert(i);
    const Dll dll(kNames, bad);
    EXPECT_EQ(dll.Find(kNames - 1), 0u);
    EXPECT_EQ(dll.Find(5), 0u);
    // A sound table of that size works to the last name.
    const Dll sound(kNames, {});
    EXPECT_EQ(sound.Find(kNames - 1), kCodeRva + kNames - 1);
    EXPECT_EQ(sound.Find(0), kCodeRva);
}

} // namespace

int main()
{
    TestBadNamesHideNothing();
    TestAHostileTableIsGivenUpOn();
    return duetos_host_test::finish_main("pe_export_damaged_names");
}
