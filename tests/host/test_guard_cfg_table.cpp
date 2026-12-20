// L08 item 3: Exploit Guard CFG metadata.
//   - CfgTargetTable (security/guard_mitigations.h): sorted-RVA table that
//     replaces the 4096-target bitmap. Init validation, binary-search lookup,
//     a 10000-entry table (the old cap was 4096 slots).
//   - ExtractPeCfgTableInfo / ExtractPeCfgTableInfoWith: locate the PE
//     GuardCFFunctionTable (PE32+ and PE32, stride from GuardFlags), bounded by
//     every Size field and by the supplied bytes.
//   - ExploitGuardTable::CheckImagePolicy: a CFG-enforcing rule on an image
//     with no table is MissingMetadata, never silently allowed.
//   - StackPivotPrecheckFor(check_shadow=false): the syscall-entry form skips
//     the ROP/CET leg that has no CET source, so a Strict rule does not deny
//     every syscall.
// Pre-fix behaviour: without these types/parameters this TU does not build, and the old
// bitmap's Init rejected any image needing more than 4096 slots.
#include "host_test_helper.h"
#include "security/guard_mitigations.h"
#include "util/types.h"

#include <cstring>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::security;

namespace
{

void Put16(std::vector<u8>& b, u64 off, u16 v)
{
    b[off] = static_cast<u8>(v);
    b[off + 1] = static_cast<u8>(v >> 8);
}
void Put32(std::vector<u8>& b, u64 off, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        b[off + i] = static_cast<u8>(v >> (8 * i));
}
void Put64(std::vector<u8>& b, u64 off, u64 v)
{
    for (u32 i = 0; i < 8; ++i)
        b[off + i] = static_cast<u8>(v >> (8 * i));
}

struct Spec
{
    bool pe32_plus = true;
    u32 lc_size_field = 0x100; // IMAGE_LOAD_CONFIG_DIRECTORY.Size
    u32 lc_dir_size = 0x100;   // data directory entry size
    u32 lc_rva = 0x1000;       // 0 = no load config directory
    u64 table_rva = 0x1100;
    u64 count = 4;
    u32 guard_flags = 0;
    u32 num_dirs = 16;
    u64 image_base = 0x140000000ULL;
    u32 file_size = 0x1000;
};

// One section (.rdata): RVA 0x1000, file 0x400, 0xC00 bytes. Load config at its
// start, the table 0x100 in.
std::vector<u8> MakePe(const Spec& s)
{
    std::vector<u8> b(s.file_size, 0u);
    b[0] = 'M';
    b[1] = 'Z';
    Put32(b, 0x3C, 0x80);
    b[0x80] = 'P';
    b[0x81] = 'E';
    const u64 coff = 0x84;
    Put16(b, coff + 2, 1); // NumberOfSections
    const u16 size_of_opt = s.pe32_plus ? 240u : 224u;
    Put16(b, coff + 16, size_of_opt);
    const u64 opt = coff + 20;
    Put16(b, opt, s.pe32_plus ? 0x20Bu : 0x10Bu);
    if (s.pe32_plus)
        Put64(b, opt + 24, s.image_base);
    else
        Put32(b, opt + 28, static_cast<u32>(s.image_base));
    Put32(b, opt + 60, 0x400); // SizeOfHeaders
    const u32 dirs_base = s.pe32_plus ? 112u : 96u;
    Put32(b, opt + (s.pe32_plus ? 108u : 92u), s.num_dirs);
    if (s.num_dirs > 10u)
    {
        Put32(b, opt + dirs_base + 80, s.lc_rva);
        Put32(b, opt + dirs_base + 84, s.lc_dir_size);
    }
    const u64 sec = opt + size_of_opt;
    Put32(b, sec + 8, 0xC00);   // VirtualSize
    Put32(b, sec + 12, 0x1000); // VirtualAddress
    Put32(b, sec + 16, 0xC00);  // SizeOfRawData
    Put32(b, sec + 20, 0x400);  // PointerToRawData
    const u64 lc = 0x400;
    if (lc + 0x98 <= b.size())
    {
        Put32(b, lc, s.lc_size_field);
        const u64 table_va = s.image_base + s.table_rva;
        if (s.pe32_plus)
        {
            Put64(b, lc + 0x80, table_va);
            Put64(b, lc + 0x88, s.count);
            Put32(b, lc + 0x90, s.guard_flags);
        }
        else
        {
            Put32(b, lc + 0x50, static_cast<u32>(table_va));
            Put32(b, lc + 0x54, static_cast<u32>(s.count));
            Put32(b, lc + 0x58, s.guard_flags);
        }
    }
    return b;
}

void TestExtract()
{
    for (const bool plus : {true, false})
    {
        Spec s;
        s.pe32_plus = plus;
        s.lc_size_field = plus ? 0x94u : 0x5Cu;
        s.lc_dir_size = s.lc_size_field;
        const auto pe = MakePe(s);
        const PeCfgTableInfo i = ExtractPeCfgTableInfo(pe.data(), pe.size());
        EXPECT_TRUE(i.present);
        EXPECT_EQ(i.count, 4u);
        EXPECT_EQ(i.stride, 4u);
        EXPECT_EQ(i.table_file_off, 0x500ULL);

        // No load config directory at all.
        Spec none = s;
        none.lc_rva = 0;
        auto pn = MakePe(none);
        EXPECT_FALSE(ExtractPeCfgTableInfo(pn.data(), pn.size()).present);
        // Too few data directories to reach index 10.
        Spec few = s;
        few.num_dirs = 10;
        pn = MakePe(few);
        EXPECT_FALSE(ExtractPeCfgTableInfo(pn.data(), pn.size()).present);
        // The structure's Size does not cover GuardFlags (old toolchain): no table.
        Spec small = s;
        small.lc_size_field = plus ? 0x80u : 0x50u;
        pn = MakePe(small);
        EXPECT_FALSE(ExtractPeCfgTableInfo(pn.data(), pn.size()).present);
        // Same for the directory entry's own Size.
        Spec small_dir = s;
        small_dir.lc_dir_size = plus ? 0x90u : 0x58u;
        pn = MakePe(small_dir);
        EXPECT_FALSE(ExtractPeCfgTableInfo(pn.data(), pn.size()).present);
        // Table VA outside the image (past the only section).
        Spec out = s;
        out.table_rva = 0x9000;
        pn = MakePe(out);
        EXPECT_FALSE(ExtractPeCfgTableInfo(pn.data(), pn.size()).present);
        // Table VA below ImageBase (PE32+ only: the PE32 field is 32 bits wide, so it cannot be below a 32-bit base).
        if (plus)
        {
            Spec below = s;
            below.image_base = 0x200000000ULL;
            pn = MakePe(below);
            // table_va = image_base + table_rva, so rewrite it with a mismatched value.
            Put64(pn, 0x400 + 0x80u, 0x1000);
            EXPECT_FALSE(ExtractPeCfgTableInfo(pn.data(), pn.size()).present);
        }
        // Count of zero.
        Spec zero = s;
        zero.count = 0;
        pn = MakePe(zero);
        EXPECT_FALSE(ExtractPeCfgTableInfo(pn.data(), pn.size()).present);
        // Table runs off the end of the file bytes.
        Spec big = s;
        big.count = 0x1000;
        pn = MakePe(big);
        EXPECT_FALSE(ExtractPeCfgTableInfo(pn.data(), pn.size()).present);
        // A truncated buffer never reads past its end.
        for (u64 cut : {0ull, 16ull, 0x40ull, 0x90ull, 0x200ull, 0x4FFull})
            EXPECT_FALSE(ExtractPeCfgTableInfo(pe.data(), cut).present);
        EXPECT_FALSE(ExtractPeCfgTableInfo(nullptr, 100).present);

        // GuardFlags carries extra bytes per entry: stride 5.
        Spec wide = s;
        wide.guard_flags = 1u << 28;
        wide.count = 3;
        pn = MakePe(wide);
        const PeCfgTableInfo w = ExtractPeCfgTableInfo(pn.data(), pn.size());
        EXPECT_TRUE(w.present);
        EXPECT_EQ(w.stride, 5u);
        EXPECT_EQ(w.count, 3u);
    }
}

// The reader form (a streamed image) sees exactly the same file.
void TestExtractThroughReader()
{
    Spec s;
    s.lc_size_field = 0x94;
    s.lc_dir_size = 0x94;
    const auto pe = MakePe(s);
    u32 reads = 0;
    const PeCfgTableInfo i = ExtractPeCfgTableInfoWith(
        [&](u64 off, void* dst, u64 len)
        {
            ++reads;
            if (off > pe.size() || len > pe.size() - off)
                return false;
            std::memcpy(dst, pe.data() + off, len);
            return true;
        },
        pe.size());
    EXPECT_TRUE(i.present);
    EXPECT_EQ(i.table_file_off, 0x500ULL);
    EXPECT_TRUE(reads > 0u);
    // A reader that fails every read finds nothing.
    EXPECT_FALSE(ExtractPeCfgTableInfoWith([](u64, void*, u64) { return false; }, pe.size()).present);
}

void TestTable()
{
    CfgTargetTable t;
    EXPECT_FALSE(t.IsValidTarget(0x140000100ULL)); // uninitialised
    const u32 ok[] = {0x100u, 0x200u, 0x3F0u};
    EXPECT_TRUE(t.Init(0x140000000ULL, 0x4000, ok, 3));
    EXPECT_TRUE(t.IsValidTarget(0x140000100ULL));
    EXPECT_TRUE(t.IsValidTarget(0x1400003F0ULL));
    EXPECT_FALSE(t.IsValidTarget(0x140000101ULL));
    EXPECT_FALSE(t.IsValidTarget(0x140000000ULL));
    EXPECT_FALSE(t.IsValidTarget(0x13FFFFF00ULL)); // below base
    EXPECT_TRUE(t.Covers(0x140003FFFULL));
    EXPECT_FALSE(t.Covers(0x140004000ULL)); // one past the image
    EXPECT_FALSE(t.Covers(0x13FFFFFFFULL));

    // Rejections.
    const u32 unsorted[] = {0x200u, 0x100u};
    const u32 dup[] = {0x100u, 0x100u};
    const u32 past_end[] = {0x100u, 0x4000u};
    CfgTargetTable r;
    EXPECT_FALSE(r.Init(0x140000000ULL, 0x4000, unsorted, 2));
    EXPECT_FALSE(r.Init(0x140000000ULL, 0x4000, dup, 2));
    EXPECT_FALSE(r.Init(0x140000000ULL, 0x4000, past_end, 2));
    EXPECT_FALSE(r.Init(0, 0x4000, ok, 3));
    EXPECT_FALSE(r.Init(0x140000000ULL, 0, ok, 3));
    EXPECT_FALSE(r.Init(0x140000000ULL, 0x4000, nullptr, 3));
    EXPECT_FALSE(r.Init(~0ULL - 0x10, 0x4000, ok, 3)); // wraps
    EXPECT_FALSE(r.initialized);
    EXPECT_FALSE(r.IsValidTarget(0x140000100ULL));

    // The old bitmap could not describe more than 4096 slots; a real image has more targets.
    std::vector<u32> many;
    for (u32 i = 0; i < 10000; ++i)
        many.push_back(0x1000u + i * 16u);
    CfgTargetTable big;
    EXPECT_TRUE(big.Init(0x140000000ULL, 0x1000000, many.data(), static_cast<u32>(many.size())));
    EXPECT_TRUE(big.IsValidTarget(0x140000000ULL + 0x1000u));
    EXPECT_TRUE(big.IsValidTarget(0x140000000ULL + 0x1000u + 9999u * 16u));
    EXPECT_FALSE(big.IsValidTarget(0x140000000ULL + 0x1000u + 10000u * 16u));
    EXPECT_FALSE(big.IsValidTarget(0x140000000ULL + 0x1001u));
    // An empty table is valid and matches nothing.
    CfgTargetTable empty;
    EXPECT_TRUE(empty.Init(0x140000000ULL, 0x1000, nullptr, 0));
    EXPECT_FALSE(empty.IsValidTarget(0x140000100ULL));
}

void TestPolicy()
{
    ExploitGuardTable table{};
    EXPECT_TRUE(table.SetPolicy("game.exe", nullptr, ExploitGuardPolicy::Hardened()));
    ExploitGuardImageQuery q{};
    q.image_name = "game.exe";
    q.static_mitigations_ok = true;
    // No metadata flag: nothing added (existing behaviour).
    EXPECT_TRUE(table.CheckImagePolicy(q).allowed);
    // A CFG-enforcing rule on an image without a table is MissingMetadata.
    q.cfg_metadata_missing = true;
    const ExploitGuardQueryResult res = table.CheckImagePolicy(q);
    EXPECT_FALSE(res.allowed);
    EXPECT_EQ(res.violation_mask, kEgViolationCfgInvalidTarget | kEgViolationMissingMetadata);
    // A rule that does not enforce CFG ignores the flag.
    ExploitGuardTable names{};
    EXPECT_TRUE(names.SetPolicy("game.exe", nullptr, ExploitGuardPolicy::Permissive()));
    EXPECT_TRUE(names.CheckImagePolicy(q).allowed);

    // ValidateIndirectCallTarget against a CfgTargetTable.
    const u32 rvas[] = {0x100u, 0x200u};
    CfgTargetTable t;
    EXPECT_TRUE(t.Init(0x140000000ULL, 0x4000, rvas, 2));
    EXPECT_TRUE(table.ValidateIndirectCallTarget("game.exe", nullptr, &t, 0x140000200ULL).allowed);
    EXPECT_FALSE(table.ValidateIndirectCallTarget("game.exe", nullptr, &t, 0x140000210ULL).allowed);
    EXPECT_FALSE(table.ValidateIndirectCallTarget("game.exe", nullptr, nullptr, 0x140000200ULL).allowed);
}

void TestPivotNoShadow()
{
    ExploitGuardTable table{};
    EXPECT_TRUE(table.SetPolicy("game.exe", nullptr, ExploitGuardPolicy::Strict()));
    ThreadStackBounds b{};
    b.stack_limit = 0x7FF000000000ULL;
    b.stack_base = 0x7FF000100000ULL;
    b.guard_size = 0;
    const u64 in_bounds = 0x7FF0000F0008ULL;
    const u64 pivot = 0x400000ULL;
    // With the shadow leg (the ROP/CET source is absent) Strict fails closed on every call.
    EXPECT_FALSE(table.StackPivotPrecheckFor("game.exe", nullptr, in_bounds, b, nullptr).result.allowed);
    // The syscall-entry form skips it: in-bounds allowed, a pivot denied.
    const StackPivotPrecheck ok = table.StackPivotPrecheckFor("game.exe", nullptr, in_bounds, b, nullptr, false);
    EXPECT_TRUE(ok.result.allowed);
    const StackPivotPrecheck bad = table.StackPivotPrecheckFor("game.exe", nullptr, pivot, b, nullptr, false);
    EXPECT_FALSE(bad.result.allowed);
    EXPECT_EQ(bad.result.violation_mask, static_cast<u32>(kEgViolationStackPivot));
}

} // namespace

int main()
{
    TestExtract();
    TestExtractThroughReader();
    TestTable();
    TestPolicy();
    TestPivotNoShadow();
    return ::duetos_host_test::finish_main("tests/host/test_guard_cfg_table.cpp");
}
