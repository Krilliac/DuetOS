// SPDX-License-Identifier: MIT
//
// Hosted regression test for the `inspect` executable-section locators
// (kernel/debug/inspect.cpp, triage finding A-S11).
//
// InspectFindPeText / InspectFindElfText walk raw PE / ELF headers. The
// `inspect arm` spawn latch (InspectOnSpawn) runs them on the spawner's
// image bytes before ElfLoad / PeLoad has validated anything, and
// `inspect opcodes` / `inspect syscalls <path>` run them on any FAT32 file.
// Every header offset and size must therefore be bounds-checked without
// wrapping. The pre-fix code computed:
//   - `pe_off + 4 >= len` / `pe_off + 24 >= len` in 32 bits, so e_lfanew
//     0xFFFFFFFE passed and `file[pe_off]` read ~4 GiB past the buffer;
//   - `e_phoff + phentsize * phnum > len` in 64 bits, which wraps;
//   - accepted e_phentsize < 56, so `Rd64(ph + 32)` read past the table;
//   - `p_offset + p_filesz > len`, which wraps, handing OpcodeScanRegion a
//     region far outside the image.
// Under ASan the first three are out-of-bounds reads; the last returns a
// section the caller then scans out of bounds, so it is checked by value.
//
// Compiled verbatim from the kernel (host_kernel_function): Rd16/Rd32/Rd64,
// RangeInFile and both locators.

#include "host_test_helper.h"

#include "util/types.h"

#include <cstring>
#include <memory>

namespace duetos::debug
{
struct InspectSection
{
    u64 file_off;
    u64 size;
    u64 base_va;
};

namespace
{
#include "w3sa9_rd16.inc"
#include "w3sa9_rd32.inc"
#include "w3sa9_rd64.inc"
#include "w3sa9_range_in_file.inc"
} // namespace

#include "w3sa9_find_pe_text.inc"
#include "w3sa9_find_elf_text.inc"
} // namespace duetos::debug

namespace
{
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::debug::InspectFindElfText;
using duetos::debug::InspectFindPeText;
using duetos::debug::InspectSection;

void Put16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
}
void Put32(u8* p, u32 v)
{
    for (int i = 0; i < 4; ++i)
        p[i] = static_cast<u8>(v >> (8 * i));
}
void Put64(u8* p, u64 v)
{
    for (int i = 0; i < 8; ++i)
        p[i] = static_cast<u8>(v >> (8 * i));
}

// Heap buffers sized exactly, so ASan flags any read past `len`.
std::unique_ptr<u8[]> Buffer(u64 len)
{
    std::unique_ptr<u8[]> b(new u8[len]);
    std::memset(b.get(), 0, len);
    return b;
}

// Minimal PE32+: e_lfanew 0x40, 112-byte optional header, one section.
constexpr u64 kPeLen = 0x400;
constexpr u32 kPeOff = 0x40;
constexpr u16 kOptSize = 112;
constexpr u64 kSecOff = kPeOff + 24 + kOptSize;

std::unique_ptr<u8[]> BuildPe(u32 raw_ptr, u32 raw_size, u32 virt_size)
{
    auto f = Buffer(kPeLen);
    u8* p = f.get();
    p[0] = 'M';
    p[1] = 'Z';
    Put32(p + 0x3C, kPeOff);
    p[kPeOff] = 'P';
    p[kPeOff + 1] = 'E';
    Put16(p + kPeOff + 4 + 2, 1);         // NumberOfSections
    Put16(p + kPeOff + 4 + 16, kOptSize); // SizeOfOptionalHeader
    u8* opt = p + kPeOff + 24;
    Put16(opt, 0x20B);
    Put64(opt + 24, 0x140000000ULL);
    u8* s = p + kSecOff;
    Put32(s + 8, virt_size);
    Put32(s + 12, 0x1000);
    Put32(s + 16, raw_size);
    Put32(s + 20, raw_ptr);
    Put32(s + 36, 0x60000020u); // code | execute | read
    return f;
}

void TestPeHappyPath()
{
    auto f = BuildPe(0x200, 0x100, 0x80);
    InspectSection sec{};
    EXPECT_TRUE(InspectFindPeText(f.get(), kPeLen, &sec));
    EXPECT_EQ(sec.file_off, 0x200u);
    EXPECT_EQ(sec.size, 0x80u);
    EXPECT_EQ(sec.base_va, 0x140001000ULL);
}

// e_lfanew near 2^32: the 32-bit `pe_off + 4` wrapped to a small value.
void TestPeLfanewWrap()
{
    const u32 offsets[] = {0xFFFFFFFCu, 0xFFFFFFFDu, 0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFE9u};
    for (const u32 off : offsets)
    {
        auto f = BuildPe(0x200, 0x100, 0x80);
        Put32(f.get() + 0x3C, off);
        InspectSection sec{};
        EXPECT_FALSE(InspectFindPeText(f.get(), kPeLen, &sec));
    }
}

// The signature fits but the 20-byte COFF header does not.
void TestPeTruncatedCoff()
{
    auto f = BuildPe(0x200, 0x100, 0x80);
    InspectSection sec{};
    EXPECT_FALSE(InspectFindPeText(f.get(), kPeOff + 20, &sec));
    EXPECT_FALSE(InspectFindPeText(f.get(), kPeOff + 23, &sec));
}

// Optional header claims more bytes than the file has.
void TestPeOptionalHeaderOverrun()
{
    auto f = BuildPe(0x200, 0x100, 0x80);
    Put16(f.get() + kPeOff + 4 + 16, 0xFFFF);
    InspectSection sec{};
    EXPECT_FALSE(InspectFindPeText(f.get(), kPeLen, &sec));
}

// Section table runs off the end: the walk stops instead of reading on.
void TestPeSectionTableOverrun()
{
    auto f = BuildPe(0x200, 0x100, 0x80);
    Put16(f.get() + kPeOff + 4 + 2, 0xFFFF);
    Put32(f.get() + kSecOff + 36, 0); // first section not executable
    InspectSection sec{};
    EXPECT_FALSE(InspectFindPeText(f.get(), kPeLen, &sec));
}

// Raw data pointer / size past the file: the section is skipped.
void TestPeRawRangeOutside()
{
    auto f = BuildPe(0xFFFFFF00u, 0x100, 0x100);
    InspectSection sec{};
    EXPECT_FALSE(InspectFindPeText(f.get(), kPeLen, &sec));
}

// Minimal ELF64 with one PT_LOAD|PF_X header at e_phoff 64.
constexpr u64 kElfLen = 0x200;

std::unique_ptr<u8[]> BuildElf(u64 phoff, u16 phentsize, u16 phnum, u64 p_offset, u64 p_filesz)
{
    auto f = Buffer(kElfLen);
    u8* p = f.get();
    p[0] = 0x7F;
    p[1] = 'E';
    p[2] = 'L';
    p[3] = 'F';
    p[4] = 2;
    Put64(p + 32, phoff);
    Put16(p + 54, phentsize);
    Put16(p + 56, phnum);
    if (phoff == 64)
    {
        u8* ph = p + 64;
        Put32(ph, 1);     // PT_LOAD
        Put32(ph + 4, 5); // PF_R | PF_X
        Put64(ph + 8, p_offset);
        Put64(ph + 16, 0x400000);
        Put64(ph + 32, p_filesz);
    }
    return f;
}

void TestElfHappyPath()
{
    auto f = BuildElf(64, 56, 1, 0x100, 0x80);
    InspectSection sec{};
    EXPECT_TRUE(InspectFindElfText(f.get(), kElfLen, &sec));
    EXPECT_EQ(sec.file_off, 0x100u);
    EXPECT_EQ(sec.size, 0x80u);
    EXPECT_EQ(sec.base_va, 0x400000u);
}

// e_phoff + phentsize * phnum wraps past 2^64 to a small value.
void TestElfPhoffWrap()
{
    auto f = BuildElf(~0ULL - 8, 56, 1, 0x100, 0x80);
    InspectSection sec{};
    EXPECT_FALSE(InspectFindElfText(f.get(), kElfLen, &sec));
}

// e_phentsize below sizeof(Elf64_Phdr): the last entry's p_filesz read
// (bytes 32..39) would run past the table and the file.
void TestElfShortPhentsize()
{
    // Table of 8-byte entries ending exactly at the file end.
    const u64 phoff = kElfLen - 8;
    auto f = BuildElf(phoff, 8, 1, 0, 0);
    Put32(f.get() + phoff, 1);
    Put32(f.get() + phoff + 4, 1);
    InspectSection sec{};
    EXPECT_FALSE(InspectFindElfText(f.get(), kElfLen, &sec));
}

// p_offset + p_filesz wraps past 2^64: the old check accepted it and the
// caller would scan [p_offset, p_offset + p_filesz) far outside the image.
void TestElfSegmentWrap()
{
    auto f = BuildElf(64, 56, 1, 0x100, ~0ULL - 0x80);
    InspectSection sec{};
    EXPECT_FALSE(InspectFindElfText(f.get(), kElfLen, &sec));
    auto g = BuildElf(64, 56, 1, ~0ULL - 0x10, 0x20);
    EXPECT_FALSE(InspectFindElfText(g.get(), kElfLen, &sec));
}

// A segment ending exactly at the file end is still accepted.
void TestElfSegmentAtEnd()
{
    auto f = BuildElf(64, 56, 1, kElfLen - 0x40, 0x40);
    InspectSection sec{};
    EXPECT_TRUE(InspectFindElfText(f.get(), kElfLen, &sec));
    EXPECT_EQ(sec.file_off + sec.size, kElfLen);
}

} // namespace

int main()
{
    TestPeHappyPath();
    TestPeLfanewWrap();
    TestPeTruncatedCoff();
    TestPeOptionalHeaderOverrun();
    TestPeSectionTableOverrun();
    TestPeRawRangeOutside();
    TestElfHappyPath();
    TestElfPhoffWrap();
    TestElfShortPhentsize();
    TestElfSegmentWrap();
    TestElfSegmentAtEnd();
    return duetos_host_test::finish_main("inspect_bounds_w3s_a9");
}
