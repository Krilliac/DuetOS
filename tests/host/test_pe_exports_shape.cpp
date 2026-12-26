// Hosted tests for the export table's cached header shape
// (kernel/loader/pe_exports.cpp): one parse validates the headers, and no later
// name, ordinal or forwarder lookup reads them again.

#include "host_test_helper.h"

#include <cstring>
#include <vector>

#include "arch/x86_64/serial.h"
#include "loader/pe_exports.h"
#include "log/klog.h"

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

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::core;

void Put16(std::vector<u8>& b, std::size_t at, u16 v)
{
    b[at] = static_cast<u8>(v & 0xFF);
    b[at + 1] = static_cast<u8>(v >> 8);
}

void Put32(std::vector<u8>& b, std::size_t at, u32 v)
{
    Put16(b, at, static_cast<u16>(v & 0xFFFF));
    Put16(b, at + 2, static_cast<u16>(v >> 16));
}

void PutText(std::vector<u8>& b, std::size_t at, const char* text)
{
    std::memcpy(&b[at], text, std::strlen(text) + 1);
}

constexpr std::size_t kSection = 0x188;

// One .rdata section (RVA 0x1000 at file 0x200) with three sorted exports:
// Alpha -> code, Beta -> "OTHER.Target", Gamma -> code.
std::vector<u8> BuildDll()
{
    std::vector<u8> pe(0x600, 0);
    Put16(pe, 0x00, 0x5A4D);
    Put32(pe, 0x3C, 0x80);
    Put32(pe, 0x80, 0x00004550);
    Put16(pe, 0x84, 0x8664);
    Put16(pe, 0x86, 1);
    Put16(pe, 0x94, 0xF0);
    const std::size_t opt = 0x98;
    Put16(pe, opt, 0x020B);
    Put32(pe, opt + 56, 0x8000);
    Put32(pe, opt + 108, 16);
    Put32(pe, opt + 112, 0x1000); // export directory
    Put32(pe, opt + 116, 0x200);
    Put32(pe, kSection + 8, 0x400);
    Put32(pe, kSection + 12, 0x1000);
    Put32(pe, kSection + 16, 0x400);
    Put32(pe, kSection + 20, 0x200);

    Put32(pe, 0x200 + 0x0C, 0x1100); // DLL name
    Put32(pe, 0x200 + 0x10, 5);      // base ordinal
    Put32(pe, 0x200 + 0x14, 3);
    Put32(pe, 0x200 + 0x18, 3);
    Put32(pe, 0x200 + 0x1C, 0x1040);
    Put32(pe, 0x200 + 0x20, 0x1050);
    Put32(pe, 0x200 + 0x24, 0x1060);
    Put32(pe, 0x240, 0x2000);
    Put32(pe, 0x244, 0x1140); // inside the directory: forwarder
    Put32(pe, 0x248, 0x2010);
    Put32(pe, 0x250, 0x1110);
    Put32(pe, 0x254, 0x1118);
    Put32(pe, 0x258, 0x1120);
    Put16(pe, 0x260, 0);
    Put16(pe, 0x262, 1);
    Put16(pe, 0x264, 2);
    PutText(pe, 0x300, "Shape.dll");
    PutText(pe, 0x310, "Alpha");
    PutText(pe, 0x318, "Beta");
    PutText(pe, 0x320, "Gamma");
    PutText(pe, 0x340, "OTHER.Target");
    return pe;
}

void CheckLookups(const PeExports& exports)
{
    PeExport entry{};
    EXPECT_TRUE(PeExportLookupName(exports, "Alpha", entry) && entry.rva == 0x2000 && !entry.is_forwarder);
    EXPECT_TRUE(PeExportLookupName(exports, "Gamma", entry) && entry.rva == 0x2010);
    EXPECT_FALSE(PeExportLookupName(exports, "Delta", entry));
    entry = {};
    EXPECT_TRUE(PeExportLookupName(exports, "Beta", entry) && entry.is_forwarder);
    EXPECT_TRUE(entry.forwarder != nullptr && std::strcmp(entry.forwarder, "OTHER.Target") == 0);
    entry = {};
    EXPECT_TRUE(PeExportLookupOrdinal(exports, 6, entry) && entry.is_forwarder);
    entry = {};
    EXPECT_TRUE(PeExportAt(exports, 2, entry));
    EXPECT_TRUE(entry.name != nullptr && std::strcmp(entry.name, "Gamma") == 0);
}

void TestLookupsDoNotReadTheHeadersAgain()
{
    std::vector<u8> pe = BuildDll();
    PeExports exports{};
    EXPECT_EQ(static_cast<int>(PeParseExports(pe.data(), pe.size(), exports)), static_cast<int>(PeExportStatus::Ok));
    CheckLookups(exports);
    Put32(pe, 0x80, 0); // the PE signature: any second header parse now fails
    CheckLookups(exports);
}

void TestTruncatedSectionTableIsRefused()
{
    std::vector<u8> pe = BuildDll();
    Put16(pe, 0x86, 0xFFFF); // section table runs past the file
    PeExports exports{};
    EXPECT_FALSE(PeParseExports(pe.data(), pe.size(), exports) == PeExportStatus::Ok);
}

} // namespace

int main()
{
    TestLookupsDoNotReadTheHeadersAgain();
    TestTruncatedSectionTableIsRefused();
    return ::duetos_host_test::finish_main("pe_exports_shape");
}
