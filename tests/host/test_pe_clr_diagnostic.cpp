// test_pe_clr_diagnostic.cpp - managed (.NET) PE images are refused by name.
//
// A managed PE carries a non-empty COM descriptor (data directory 14, the CLR
// header). DuetOS hosts no CLR, so ClassifyPeDataDirs (compiled verbatim from
// kernel/loader/pe_loader.cpp) must report PeStatus::ManagedClrImage for such
// an image, ahead of the mscoree import it also carries, while native images
// and an empty / zero-sized directory 14 keep their existing classification.

#include "host_test_helper.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

using u32 = std::uint32_t;
using u64 = std::uint64_t;
using u8 = std::uint8_t;

namespace
{
enum class PeStatus
{
    Ok,
    OptHeaderOutOfBounds,
    ImportsPresent,
    TlsPresent,
    ManagedClrImage,
};
struct PeHeaders
{
    u64 opt_base;
    u64 opt_header_size;
    u32 data_dir_offset;
    u32 number_of_rva_and_sizes;
};
constexpr u64 kDataDirEntrySize = 8;
constexpr u64 kDirEntryImport = 1;
constexpr u64 kDirEntryTls = 9;
constexpr u64 kDirEntryDelayImport = 13;
constexpr u64 kDirEntryComDescriptor = 14;

u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

#include "classify_pe_data_dirs.inc"

constexpr u32 kDirCount = 16;

struct Image
{
    std::vector<u8> bytes;
    PeHeaders h;
    Image() : bytes(kDirCount * kDataDirEntrySize, 0), h{0, kDirCount * kDataDirEntrySize, 0, kDirCount} {}
    void Dir(u64 idx, u32 rva, u32 size)
    {
        std::memcpy(&bytes[idx * kDataDirEntrySize], &rva, 4);
        std::memcpy(&bytes[idx * kDataDirEntrySize + 4], &size, 4);
    }
    PeStatus Classify() { return ClassifyPeDataDirs(bytes.data(), h, true); }
    // Helper paths (import bind, TLS, import walks, DllLoad preload): CLR not rejected.
    PeStatus ClassifyHelper() { return ClassifyPeDataDirs(bytes.data(), h, false); }
};

void Case(const char* name, PeStatus got, PeStatus want)
{
    if (got != want)
        std::fprintf(stderr, "pe_clr_diagnostic case failed: %s\n", name);
    EXPECT_TRUE(got == want);
}
} // namespace

int main()
{
    {
        // Populate directory 14 by literal index (contract test pins
        // kDirEntryComDescriptor == 14 in pe_loader.cpp).
        Image i;
        i.Dir(14, 0x2008, 0x48);
        Case("com descriptor alone", i.Classify(), PeStatus::ManagedClrImage);
    }
    {
        // Typical managed exe: mscoree import plus CLR header. CLR wins.
        Image i;
        i.Dir(kDirEntryImport, 0x2000, 0x4F);
        i.Dir(14, 0x2008, 0x48);
        Case("clr header beats mscoree import", i.Classify(), PeStatus::ManagedClrImage);
    }
    {
        Image i;
        i.Dir(kDirEntryTls, 0x3000, 0x18);
        i.Dir(kDirEntryDelayImport, 0x3100, 0x40);
        i.Dir(14, 0x2008, 0x48);
        Case("clr header beats tls and delay import", i.Classify(), PeStatus::ManagedClrImage);
    }
    {
        // Mixed-mode DLL on the helper path keeps its old classification so
        // PeResolveImportsForLoadedImage still binds its imports.
        Image i;
        i.Dir(kDirEntryImport, 0x2000, 0x4F);
        i.Dir(14, 0x2008, 0x48);
        Case("helper path: clr dll with imports", i.ClassifyHelper(), PeStatus::ImportsPresent);
        Image j;
        j.Dir(kDirEntryTls, 0x3000, 0x18);
        j.Dir(14, 0x2008, 0x48);
        Case("helper path: clr dll with tls", j.ClassifyHelper(), PeStatus::TlsPresent);
        Image k;
        k.Dir(14, 0x2008, 0x48);
        Case("helper path: clr only", k.ClassifyHelper(), PeStatus::Ok);
    }
    {
        Image i;
        Case("native empty dirs", i.Classify(), PeStatus::Ok);
    }
    {
        // Only directory 15 populated: must NOT trigger CLR rejection.
        Image i;
        i.Dir(15, 0x2008, 0x48);
        Case("directory 15 only stays native", i.Classify(), PeStatus::Ok);
    }
    {
        Image i;
        i.Dir(kDirEntryImport, 0x2000, 0x4F);
        Case("native imports", i.Classify(), PeStatus::ImportsPresent);
    }
    {
        Image i;
        i.Dir(kDirEntryTls, 0x3000, 0x18);
        Case("native tls", i.Classify(), PeStatus::TlsPresent);
    }
    {
        // Half-filled directory 14 is not a CLR header.
        Image i;
        i.Dir(14, 0x2008, 0);
        Case("com descriptor zero size", i.Classify(), PeStatus::Ok);
        Image j;
        j.Dir(14, 0, 0x48);
        Case("com descriptor zero rva", j.Classify(), PeStatus::Ok);
    }
    {
        // Boundary around directory 14: 14 declared excludes index 14; 15 includes it.
        Image i;
        i.Dir(14, 0x2008, 0x48);
        i.h.number_of_rva_and_sizes = 14;
        Case("directory 14 not declared", i.Classify(), PeStatus::Ok);
        Image j;
        j.Dir(14, 0x2008, 0x48);
        j.h.number_of_rva_and_sizes = 15;
        Case("directory 14 at exact count 15", j.Classify(), PeStatus::ManagedClrImage);
    }
    return duetos_host_test::finish_main("pe_clr_diagnostic");
}
