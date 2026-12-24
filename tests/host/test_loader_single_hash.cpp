// Hosted tests for hashing each launched image once.
//
//   - MapStreamThenAdmit + MapSectionsStream (kernel/loader/pe_loader.cpp, the
//     real functions): a streamed file is read once, the policy sees the digest
//     of exactly the bytes that were mapped, and it decides after the last byte
//     is mapped. A refusal, a changed header, a short read: the load fails.
//   - ImageSha256 (kernel/loader/builtin_image.cpp): only an image in kernel
//     .rodata keeps its digest.

#include "host_test_helper.h"

#include "crypto/sha256.h"
#include "debug/probes.h"
#include "loader/builtin_image.h"
#include "loader/image_patch.h"
#include "loader/pe_loader.h"
#include "log/klog.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "sync/spinlock.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <vector>

using namespace duetos;

// Stand-in for kernel .rodata, bounded by the linker script's symbols.
asm(".data\n.balign 4096\n.globl _rodata_start\n_rodata_start:\n.fill 4096, 1, 0x5a\n"
    ".globl _rodata_end\n_rodata_end:\n.byte 0\n.text\n");
extern "C" u8 _rodata_start[];

namespace
{

std::map<u64, std::unique_ptr<u8[]>> g_frames;
std::map<u64, u64> g_pages; // page va -> frame
u64 g_next_frame = 0x100000;

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAreaWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
} // namespace duetos::core

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::mm
{
constexpr u64 kPageMask = kPageSize - 1;
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* p)
{
    std::free(p);
}
core::Result<PhysAddr> AllocateUserFrame()
{
    const u64 pa = g_next_frame;
    g_next_frame += kPageSize;
    g_frames[pa] = std::make_unique<u8[]>(kPageSize);
    return PhysAddr{pa};
}
void FreeFrame(PhysAddr pa)
{
    g_frames.erase(pa);
}
void* PhysToVirt(PhysAddr pa)
{
    return g_frames.at(pa & ~kPageMask).get() + (pa & kPageMask);
}
PhysAddr AddressSpaceProbePte(const AddressSpace*, u64 va)
{
    const auto it = g_pages.find(va & ~kPageMask);
    return it == g_pages.end() ? kNullFrame : PhysAddr{it->second};
}
u64 AddressSpaceProbePteRaw(const AddressSpace*, u64 va)
{
    return g_pages.count(va & ~kPageMask) != 0 ? kPagePresent : 0;
}
bool AddressSpaceMapUserPage(AddressSpace*, u64 va, PhysAddr frame, u64)
{
    g_pages[va & ~kPageMask] = frame;
    return true;
}
bool AddressSpaceProtectUserPage(AddressSpace*, u64, u64)
{
    return true;
}
} // namespace duetos::mm

namespace duetos::core
{
namespace
{
struct PeHeaders
{
    u64 section_base;
    u16 section_count;
    u64 image_base;
    u64 image_size;
};
constexpr u64 kSectionHeaderSize = 40;
constexpr u64 kSectionHeaderVirtualSize = 8;
constexpr u64 kSectionHeaderVirtualAddress = 12;
constexpr u64 kSectionHeaderSizeOfRawData = 16;
constexpr u64 kSectionHeaderPointerToRawData = 20;
constexpr u64 kSectionHeaderCharacteristics = 36;
constexpr u32 kScnMemExecute = 0x20000000u;
constexpr u32 kScnMemWrite = 0x80000000u;

inline u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}
struct LoaderUnwindGuard
{
    bool Track(u64) { return true; }
};
using StreamAdmitFn = bool (*)(const u8 (&sha256)[32], void* ctx);

#include "loader_single_hash_map.inc"
#include "loader_single_hash_admit.inc"
} // namespace
} // namespace duetos::core

namespace
{

constexpr u64 kBase = 0x140000000ULL;
constexpr std::size_t kHeader = 0x200;
constexpr std::size_t kSection = 0x188;
constexpr std::size_t kRaw = 0x200;
constexpr std::size_t kRawSize = 0x30000;  // several read chunks
constexpr std::size_t kFileSize = 0x34000; // plus an overlay no section maps

void Put32(std::vector<u8>& b, std::size_t at, u32 v)
{
    for (std::size_t i = 0; i < 4; ++i)
        b[at + i] = static_cast<u8>(v >> (8 * i));
}

std::vector<u8> BuildFile()
{
    std::vector<u8> file(kFileSize);
    for (std::size_t i = 0; i < file.size(); ++i)
        file[i] = static_cast<u8>(i * 7 + (i >> 8));
    Put32(file, kSection + 8, kRawSize);
    Put32(file, kSection + 12, 0x1000);
    Put32(file, kSection + 16, kRawSize);
    Put32(file, kSection + 20, kRaw);
    Put32(file, kSection + 36, 0x60000020u);
    return file;
}

struct Load
{
    std::vector<u8> disk;      // what the volume holds; may change while read
    std::size_t change_at = 0; // when non-zero: flip this byte ...
    u64 change_after = 0;      // ... once this many bytes were read
    u64 fail_after = ~0ULL;    // reads past this offset fail
    u64 bytes_read = 0;
    bool verdict = true;
    int admit_calls = 0;
    u64 read_at_admit = 0;
    u8 digest[32] = {};
};

bool ReadAt(void* raw, u64 off, void* dst, u64 len)
{
    auto* load = static_cast<Load*>(raw);
    if (off + len > load->disk.size() || off + len > load->fail_after)
        return false;
    if (load->change_at != 0 && load->bytes_read >= load->change_after)
    {
        load->disk[load->change_at] ^= 0xFF;
        load->change_at = 0;
    }
    std::memcpy(dst, load->disk.data() + off, static_cast<std::size_t>(len));
    load->bytes_read += len;
    return true;
}

bool Admit(const u8 (&sha256)[32], void* raw)
{
    auto* load = static_cast<Load*>(raw);
    ++load->admit_calls;
    load->read_at_admit = load->bytes_read;
    std::memcpy(load->digest, sha256, 32);
    return load->verdict;
}

bool Run(Load& load, const std::vector<u8>& header_from)
{
    g_frames.clear();
    g_pages.clear();
    core::PeHeaders h{kSection, 1, kBase, 0x40000};
    core::PeByteSource src{load.disk.size(), ReadAt, nullptr, &load};
    core::LoaderUnwindGuard guard{};
    auto* as = reinterpret_cast<mm::AddressSpace*>(0x1000);
    return core::MapStreamThenAdmit(src, header_from.data(), kHeader, h, as, guard, Admit, &load);
}

bool DigestIs(const u8 (&digest)[32], const std::vector<u8>& bytes)
{
    u8 want[32];
    crypto::Sha256Hash(bytes.data(), static_cast<u32>(bytes.size()), want);
    return std::memcmp(digest, want, 32) == 0;
}

std::vector<u8> MappedSection()
{
    std::vector<u8> out(kRawSize);
    for (std::size_t i = 0; i < kRawSize; ++i)
        out[i] = *static_cast<u8*>(mm::PhysToVirt(g_pages.at((kBase + 0x1000 + i) & ~0xFFFULL) + (i & 0xFFF)));
    return out;
}

void TestStreamedFileIsReadOnceThenJudged()
{
    const std::vector<u8> file = BuildFile();
    Load load{file};
    EXPECT_TRUE(Run(load, file));
    EXPECT_EQ(load.bytes_read, static_cast<u64>(kFileSize));
    EXPECT_EQ(load.admit_calls, 1);
    EXPECT_EQ(load.read_at_admit, static_cast<u64>(kFileSize)); // overlay included
    EXPECT_TRUE(DigestIs(load.digest, file));
    EXPECT_TRUE(std::memcmp(MappedSection().data(), file.data() + kRaw, kRawSize) == 0);
}

void TestRefusedDigestFailsTheLoad()
{
    const std::vector<u8> file = BuildFile();
    Load load{file};
    load.verdict = false;
    EXPECT_FALSE(Run(load, file));
    EXPECT_EQ(load.admit_calls, 1);
}

// Every body byte that changes while the file is read is either in both the
// mapped page and the digest, or in neither.
void TestBodyChangeDuringTheReadIsInTheDigest()
{
    const std::vector<u8> file = BuildFile();
    for (const std::size_t at : {kRaw + 5, kRaw + kRawSize - 1, kFileSize - 1})
    {
        Load load{file};
        load.change_at = at;
        load.change_after = 0x10000;
        EXPECT_TRUE(Run(load, file));
        std::vector<u8> judged = file;
        const std::vector<u8> mapped = MappedSection();
        std::memcpy(judged.data() + kRaw, mapped.data(), kRawSize);
        if (at >= kRaw + kRawSize)
            judged[at] ^= 0xFF;
        EXPECT_TRUE(DigestIs(load.digest, judged));
    }
}

void TestChangedHeaderOrShortReadIsNeverJudged()
{
    const std::vector<u8> file = BuildFile();
    Load header{file};
    header.disk[0x40] ^= 0xFF; // differs from the parsed header snapshot
    EXPECT_FALSE(Run(header, file));
    EXPECT_EQ(header.admit_calls, 0);

    Load tail{file};
    tail.fail_after = kFileSize - 1;
    EXPECT_FALSE(Run(tail, file));
    EXPECT_EQ(tail.admit_calls, 0);
}

void TestOnlyBuiltinImagesKeepTheirDigest()
{
    u8 first[32];
    u8 second[32];
    EXPECT_EQ(core::ImageSha256(_rodata_start, 1000, first), 1000ULL);
    EXPECT_EQ(core::ImageSha256(_rodata_start, 1000, second), 0ULL);
    EXPECT_TRUE(std::memcmp(first, second, 32) == 0);
    EXPECT_TRUE(DigestIs(second, std::vector<u8>(1000, 0x5a)));
    // Same address, other length: another image.
    EXPECT_EQ(core::ImageSha256(_rodata_start, 999, second), 999ULL);
    EXPECT_FALSE(std::memcmp(first, second, 32) == 0);

    // A heap buffer may hold other bytes next time, so it is always hashed.
    std::vector<u8> heap(1000, 0x5a);
    EXPECT_EQ(core::ImageSha256(heap.data(), 1000, first), 1000ULL);
    heap[10] = 0;
    EXPECT_EQ(core::ImageSha256(heap.data(), 1000, second), 1000ULL);
    EXPECT_TRUE(DigestIs(second, heap));

    EXPECT_TRUE(core::IsBuiltinImage(_rodata_start, 4096));
    EXPECT_FALSE(core::IsBuiltinImage(_rodata_start, 4097));
    EXPECT_FALSE(core::IsBuiltinImage(_rodata_start + 4096, 1));
    EXPECT_FALSE(core::IsBuiltinImage(_rodata_start + 1, ~0ULL));
    EXPECT_FALSE(core::IsBuiltinImage(nullptr, 1));
}

} // namespace

int main()
{
    TestStreamedFileIsReadOnceThenJudged();
    TestRefusedDigestFailsTheLoad();
    TestBodyChangeDuringTheReadIsInTheDigest();
    TestChangedHeaderOrShortReadIsNeverJudged();
    TestOnlyBuiltinImagesKeepTheirDigest();
    return ::duetos_host_test::finish_main("loader_single_hash");
}
