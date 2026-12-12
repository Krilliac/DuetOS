// Hosted ASan + UBSan regressions for two DMA/IRQ contracts:
//
//   1. kernel/drivers/storage/block.cpp: a hardware block backend only ever
//      sees buffers inside the kernel direct map. Non-direct-map caller
//      buffers (kernel stacks) are bounced through KMalloc chunks. Before the
//      fix, kernel/fs/gpt.cpp GptInitDisk handed its 512-byte stack PMBR
//      sector straight to AHCI / virtio-blk, whose mm::VirtToPhys panicked.
//      Also covers the gpt.cpp 512-byte-sector guard (a 4Kn device used to
//      read 4096 bytes out of that 512-byte stack sector).
//   2. kernel/arch/x86_64/irq_vector_pool.h: IrqAllocVector's pool never
//      hands out a reserved fixed vector (syscall gate 0x80, VT-d 0x58) and
//      freed vectors return to the pool (failed MSI/MSI-X binds used to leak).
//
// On the host every pointer is outside the kernel direct-map window, so the
// block layer bounces every hardware-device buffer; the fake backend checks it
// only ever receives a live KMalloc chunk, never the caller's buffer.

#include "host_test_helper.h"

#include "arch/x86_64/irq_vector_pool.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/storage/block.h"
#include "fs/gpt.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sync/spinlock.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <mutex>
#include <set>
#include <vector>

namespace
{

std::mutex g_alloc_mu;
std::map<const void*, duetos::u64> g_live_allocs;
duetos::u64 g_kmalloc_calls = 0;

bool IsLiveKmallocChunk(const void* p, duetos::u64 bytes)
{
    std::lock_guard<std::mutex> lk(g_alloc_mu);
    auto it = g_live_allocs.find(p);
    return it != g_live_allocs.end() && it->second >= bytes;
}

} // namespace

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    if (bytes == 0)
        return nullptr;
    void* p = std::malloc(static_cast<std::size_t>(bytes));
    std::lock_guard<std::mutex> lk(g_alloc_mu);
    ++g_kmalloc_calls;
    g_live_allocs[p] = bytes;
    return p;
}
void KFree(void* ptr)
{
    if (ptr == nullptr)
        return;
    {
        std::lock_guard<std::mutex> lk(g_alloc_mu);
        g_live_allocs.erase(ptr);
    }
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    const u32 ticket = __atomic_fetch_add(&lock.next_ticket, 1u, __ATOMIC_RELAXED);
    while (__atomic_load_n(&lock.now_serving, __ATOMIC_ACQUIRE) != ticket)
    {
    }
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    __atomic_fetch_add(&lock.now_serving, 1u, __ATOMIC_RELEASE);
}
} // namespace duetos::sync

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
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::drivers::storage;

// Fake DMA-style backend: counts every op that receives a buffer which is not
// a live KMalloc chunk (what a real AHCI / virtio-blk VirtToPhys would choke on).
struct FakeDisk
{
    u32 sector_size = 512;
    std::vector<u8> media;
    u32 reads = 0;
    u32 writes = 0;
    u32 max_count = 0;
    u32 bad_buffers = 0;
    bool fail_reads = false;
};

void NoteOp(FakeDisk* d, const void* buf, u32 count)
{
    if (!IsLiveKmallocChunk(buf, u64(count) * d->sector_size))
        ++d->bad_buffers;
    if (count > d->max_count)
        d->max_count = count;
}

i32 FakeRead(void* c, u64 lba, u32 count, void* buf)
{
    auto* d = static_cast<FakeDisk*>(c);
    NoteOp(d, buf, count);
    ++d->reads;
    const u64 bytes = u64(count) * d->sector_size;
    if (d->fail_reads)
    {
        std::memset(buf, 0xEE, bytes); // device scribbled, then reported an error
        return -1;
    }
    std::memcpy(buf, d->media.data() + lba * d->sector_size, bytes);
    return 0;
}

i32 FakeWrite(void* c, u64 lba, u32 count, const void* buf)
{
    auto* d = static_cast<FakeDisk*>(c);
    NoteOp(d, buf, count);
    ++d->writes;
    std::memcpy(d->media.data() + lba * d->sector_size, buf, u64(count) * d->sector_size);
    return 0;
}

constinit const BlockOps kFakeOps = {&FakeRead, &FakeWrite, nullptr, nullptr};

u32 RegisterFake(FakeDisk& d, const char* name, u32 sector_size, u64 sectors)
{
    d.sector_size = sector_size;
    d.media.assign(static_cast<std::size_t>(sector_size * sectors), 0);
    BlockDesc desc{};
    desc.name = name;
    desc.ops = &kFakeOps;
    desc.cookie = &d;
    desc.sector_size = sector_size;
    desc.sector_count = sectors;
    return BlockDeviceRegister(desc);
}

std::size_t LiveAllocs()
{
    std::lock_guard<std::mutex> lk(g_alloc_mu);
    return g_live_allocs.size();
}

void TestDmaDirectPredicate()
{
    const u64 base = mm::kKernelVirtualBase;
    const u64 end = base + mm::kDirectMapBytes;
    EXPECT_TRUE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(base + 0x1000), 512));
    EXPECT_TRUE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(end - 512), 512));
    EXPECT_FALSE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(end - 256), 512)); // straddles the window end
    EXPECT_FALSE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(0xFFFFFFFFE0000000ULL), 512)); // kstack band
    EXPECT_FALSE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(0xFFFFFFFFFFFFFF00ULL), 512)); // wraps
    EXPECT_FALSE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(0x1000), 512));
    EXPECT_FALSE(BlockBufferIsDmaDirect(nullptr, 512));
    EXPECT_FALSE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(base + 0x1000), 0));
    EXPECT_FALSE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(base), mm::kDirectMapBytes + 1));
}

void TestBounceStackAndHeapBuffers()
{
    static FakeDisk disk;
    const u32 h = RegisterFake(disk, "fakedma0", 512, 512);
    EXPECT_NE(h, kBlockHandleInvalid);
    const std::size_t live_before = LiveAllocs();

    // Single stack sector round-trip: the backend must only ever see a bounce.
    u8 sector[512];
    for (u32 i = 0; i < 512; ++i)
        sector[i] = static_cast<u8>(i * 7 + 1);
    EXPECT_EQ(BlockDeviceWrite(h, 3, 1, sector), 0);
    EXPECT_EQ(std::memcmp(disk.media.data() + 3 * 512, sector, 512), 0);
    u8 back[512] = {};
    EXPECT_EQ(BlockDeviceRead(h, 3, 1, back), 0);
    EXPECT_EQ(std::memcmp(back, sector, 512), 0);
    EXPECT_EQ(disk.bad_buffers, 0u);

    // Multi-chunk transfer: 300 sectors (150 KiB) splits into 64 KiB chunks.
    std::vector<u8> big(300 * 512);
    for (std::size_t i = 0; i < big.size(); ++i)
        big[i] = static_cast<u8>(i ^ (i >> 9));
    disk.writes = 0;
    disk.max_count = 0;
    EXPECT_EQ(BlockDeviceWrite(h, 100, 300, big.data()), 0);
    EXPECT_EQ(disk.writes, 3u);
    EXPECT_EQ(disk.max_count, 128u);
    EXPECT_EQ(std::memcmp(disk.media.data() + 100 * 512, big.data(), big.size()), 0);
    std::vector<u8> big_back(big.size(), 0);
    EXPECT_EQ(BlockDeviceRead(h, 100, 300, big_back.data()), 0);
    EXPECT_EQ(std::memcmp(big_back.data(), big.data(), big.size()), 0);
    EXPECT_EQ(disk.bad_buffers, 0u);

    // A failed device read must not leak bounce bytes into the caller buffer.
    disk.fail_reads = true;
    u8 untouched[512];
    std::memset(untouched, 0x11, sizeof(untouched));
    EXPECT_EQ(BlockDeviceRead(h, 3, 1, untouched), -1);
    bool still_clean = true;
    for (u8 b : untouched)
        still_clean = still_clean && (b == 0x11);
    EXPECT_TRUE(still_clean);
    disk.fail_reads = false;

    // Partition view over the DMA disk: the parent dispatch bounces once.
    const u32 part = PartitionBlockDeviceCreate("fakedma0p1", h, 400, 499);
    EXPECT_NE(part, kBlockHandleInvalid);
    const std::size_t live_with_part = LiveAllocs();
    EXPECT_EQ(live_with_part, live_before + 1); // only the partition cookie
    EXPECT_EQ(BlockDeviceWrite(part, 2, 1, sector), 0);
    EXPECT_EQ(std::memcmp(disk.media.data() + 402 * 512, sector, 512), 0);
    EXPECT_EQ(disk.bad_buffers, 0u);

    EXPECT_EQ(LiveAllocs(), live_with_part); // every bounce chunk was freed

    // RAM devices copy with the CPU: no bounce allocation on their I/O path.
    const u32 ram = RamBlockDeviceCreate("ram_nobounce", 512, 16);
    EXPECT_NE(ram, kBlockHandleInvalid);
    const u64 calls_before = g_kmalloc_calls;
    EXPECT_EQ(BlockDeviceWrite(ram, 1, 1, sector), 0);
    EXPECT_EQ(BlockDeviceRead(ram, 1, 1, back), 0);
    EXPECT_EQ(g_kmalloc_calls, calls_before);
}

void TestGptInstallUsesDmaSafeBuffers()
{
    static const u8 kGuidA[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    static const u8 kGuidB[16] = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
    static const u8 kName[72] = {'D', 0, 'u', 0, 'e', 0, 't', 0};
    fs::gpt::PartitionSpec spec{kGuidA, kGuidB, 34, 4000, 0, kName};

    static FakeDisk disk512;
    const u32 h = RegisterFake(disk512, "fakedma_gpt", 512, 4096);
    EXPECT_NE(h, kBlockHandleInvalid);
    EXPECT_TRUE(fs::gpt::GptInitDisk(h, 4096, kGuidB, &spec, 1));
    EXPECT_EQ(disk512.bad_buffers, 0u); // PMBR / header stack sectors were bounced
    EXPECT_EQ(disk512.media[510], 0x55);
    EXPECT_EQ(disk512.media[511], 0xAA);
    EXPECT_EQ(std::memcmp(disk512.media.data() + 512, "EFI PART", 8), 0);
    EXPECT_EQ(std::memcmp(disk512.media.data() + 4095ULL * 512, "EFI PART", 8), 0);

    // 4Kn device: the 512-byte sector layout must be refused before any write.
    static FakeDisk disk4k;
    const u32 h4 = RegisterFake(disk4k, "fakedma_4kn", 4096, 1024);
    EXPECT_NE(h4, kBlockHandleInvalid);
    // The spec fits the 1024-sector disk, so only the sector-size guard can refuse it.
    fs::gpt::PartitionSpec spec4k{kGuidA, kGuidB, 34, 900, 0, kName};
    EXPECT_FALSE(fs::gpt::GptInitDisk(h4, 1024, kGuidB, &spec4k, 1));
    EXPECT_EQ(disk4k.writes, 0u);
}

void TestIrqVectorPool()
{
    using namespace duetos::arch;

    u32 allocatable = 0;
    for (u32 v = 0; v < 256; ++v)
        allocatable += IrqVectorIsPoolAllocatable(v) ? 1u : 0u;
    EXPECT_EQ(allocatable, 190u); // [48, 239] minus 0x58 and 0x80

    // Drain the whole pool: never a reserved vector, never a duplicate.
    IrqVectorPool pool{};
    std::set<u32> seen;
    for (u8 v = pool.Alloc(); v != 0; v = pool.Alloc())
    {
        EXPECT_NE(static_cast<u32>(v), 0x80u);
        EXPECT_NE(static_cast<u32>(v), 0x58u);
        EXPECT_TRUE(v >= kIrqPoolFirst && v <= kIrqPoolLast);
        EXPECT_TRUE(seen.insert(v).second);
        if (seen.size() > 256)
            break;
    }
    EXPECT_EQ(seen.size(), 190u);
    EXPECT_EQ(static_cast<u32>(pool.Alloc()), 0u);

    // Free returns exactly that vector; reserved / double frees change nothing.
    EXPECT_TRUE(pool.Free(0x60));
    EXPECT_FALSE(pool.Free(0x60));
    EXPECT_FALSE(pool.Free(0x80));
    EXPECT_FALSE(pool.Free(0x20));
    EXPECT_FALSE(pool.Free(0xFF));
    EXPECT_EQ(static_cast<u32>(pool.Alloc()), 0x60u);
    EXPECT_EQ(static_cast<u32>(pool.Alloc()), 0u);

    // A device whose bind fails 1000 times must not drain the pool.
    IrqVectorPool churn{};
    bool exhausted = false;
    for (u32 i = 0; i < 1000; ++i)
    {
        const u8 v = churn.Alloc();
        if (v == 0)
        {
            exhausted = true;
            break;
        }
        EXPECT_TRUE(churn.Free(v));
    }
    EXPECT_FALSE(exhausted);

    // Next-fit: a just-freed vector is not the very next grant.
    IrqVectorPool nf{};
    const u8 a = nf.Alloc();
    EXPECT_TRUE(nf.Free(a));
    EXPECT_NE(static_cast<u32>(nf.Alloc()), static_cast<u32>(a));

    // Claim pins a fixed-number vector out of the dynamic pool.
    IrqVectorPool claimed{};
    EXPECT_TRUE(claimed.Claim(0x30));
    EXPECT_FALSE(claimed.Claim(0x30));
    EXPECT_FALSE(claimed.Claim(0x80));
    for (u8 v = claimed.Alloc(); v != 0; v = claimed.Alloc())
        EXPECT_NE(static_cast<u32>(v), 0x30u);
}

} // namespace

int main()
{
    TestDmaDirectPredicate();
    TestBounceStackAndHeapBuffers();
    TestGptInstallUsesDmaSafeBuffers();
    TestIrqVectorPool();
    return duetos_host_test::finish_main("block_dma_bounce_irq_pool");
}
