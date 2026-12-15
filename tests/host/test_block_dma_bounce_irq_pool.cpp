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
// mm::TryVirtToPhys is a controllable stub (identity direct map plus scripted
// remapped / missing pages). Host heap and stack pointers fall outside the
// direct-map window, so the block layer bounces them; the fake backend checks it
// only ever receives a live KMalloc chunk, never the caller's buffer.
//
// DP-20 (per-device IOMMU domains): the mm per-device DMA API is faked here
// (one controllable domain: isolated flag + registered phys ranges + live
// domain allocations) so TestPerDeviceDomainBounce can prove an isolated
// backend only ever receives a buffer its domain maps: the per-device bounce
// buffer, a per-call domain buffer when that is busy, or a caller buffer the
// domain already covers.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "arch/x86_64/irq_vector_pool.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "drivers/storage/block.h"
#include "fs/gpt.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"

// Pure virtio-blk policy helpers only (VirtioBlkDecideFlush).
#define DUETOS_VIRTIO_BLK_PURE_ONLY 1
#include "drivers/virtio/virtio_blk.cpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <sys/resource.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

#if defined(__linux__)
#include <sys/prctl.h>
#endif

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

// Controllable stand-in for kernel/mm/page.cpp TryVirtToPhys: the direct map
// is identity (phys = virt - base) except pages listed in g_page_phys
// (remapped, e.g. a KASLR-slid page) or g_page_missing (no translation).
std::atomic<int> g_flush_unsupported_warns{0}; // "no flush support" WARNs seen
std::map<duetos::u64, duetos::u64> g_page_phys;
std::set<duetos::u64> g_page_missing;

namespace duetos::mm
{
bool TryVirtToPhys(uptr virt, PhysAddr* out_phys)
{
    if (out_phys == nullptr || virt < kKernelVirtualBase || virt - kKernelVirtualBase >= kDirectMapBytes)
        return false;
    const u64 page = virt & ~(kPageSize - 1);
    if (g_page_missing.count(page) != 0)
        return false;
    auto it = g_page_phys.find(page);
    *out_phys = (it != g_page_phys.end()) ? it->second + (virt - page) : virt - kKernelVirtualBase;
    return true;
}
} // namespace duetos::mm

// Fake per-device DMA domain (DP-20). Domain buffers are host heap blocks
// given a synthetic "phys" so FreeDmaCoherent can find them again.
struct FakeDomainState
{
    bool isolated = false;
    std::vector<std::pair<duetos::u64, duetos::u64>> mapped; // [phys, phys+len) the domain covers
    std::map<const void*, duetos::u64> live;                 // domain allocations: virt -> bytes
    std::map<duetos::u64, void*> by_phys;
    duetos::u64 next_phys = 0x9000000000ULL;
    duetos::u32 allocs = 0;
    duetos::u32 frees = 0;
};
FakeDomainState g_domain;
constinit duetos::mm::DmaDevice g_fake_dma_dev{};

bool IsLiveDomainBuffer(const void* p, duetos::u64 bytes)
{
    std::lock_guard<std::mutex> lk(g_alloc_mu);
    auto it = g_domain.live.find(p);
    return it != g_domain.live.end() && it->second >= bytes;
}

namespace duetos::mm
{
bool DmaDeviceIsolated(const DmaDevice& dev)
{
    return &dev == &g_fake_dma_dev && g_domain.isolated;
}
bool DmaRangeIsMapped(const DmaDevice& dev, PhysAddr phys, u64 bytes)
{
    if (!DmaDeviceIsolated(dev))
        return true;
    for (const auto& r : g_domain.mapped)
    {
        if (phys >= r.first && phys + bytes <= r.second)
            return true;
    }
    return false;
}
core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice& dev, u64 bytes, Zone zone)
{
    const u64 rounded = (bytes + kPageSize - 1) & ~(kPageSize - 1);
    void* p = std::aligned_alloc(static_cast<std::size_t>(kPageSize), static_cast<std::size_t>(rounded));
    if (p == nullptr)
        return core::Err{core::ErrorCode::OutOfMemory};
    std::memset(p, 0, static_cast<std::size_t>(rounded));
    std::lock_guard<std::mutex> lk(g_alloc_mu);
    const u64 phys = g_domain.next_phys;
    g_domain.next_phys += rounded;
    g_domain.live[p] = rounded;
    g_domain.by_phys[phys] = p;
    ++g_domain.allocs;
    return DmaBuffer{phys, p, rounded, zone, &dev};
}
void FreeDmaCoherent(const DmaBuffer& buf)
{
    if (buf.phys == 0 || buf.bytes == 0)
        return;
    void* p = nullptr;
    {
        std::lock_guard<std::mutex> lk(g_alloc_mu);
        auto it = g_domain.by_phys.find(buf.phys);
        if (it == g_domain.by_phys.end() || it->second != buf.virt)
            std::abort(); // freeing something this domain never handed out
        p = it->second;
        g_domain.by_phys.erase(it);
        g_domain.live.erase(p);
        ++g_domain.frees;
    }
    std::free(p);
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

namespace duetos::sched
{
// block.cpp binds an install grant to the writing task; one fake task here.
u64 CurrentTaskId()
{
    return 1;
}
} // namespace duetos::sched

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
void LogWithString(LogLevel, const char*, const char* msg, const char*, const char*, const char*, u32)
{
    if (msg != nullptr && std::strstr(msg, "no flush support") != nullptr)
        g_flush_unsupported_warns.fetch_add(1);
}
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
    u32 domain_buffers = 0; // ops that received a fake-domain buffer
    bool fail_reads = false;
    u32 (*on_write)(FakeDisk*) = nullptr; // test hook: runs inside the backend write
    const void* last_buf = nullptr;
    i32 flush_rc = 0;
    u32 flushes = 0;
};

void NoteOp(FakeDisk* d, const void* buf, u32 count)
{
    const u64 bytes = u64(count) * d->sector_size;
    if (IsLiveDomainBuffer(buf, bytes))
        ++d->domain_buffers;
    else if (!IsLiveKmallocChunk(buf, bytes))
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
    d->last_buf = buf;
    if (d->on_write != nullptr)
        (void)d->on_write(d);
    if (reinterpret_cast<uptr>(buf) >= mm::kKernelVirtualBase)
        return 0; // fake kernel VA from the page-map scenarios: record only
    std::memcpy(d->media.data() + lba * d->sector_size, buf, u64(count) * d->sector_size);
    return 0;
}

i32 FakeFlush(void* c)
{
    auto* d = static_cast<FakeDisk*>(c);
    ++d->flushes;
    return d->flush_rc;
}

constinit const BlockOps kFakeOps = {&FakeRead, &FakeWrite, &FakeFlush, nullptr};

u32 RegisterFake(FakeDisk& d, const char* name, u32 sector_size, u64 sectors, bool direct_map_dma = true,
                 mm::DmaDevice* dma_device = nullptr)
{
    d.sector_size = sector_size;
    d.media.assign(static_cast<std::size_t>(sector_size * sectors), 0);
    BlockDesc desc{};
    desc.name = name;
    desc.ops = &kFakeOps;
    desc.cookie = &d;
    desc.sector_size = sector_size;
    desc.sector_count = sectors;
    desc.requires_direct_map_buffer = direct_map_dma;
    desc.dma_device = dma_device;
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

    // KASLR-slid kernel image window [base+2 MiB, base+4 MiB) -> phys + 16 MiB
    // (the slide page.cpp applies), modelled page by page in the stub. A buffer
    // is physically contiguous only if it stays wholly inside or outside it.
    for (u64 off = 0x200000; off < 0x400000; off += mm::kPageSize)
        g_page_phys[base + off] = off + 0x1000000;
    EXPECT_TRUE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(base + 0x300000), 0x2000));    // inside
    EXPECT_TRUE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(base + 0x100000), 0x100000));  // ends at window
    EXPECT_TRUE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(base + 0x400000), 0x3000));    // starts after
    EXPECT_FALSE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(base + 0x3FF800), 0x1000));   // straddles end
    EXPECT_FALSE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(base + 0x1FF000), 0x2000));   // straddles start
    EXPECT_FALSE(BlockBufferIsDmaDirect(reinterpret_cast<void*>(base + 0x100000), 0x400000)); // spans window
    g_page_phys.clear();
}

// The page-by-page contiguity walk in BlockBufferIsDmaDirect, driven through
// the controllable TryVirtToPhys stub, and the bounce-vs-direct decision a
// flagged backend gets for each layout.
void TestDirectMapPageWalk()
{
    const u64 base = mm::kKernelVirtualBase;
    static FakeDisk disk;
    const u32 h = RegisterFake(disk, "fakewalk0", 512, 64);
    EXPECT_NE(h, kBlockHandleInvalid);
    BlockDesc flagged{};
    flagged.sector_size = 512;
    flagged.requires_direct_map_buffer = true;
    BlockDesc staging = flagged;
    staging.requires_direct_map_buffer = false;
    auto at = [](u64 off) { return reinterpret_cast<void*>(mm::kKernelVirtualBase + off); };

    // Contiguous across 3 pages: direct, and the backend gets the very pointer.
    g_page_phys.clear();
    g_page_missing.clear();
    EXPECT_TRUE(BlockBufferIsDmaDirect(at(0x10200), 0x2400));
    EXPECT_FALSE(BlockDescNeedsDmaBounce(flagged, at(0x10200), 18));
    EXPECT_EQ(BlockDeviceWrite(h, 0, 18, at(0x10200)), 0);
    EXPECT_TRUE(disk.last_buf == at(0x10200));

    // Second page remapped (a buffer straddling the slid kernel window edge).
    g_page_phys[base + 0x11000] = 0x900000;
    EXPECT_FALSE(BlockBufferIsDmaDirect(at(0x10200), 0x2400));
    EXPECT_TRUE(BlockDescNeedsDmaBounce(flagged, at(0x10200), 18));
    EXPECT_TRUE(BlockBufferIsDmaDirect(at(0x11000), 0x1000)); // wholly inside the remapped page
    EXPECT_FALSE(BlockDescNeedsDmaBounce(flagged, at(0x11000), 8));
    // Remapped run that is itself contiguous: still direct.
    g_page_phys[base + 0x12000] = 0x901000;
    EXPECT_TRUE(BlockBufferIsDmaDirect(at(0x11000), 0x2000));
    g_page_phys.clear();

    // A page with no translation in the middle: bounce; before it: direct.
    g_page_missing.insert(base + 0x21000);
    EXPECT_TRUE(BlockDescNeedsDmaBounce(flagged, at(0x20000), 16));
    EXPECT_FALSE(BlockDescNeedsDmaBounce(flagged, at(0x20000), 8));
    g_page_missing.insert(base + 0x30000);
    EXPECT_TRUE(BlockDescNeedsDmaBounce(flagged, at(0x30000), 1)); // first page missing
    g_page_missing.clear();

    // Outside the window (kernel stack band): bounce.
    EXPECT_TRUE(BlockDescNeedsDmaBounce(flagged, reinterpret_cast<void*>(0xFFFFFFFFE0000000ULL), 1));

    // A staging backend is never bounced, whatever the layout.
    g_page_phys[base + 0x11000] = 0x900000;
    EXPECT_FALSE(BlockDescNeedsDmaBounce(staging, at(0x10200), 18));
    EXPECT_FALSE(BlockDescNeedsDmaBounce(staging, reinterpret_cast<void*>(0xFFFFFFFFE0000000ULL), 1));
    g_page_phys.clear();
}

void TestFlushStatusPassThrough()
{
    static FakeDisk disk;
    const u32 h = RegisterFake(disk, "fakeflush0", 512, 64);
    const u32 part = PartitionBlockDeviceCreate("fakeflush0p1", h, 8, 63);
    EXPECT_NE(part, kBlockHandleInvalid);
    g_flush_unsupported_warns.store(0);

    disk.flush_rc = 0;
    EXPECT_EQ(BlockDeviceFlush(h), 0);
    disk.flush_rc = -1;
    EXPECT_EQ(BlockDeviceFlush(h), -1);
    EXPECT_EQ(BlockDeviceFlush(part), -1);

    // Unsupported passes through the device and the partition view unchanged,
    // and warns once per device (the partition reports via its parent).
    disk.flush_rc = kBlockFlushUnsupported;
    EXPECT_EQ(BlockDeviceFlush(h), kBlockFlushUnsupported);
    EXPECT_EQ(BlockDeviceFlush(h), kBlockFlushUnsupported);
    EXPECT_EQ(BlockDeviceFlush(part), kBlockFlushUnsupported);
    EXPECT_EQ(g_flush_unsupported_warns.load(), 1);
    EXPECT_TRUE(kBlockFlushUnsupported > 0); // `< 0` callers carry on

    // A re-attached device in the same slot warns again.
    BlockDesc desc{};
    desc.name = "fakeflush0";
    desc.ops = &kFakeOps;
    desc.cookie = &disk;
    desc.sector_size = 512;
    desc.sector_count = 64;
    EXPECT_TRUE(BlockDeviceUnregister(h));
    const u32 h2 = BlockDeviceReattach(h, desc);
    EXPECT_EQ(h2, h);
    EXPECT_EQ(BlockDeviceFlush(h2), kBlockFlushUnsupported);
    EXPECT_EQ(g_flush_unsupported_warns.load(), 2);
    disk.flush_rc = 0;
}

void TestUnflaggedBackendSeesCallerBuffer()
{
    // A backend that stages internally (NVMe, SDHCI) takes any kernel VA:
    // no bounce, no allocation.
    static FakeDisk disk;
    const u32 h = RegisterFake(disk, "fakestaging0", 512, 64, /*direct_map_dma=*/false);
    EXPECT_NE(h, kBlockHandleInvalid);
    u8 sector[512];
    std::memset(sector, 0x5A, sizeof(sector));
    const u64 calls_before = g_kmalloc_calls;
    EXPECT_EQ(BlockDeviceWrite(h, 1, 1, sector), 0);
    EXPECT_EQ(g_kmalloc_calls, calls_before);
    EXPECT_EQ(disk.bad_buffers, 1u); // it saw the caller's stack buffer itself
    EXPECT_EQ(std::memcmp(disk.media.data() + 512, sector, 512), 0);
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
}

} // namespace

// ---------------------------------------------------------------------------
// The real IrqInstall / IrqAllocVector / IrqFreeVector bodies, extracted from
// kernel/arch/x86_64/traps.cpp by host_kernel_function, over host copies of
// the state they touch.
// Drain deadline: expires after g_deadline_poll_limit expiry checks, so a
// timeout is deterministic (default: effectively never).
std::atomic<long> g_deadline_polls{0};
std::atomic<long> g_deadline_poll_limit{1L << 60};
std::atomic<int> g_drain_timeout_probes{0};

namespace duetos::time
{
SpinDeadline SpinDeadlineAfterNs(u64)
{
    g_deadline_polls.store(0);
    return SpinDeadline{};
}
bool SpinDeadlineExpired(const SpinDeadline&)
{
    return g_deadline_polls.fetch_add(1) + 1 >= g_deadline_poll_limit.load();
}
} // namespace duetos::time

namespace duetos::debug
{
void ProbeFire(ProbeId id, u64, u64)
{
    if (id == ProbeId::kIrqDrainTimeout)
        g_drain_timeout_probes.fetch_add(1);
}
} // namespace duetos::debug

namespace duetos::cpu
{
PerCpu* CurrentCpu()
{
    return nullptr; // host: every caller is "CPU 0"
}
} // namespace duetos::cpu

namespace duetos::arch
{
namespace
{
IrqHandler g_irq_handlers[256] = {};
IrqVectorPool g_irq_vector_pool{};
u32 g_irq_inflight_per_cpu[acpi::kMaxCpus][kIrqPoolLast - kIrqPoolFirst + 1] = {};

bool IsDispatchedVector(u64 vector)
{
    return vector == 0xFF || (vector >= 32 && vector <= 239 && vector != 0x80) || (vector >= 0xF7 && vector <= 0xFA);
}
} // namespace

#include "w2l_irq_install.inc"
#include "w2l_irq_alloc_vector.inc"
#include "w2l_irq_drain_vector.inc"
#include "w2l_irq_free_vector.inc"
} // namespace duetos::arch

namespace
{

volatile int g_handler_sink = 0;
template <int N> void Handler()
{
    g_handler_sink = N;
}

void ResetIrqState()
{
    duetos::arch::g_irq_vector_pool = duetos::arch::IrqVectorPool{};
    for (auto& h : duetos::arch::g_irq_handlers)
        h = nullptr;
}

// Runs `fn` in a forked child; true iff the child died on SIGABRT (the host
// PanicWithValue stub aborts).
template <typename Fn> bool ChildPanics(Fn fn)
{
    std::fflush(nullptr);
    const pid_t pid = fork();
    if (pid == 0)
    {
        // The abort is the expected outcome, so keep it from writing a core
        // dump. RLIMIT_CORE covers file cores; PR_SET_DUMPABLE also covers a
        // piped core_pattern (WSL's crash collector keeps every dump).
        const rlimit noCore{0, 0};
        setrlimit(RLIMIT_CORE, &noCore);
#if defined(__linux__)
        prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
        fn();
        std::_Exit(0);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid)
        return false;
    return WIFSIGNALED(status) && WTERMSIG(status) == SIGABRT;
}

void TestVirtioBlkFlushPolicy()
{
    using duetos::drivers::virtio::VirtioBlkDecideFlush;
    using duetos::drivers::virtio::VirtioBlkFlushAction;
    // T_FLUSH only after F_FLUSH was negotiated; otherwise the device offers
    // no barrier and the flush reports Unsupported, never a silent 0.
    EXPECT_TRUE(VirtioBlkDecideFlush(true, false, true) == VirtioBlkFlushAction::Submit);
    EXPECT_TRUE(VirtioBlkDecideFlush(true, false, false) == VirtioBlkFlushAction::Unsupported);
    // no-disk-write: nothing was written, so 0 (matches AHCI / NVMe), never -1.
    EXPECT_TRUE(VirtioBlkDecideFlush(true, true, true) == VirtioBlkFlushAction::NoOpSuccess);
    EXPECT_TRUE(VirtioBlkDecideFlush(false, false, true) == VirtioBlkFlushAction::Fail);
    EXPECT_TRUE(VirtioBlkDecideFlush(false, true, false) == VirtioBlkFlushAction::Fail);
    EXPECT_TRUE(VirtioBlkDecideFlush(true, true, false) == VirtioBlkFlushAction::NoOpSuccess);
}

// IrqFreeVector must not return while another CPU is still inside a handler
// it loaded for the vector (hda TeardownMsi tears g.* down right after), and
// must not wait on the caller's own CPU row (freeing from inside the handler).
void TestIrqFreeDrainsInFlightHandler()
{
    using namespace duetos::arch;
    ResetIrqState();
    const u8 v = IrqAllocVector();
    IrqInstall(v, &Handler<1>);
    const u32 idx = u32(v) - kIrqPoolFirst;

    g_irq_inflight_per_cpu[3][idx] = 1; // CPU 3 is mid-handler
    std::atomic<bool> released{false};
    std::thread cpu3(
        [&]
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            released.store(true);
            __atomic_store_n(&g_irq_inflight_per_cpu[3][idx], 0u, __ATOMIC_RELEASE);
        });
    IrqFreeVector(v);
    EXPECT_TRUE(released.load()); // returned only after CPU 3 left the handler
    EXPECT_TRUE(g_irq_handlers[v] == nullptr);
    EXPECT_FALSE(g_irq_vector_pool.IsAllocated(v));
    cpu3.join();

    // Own row (CPU 0 on the host) busy: freeing from inside the handler
    // returns instead of waiting on itself.
    const u8 w = IrqAllocVector();
    IrqInstall(w, &Handler<2>);
    g_irq_inflight_per_cpu[0][u32(w) - kIrqPoolFirst] = 1;
    IrqFreeVector(w);
    EXPECT_FALSE(g_irq_vector_pool.IsAllocated(w));
    g_irq_inflight_per_cpu[0][u32(w) - kIrqPoolFirst] = 0;

    // A handler that never leaves: the bounded drain expires, the vector is
    // quarantined (still allocated, never re-granted), the handler slot stays
    // cleared, and the timeout probe fires once.
    const u8 x = IrqAllocVector();
    IrqInstall(x, &Handler<3>);
    g_irq_inflight_per_cpu[5][u32(x) - kIrqPoolFirst] = 1;
    g_deadline_poll_limit.store(1000);
    g_drain_timeout_probes.store(0);
    IrqFreeVector(x);
    EXPECT_TRUE(g_irq_vector_pool.IsAllocated(x));
    EXPECT_TRUE(g_irq_handlers[x] == nullptr);
    EXPECT_EQ(g_drain_timeout_probes.load(), 1);
    for (int i = 0; i < 300; ++i)
        EXPECT_TRUE(IrqAllocVector() != x); // drains the pool; x never returns
    g_deadline_poll_limit.store(1L << 60);
    g_irq_inflight_per_cpu[5][u32(x) - kIrqPoolFirst] = 0;
}

void TestIrqTrapsFunctions()
{
    using namespace duetos::arch;
    ResetIrqState();

    // Free clears the handler; reserved / out-of-pool / double frees are no-ops.
    const u8 v = IrqAllocVector();
    EXPECT_TRUE(v != 0 && v != 0x80 && v != 0x58);
    IrqInstall(v, &Handler<1>);
    EXPECT_TRUE(g_irq_handlers[v] == &Handler<1>);
    IrqInstall(v, &Handler<1>); // re-installing the same handler is fine
    IrqFreeVector(v);
    EXPECT_TRUE(g_irq_handlers[v] == nullptr);
    EXPECT_FALSE(g_irq_vector_pool.IsAllocated(v));
    IrqFreeVector(v); // double free: logged, nothing changes
    EXPECT_FALSE(g_irq_vector_pool.IsAllocated(v));

    // IrqInstall(v, nullptr) on a pool vector releases it (no leak path).
    const u8 w = IrqAllocVector();
    IrqInstall(w, &Handler<2>);
    IrqInstall(w, nullptr);
    EXPECT_TRUE(g_irq_handlers[w] == nullptr);
    EXPECT_FALSE(g_irq_vector_pool.IsAllocated(w));

    // Fixed vectors outside the pool need no allocation and are never freed.
    IrqInstall(0x29, &Handler<3>); // ISA band: legacy SCI 0x20+9
    EXPECT_TRUE(g_irq_handlers[0x29] == &Handler<3>);
    IrqFreeVector(0x29);
    EXPECT_TRUE(g_irq_handlers[0x29] == &Handler<3>);
    IrqInstall(0x29, nullptr);
    EXPECT_TRUE(g_irq_handlers[0x29] == nullptr);

    // A computed vector inside the pool that nobody allocated (the old SCI
    // 0x20+gsi shape) panics instead of stealing the slot, as does a second
    // handler on a live vector.
    EXPECT_TRUE(ChildPanics([] { IrqInstall(0x60, &Handler<4>); }));
    const u8 owned = IrqAllocVector();
    IrqInstall(owned, &Handler<5>);
    EXPECT_TRUE(ChildPanics([owned] { IrqInstall(owned, &Handler<6>); }));
    IrqFreeVector(owned);

    // A stale handler on a free pool vector is quarantined, never re-granted.
    ResetIrqState();
    g_irq_handlers[kIrqPoolFirst] = &Handler<7>;
    for (u8 x = IrqAllocVector(); x != 0; x = IrqAllocVector())
        EXPECT_NE(static_cast<u32>(x), static_cast<u32>(kIrqPoolFirst));
}

// Concurrent alloc/install/free on a pool narrowed to two free vectors. With
// the free ordering reversed (pool bit released before the handler slot is
// cleared) a re-granted vector either still carries the previous owner's
// handler (IrqInstall panics) or loses the new owner's handler to the late
// null store (detected below).
void TestIrqAllocFreeStress()
{
    using namespace duetos::arch;
    ResetIrqState();
    std::vector<u8> parked;
    for (u8 x = IrqAllocVector(); x != 0; x = IrqAllocVector())
        parked.push_back(x);
    EXPECT_EQ(parked.size(), 190u);
    IrqFreeVector(parked.back());
    parked.pop_back();
    IrqFreeVector(parked.back());
    parked.pop_back();

    constexpr int kThreads = 4;
    constexpr int kIterations = 100000;
    static std::atomic<int> owner[256];
    for (auto& o : owner)
        o.store(0);
    std::atomic<u64> errors{0};
    std::atomic<u64> grants{0};
    const IrqHandler handlers[kThreads] = {&Handler<10>, &Handler<11>, &Handler<12>, &Handler<13>};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [&, t]
            {
                for (int i = 0; i < kIterations; ++i)
                {
                    const u8 vec = IrqAllocVector();
                    if (vec == 0)
                        continue;
                    grants.fetch_add(1);
                    if (owner[vec].exchange(t + 1) != 0)
                        errors.fetch_add(1);
                    IrqInstall(vec, handlers[t]);
                    std::this_thread::yield();
                    if (__atomic_load_n(&g_irq_handlers[vec], __ATOMIC_ACQUIRE) != handlers[t])
                        errors.fetch_add(1);
                    owner[vec].store(0);
                    IrqFreeVector(vec);
                }
            });
    }
    for (auto& th : threads)
        th.join();
    EXPECT_EQ(errors.load(), 0ULL);
    EXPECT_TRUE(grants.load() > 0);
    // Both vectors came back: nothing leaked or quarantined.
    u32 free_left = 0;
    for (u8 x = IrqAllocVector(); x != 0; x = IrqAllocVector())
        ++free_left;
    EXPECT_EQ(free_left, 2u);
}

} // namespace

// Re-entrant write from inside the backend: the per-device bounce buffer is
// held by the outer call, so the nested one must use its own domain buffer.
u32 g_nested_handle = 0;
const void* g_nested_outer_buf = nullptr;
const void* g_nested_inner_buf = nullptr;
u32 NestedWrite(FakeDisk* d)
{
    d->on_write = nullptr;
    g_nested_outer_buf = d->last_buf;
    u8 sector[512];
    std::memset(sector, 0x6C, sizeof(sector));
    const i32 rc = BlockDeviceWrite(g_nested_handle, 9, 1, sector);
    g_nested_inner_buf = d->last_buf;
    return rc == 0 ? 1u : 0u;
}

void TestPerDeviceDomainBounce()
{
    // DP-20: an IOMMU-isolated backend reaches only its domain.
    g_domain.isolated = true;
    static FakeDisk disk;
    const u32 h = RegisterFake(disk, "fakeiso0", 512, 128, true, &g_fake_dma_dev);
    EXPECT_NE(h, kBlockHandleInvalid);
    const u64 kmalloc_before = g_kmalloc_calls;

    // A stack buffer goes through the per-device bounce buffer, not KMalloc.
    u8 sector[512];
    for (u32 i = 0; i < 512; ++i)
        sector[i] = static_cast<u8>(i * 3 + 5);
    EXPECT_EQ(BlockDeviceWrite(h, 2, 1, sector), 0);
    EXPECT_EQ(std::memcmp(disk.media.data() + 2 * 512, sector, 512), 0);
    u8 back[512] = {};
    EXPECT_EQ(BlockDeviceRead(h, 2, 1, back), 0);
    EXPECT_EQ(std::memcmp(back, sector, 512), 0);
    EXPECT_EQ(disk.bad_buffers, 0u);
    EXPECT_EQ(disk.domain_buffers, 2u);
    EXPECT_EQ(g_kmalloc_calls, kmalloc_before);
    EXPECT_EQ(g_domain.allocs, 1u); // one per-device buffer, reused
    const void* per_device = disk.last_buf;

    // A direct-map buffer the domain covers goes straight to the device...
    const u64 va = mm::kKernelVirtualBase + 0x00300000ULL;
    g_domain.mapped.push_back({0x00300000ULL, 0x00302000ULL});
    EXPECT_EQ(BlockDeviceWrite(h, 4, 1, reinterpret_cast<const void*>(va)), 0);
    EXPECT_TRUE(disk.last_buf == reinterpret_cast<const void*>(va));
    // NoteOp counts it as "not a bounce chunk": correct here, the domain maps it.
    EXPECT_EQ(disk.bad_buffers, 1u);
    disk.bad_buffers = 0;
    // ...one the domain does not cover must be bounced (the fix: before DP-20 a
    // direct-map buffer was always handed over, and an isolated device would
    // DMA-fault on it). The fake VA is not dereferenceable on the host, so only
    // the decision is checked here; the stack-buffer case above ran the copy.
    const u64 va_unmapped = mm::kKernelVirtualBase + 0x00400000ULL;
    BlockDesc iso_desc{};
    iso_desc.name = "x";
    iso_desc.ops = &kFakeOps;
    iso_desc.cookie = &disk;
    iso_desc.sector_size = 512;
    iso_desc.sector_count = 128;
    iso_desc.requires_direct_map_buffer = true;
    iso_desc.dma_device = &g_fake_dma_dev;
    EXPECT_TRUE(BlockDescNeedsDmaBounce(iso_desc, reinterpret_cast<const void*>(va_unmapped), 1));
    EXPECT_FALSE(BlockDescNeedsDmaBounce(iso_desc, reinterpret_cast<const void*>(va), 1));
    // Partly covered (crosses the end of the registered range) still bounces.
    EXPECT_TRUE(BlockDescNeedsDmaBounce(iso_desc, reinterpret_cast<const void*>(va + 0x1000), 16));

    // Contention: a nested write while the per-device buffer is held uses a
    // separate domain buffer, freed again when the nested call returns.
    g_nested_handle = h;
    disk.on_write = &NestedWrite;
    const u32 frees_before = g_domain.frees;
    EXPECT_EQ(BlockDeviceWrite(h, 8, 1, sector), 0);
    EXPECT_TRUE(g_nested_outer_buf == per_device);
    EXPECT_TRUE(g_nested_inner_buf != per_device);
    EXPECT_EQ(g_domain.frees, frees_before + 1u);
    EXPECT_EQ(disk.media[9 * 512], 0x6C);
    EXPECT_EQ(disk.bad_buffers, 0u);

    // Not isolated (no Strict IOMMU): the KMalloc bounce path is unchanged.
    g_domain.isolated = false;
    EXPECT_FALSE(BlockDescNeedsDmaBounce(iso_desc, reinterpret_cast<const void*>(va_unmapped), 1));
    EXPECT_EQ(BlockDeviceWrite(h, 6, 1, sector), 0);
    EXPECT_EQ(g_kmalloc_calls, kmalloc_before + 1u);
    g_domain.isolated = true;

    // Unregistering the last handle naming the device frees its bounce buffer.
    EXPECT_TRUE(BlockDeviceUnregister(h));
    EXPECT_TRUE(g_domain.live.empty());
    g_domain.isolated = false;
    g_domain.mapped.clear();
}

// The last handle naming the device unregisters while an I/O holds the
// per-device bounce buffer: the buffer must stay live until that I/O releases
// it (then be freed), and must never serve the next registration of the same
// DmaDevice (its mapping belongs to the departed device's domain).
u32 g_retire_handle = 0;
bool g_retire_unreg_ok = false;
bool g_retire_buf_live_after_unreg = false;
u32 UnregisterDuringWrite(FakeDisk* d)
{
    d->on_write = nullptr;
    g_retire_unreg_ok = BlockDeviceUnregister(g_retire_handle);
    g_retire_buf_live_after_unreg = IsLiveDomainBuffer(d->last_buf, 512);
    return 1u;
}

void TestBounceSlotRetiresWhileBusy()
{
    g_domain.isolated = true;
    static FakeDisk disk;
    const u32 h = RegisterFake(disk, "fakeret0", 512, 64, true, &g_fake_dma_dev);
    EXPECT_NE(h, kBlockHandleInvalid);
    const u32 allocs_before = g_domain.allocs;
    g_retire_handle = h;
    disk.on_write = &UnregisterDuringWrite;
    u8 sector[512];
    std::memset(sector, 0x5A, sizeof(sector));
    EXPECT_EQ(BlockDeviceWrite(h, 1, 1, sector), 0);
    EXPECT_TRUE(g_retire_unreg_ok);
    EXPECT_TRUE(g_retire_buf_live_after_unreg); // not freed under the I/O
    EXPECT_TRUE(g_domain.live.empty());         // freed when the I/O let go
    EXPECT_EQ(g_domain.allocs, allocs_before + 1u);

    // A new registration on the same DmaDevice gets a fresh buffer.
    static FakeDisk disk2;
    const u32 h2 = RegisterFake(disk2, "fakeret1", 512, 64, true, &g_fake_dma_dev);
    EXPECT_NE(h2, kBlockHandleInvalid);
    EXPECT_EQ(BlockDeviceWrite(h2, 1, 1, sector), 0);
    EXPECT_EQ(g_domain.allocs, allocs_before + 2u);
    EXPECT_EQ(disk2.bad_buffers, 0u);
    EXPECT_TRUE(BlockDeviceUnregister(h2));
    EXPECT_TRUE(g_domain.live.empty());
    g_domain.isolated = false;
}

int main()
{
    TestDmaDirectPredicate();
    TestDirectMapPageWalk();
    TestFlushStatusPassThrough();
    TestUnflaggedBackendSeesCallerBuffer();
    TestBounceStackAndHeapBuffers();
    TestGptInstallUsesDmaSafeBuffers();
    TestPerDeviceDomainBounce();
    TestBounceSlotRetiresWhileBusy();
    TestIrqVectorPool();
    TestIrqTrapsFunctions();
    TestVirtioBlkFlushPolicy();
    TestIrqAllocFreeStress();
    TestIrqFreeDrainsInFlightHandler();
    return duetos_host_test::finish_main("block_dma_bounce_irq_pool");
}
