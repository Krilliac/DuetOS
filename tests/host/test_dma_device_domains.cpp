// Hosted tests for the DP-20 per-device DMA layer (kernel/mm/dma.cpp, built
// with DUETOS_HOST_TEST=1): DmaDeviceAttach / DmaDeviceDetach, the
// device overload of AllocDmaCoherent, DmaMapRange / DmaUnmapRange,
// FreeDmaCoherent's unmap-then-free (leak on unmap failure),
// DmaRangeIsMapped coverage + its lock-free reader under a concurrent
// writer, quarantine, and DmaDeviceNoteFault attribution.
//
// The IOMMU behind the mm::DmaIommuOps seam is a recording fake; the frame
// allocator is a fake pool so freed/leaked frames are observable.

#include "host_test_helper.h"

#include "core/panic.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/zone.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <set>
#include <thread>
#include <vector>

using namespace duetos;
using duetos::core::ErrorCode;

// ---- Kernel stand-ins -------------------------------------------------------

namespace
{
constexpr u32 kPoolPages = 512;
constexpr u64 kPoolBasePhys = 0x0000000040000000ULL;
alignas(4096) u8 g_pool[kPoolPages][4096];
bool g_page_used[kPoolPages];
std::mutex g_pool_mu;
std::atomic<u32> g_frees{0}; // FreeContiguousFrames calls
} // namespace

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
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::mm
{
core::Result<PhysAddr> AllocateContiguousFramesInRange(u64 count, PhysAddr)
{
    std::lock_guard<std::mutex> lk(g_pool_mu);
    for (u32 i = 0; i + count <= kPoolPages; ++i)
    {
        bool free_run = true;
        for (u64 k = 0; k < count && free_run; ++k)
            free_run = !g_page_used[i + k];
        if (!free_run)
            continue;
        for (u64 k = 0; k < count; ++k)
            g_page_used[i + k] = true;
        return kPoolBasePhys + u64(i) * 4096ULL;
    }
    return core::Err{ErrorCode::OutOfMemory};
}
void FreeContiguousFrames(PhysAddr base, u64 count)
{
    std::lock_guard<std::mutex> lk(g_pool_mu);
    const u64 first = (base - kPoolBasePhys) / 4096ULL;
    for (u64 k = 0; k < count; ++k)
        g_page_used[first + k] = false;
    g_frees.fetch_add(1);
}
void* PhysToVirt(PhysAddr phys)
{
    if (phys < kPoolBasePhys || phys >= kPoolBasePhys + u64(kPoolPages) * 4096ULL)
        std::abort();
    const u64 off = phys - kPoolBasePhys;
    return &g_pool[off / 4096ULL][off % 4096ULL];
}
const char* ZoneName(Zone)
{
    return "zone";
}
u64 FreeFramesInRange(PhysAddr)
{
    return 0;
}
} // namespace duetos::mm

// ---- Recording fake IOMMU ----------------------------------------------------

namespace
{
struct FakeIommu
{
    std::mutex mu;
    u32 attaches = 0;
    u32 detaches = 0;
    u16 next_domain = 3;
    u16 last_bdf = 0;
    const char* last_tag = nullptr;
    std::set<std::pair<u16, u64>> mapped_pages; // (domain, page)
    std::vector<bool> map_writes;
    bool fail_attach = false;
    bool fail_map = false;
    bool fail_unmap = false;
    bool fail_detach = false;
    // Error code a failed unmap reports (cl-sec: a backend may answer NotFound).
    ErrorCode unmap_error = ErrorCode::IoError;
    // Write the leaf entries, then report failure (a failed IOTLB flush after
    // the page-table write: the device can already reach the range).
    bool map_then_fail = false;
    // When set, FakeUnmap parks until `unmap_release` (detach-in-flight tests).
    std::atomic<bool> unmap_gate{false};
    std::atomic<bool> unmap_parked{false};
    std::atomic<bool> unmap_release{false};
};
FakeIommu g_iommu;

core::Result<u16> FakeAttach(u16, u8 bus, u8 dev, u8 func, const char* tag)
{
    std::lock_guard<std::mutex> lk(g_iommu.mu);
    if (g_iommu.fail_attach)
        return core::Err{ErrorCode::OutOfMemory};
    ++g_iommu.attaches;
    g_iommu.last_bdf = static_cast<u16>((bus << 8) | (dev << 3) | func);
    g_iommu.last_tag = tag;
    return g_iommu.next_domain++;
}
core::Result<void> FakeMap(u16 domain, mm::PhysAddr phys, u64 bytes, bool write)
{
    std::lock_guard<std::mutex> lk(g_iommu.mu);
    if (g_iommu.fail_map)
        return core::Err{ErrorCode::OutOfMemory};
    if ((phys & 0xFFFu) != 0 || (bytes & 0xFFFu) != 0)
        std::abort(); // the seam promises page-aligned spans
    for (u64 p = phys; p < phys + bytes; p += 4096)
        g_iommu.mapped_pages.insert({domain, p});
    g_iommu.map_writes.push_back(write);
    if (g_iommu.map_then_fail)
        return core::Err{ErrorCode::IoError};
    return {};
}
core::Result<void> FakeUnmap(u16 domain, mm::PhysAddr phys, u64 bytes)
{
    if (g_iommu.unmap_gate.load())
    {
        g_iommu.unmap_parked = true;
        while (!g_iommu.unmap_release.load())
            std::this_thread::yield();
    }
    std::lock_guard<std::mutex> lk(g_iommu.mu);
    if (g_iommu.fail_unmap)
        return core::Err{g_iommu.unmap_error};
    for (u64 p = phys; p < phys + bytes; p += 4096)
        g_iommu.mapped_pages.erase({domain, p});
    return {};
}
core::Result<void> FakeDetach(u16)
{
    std::lock_guard<std::mutex> lk(g_iommu.mu);
    if (g_iommu.fail_detach)
        return core::Err{ErrorCode::IoError};
    ++g_iommu.detaches;
    return {};
}
constinit const mm::DmaIommuOps kFakeOps = {&FakeAttach, &FakeMap, &FakeUnmap, &FakeDetach};

void ResetAll(bool with_ops)
{
    mm::DmaResetForHostTest();
    {
        std::lock_guard<std::mutex> lk(g_iommu.mu);
        g_iommu.attaches = 0;
        g_iommu.detaches = 0;
        g_iommu.next_domain = 3;
        g_iommu.last_bdf = 0;
        g_iommu.last_tag = nullptr;
        g_iommu.mapped_pages.clear();
        g_iommu.map_writes.clear();
        g_iommu.fail_attach = g_iommu.fail_map = g_iommu.fail_unmap = g_iommu.fail_detach = false;
        g_iommu.map_then_fail = false;
        g_iommu.unmap_error = ErrorCode::IoError;
    }
    g_iommu.unmap_gate = false;
    g_iommu.unmap_parked = false;
    g_iommu.unmap_release = false;
    {
        std::lock_guard<std::mutex> lk(g_pool_mu);
        std::memset(g_page_used, 0, sizeof(g_page_used));
    }
    g_frees = 0;
    mm::DmaSetIommuOps(with_ops ? &kFakeOps : nullptr);
}

std::size_t MappedPages()
{
    std::lock_guard<std::mutex> lk(g_iommu.mu);
    return g_iommu.mapped_pages.size();
}

bool PoolPageUsed(mm::PhysAddr phys)
{
    std::lock_guard<std::mutex> lk(g_pool_mu);
    return g_page_used[(phys - kPoolBasePhys) / 4096ULL];
}
} // namespace

// ---- Tests -------------------------------------------------------------------

namespace
{

void TestNoIommuIsBookkeepingOnly()
{
    ResetAll(/*with_ops=*/false);
    auto d = mm::DmaDeviceAttach(0, 0, 3, 0, "nic");
    EXPECT_TRUE(d.has_value());
    if (!d.has_value())
        return;
    mm::DmaDevice& dev = *d.value();
    EXPECT_FALSE(mm::DmaDeviceIsolated(dev));
    // Not isolated: every range is reachable (no IOMMU enforces anything).
    EXPECT_TRUE(mm::DmaRangeIsMapped(dev, 0x12345000ULL, 8192));
    auto b = mm::AllocDmaCoherent(dev, 100, mm::Zone::Normal);
    EXPECT_TRUE(b.has_value());
    if (b.has_value())
    {
        EXPECT_TRUE(b.value().owner == &dev);
        EXPECT_EQ(b.value().bytes, 4096u);
        mm::FreeDmaCoherent(b.value());
        EXPECT_EQ(g_frees.load(), 1u);
    }
    EXPECT_EQ(g_iommu.attaches, 0u);
}

void TestAttachIsolatesAndIsIdempotent()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0x02, 0x1F, 0x2, "ahci");
    EXPECT_TRUE(a.has_value());
    if (!a.has_value())
        return;
    EXPECT_TRUE(mm::DmaDeviceIsolated(*a.value()));
    EXPECT_EQ(g_iommu.attaches, 1u);
    EXPECT_EQ(g_iommu.last_bdf, 0x02FAu);
    EXPECT_STREQ(g_iommu.last_tag, "ahci");
    bool created = true;
    auto again = mm::DmaDeviceAttach(0, 0x02, 0x1F, 0x2, "ahci", &created);
    EXPECT_TRUE(again.has_value() && again.value() == a.value());
    EXPECT_FALSE(created);           // the BDF's existing slot, not a fresh claim
    EXPECT_EQ(g_iommu.attaches, 1u); // no second domain
    created = false;
    auto other = mm::DmaDeviceAttach(0, 0x02, 0x1E, 0x0, "other", &created);
    EXPECT_TRUE(other.has_value() && created);
    // An isolated device with nothing registered reaches nothing.
    EXPECT_FALSE(mm::DmaRangeIsMapped(*a.value(), kPoolBasePhys, 4096));
    // Invalid function numbers are refused before any IOMMU work.
    EXPECT_FALSE(mm::DmaDeviceAttach(0, 0, 32, 0, "bad").has_value());
    EXPECT_FALSE(mm::DmaDeviceAttach(0, 0, 0, 8, "bad").has_value());
}

void TestAllocMapsAndFreeUnmapsBeforeFree()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 4, 0, "nvme");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    mm::DmaDevice& dev = *a.value();
    auto b = mm::AllocDmaCoherent(dev, 3 * 4096 + 1, mm::Zone::Normal);
    EXPECT_TRUE(b.has_value());
    if (!b.has_value())
        return;
    const mm::DmaBuffer buf = b.value();
    EXPECT_EQ(buf.bytes, 4u * 4096u);
    EXPECT_EQ(MappedPages(), 4u);
    EXPECT_TRUE(g_iommu.map_writes.size() == 1 && g_iommu.map_writes[0]);
    EXPECT_TRUE(mm::DmaRangeIsMapped(dev, buf.phys, buf.bytes));
    EXPECT_TRUE(mm::DmaRangeIsMapped(dev, buf.phys + 100, 200));
    EXPECT_FALSE(mm::DmaRangeIsMapped(dev, buf.phys + buf.bytes - 1, 2)); // straddles the end
    EXPECT_FALSE(mm::DmaRangeIsMapped(dev, buf.phys - 4096, 4096));
    EXPECT_FALSE(mm::DmaRangeIsMapped(dev, buf.phys, 0));

    mm::FreeDmaCoherent(buf);
    EXPECT_EQ(MappedPages(), 0u);
    EXPECT_EQ(g_frees.load(), 1u);
    EXPECT_FALSE(PoolPageUsed(buf.phys));
    EXPECT_FALSE(mm::DmaRangeIsMapped(dev, buf.phys, 4096));
}

void TestUnmapFailureLeaksFrames()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 5, 0, "hda");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    mm::DmaDevice& dev = *a.value();
    auto b = mm::AllocDmaCoherent(dev, 4096, mm::Zone::Normal);
    if (!b.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    g_iommu.fail_unmap = true;
    mm::FreeDmaCoherent(b.value());
    // The device may still reach the page: it must never return to the pool.
    EXPECT_EQ(g_frees.load(), 0u);
    EXPECT_TRUE(PoolPageUsed(b.value().phys));
    // Stuck range: not reported reachable (so callers bounce), but a second
    // free retries the unmap instead of NotFound-freeing the frames.
    EXPECT_FALSE(mm::DmaRangeIsMapped(dev, b.value().phys, 4096));
    mm::FreeDmaCoherent(b.value());
    EXPECT_EQ(g_frees.load(), 0u);
    g_iommu.fail_unmap = false;
    mm::FreeDmaCoherent(b.value());
    EXPECT_EQ(g_frees.load(), 1u);
}

// cl-sec (3): an IOMMU backend whose unmap fails with NotFound must not be
// mistaken for the registry's "no such range" answer. DmaUnmapRange used to
// return the backend's code unchanged, so FreeDmaCoherent freed frames the
// device could still reach.
void TestBackendNotFoundUnmapStillLeaks()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 9, 0, "xhci");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    mm::DmaDevice& dev = *a.value();
    auto b = mm::AllocDmaCoherent(dev, 2 * 4096, mm::Zone::Normal);
    if (!b.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    const mm::DmaBuffer buf = b.value();
    g_iommu.fail_unmap = true;
    g_iommu.unmap_error = ErrorCode::NotFound;
    auto u = mm::DmaUnmapRange(dev, buf.phys, buf.bytes);
    EXPECT_TRUE(!u.has_value() && u.error() != ErrorCode::NotFound);
    EXPECT_EQ(MappedPages(), 2u); // the device still reaches it
    mm::FreeDmaCoherent(buf);     // retries the unmap, fails again: leak
    EXPECT_EQ(g_frees.load(), 0u);
    EXPECT_TRUE(PoolPageUsed(buf.phys));
    EXPECT_TRUE(PoolPageUsed(buf.phys + 4096));
    // Once the hardware unmap works the stuck range is torn down and freed.
    g_iommu.fail_unmap = false;
    mm::FreeDmaCoherent(buf);
    EXPECT_EQ(MappedPages(), 0u);
    EXPECT_EQ(g_frees.load(), 1u);
    EXPECT_FALSE(PoolPageUsed(buf.phys));
}

void TestMapFailureFreesAndReports()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 6, 0, "e1000");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    g_iommu.fail_map = true;
    auto b = mm::AllocDmaCoherent(*a.value(), 4096, mm::Zone::Normal);
    EXPECT_FALSE(b.has_value());
    EXPECT_EQ(g_frees.load(), 1u); // nothing reached the domain: frames returned
    g_iommu.fail_map = false;
    auto ok = mm::AllocDmaCoherent(*a.value(), 4096, mm::Zone::Normal);
    EXPECT_TRUE(ok.has_value());
}

void TestAttachFailureReleasesSlot()
{
    ResetAll(true);
    g_iommu.fail_attach = true;
    EXPECT_FALSE(mm::DmaDeviceAttach(0, 1, 0, 0, "virtio-blk").has_value());
    u64 count = 99;
    EXPECT_TRUE(mm::DmaDeviceNoteFault(0, 0x0100, &count) == nullptr);
    EXPECT_EQ(count, 0u);
    g_iommu.fail_attach = false;
    auto a = mm::DmaDeviceAttach(0, 1, 0, 0, "virtio-blk");
    EXPECT_TRUE(a.has_value() && mm::DmaDeviceIsolated(*a.value()));
}

void TestRangesCoalesceAndExactUnmap()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 7, 0, "x");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    mm::DmaDevice& dev = *a.value();
    const u64 base = 0x7000000ULL;
    EXPECT_TRUE(mm::DmaMapRange(dev, base, 4096, true).has_value());
    EXPECT_TRUE(mm::DmaMapRange(dev, base + 4096, 8192, false).has_value());
    EXPECT_TRUE(mm::DmaRangeIsMapped(dev, base + 10, 3 * 4096 - 20)); // spans both entries
    EXPECT_FALSE(mm::DmaRangeIsMapped(dev, base, 4 * 4096));
    // Unmap must name a registered range exactly.
    auto bad = mm::DmaUnmapRange(dev, base, 8192);
    EXPECT_TRUE(!bad.has_value() && bad.error() == ErrorCode::NotFound);
    EXPECT_TRUE(mm::DmaUnmapRange(dev, base + 4096, 8192).has_value());
    EXPECT_FALSE(mm::DmaRangeIsMapped(dev, base + 4096, 1));
    EXPECT_TRUE(mm::DmaRangeIsMapped(dev, base, 4096));
}

void TestRangeTableFullFailsClosed()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 8, 0, "x");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    for (u32 i = 0; i < mm::kDmaDeviceMaxRanges; ++i)
        EXPECT_TRUE(mm::DmaMapRange(*a.value(), 0x10000000ULL + u64(i) * 0x10000ULL, 4096, true).has_value());
    auto over = mm::DmaMapRange(*a.value(), 0x20000000ULL, 4096, true);
    EXPECT_TRUE(!over.has_value() && over.error() == ErrorCode::OutOfMemory);
    EXPECT_FALSE(mm::DmaRangeIsMapped(*a.value(), 0x20000000ULL, 4096));
}

void TestDetachUnmapsThenDestroys()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 9, 0, "x");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    EXPECT_TRUE(mm::DmaMapRange(*a.value(), 0x30000000ULL, 8192, true).has_value());
    EXPECT_EQ(MappedPages(), 2u);
    mm::DmaDeviceDetach(a.value());
    EXPECT_EQ(MappedPages(), 0u);
    EXPECT_EQ(g_iommu.detaches, 1u);
    // Slot released: a re-attach creates a fresh domain.
    auto b = mm::DmaDeviceAttach(0, 0, 9, 0, "x");
    EXPECT_TRUE(b.has_value());
    EXPECT_EQ(g_iommu.attaches, 2u);
}

void TestDetachFailureQuarantines()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 10, 0, "x");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    auto b = mm::AllocDmaCoherent(*a.value(), 4096, mm::Zone::Normal);
    g_iommu.fail_detach = true;
    mm::DmaDeviceDetach(a.value());
    // Quarantined: the BDF cannot be re-attached and no new mapping is taken.
    auto again = mm::DmaDeviceAttach(0, 0, 10, 0, "x");
    EXPECT_TRUE(!again.has_value() && again.error() == ErrorCode::BadState);
    auto m = mm::DmaMapRange(*a.value(), 0x31000000ULL, 4096, true);
    EXPECT_TRUE(!m.has_value() && m.error() == ErrorCode::BadState);
    if (b.has_value())
    {
        // The range itself unmapped fine before the domain destroy failed, so
        // the buffer's frames are free to return (NotFound in the registry).
        mm::FreeDmaCoherent(b.value());
        EXPECT_EQ(g_frees.load(), 1u);
    }
}

// rev2 (dp20-fix2): an isolated device whose ops table was cleared after it
// mapped a range must not see that range freed (the PTEs may still be live):
// unmap answers BadState and leaks, detach quarantines.
void TestOpsClearedUnmapFailsClosed()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 11, 0, "x");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    mm::DmaDevice& dev = *a.value();
    auto b = mm::AllocDmaCoherent(dev, 4096, mm::Zone::Normal);
    if (!b.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    mm::DmaSetIommuOps(nullptr);
    auto u = mm::DmaUnmapRange(dev, b.value().phys, 4096);
    EXPECT_TRUE(!u.has_value() && u.error() == ErrorCode::BadState);
    mm::FreeDmaCoherent(b.value());
    EXPECT_EQ(g_frees.load(), 0u);
    EXPECT_TRUE(PoolPageUsed(b.value().phys));
    mm::DmaDeviceDetach(&dev);
    auto again = mm::DmaDeviceAttach(0, 0, 11, 0, "x");
    EXPECT_TRUE(!again.has_value() && again.error() == ErrorCode::BadState);
    EXPECT_EQ(g_iommu.detaches, 0u);
}

void TestFaultAttribution()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0x03, 0x00, 0x0, "virtio-net");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    u64 count = 0;
    EXPECT_STREQ(mm::DmaDeviceNoteFault(0, 0x0300, &count), "virtio-net");
    EXPECT_EQ(count, 1u);
    EXPECT_STREQ(mm::DmaDeviceNoteFault(0, 0x0300, &count), "virtio-net");
    EXPECT_EQ(count, 2u);
    EXPECT_TRUE(mm::DmaDeviceNoteFault(1, 0x0300, &count) == nullptr); // other segment
    EXPECT_EQ(count, 0u);
}

// One writer maps/unmaps a churn range next to two permanent ranges; readers
// must always see the permanent span as reachable and never see a range that
// was never mapped. A torn read (no sequence-count retry) breaks either.
void TestLockFreeReaderUnderWriter()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 11, 0, "x");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    mm::DmaDevice& dev = *a.value();
    const u64 stable = 0x50000000ULL;
    EXPECT_TRUE(mm::DmaMapRange(dev, stable, 4096, true).has_value());
    EXPECT_TRUE(mm::DmaMapRange(dev, stable + 4096, 4096, true).has_value());
    std::atomic<bool> stop{false};
    std::atomic<u32> bad{0};
    std::thread writer(
        [&]
        {
            for (u32 i = 0; i < 20000; ++i)
            {
                const u64 churn = 0x60000000ULL + u64(i % 8) * 4096ULL;
                if (!mm::DmaMapRange(dev, churn, 4096, true).has_value() ||
                    !mm::DmaUnmapRange(dev, churn, 4096).has_value())
                    bad.fetch_add(1);
            }
            stop = true;
        });
    std::vector<std::thread> readers;
    for (int r = 0; r < 3; ++r)
    {
        readers.emplace_back(
            [&]
            {
                while (!stop.load())
                {
                    if (!mm::DmaRangeIsMapped(dev, stable, 8192))
                        bad.fetch_add(1);
                    if (mm::DmaRangeIsMapped(dev, 0x70000000ULL, 4096))
                        bad.fetch_add(1);
                }
            });
    }
    writer.join();
    for (auto& t : readers)
        t.join();
    EXPECT_EQ(bad.load(), 0u);
}

// The IOMMU wrote the PTEs and then failed (the IOTLB flush). The range must
// be rolled back before the frames go back to the pool.
void TestMapWroteThenFailedRollsBack()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 12, 0, "nvme");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    g_iommu.map_then_fail = true;
    auto b = mm::AllocDmaCoherent(*a.value(), 2 * 4096, mm::Zone::Normal);
    EXPECT_FALSE(b.has_value());
    EXPECT_EQ(MappedPages(), 0u);  // rollback removed the leaf entries
    EXPECT_EQ(g_frees.load(), 1u); // ... so the frames are safe to return
    EXPECT_FALSE(PoolPageUsed(kPoolBasePhys));
}

// Same, but the rollback unmap fails too: the device may still reach the
// frames, so they are leaked and the range stays registered (stuck) until an
// unmap finally succeeds.
void TestMapWroteThenFailedRollbackFailsLeaks()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 13, 0, "ahci");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    mm::DmaDevice& dev = *a.value();
    g_iommu.map_then_fail = true;
    g_iommu.fail_unmap = true;
    auto b = mm::AllocDmaCoherent(dev, 4096, mm::Zone::Normal);
    EXPECT_FALSE(b.has_value());
    EXPECT_EQ(g_frees.load(), 0u);
    EXPECT_TRUE(PoolPageUsed(kPoolBasePhys));
    EXPECT_EQ(MappedPages(), 1u);
    // Stuck: invisible to readers, but unmap retries instead of NotFound.
    EXPECT_FALSE(mm::DmaRangeIsMapped(dev, kPoolBasePhys, 4096));
    auto again = mm::DmaUnmapRange(dev, kPoolBasePhys, 4096);
    EXPECT_TRUE(!again.has_value() && again.error() == ErrorCode::IoError);
    g_iommu.fail_unmap = false;
    EXPECT_TRUE(mm::DmaUnmapRange(dev, kPoolBasePhys, 4096).has_value());
    EXPECT_EQ(MappedPages(), 0u);
    auto gone = mm::DmaUnmapRange(dev, kPoolBasePhys, 4096);
    EXPECT_TRUE(!gone.has_value() && gone.error() == ErrorCode::NotFound);

    // DmaMapRange alone (driver-owned buffer) follows the same rule.
    g_iommu.fail_unmap = true;
    EXPECT_FALSE(mm::DmaMapRange(dev, 0x33000000ULL, 4096, true).has_value());
    auto stuck = mm::DmaUnmapRange(dev, 0x33000000ULL, 4096);
    EXPECT_TRUE(!stuck.has_value() && stuck.error() != ErrorCode::NotFound);
}

// A detach is mid-unmap on another thread. A free of the same buffer must not
// read "NotFound" as safe, a re-attach of the BDF must not get the slot that
// is about to be released, and no new map may join the dying domain.
void TestDetachInFlightBlocksFreeAndReattach()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 14, 0, "virtio-blk");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    mm::DmaDevice* dev = a.value();
    auto b = mm::AllocDmaCoherent(*dev, 4096, mm::Zone::Normal);
    if (!b.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    g_iommu.unmap_gate = true;
    std::thread detacher([dev] { mm::DmaDeviceDetach(dev); });
    while (!g_iommu.unmap_parked.load())
        std::this_thread::yield();

    auto busy = mm::DmaUnmapRange(*dev, b.value().phys, 4096);
    EXPECT_TRUE(!busy.has_value() && busy.error() == ErrorCode::Busy);
    mm::FreeDmaCoherent(b.value());
    EXPECT_EQ(g_frees.load(), 0u); // leaked, not freed under the device
    EXPECT_TRUE(PoolPageUsed(b.value().phys));
    auto re = mm::DmaDeviceAttach(0, 0, 14, 0, "virtio-blk");
    EXPECT_TRUE(!re.has_value() && re.error() == ErrorCode::Busy);
    auto m = mm::DmaMapRange(*dev, 0x34000000ULL, 4096, true);
    EXPECT_TRUE(!m.has_value() && m.error() == ErrorCode::BadState);

    g_iommu.unmap_release = true;
    detacher.join();
    EXPECT_EQ(g_iommu.detaches, 1u);
    auto fresh = mm::DmaDeviceAttach(0, 0, 14, 0, "virtio-blk");
    EXPECT_TRUE(fresh.has_value());
    EXPECT_EQ(g_iommu.attaches, 2u);
}

// A writer frozen inside its sequence window (a CPU stopped by a panic) must
// not hang a lock-free reader: it gives up and answers "not mapped".
void TestRangeIsMappedBoundedUnderFrozenWriter()
{
    ResetAll(true);
    auto a = mm::DmaDeviceAttach(0, 0, 15, 0, "ahci");
    if (!a.has_value())
    {
        EXPECT_TRUE(false);
        return;
    }
    mm::DmaDevice& dev = *a.value();
    EXPECT_TRUE(mm::DmaMapRange(dev, 0x35000000ULL, 4096, true).has_value());
    EXPECT_TRUE(mm::DmaRangeIsMapped(dev, 0x35000000ULL, 4096));
    const u32 seq = __atomic_load_n(&dev.seq, __ATOMIC_RELAXED);
    __atomic_store_n(&dev.seq, seq | 1u, __ATOMIC_RELEASE); // writer "inside" forever
    EXPECT_FALSE(mm::DmaRangeIsMapped(dev, 0x35000000ULL, 4096));
    __atomic_store_n(&dev.seq, (seq | 1u) + 1u, __ATOMIC_RELEASE);
    EXPECT_TRUE(mm::DmaRangeIsMapped(dev, 0x35000000ULL, 4096));
}

} // namespace

int main()
{
    TestNoIommuIsBookkeepingOnly();
    TestAttachIsolatesAndIsIdempotent();
    TestAllocMapsAndFreeUnmapsBeforeFree();
    TestUnmapFailureLeaksFrames();
    TestBackendNotFoundUnmapStillLeaks();
    TestMapFailureFreesAndReports();
    TestAttachFailureReleasesSlot();
    TestRangesCoalesceAndExactUnmap();
    TestRangeTableFullFailsClosed();
    TestDetachUnmapsThenDestroys();
    TestDetachFailureQuarantines();
    TestOpsClearedUnmapFailsClosed();
    TestFaultAttribution();
    TestLockFreeReaderUnderWriter();
    TestMapWroteThenFailedRollsBack();
    TestMapWroteThenFailedRollbackFailsLeaks();
    TestDetachInFlightBlocksFreeAndReattach();
    TestRangeIsMappedBoundedUnderFrozenWriter();
    return duetos_host_test::finish_main("dma_device_domains");
}
