// test_dma_strict_audio_other.cpp -- DP-20 per-device DMA domains for the
// audio + "other virtio" lane: virtio-rng, virtio-balloon (runtime) and
// HDA / audio_backend / virtio-console / virtio-input (source contract).
//
// Runtime half. Linked production TUs: kernel/mm/dma.cpp (per-device
// registry), kernel/drivers/virtio/virtio_queue.cpp (VirtioQueueSetup /
// VirtioDmaAllocPage / teardown), virtio_rng.cpp and virtio_balloon.cpp.
// The IOMMU behind mm::DmaIommuOps is a recording fake, the frame allocator
// is a fake pool, the virtio common/notify config is host memory, and
// VirtioPciParkUnclaimed is a fake that releases the DMA identity exactly as
// the real one does (DmaDeviceDetach, then layout.dma_device = nullptr).
// For each driver the same three assertions as the other DP-20 lanes:
//   1. the function has an isolated domain before any buffer is mapped;
//   2. every buffer whose address the driver hands the device is mapped in
//      that domain, and nothing else is (a foreign page is unreachable);
//   3. teardown leaves nothing mapped, and no page is freed while still
//      mapped -- when the IOMMU unmap fails the page is leaked instead.
// Plus the balloon case: inflated frames are handed over by PFN and are
// never mapped into the domain; only the PFN array page is.
//
// Source-contract half (HDA, audio_backend, virtio-console, virtio-input):
// those TUs need MMIO / the scheduler and are not linkable here, so the test
// reads their source and checks that every device-visible allocation goes
// through the device-scoped overload and that HDA attaches before bus
// mastering and detaches only after its last free. This is a static check,
// not a runtime proof.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "drivers/pci/pci.h"
#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_pci.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/zone.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/random.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#ifndef DUETOS_SOURCE_DIR
#error "DUETOS_SOURCE_DIR must point at the repository root"
#endif

using namespace duetos;
using duetos::core::ErrorCode;

// ---- Fake frame pool + event log ---------------------------------------------

namespace
{
constexpr u32 kPoolPages = 256;
constexpr u64 kPoolBasePhys = 0x0000000040000000ULL;
alignas(4096) u8 g_pool[kPoolPages][4096];
bool g_page_used[kPoolPages];

enum class Ev : u8
{
    Map,
    Unmap,
    Free,
};
struct Event
{
    Ev kind;
    u64 page;
};
std::vector<Event> g_events;

u32 PoolIndex(u64 phys)
{
    if (phys < kPoolBasePhys || phys >= kPoolBasePhys + u64(kPoolPages) * 4096ULL || (phys & 0xFFFu) != 0)
        std::abort();
    return static_cast<u32>((phys - kPoolBasePhys) / 4096ULL);
}

void FreePoolPage(u64 phys)
{
    const u32 i = PoolIndex(phys);
    if (!g_page_used[i])
        std::abort(); // double free
    g_page_used[i] = false;
    g_events.push_back(Event{Ev::Free, phys});
}

std::vector<u64> UsedPages()
{
    std::vector<u64> out;
    for (u32 i = 0; i < kPoolPages; ++i)
        if (g_page_used[i])
            out.push_back(kPoolBasePhys + u64(i) * 4096ULL);
    return out;
}
} // namespace

// ---- Kernel stand-ins ---------------------------------------------------------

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
void RandomMix(const void*, u64) {}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
void IrqFreeVector(u8) {}
} // namespace duetos::arch

// virtio_balloon.cpp spawns its reconcile worker (S27): the spawn fails here,
// so the balloon stays at its probe-time size and no task ever runs.
namespace duetos::sched
{
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{false, 0};
}
void SchedSleepTicks(u64) {}
void SchedYield() {}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::drivers::pci
{
// No MSI-X in the fake: every driver runs in polling mode.
::duetos::core::Result<u8> PciMsixBindSimple(DeviceAddress, u16, ::duetos::arch::IrqHandler, MsixRoute*)
{
    return ::duetos::core::Err{ErrorCode::Unsupported};
}
void PciMsixMaskEntry(volatile void*, u16, u16) {}
} // namespace duetos::drivers::pci

namespace duetos::mm
{
core::Result<PhysAddr> AllocateContiguousFramesInRange(u64 count, PhysAddr)
{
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
    for (u64 k = 0; k < count; ++k)
        FreePoolPage(base + k * 4096ULL);
}
core::Result<PhysAddr> AllocateFrame()
{
    return AllocateContiguousFramesInRange(1, ~0ULL);
}
void FreeFrame(PhysAddr frame)
{
    FreePoolPage(frame);
}
void* PhysToVirt(PhysAddr phys)
{
    const u64 off = phys - kPoolBasePhys;
    if (phys < kPoolBasePhys || off >= u64(kPoolPages) * 4096ULL)
        std::abort();
    return &g_pool[off / 4096ULL][off % 4096ULL];
}
const char* ZoneName(Zone)
{
    return "zone";
}
u64 TotalFrames()
{
    return 1ULL << 20;
}
u64 FreeFramesCount()
{
    return 1ULL << 20;
}
u64 FreeFramesInRange(PhysAddr)
{
    return 0;
}
} // namespace duetos::mm

// ---- Recording fake IOMMU -------------------------------------------------------

namespace
{
struct FakeIommu
{
    u32 attaches = 0;
    u16 next_domain = 3;
    std::set<std::pair<u16, u64>> mapped_pages; // (domain, page)
    std::set<u64> ever_mapped;                  // every page any map call covered
    bool fail_unmap = false;
};
FakeIommu g_iommu;

core::Result<u16> FakeAttach(u16, u8, u8, u8, const char*)
{
    ++g_iommu.attaches;
    return g_iommu.next_domain++;
}
core::Result<void> FakeMap(u16 domain, mm::PhysAddr phys, u64 bytes, bool)
{
    for (u64 p = phys; p < phys + bytes; p += 4096)
    {
        g_iommu.mapped_pages.insert({domain, p});
        g_iommu.ever_mapped.insert(p);
        g_events.push_back(Event{Ev::Map, p});
    }
    return {};
}
core::Result<void> FakeUnmap(u16 domain, mm::PhysAddr phys, u64 bytes)
{
    if (g_iommu.fail_unmap)
        return core::Err{ErrorCode::IoError};
    for (u64 p = phys; p < phys + bytes; p += 4096)
    {
        g_iommu.mapped_pages.erase({domain, p});
        g_events.push_back(Event{Ev::Unmap, p});
    }
    return {};
}
core::Result<void> FakeDetach(u16)
{
    return {};
}
constinit const mm::DmaIommuOps kFakeOps = {&FakeAttach, &FakeMap, &FakeUnmap, &FakeDetach};

// Device-side virtio config windows (host memory standing in for MMIO).
alignas(8) u8 g_common_cfg[64];
alignas(8) u8 g_notify[64];
u32 g_device_cfg[2]; // balloon: num_pages, actual
bool g_park_acks = true;

void ResetAll()
{
    mm::DmaResetForHostTest();
    g_iommu = FakeIommu{};
    std::memset(g_page_used, 0, sizeof(g_page_used));
    std::memset(g_common_cfg, 0, sizeof(g_common_cfg));
    std::memset(g_notify, 0, sizeof(g_notify));
    g_device_cfg[0] = g_device_cfg[1] = 0;
    g_events.clear();
    g_park_acks = true;
    mm::DmaSetIommuOps(&kFakeOps);
}

// What VirtioPciProbe hands a class driver in Strict mode: a present layout
// whose DMA identity is attached (before bus mastering) to an isolated domain.
drivers::virtio::VirtioPciLayout MakeAttachedLayout(u8 dev, drivers::virtio::VirtioClass cls, const char* tag)
{
    drivers::virtio::VirtioPciLayout l{};
    l.addr = drivers::pci::DeviceAddress{};
    l.addr.bus = 0;
    l.addr.device = dev;
    l.addr.function = 0;
    l.common_cfg = g_common_cfg;
    l.notify = g_notify;
    l.notify_length = sizeof(g_notify);
    l.notify_off_multiplier = 4;
    l.device_cfg = reinterpret_cast<volatile u8*>(g_device_cfg);
    l.device_cfg_length = sizeof(g_device_cfg);
    l.num_queues = 2;
    l.present = true;
    l.cls = cls;
    *reinterpret_cast<u16*>(g_common_cfg + 0x18) = 32; // queue_size offered for every queue
    auto d = mm::DmaDeviceAttach(0, 0, dev, 0, tag);
    EXPECT_TRUE(d.has_value());
    l.dma_device = d.has_value() ? d.value() : nullptr;
    return l;
}

bool Mapped(const mm::DmaDevice* dev, u64 phys, u64 bytes)
{
    return dev != nullptr && mm::DmaRangeIsMapped(*dev, phys, bytes);
}

// Assertion 3: every page that was ever mapped and then freed was unmapped
// before the free (no window where a device could DMA into a reused frame).
bool NoFreeWhileMapped()
{
    std::set<u64> live;
    for (const Event& e : g_events)
    {
        if (e.kind == Ev::Map)
            live.insert(e.page);
        else if (e.kind == Ev::Unmap)
            live.erase(e.page);
        else if (live.count(e.page) != 0)
            return false;
    }
    return true;
}

u64 ReadCommon64(u32 off)
{
    u64 v = 0;
    std::memcpy(&v, g_common_cfg + off, sizeof(v));
    return v;
}
} // namespace

// ---- Fakes for the virtio_pci.cpp surface the class drivers link against ------------

namespace duetos::drivers::virtio
{
bool VirtioNegotiate(VirtioPciLayout*, u64)
{
    return true;
}

bool VirtioPciDeviceGone(const VirtioPciLayout*)
{
    return false;
}

// Mirrors the real VirtioPciParkUnclaimed's DMA half: the identity is
// released (domain destroyed fail-closed) whatever the reset outcome, and the
// layout's pointer is cleared -- so class drivers must free their pages
// through the DmaDevice they captured at allocation.
bool VirtioPciParkUnclaimed(VirtioPciLayout* L)
{
    if (L->dma_device != nullptr)
    {
        mm::DmaDeviceDetach(L->dma_device);
        L->dma_device = nullptr;
    }
    return g_park_acks;
}
} // namespace duetos::drivers::virtio

namespace
{

using drivers::virtio::VirtioClass;
using drivers::virtio::VirtqDesc;

// virtio-rng: three ring pages + the device-written entropy page.
void TestRngBuffersLiveInItsDomain()
{
    ResetAll();
    auto L = MakeAttachedLayout(4, VirtioClass::kEntropy, "virtio-rng");
    mm::DmaDevice* const dev = L.dma_device;

    // 1. Isolated domain in place before anything is mapped.
    EXPECT_TRUE(dev != nullptr && mm::DmaDeviceIsolated(*dev));
    EXPECT_EQ(static_cast<u32>(g_iommu.mapped_pages.size()), 0u);

    EXPECT_TRUE(drivers::virtio::VirtioRngProbe(L));

    // 2. Every address the device was given is in its domain, nothing else.
    const u64 desc = ReadCommon64(0x20);
    EXPECT_TRUE(Mapped(dev, desc, 4096));
    EXPECT_TRUE(Mapped(dev, ReadCommon64(0x28), 4096));
    EXPECT_TRUE(Mapped(dev, ReadCommon64(0x30), 4096));
    const auto* d = static_cast<const VirtqDesc*>(mm::PhysToVirt(desc));
    EXPECT_TRUE(d[0].addr != 0);
    EXPECT_TRUE((d[0].flags & drivers::virtio::kVirtqDescWrite) != 0);
    EXPECT_TRUE(Mapped(dev, d[0].addr, d[0].len));
    EXPECT_EQ(static_cast<u32>(g_iommu.mapped_pages.size()), 4u);
    auto foreign = mm::AllocateFrame();
    EXPECT_TRUE(foreign.has_value());
    if (foreign.has_value())
    {
        EXPECT_FALSE(Mapped(dev, foreign.value(), 4096));
        mm::FreeFrame(foreign.value());
    }

    // 3. Teardown: nothing mapped, nothing leaked, never freed while mapped.
    drivers::virtio::VirtioRngQuiesce();
    EXPECT_EQ(static_cast<u32>(g_iommu.mapped_pages.size()), 0u);
    EXPECT_EQ(static_cast<u32>(UsedPages().size()), 0u);
    EXPECT_TRUE(NoFreeWhileMapped());
}

// virtio-rng teardown with a failing IOMMU unmap: the device may still reach
// its pages, so the entropy page and the rings are leaked, not freed. Fails if
// the driver frees through the layout pointer the park just cleared.
void TestRngUnmapFailureLeaksPages()
{
    ResetAll();
    auto L = MakeAttachedLayout(4, VirtioClass::kEntropy, "virtio-rng");
    EXPECT_TRUE(drivers::virtio::VirtioRngProbe(L));
    EXPECT_EQ(static_cast<u32>(UsedPages().size()), 4u);

    g_iommu.fail_unmap = true;
    drivers::virtio::VirtioRngQuiesce();
    EXPECT_EQ(static_cast<u32>(UsedPages().size()), 4u);
    for (u64 p : UsedPages())
        EXPECT_TRUE(g_iommu.ever_mapped.count(p) != 0);
    EXPECT_TRUE(NoFreeWhileMapped());
}

// No IOMMU translation (no ops registered): the same driver code is pure
// bookkeeping -- nothing reaches an IOMMU, buffers behave exactly as before
// DP-20, and teardown frees every page and the registry slot.
void TestRngWithoutIommuIsBookkeepingOnly()
{
    ResetAll();
    mm::DmaSetIommuOps(nullptr);
    auto L = MakeAttachedLayout(4, VirtioClass::kEntropy, "virtio-rng");
    mm::DmaDevice* const dev = L.dma_device;
    EXPECT_TRUE(dev != nullptr && !mm::DmaDeviceIsolated(*dev));

    EXPECT_TRUE(drivers::virtio::VirtioRngProbe(L));
    EXPECT_EQ(static_cast<u32>(UsedPages().size()), 4u);
    EXPECT_EQ(g_iommu.attaches, 0u);
    EXPECT_EQ(static_cast<u32>(g_iommu.ever_mapped.size()), 0u);

    drivers::virtio::VirtioRngQuiesce();
    EXPECT_EQ(static_cast<u32>(UsedPages().size()), 0u);
    // The slot was released: a fresh attach of the same BDF succeeds.
    auto again = mm::DmaDeviceAttach(0, 0, 4, 0, "virtio-rng");
    EXPECT_TRUE(again.has_value());
    if (again.has_value())
        mm::DmaDeviceDetach(again.value());
}

// Find the mapped page holding exactly `pfns` (the PFN array) and the mapped
// descriptor page whose desc[0] points at it with the matching length.
bool PfnArrayIsMappedAndPublished(const mm::DmaDevice* dev, const std::set<u32>& pfns)
{
    for (const auto& [domain, page] : g_iommu.mapped_pages)
    {
        (void)domain;
        const auto* words = static_cast<const u32*>(mm::PhysToVirt(page));
        std::set<u32> listed(words, words + pfns.size());
        if (listed != pfns)
            continue;
        for (const auto& [domain2, dpage] : g_iommu.mapped_pages)
        {
            (void)domain2;
            const auto* d = static_cast<const VirtqDesc*>(mm::PhysToVirt(dpage));
            if (d[0].addr == page && d[0].len == pfns.size() * sizeof(u32))
                return Mapped(dev, page, d[0].len);
        }
    }
    return false;
}

// virtio-balloon: rings + the PFN array page are mapped; the inflated frames
// the host takes by PFN are never mapped (the device does not DMA into them).
void TestBalloonInflatedFramesNeverMapped()
{
    ResetAll();
    g_device_cfg[0] = 16; // host target: inflate 16 pages
    auto L = MakeAttachedLayout(5, VirtioClass::kBalloon, "virtio-balloon");
    mm::DmaDevice* const dev = L.dma_device;
    EXPECT_TRUE(dev != nullptr && mm::DmaDeviceIsolated(*dev));
    EXPECT_EQ(static_cast<u32>(g_iommu.mapped_pages.size()), 0u);

    EXPECT_TRUE(drivers::virtio::VirtioBalloonProbe(L));

    // 2 queues x 3 ring pages + the PFN page.
    EXPECT_EQ(static_cast<u32>(g_iommu.mapped_pages.size()), 7u);
    std::set<u32> inflated_pfns;
    for (u64 p : UsedPages())
    {
        if (g_iommu.ever_mapped.count(p) != 0)
            continue;
        EXPECT_FALSE(Mapped(dev, p, 4096));
        inflated_pfns.insert(static_cast<u32>(p >> 12));
    }
    EXPECT_EQ(static_cast<u32>(inflated_pfns.size()), 16u);
    EXPECT_TRUE(PfnArrayIsMappedAndPublished(dev, inflated_pfns));

    drivers::virtio::VirtioBalloonQuiesce();
    EXPECT_EQ(static_cast<u32>(g_iommu.mapped_pages.size()), 0u);
    EXPECT_EQ(static_cast<u32>(UsedPages().size()), 0u);
    EXPECT_TRUE(NoFreeWhileMapped());
}

// virtio-balloon teardown with a failing IOMMU unmap: the seven mapped pages
// are leaked; the 16 ballooned frames (never mapped) go back to the pool.
void TestBalloonUnmapFailureLeaksOnlyMappedPages()
{
    ResetAll();
    g_device_cfg[0] = 16;
    auto L = MakeAttachedLayout(5, VirtioClass::kBalloon, "virtio-balloon");
    EXPECT_TRUE(drivers::virtio::VirtioBalloonProbe(L));
    EXPECT_EQ(static_cast<u32>(UsedPages().size()), 23u);

    g_iommu.fail_unmap = true;
    drivers::virtio::VirtioBalloonQuiesce();
    EXPECT_EQ(static_cast<u32>(UsedPages().size()), 7u);
    for (u64 p : UsedPages())
        EXPECT_TRUE(g_iommu.ever_mapped.count(p) != 0);
    EXPECT_TRUE(NoFreeWhileMapped());
}

// ---- Source contract (static check of the non-linkable TUs) -----------------------

std::string ReadSource(const char* rel)
{
    std::ifstream f(std::string(DUETOS_SOURCE_DIR) + "/" + rel, std::ios::binary);
    EXPECT_TRUE(f.good());
    return std::string(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
}

u32 Count(const std::string& s, const char* needle)
{
    u32 n = 0;
    for (std::size_t pos = s.find(needle); pos != std::string::npos; pos = s.find(needle, pos + 1))
        ++n;
    return n;
}

// Every `mm::AllocDmaCoherent(` call passes a device first (`*dev`).
void ExpectAllAllocsScoped(const char* rel, u32 expected)
{
    const std::string s = ReadSource(rel);
    const std::string call = "mm::AllocDmaCoherent(";
    u32 scoped = 0;
    u32 unscoped = 0;
    for (std::size_t pos = s.find(call); pos != std::string::npos; pos = s.find(call, pos + 1))
    {
        if (s[pos + call.size()] == '*')
            ++scoped;
        else
            ++unscoped;
    }
    if (unscoped != 0 || scoped != expected)
        std::fprintf(stderr, "  %s: scoped=%u unscoped=%u expected=%u\n", rel, scoped, unscoped, expected);
    EXPECT_EQ(unscoped, 0u);
    EXPECT_EQ(scoped, expected);
}

bool Before(const std::string& s, const char* first, const char* second)
{
    const std::size_t a = s.find(first);
    const std::size_t b = s.find(second);
    return a != std::string::npos && b != std::string::npos && a < b;
}

void TestAudioSourceContract()
{
    // HDA: CORB/RIRB scratch, PCM BDL + ring, backend playback + capture.
    ExpectAllAllocsScoped("kernel/drivers/audio/hda.cpp", 1u);
    ExpectAllAllocsScoped("kernel/drivers/audio/hda_pcm.cpp", 2u);
    ExpectAllAllocsScoped("kernel/subsystems/audio/audio_backend.cpp", 4u);

    const std::string hda = ReadSource("kernel/drivers/audio/hda.cpp");
    // Attach before bus mastering and before the first mapped allocation.
    EXPECT_TRUE(Before(hda, "mm::DmaDeviceAttach(0, target.bus", "pci_cmd | kPciCmdMemAndBme"));
    EXPECT_TRUE(Before(hda, "mm::DmaDeviceAttach(0, target.bus", "mm::AllocDmaCoherent(*dma_dev.value()"));
    // A failed attach refuses the bind before bus mastering is enabled.
    EXPECT_TRUE(Before(hda, "return ::duetos::core::Err{dma_dev.error()};", "pci_cmd | kPciCmdMemAndBme"));
    EXPECT_TRUE(Before(hda, "mm::DmaDeviceAttach(0, target.bus", "return ::duetos::core::Err{dma_dev.error()};"));
    // Detach only after the scratch buffer has been unmapped + freed.
    EXPECT_TRUE(
        Before(hda, "mm::FreeDmaCoherent(g.dma);\n    mm::DmaDeviceDetach(g.dma_device);", "bool IsBroughtUp()"));

    // The backend scopes its buffers to the controller it programs.
    const std::string backend = ReadSource("kernel/subsystems/audio/audio_backend.cpp");
    EXPECT_EQ(Count(backend, "drivers::audio::hda::ControllerDmaDevice()"), 2u);
    EXPECT_EQ(Count(backend, "return drivers::audio::hda::ActiveController();"), 1u);
    EXPECT_EQ(Count(backend, "if (dma_dev == nullptr)"), 2u);
    const std::string pcm = ReadSource("kernel/drivers/audio/hda_pcm.cpp");
    EXPECT_EQ(Count(pcm, "ControllerDmaDevice()"), 1u);
    EXPECT_EQ(Count(pcm, "if (dma_dev == nullptr)"), 1u);
}

void TestVirtioClassSourceContract()
{
    // Every device-visible page from VirtioDmaAllocPage; no raw frames.
    const std::string console = ReadSource("kernel/drivers/virtio/virtio_console.cpp");
    EXPECT_EQ(Count(console, "mm::AllocateFrame("), 0u);
    EXPECT_EQ(Count(console, "mm::FreeFrame("), 0u);
    EXPECT_EQ(Count(console, "VirtioDmaAllocPage(&layout"), 2u);
    const std::string input = ReadSource("kernel/drivers/virtio/virtio_input.cpp");
    EXPECT_EQ(Count(input, "mm::AllocateFrame("), 0u);
    EXPECT_EQ(Count(input, "mm::FreeFrame("), 0u);
    EXPECT_EQ(Count(input, "VirtioDmaAllocPage(&layout"), 1u);
    const std::string rng = ReadSource("kernel/drivers/virtio/virtio_rng.cpp");
    EXPECT_EQ(Count(rng, "mm::AllocateFrame("), 0u);
    EXPECT_EQ(Count(rng, "mm::FreeFrame("), 0u);
    // Balloon: the inflate path is the only raw allocation (never mapped).
    EXPECT_EQ(Count(ReadSource("kernel/drivers/virtio/virtio_balloon.cpp"), "mm::AllocateFrame("), 1u);
}

} // namespace

int main()
{
    TestRngBuffersLiveInItsDomain();
    TestRngUnmapFailureLeaksPages();
    TestRngWithoutIommuIsBookkeepingOnly();
    TestBalloonInflatedFramesNeverMapped();
    TestBalloonUnmapFailureLeaksOnlyMappedPages();
    TestAudioSourceContract();
    TestVirtioClassSourceContract();
    return duetos_host_test::finish_main("dma_strict_audio_other");
}
