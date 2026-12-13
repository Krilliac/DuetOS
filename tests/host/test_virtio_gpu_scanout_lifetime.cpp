// test_virtio_gpu_scanout_lifetime.cpp -- hosted regression test for the
// scanout-backing lifetime across a virtio-gpu mode reset
// (kernel/drivers/gpu/virtio_gpu.cpp VirtioGpuResetScanout, C-S5), for the
// scanout state after a failed teardown command (B24), and for controlq
// bring-up feature/queue-size negotiation (B23, B46).
//
// DisplaySetMode (modeset.cpp) leaves the CPU framebuffer pointing at the
// current scanout backing until it can rebind to a live scanout. The reset
// used to return the old backing to the frame allocator right after
// RESOURCE_UNREF, before the new mode was built; when both the new mode and
// the previous-mode rebuild failed, the framebuffer kept blitting into freed
// (and soon reallocated) frames. The fix keeps the old frames until a
// replacement scanout on fresh frames is committed, rebuilds the previous
// mode on the same frames, and retains them when nothing can be rebuilt.
//
// The fake frame allocator never reuses a physical range and really frees
// the host memory behind a released range, so a write through a stale
// framebuffer VA is an ASan heap-use-after-free, and "same frames" is
// observable as "same VA".
//
// Linked production kernel TU (DUETOS_HOST_TEST=1, which also compiles the
// VirtioGpuInstallTestControlq seam):
//   - kernel/drivers/gpu/virtio_gpu.cpp

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "drivers/gpu/gpu_resources.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/pci/pci.h"
#include "drivers/video/framebuffer.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"

#include <cstdlib>
#include <cstring>
#include <vector>

using namespace duetos_host_test;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;

namespace
{

constexpr u64 kPage = 4096;

struct FakeRun
{
    u64 phys;
    u64 pages;
    u8* host;
    bool live;
};

std::vector<FakeRun> g_runs;
u64 g_next_phys = 0x40000000ull;
// What FramebufferGet() reports: the CPU framebuffer's live target.
void* g_fb_virt = nullptr;
// When set, FramebufferGet() re-enters VirtioGpuFlushScanout once: a second
// CPU (e.g. the lock-free BSOD present path) flushing in the middle of the
// first caller's retired-backing release.
bool g_reenter_flush = false;
u32 g_reenter_depth = 0;
u32 g_release_calls_old = 0;
u64 g_watch_phys = 0;

FakeRun* FindRun(u64 phys)
{
    for (FakeRun& r : g_runs)
    {
        if (phys >= r.phys && phys < r.phys + r.pages * kPage)
            return &r;
    }
    return nullptr;
}

u64 NewRun(u64 pages)
{
    FakeRun r{};
    r.phys = g_next_phys;
    r.pages = pages;
    r.host = static_cast<u8*>(std::calloc(static_cast<usize>(pages), static_cast<usize>(kPage)));
    r.live = true;
    g_runs.push_back(r);
    g_next_phys += (pages + 1u) * kPage; // never reused, never adjacent
    return r.phys;
}

void ReleaseRun(u64 phys, u64 pages)
{
    if (phys == g_watch_phys)
        ++g_release_calls_old;
    FakeRun* r = FindRun(phys);
    EXPECT_TRUE(r != nullptr);
    if (r == nullptr)
        return;
    EXPECT_TRUE(r->live);       // double free
    EXPECT_EQ(r->phys, phys);   // must be the run's base
    EXPECT_EQ(r->pages, pages); // and its full length
    r->live = false;
    std::free(r->host);
    r->host = nullptr;
}

// Return the host memory behind every run still allocated (ring pages of
// re-armed controlqs, retained backings) so LeakSanitizer, which runs after
// g_runs is destroyed, sees nothing outstanding.
void ReleaseAllHostMemory()
{
    for (FakeRun& r : g_runs)
    {
        std::free(r.host);
        r.host = nullptr;
    }
}

bool RunLiveForVa(const void* va)
{
    for (const FakeRun& r : g_runs)
    {
        if (r.host != nullptr && va >= r.host && va < r.host + r.pages * kPage)
            return r.live;
    }
    return false;
}

// --- Fake virtio-gpu controlq device ---------------------------------------

constexpr u32 kCmdResourceCreate2d = 0x0101;
constexpr u32 kCmdResourceUnref = 0x0102;
constexpr u32 kCmdSetScanout = 0x0103;
constexpr u32 kCmdResourceAttachBacking = 0x0106;
constexpr u32 kRespOkNoData = 0x1100;
constexpr u32 kRespErrUnspec = 0x1200;

// Create commands seen so far; creates numbered >= g_fail_create_from fail
// with a device error unless listed as g_ok_create.
u32 g_creates = 0;
u32 g_fail_create_from = 0xFFFFFFFFu;
u32 g_ok_create = 0xFFFFFFFFu;
// When set, the attach that follows create #g_hang_attach_after never
// completes (transport timeout, controlq faults).
u32 g_hang_attach_after = 0xFFFFFFFFu;

// Teardown-command failure modes for the B24 tests.
enum class Fault : u8
{
    kNone,
    kDeviceError, // RESP_ERR_UNSPEC
    kHang,        // never completes: transport timeout, controlq faults
};
Fault g_unref_fault = Fault::kNone;
Fault g_detach_fault = Fault::kNone;
Fault g_rebind_fault = Fault::kNone;
// resource_id of the last SET_SCANOUT the device ACKed (0 = detached):
// what the host is actually scanning out.
u32 g_host_scanout_res = 0xFFFFFFFFu;

u32 Responder(const u8* req, u32 req_len, u8* resp, u32 resp_cap)
{
    if (req_len < 4 || resp_cap < 24)
        return 0;
    u32 type = 0;
    std::memcpy(&type, req, sizeof(type));
    u32 reply = kRespOkNoData;
    if (type == kCmdResourceUnref && g_unref_fault != Fault::kNone)
    {
        if (g_unref_fault == Fault::kHang)
            return 0;
        reply = kRespErrUnspec;
    }
    else if (type == kCmdSetScanout && req_len >= 48)
    {
        u32 res = 0;
        std::memcpy(&res, req + 44, sizeof(res)); // hdr 24 + rect 16 + scanout_id 4
        const Fault f = (res == 0) ? g_detach_fault : g_rebind_fault;
        if (f == Fault::kHang)
            return 0;
        if (f == Fault::kDeviceError)
            reply = kRespErrUnspec;
        else
            g_host_scanout_res = res;
    }
    else if (type == kCmdResourceCreate2d)
    {
        ++g_creates;
        if (g_creates >= g_fail_create_from && g_creates != g_ok_create)
            reply = kRespErrUnspec;
    }
    else if (type == kCmdResourceAttachBacking && g_creates == g_hang_attach_after)
    {
        return 0;
    }
    std::memset(resp, 0, 24);
    std::memcpy(resp, &reply, sizeof(reply));
    return 24; // sizeof(GpuCtrlHdr)
}

void Arm()
{
    g_creates = 0;
    g_fail_create_from = 0xFFFFFFFFu;
    g_ok_create = 0xFFFFFFFFu;
    g_hang_attach_after = 0xFFFFFFFFu;
    g_unref_fault = Fault::kNone;
    g_detach_fault = Fault::kNone;
    g_rebind_fault = Fault::kNone;
    g_host_scanout_res = 0xFFFFFFFFu;
    EXPECT_TRUE(duetos::drivers::gpu::VirtioGpuInstallTestControlq(&Responder));
}

struct Snapshot
{
    void* va;
    u64 phys;
};

// Boot mode 800x600 on create #1, painted with a pattern.
Snapshot BootMode()
{
    using namespace duetos::drivers::gpu;
    EXPECT_TRUE(VirtioGpuSetupScanout(800, 600));
    const auto& sc = VirtioGpuScanoutInfo();
    EXPECT_TRUE(sc.ready);
    std::memset(sc.backing_va, 0xA5, 64);
    g_fb_virt = sc.backing_va; // boot rebinds the framebuffer onto it
    return Snapshot{sc.backing_va, sc.backing_phys};
}

// New mode fails AND the previous-mode rebuild fails: the framebuffer still
// maps the old backing, so it must stay allocated.
void TestTotalFailureKeepsOldBackingAllocated()
{
    using namespace duetos::drivers::gpu;
    Arm();
    const Snapshot old = BootMode();
    g_fail_create_from = 2; // new-mode create and recovery create both fail

    EXPECT_FALSE(VirtioGpuResetScanout(1024, 768));
    EXPECT_FALSE(VirtioGpuScanoutInfo().ready);
    EXPECT_EQ(g_creates, 3u);
    EXPECT_TRUE(RunLiveForVa(old.va));
    // The compositor's next blit through the stale framebuffer VA.
    if (RunLiveForVa(old.va))
        std::memset(old.va, 0x3C, 64);
}

// New mode fails, previous mode rebuilt: on the SAME frames, pixels intact.
void TestRecoveryReusesOldBacking()
{
    using namespace duetos::drivers::gpu;
    Arm();
    const Snapshot old = BootMode();
    g_fail_create_from = 2;
    g_ok_create = 3; // recovery create succeeds

    EXPECT_FALSE(VirtioGpuResetScanout(1024, 768));
    const auto& sc = VirtioGpuScanoutInfo();
    EXPECT_TRUE(sc.ready);
    EXPECT_EQ(sc.width, 800u);
    EXPECT_EQ(sc.height, 600u);
    EXPECT_TRUE(sc.backing_va == old.va);
    EXPECT_EQ(sc.backing_phys, old.phys);
    EXPECT_TRUE(RunLiveForVa(old.va));
    if (RunLiveForVa(old.va))
        EXPECT_EQ(static_cast<const u8*>(old.va)[0], u8(0xA5));
}

// Recovery dies on a transport timeout after its resource may exist: the
// pending UNREF must not free the CPU-mapped old backing later either.
void TestRecoveryTransportFailureKeepsOldBacking()
{
    using namespace duetos::drivers::gpu;
    Arm();
    const Snapshot old = BootMode();
    g_fail_create_from = 2;
    g_ok_create = 3;
    g_hang_attach_after = 3; // recovery's ATTACH_BACKING never completes

    EXPECT_FALSE(VirtioGpuResetScanout(1024, 768));
    EXPECT_FALSE(VirtioGpuScanoutInfo().ready);
    EXPECT_TRUE(RunLiveForVa(old.va));
}

// New mode succeeds: the new scanout lives on fresh frames, and the old
// backing stays allocated until the framebuffer has been rebound off it
// (a lock-free writer such as the BSOD painter may still draw through the
// old pointer), then is released exactly once.
void TestSuccessReleasesOldBackingAfterRebind()
{
    using namespace duetos::drivers::gpu;
    Arm();
    const Snapshot old = BootMode();

    EXPECT_TRUE(VirtioGpuResetScanout(1024, 768));
    const auto& sc = VirtioGpuScanoutInfo();
    EXPECT_TRUE(sc.ready);
    EXPECT_EQ(sc.width, 1024u);
    EXPECT_EQ(sc.height, 768u);
    EXPECT_TRUE(sc.backing_va != old.va);
    EXPECT_TRUE(RunLiveForVa(sc.backing_va));

    // Not yet rebound: a write through the old framebuffer VA must land
    // in memory the driver still owns, and a flush must not free it.
    EXPECT_TRUE(RunLiveForVa(old.va));
    if (RunLiveForVa(old.va))
        std::memset(old.va, 0x3C, 64);
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 16, 16));
    EXPECT_TRUE(RunLiveForVa(old.va));

    // DisplaySetMode rebinds the framebuffer; the next flush releases it.
    g_fb_virt = sc.backing_va;
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 16, 16));
    EXPECT_FALSE(RunLiveForVa(old.va));
    EXPECT_TRUE(RunLiveForVa(sc.backing_va));
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 16, 16)); // no double free
}

// Two flushes interleave inside the release: exactly one may free the
// retired run.
void TestInterleavedReleaseFreesOnce()
{
    using namespace duetos::drivers::gpu;
    Arm();
    const Snapshot old = BootMode();
    EXPECT_TRUE(VirtioGpuResetScanout(1024, 768));
    const auto& sc = VirtioGpuScanoutInfo();
    EXPECT_TRUE(sc.ready);

    g_watch_phys = old.phys;
    g_release_calls_old = 0;
    g_fb_virt = sc.backing_va; // rebound
    g_reenter_flush = true;
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 16, 16));
    g_reenter_flush = false;
    EXPECT_EQ(g_release_calls_old, 1u);
    EXPECT_FALSE(RunLiveForVa(old.va));
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 16, 16));
    EXPECT_EQ(g_release_calls_old, 1u);
    g_watch_phys = 0;
}

// B24: the detach was ACKed but RESOURCE_UNREF was refused. The host is no
// longer scanning the old resource out, so reporting the old mode as live
// requires re-binding it first.
void TestUnrefRefusedRebindsOldResource()
{
    using namespace duetos::drivers::gpu;
    Arm();
    const Snapshot old = BootMode();
    EXPECT_EQ(g_host_scanout_res, 1u);
    g_unref_fault = Fault::kDeviceError;

    EXPECT_FALSE(VirtioGpuResetScanout(1024, 768));
    const auto& sc = VirtioGpuScanoutInfo();
    EXPECT_TRUE(sc.ready);
    EXPECT_EQ(sc.width, 800u);
    EXPECT_EQ(g_host_scanout_res, 1u); // host scans the old resource out again
    EXPECT_TRUE(sc.backing_va == old.va);
    EXPECT_TRUE(RunLiveForVa(old.va));
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 16, 16));
}

// B24: UNREF refused AND the re-bind refused: nothing is scanned out, so
// the scanout must read as down; the old backing (still attached to a live
// resource and still framebuffer-mapped) stays allocated, and the next
// setup retries the UNREF before reusing the resource id.
void TestUnrefAndRebindRefusedMarksScanoutDown()
{
    using namespace duetos::drivers::gpu;
    Arm();
    const Snapshot old = BootMode();
    g_unref_fault = Fault::kDeviceError;
    g_rebind_fault = Fault::kDeviceError;

    EXPECT_FALSE(VirtioGpuResetScanout(1024, 768));
    EXPECT_FALSE(VirtioGpuScanoutInfo().ready);
    EXPECT_EQ(g_host_scanout_res, 0u);
    EXPECT_TRUE(RunLiveForVa(old.va));
    EXPECT_FALSE(VirtioGpuFlushScanout(0, 0, 16, 16));

    // The device recovers: a fresh setup first retires the old resource
    // (pending UNREF) but must not free the CPU-mapped backing.
    g_unref_fault = Fault::kNone;
    g_rebind_fault = Fault::kNone;
    EXPECT_TRUE(VirtioGpuSetupScanout(800, 600));
    EXPECT_TRUE(VirtioGpuScanoutInfo().ready);
    EXPECT_TRUE(RunLiveForVa(old.va));
    if (RunLiveForVa(old.va))
        std::memset(old.va, 0x3C, 64); // stale framebuffer blit stays in owned memory
}

// B24: UNREF never completes (controlq faults). No re-bind is possible.
void TestUnrefTimeoutMarksScanoutDown()
{
    using namespace duetos::drivers::gpu;
    Arm();
    const Snapshot old = BootMode();
    g_unref_fault = Fault::kHang;

    EXPECT_FALSE(VirtioGpuResetScanout(1024, 768));
    EXPECT_FALSE(VirtioGpuScanoutInfo().ready);
    EXPECT_TRUE(RunLiveForVa(old.va));
}

// The detach itself never completes: host state unknown, queue faulted.
void TestDetachTimeoutMarksScanoutDown()
{
    using namespace duetos::drivers::gpu;
    Arm();
    const Snapshot old = BootMode();
    g_detach_fault = Fault::kHang;

    EXPECT_FALSE(VirtioGpuResetScanout(1024, 768));
    EXPECT_FALSE(VirtioGpuScanoutInfo().ready);
    EXPECT_TRUE(RunLiveForVa(old.va));
}

// The detach is refused: the old resource is still bound, the old mode
// is genuinely live, and nothing was torn down.
void TestDetachRefusedKeepsOldMode()
{
    using namespace duetos::drivers::gpu;
    Arm();
    const Snapshot old = BootMode();
    g_detach_fault = Fault::kDeviceError;

    EXPECT_FALSE(VirtioGpuResetScanout(1024, 768));
    EXPECT_TRUE(VirtioGpuScanoutInfo().ready);
    EXPECT_EQ(g_host_scanout_res, 1u);
    EXPECT_TRUE(RunLiveForVa(old.va));
}

// --- Bring-up against a fake common_cfg (B23, B46) --------------------------

// common_cfg register offsets (virtio 1.0 §4.1.4.3). Plain memory: a
// feature-select write does not page the feature window, so each test
// stores the page the driver must read (page 1, VERSION_1) at 0x04, and
// the driver-feature word at 0x0C ends up holding the LAST page written.
constexpr usize kCcDeviceFeature = 0x04;
constexpr usize kCcDriverFeature = 0x0C;
constexpr usize kCcDeviceStatus = 0x14;
constexpr usize kCcQueueSize = 0x18;
constexpr u8 kStsFeaturesOk = 0x08;
constexpr u8 kStsDriverOk = 0x04;
constexpr u8 kStsFailed = 0x80;

alignas(8) u8 g_common_cfg[64];
alignas(8) u8 g_notify[8];

u32 Cfg32(usize off)
{
    u32 v = 0;
    std::memcpy(&v, g_common_cfg + off, sizeof(v));
    return v;
}

bool BringUpWith(u32 device_features_page1, u16 dev_qsize)
{
    std::memset(g_common_cfg, 0, sizeof(g_common_cfg));
    std::memcpy(g_common_cfg + kCcDeviceFeature, &device_features_page1, sizeof(u32));
    std::memcpy(g_common_cfg + kCcQueueSize, &dev_qsize, sizeof(u16));
    duetos::drivers::gpu::VirtioGpuInstallTestDevice(g_common_cfg, g_notify, sizeof(g_notify), &Responder);
    return duetos::drivers::gpu::VirtioGpuBringUp();
}

// B23: a modern-transport driver must accept VIRTIO_F_VERSION_1 (bit 32).
void TestBringUpNegotiatesVersion1()
{
    EXPECT_TRUE(BringUpWith(/*VERSION_1*/ 1u, 256));
    EXPECT_EQ(Cfg32(kCcDriverFeature), 1u); // page 1 bit 0 accepted
    EXPECT_TRUE((g_common_cfg[kCcDeviceStatus] & kStsDriverOk) != 0);
}

// B23: a device that does not offer VERSION_1 is legacy-only; refuse it.
void TestBringUpRefusesDeviceWithoutVersion1()
{
    EXPECT_FALSE(BringUpWith(0u, 256));
    EXPECT_EQ(g_common_cfg[kCcDeviceStatus], kStsFailed);
}

// B46: every command chains descriptors 0 -> 1, so a 1-entry ring is unusable.
void TestBringUpRefusesQueueSizeOne()
{
    EXPECT_FALSE(BringUpWith(1u, 1));
    EXPECT_EQ(g_common_cfg[kCcDeviceStatus], kStsFailed);
}

// B46: a device cap below 32 must be the size the driver wraps at, not
// just the size it tells the device; non-power-of-two caps round down.
void TestBringUpHonoursSmallQueue()
{
    using namespace duetos::drivers::gpu;
    EXPECT_TRUE(BringUpWith(1u, 8));
    u16 programmed = 0;
    std::memcpy(&programmed, g_common_cfg + kCcQueueSize, sizeof(programmed));
    EXPECT_EQ(programmed, u16(8));
    EXPECT_EQ(VirtioGpuTestControlqSize(), u16(8));
    // Commands keep completing across several ring wraps.
    EXPECT_TRUE(VirtioGpuSetupScanout(64, 64));
    for (u32 i = 0; i < 20; ++i)
        EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 8, 8));

    EXPECT_TRUE(BringUpWith(1u, 24));
    std::memcpy(&programmed, g_common_cfg + kCcQueueSize, sizeof(programmed));
    EXPECT_EQ(programmed, u16(16));
    EXPECT_EQ(VirtioGpuTestControlqSize(), u16(16));
    EXPECT_TRUE((g_common_cfg[kCcDeviceStatus] & kStsFeaturesOk) != 0);
}

} // namespace

// --- Kernel services virtio_gpu.cpp links against ---------------------------

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::mm
{

core::Result<PhysAddr> AllocateFrame()
{
    return NewRun(1);
}

void FreeFrame(PhysAddr frame)
{
    ReleaseRun(frame, 1);
}

core::Result<PhysAddr> AllocateContiguousFrames(u64 count)
{
    return NewRun(count);
}

void FreeContiguousFrames(PhysAddr base, u64 count)
{
    ReleaseRun(base, count);
}

void* PhysToVirt(PhysAddr phys)
{
    FakeRun* r = FindRun(phys);
    if (r == nullptr || r->host == nullptr)
        return nullptr;
    return r->host + (phys - r->phys);
}

void* MapMmio(PhysAddr, u64)
{
    return nullptr;
}

} // namespace duetos::mm

namespace duetos::drivers::pci
{
u32 PciConfigRead32(DeviceAddress, u8)
{
    return 0xFFFFFFFFu;
}
u16 PciConfigRead16(DeviceAddress, u8)
{
    return 0xFFFFu;
}
u8 PciConfigRead8(DeviceAddress, u8)
{
    return 0xFFu;
}
Bar PciReadBar(DeviceAddress, u8)
{
    return Bar{};
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::video
{
FramebufferInfo FramebufferGet()
{
    if (g_reenter_flush && g_reenter_depth == 0)
    {
        ++g_reenter_depth;
        (void)duetos::drivers::gpu::VirtioGpuFlushScanout(0, 0, 16, 16);
        --g_reenter_depth;
    }
    FramebufferInfo fb{};
    fb.virt = g_fb_virt;
    return fb;
}
} // namespace duetos::drivers::video

namespace duetos::drivers::gpu
{
GpuResourceHandle GpuSurfaceRegister(u64, u64, const char*)
{
    return 1;
}
void GpuSurfaceRelease(GpuResourceHandle) {}
GpuResourceHandle GpuVramRegister(u64, u64, const char*)
{
    return 2;
}
void GpuVramRelease(GpuResourceHandle) {}
} // namespace duetos::drivers::gpu

int main()
{
    TestSuccessReleasesOldBackingAfterRebind();
    TestRecoveryReusesOldBacking();
    TestRecoveryTransportFailureKeepsOldBacking();
    TestTotalFailureKeepsOldBackingAllocated();
    TestInterleavedReleaseFreesOnce();
    TestUnrefRefusedRebindsOldResource();
    TestUnrefAndRebindRefusedMarksScanoutDown();
    TestUnrefTimeoutMarksScanoutDown();
    TestDetachTimeoutMarksScanoutDown();
    TestDetachRefusedKeepsOldMode();
    TestBringUpNegotiatesVersion1();
    TestBringUpRefusesDeviceWithoutVersion1();
    TestBringUpRefusesQueueSizeOne();
    TestBringUpHonoursSmallQueue();
    ReleaseAllHostMemory();
    return finish_main("virtio_gpu_scanout_lifetime");
}
