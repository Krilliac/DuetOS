// test_virtio_gpu_scanout_lifetime.cpp -- hosted regression test for the
// scanout-backing lifetime across a virtio-gpu mode reset
// (kernel/drivers/gpu/virtio_gpu.cpp VirtioGpuResetScanout, C-S5), for the
// scanout state after a failed teardown command (B24), and for controlq
// bring-up feature/queue-size negotiation (B23, B46), for the driver state
// across a device reset (driver-domain restart re-probe / VirtioGpuShutdown,
// C-S17) and for the capability-length checks of the probe (C-S9).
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
// What FramebufferGet() reports: the CPU framebuffer's live target. The
// geometry stays 0 unless a test models it; HandleDeviceReset preserves a
// backing only while the framebuffer maps it at the scanout's geometry.
void* g_fb_virt = nullptr;
u32 g_fb_width = 0;
u32 g_fb_height = 0;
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
    g_fb_width = 0;
    g_fb_height = 0;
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

// --- Probe + restart against a fake PCI function (C-S9, C-S17) --------------
//
// Config space and BAR 0 are plain memory: PciConfigRead* read g_pci_cfg,
// MapMmio hands out windows of g_bar. common_cfg sits at BAR offset 0,
// notify at 0x1000, ISR at 0x2000, device config at 0x3000. A second
// function (device 4) has its own config space and BAR (g_pci_cfg2,
// g_bar2 at kBar2Phys) with the same layout.

constexpr u64 kBarPhys = 0xFE000000ull;
constexpr u64 kBar2Phys = 0xFE100000ull;
constexpr u64 kBarSize = 0x4000;
constexpr duetos::u8 kSecondDevice = 4;
alignas(4096) u8 g_bar[kBarSize];
alignas(4096) u8 g_bar2[kBarSize];
u8 g_pci_cfg[256];
u8 g_pci_cfg2[256];
u32 g_map_calls = 0;
// Set when any MapMmio window starts at BAR offset 0 (the common_cfg page).
bool g_mapped_bar_page0 = false;

void PutCfg32In(u8* cfg, u8 off, u32 v)
{
    std::memcpy(cfg + off, &v, sizeof(v));
}

void PutCfg32(u8 off, u32 v)
{
    PutCfg32In(g_pci_cfg, off, v);
}

void PutCapIn(u8* cfg, u8 at, u8 next, u8 cap_len, u8 cfg_type, u32 offset, u32 length)
{
    cfg[at + 0] = 0x09; // vendor-specific (virtio)
    cfg[at + 1] = next;
    cfg[at + 2] = cap_len;
    cfg[at + 3] = cfg_type;
    cfg[at + 4] = 0; // BAR 0
    PutCfg32In(cfg, static_cast<u8>(at + 8), offset);
    PutCfg32In(cfg, static_cast<u8>(at + 12), length);
}

void PutCap(u8 at, u8 next, u8 cap_len, u8 cfg_type, u32 offset, u32 length)
{
    PutCapIn(g_pci_cfg, at, next, cap_len, cfg_type, offset, length);
}

// A well-formed virtio-gpu: common (len `common_len`), notify, ISR, device.
void BuildFakeFunctionIn(u8* cfg, u8* bar, u32 common_len)
{
    std::memset(cfg, 0, sizeof(g_pci_cfg));
    std::memset(bar, 0, kBarSize);
    cfg[0x06] = 0x10; // status: capabilities list
    cfg[0x34] = 0x40;
    PutCapIn(cfg, 0x40, 0x54, 16, 1, 0x0000, common_len);
    PutCapIn(cfg, 0x54, 0x6C, 20, 2, 0x1000, 4);
    PutCfg32In(cfg, 0x54 + 16, 0); // notify_off_multiplier
    PutCapIn(cfg, 0x6C, 0x7C, 16, 3, 0x2000, 1);
    PutCapIn(cfg, 0x7C, 0x00, 16, 4, 0x3000, 16);
    const u32 version1 = 1u; // feature page 1 bit 0 (plain memory: every page reads this)
    std::memcpy(bar + kCcDeviceFeature, &version1, sizeof(version1));
    const u16 qsize = 256;
    std::memcpy(bar + kCcQueueSize, &qsize, sizeof(qsize));
}

void BuildFakeFunction(u32 common_len)
{
    BuildFakeFunctionIn(g_pci_cfg, g_bar, common_len);
}

u8 BarStatus()
{
    return g_bar[kCcDeviceStatus];
}

u64 QueueDescIn(const u8* bar)
{
    u32 lo = 0;
    u32 hi = 0;
    std::memcpy(&lo, bar + 0x20, sizeof(lo));
    std::memcpy(&hi, bar + 0x24, sizeof(hi));
    return (static_cast<u64>(hi) << 32) | lo;
}

u64 BarQueueDesc()
{
    return QueueDescIn(g_bar);
}

usize LiveRuns()
{
    usize n = 0;
    for (const FakeRun& r : g_runs)
        n += r.live ? 1u : 0u;
    return n;
}

// Fresh driver state wired to the fake function, then a first boot:
// probe, bring-up, 800x600 scanout the framebuffer is rebound onto.
Snapshot BootFakeFunction()
{
    using namespace duetos::drivers::gpu;
    Arm(); // reset driver state + install the responder
    BuildFakeFunction(0x38);
    const VirtioGpuLayout L = VirtioGpuProbe(0, 3, 0);
    EXPECT_TRUE(L.present);
    EXPECT_TRUE(VirtioGpuBringUp());
    EXPECT_TRUE((BarStatus() & kStsDriverOk) != 0);
    return BootMode();
}

// C-S9: a common_cfg cap shorter than the 0x38-byte structure is ignored
// (BringUp would write queue registers up to +0x37 through it), without
// spending an MMIO mapping on it. A later full-size instance is used.
// Must run before any test maps BAR page 0: the shared-map fake keeps that
// window for the rest of the process, so a later MapMmio is not observable.
void TestProbeRejectsShortCommonCap()
{
    using namespace duetos::drivers::gpu;
    BuildFakeFunction(4);
    // A live controlq with no bound function: the absent probe result must
    // win over the stale `up` flag (BringUp checks the layout first).
    Arm();
    g_mapped_bar_page0 = false;
    const VirtioGpuLayout L = VirtioGpuProbe(0, 3, 0);
    EXPECT_TRUE(L.common_cfg == nullptr);
    EXPECT_FALSE(L.present);
    EXPECT_TRUE(L.notify != nullptr);
    EXPECT_FALSE(g_mapped_bar_page0); // the short common window is never mapped
    EXPECT_FALSE(VirtioGpuBringUp());

    // Short notify (1 byte cannot hold the u16 doorbell) is ignored too.
    BuildFakeFunction(0x38);
    PutCfg32(0x54 + 12, 1);
    const VirtioGpuLayout L2 = VirtioGpuProbe(0, 3, 0);
    EXPECT_TRUE(L2.common_cfg != nullptr);
    EXPECT_TRUE(L2.notify == nullptr);

    // A short first common cap followed by a full one: the full one wins.
    BuildFakeFunction(4);
    g_pci_cfg[0x7C + 1] = 0x90;
    PutCap(0x90, 0x00, 16, 1, 0x0800, 0x38);
    const VirtioGpuLayout L3 = VirtioGpuProbe(0, 3, 0);
    EXPECT_TRUE(L3.common_cfg == g_bar + 0x800);
}

// C-S17: a re-probe resets the device. The driver must drop the controlq
// and scanout state with it, so the next BringUp really reprograms the
// device and the next SetupScanout really recreates the resource. Before
// the fix BringUp returned true on the stale `up` flag (device left at
// status 0, no queue) and SetupScanout returned true on the stale scanout.
void TestReprobeDropsStaleDeviceState()
{
    using namespace duetos::drivers::gpu;
    const Snapshot boot = BootFakeFunction();
    EXPECT_EQ(g_creates, 1u);
    const u32 maps_after_boot = g_map_calls;

    const VirtioGpuLayout L = VirtioGpuProbe(0, 3, 0); // driver-domain restart
    EXPECT_TRUE(L.present);
    EXPECT_EQ(g_map_calls, maps_after_boot); // identical windows reused
    EXPECT_EQ(BarStatus(), u8(0));
    EXPECT_FALSE(VirtioGpuScanoutInfo().ready);
    EXPECT_FALSE(VirtioGpuFlushScanout(0, 0, 8, 8));

    std::memset(g_bar + 0x20, 0, 8); // forget the programmed queue_desc
    EXPECT_TRUE(VirtioGpuBringUp());
    EXPECT_TRUE((BarStatus() & kStsDriverOk) != 0);
    EXPECT_TRUE(BarQueueDesc() != 0);

    EXPECT_TRUE(VirtioGpuSetupScanout(800, 600));
    EXPECT_EQ(g_creates, 2u);
    const auto& sc = VirtioGpuScanoutInfo();
    EXPECT_TRUE(sc.ready);
    EXPECT_TRUE(sc.backing_va != boot.va);

    // The pre-restart backing stays allocated while the framebuffer maps
    // it and is freed exactly once after the framebuffer is rebound.
    g_watch_phys = boot.phys;
    g_release_calls_old = 0;
    EXPECT_TRUE(RunLiveForVa(boot.va));
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 8, 8));
    EXPECT_TRUE(RunLiveForVa(boot.va));
    g_fb_virt = sc.backing_va;
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 8, 8));
    EXPECT_FALSE(RunLiveForVa(boot.va));
    EXPECT_EQ(g_release_calls_old, 1u);
    g_watch_phys = 0;
}

// C-S17: a faulted controlq is recovered by the restart's device reset.
void TestReprobeRecoversFaultedControlq()
{
    using namespace duetos::drivers::gpu;
    const Snapshot boot = BootFakeFunction();
    g_detach_fault = Fault::kHang; // mode reset times out: queue faulted
    EXPECT_FALSE(VirtioGpuResetScanout(1024, 768));
    EXPECT_FALSE(VirtioGpuBringUp());
    g_detach_fault = Fault::kNone;

    (void)VirtioGpuProbe(0, 3, 0);
    EXPECT_TRUE(VirtioGpuBringUp());
    EXPECT_TRUE(VirtioGpuSetupScanout(800, 600));
    EXPECT_TRUE(RunLiveForVa(boot.va)); // framebuffer still maps it
    g_fb_virt = VirtioGpuScanoutInfo().backing_va;
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 8, 8));
    EXPECT_FALSE(RunLiveForVa(boot.va));
}

// C-S17: GpuShutdown's virtio half. The device is reset, the scanout is
// down, the controlq pages are kept for the next bring-up (no new
// frames) and the layout is cleared; a second shutdown is a no-op.
void TestShutdownReleasesAndReusesRings()
{
    using namespace duetos::drivers::gpu;
    const Snapshot boot = BootFakeFunction();
    const usize runs_before = g_runs.size();

    EXPECT_TRUE(VirtioGpuShutdown());
    EXPECT_EQ(BarStatus(), u8(0));
    EXPECT_FALSE(VirtioGpuLastLayout().present);
    EXPECT_FALSE(VirtioGpuScanoutInfo().ready);
    EXPECT_FALSE(VirtioGpuFlushScanout(0, 0, 8, 8));
    EXPECT_TRUE(RunLiveForVa(boot.va));
    EXPECT_TRUE(VirtioGpuShutdown());

    (void)VirtioGpuProbe(0, 3, 0);
    EXPECT_TRUE(VirtioGpuBringUp());
    EXPECT_EQ(g_runs.size(), runs_before); // controlq pages reused
    EXPECT_TRUE(VirtioGpuSetupScanout(640, 480));
    EXPECT_EQ(g_creates, 2u);
}

// C-S17: a device whose reset never completes may still own the rings,
// the request/response pages and the scanout backing. Shutdown fails,
// frees and retires nothing, keeps the layout for a retry and poisons the
// queue; a re-probe with the reset still stuck does not un-poison it.
// Once the device does complete a reset the state is released normally.
void TestUnconfirmedResetFreesNothing()
{
    using namespace duetos::drivers::gpu;
    const Snapshot boot = BootFakeFunction();
    const usize live_before = LiveRuns();

    VirtioGpuTestSetResetStuck(0x0F);
    EXPECT_FALSE(VirtioGpuShutdown());
    EXPECT_EQ(LiveRuns(), live_before);
    EXPECT_TRUE(RunLiveForVa(boot.va));
    EXPECT_TRUE(VirtioGpuLastLayout().present);
    EXPECT_FALSE(VirtioGpuBringUp());
    EXPECT_FALSE(VirtioGpuFlushScanout(0, 0, 8, 8));

    const VirtioGpuLayout L = VirtioGpuProbe(0, 3, 0);
    EXPECT_EQ(L.device_status_after_reset, u8(0x0F));
    EXPECT_FALSE(VirtioGpuBringUp());
    EXPECT_EQ(LiveRuns(), live_before);

    VirtioGpuTestSetResetStuck(0);
    EXPECT_TRUE(VirtioGpuShutdown());
    EXPECT_FALSE(VirtioGpuLastLayout().present);
    (void)VirtioGpuProbe(0, 3, 0);
    EXPECT_TRUE(VirtioGpuBringUp());
    EXPECT_TRUE(VirtioGpuSetupScanout(640, 480));
}

// A re-probe of the bound function that finds no usable common_cfg resets
// nothing, so the live driver state stays consistent with the layout.
void TestReprobeWithoutCommonCapKeepsBoundState()
{
    using namespace duetos::drivers::gpu;
    (void)BootFakeFunction();
    PutCfg32(0x40 + 12, 4); // common cap now shorter than its structure
    const VirtioGpuLayout L = VirtioGpuProbe(0, 3, 0);
    EXPECT_FALSE(L.present);
    EXPECT_TRUE((BarStatus() & kStsDriverOk) != 0);
    EXPECT_TRUE(VirtioGpuLastLayout().present);
    EXPECT_EQ(VirtioGpuLastLayout().common_cfg_phys, kBarPhys);
    EXPECT_TRUE(VirtioGpuBringUp());
    EXPECT_TRUE(VirtioGpuScanoutInfo().ready);
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 8, 8));
}

// GpuInit probes every virtio-gpu function. A second function must not
// take the driver state from a first one that is still running: the first
// keeps its queue, scanout and backing, no ring is programmed into the
// second, and shutdown resets the first.
void TestSecondFunctionLeavesBoundDeviceAlone()
{
    using namespace duetos::drivers::gpu;
    const Snapshot boot = BootFakeFunction();
    BuildFakeFunctionIn(g_pci_cfg2, g_bar2, 0x38);
    g_bar2[kCcDeviceStatus] = 0x0F;

    const VirtioGpuLayout L2 = VirtioGpuProbe(0, kSecondDevice, 0);
    EXPECT_TRUE(L2.present);
    EXPECT_EQ(L2.common_cfg_phys, kBar2Phys);
    EXPECT_EQ(g_bar2[kCcDeviceStatus], u8(0)); // its own reset only
    EXPECT_EQ(VirtioGpuLastLayout().common_cfg_phys, kBarPhys);
    EXPECT_TRUE((BarStatus() & kStsDriverOk) != 0);
    EXPECT_TRUE(VirtioGpuScanoutInfo().ready);
    EXPECT_TRUE(RunLiveForVa(boot.va));
    EXPECT_TRUE(VirtioGpuBringUp());
    EXPECT_EQ(QueueDescIn(g_bar2), 0u);
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 8, 8));

    g_bar2[kCcDeviceStatus] = 0x0F;
    EXPECT_TRUE(VirtioGpuShutdown());
    EXPECT_EQ(BarStatus(), u8(0));
    EXPECT_EQ(g_bar2[kCcDeviceStatus], u8(0x0F)); // second function untouched
}

// A first function whose controlq never came up holds nothing, so a
// second function takes the driver over and is the one brought up.
void TestSecondFunctionTakesOverIdleDriver()
{
    using namespace duetos::drivers::gpu;
    Arm();
    BuildFakeFunction(0x38);
    EXPECT_TRUE(VirtioGpuProbe(0, 3, 0).present); // no bring-up
    BuildFakeFunctionIn(g_pci_cfg2, g_bar2, 0x38);
    EXPECT_TRUE(VirtioGpuProbe(0, kSecondDevice, 0).present);
    EXPECT_EQ(VirtioGpuLastLayout().common_cfg_phys, kBar2Phys);
    EXPECT_TRUE(VirtioGpuBringUp());
    EXPECT_TRUE(QueueDescIn(g_bar2) != 0);
    EXPECT_EQ(BarQueueDesc(), 0u);
    EXPECT_TRUE((g_bar2[kCcDeviceStatus] & kStsDriverOk) != 0);
}

// C-S17 review: a driver-domain restart after a modeset. The framebuffer
// runs at the mode's geometry on the mode's backing, and the compositor's
// shadow is sized to it. The reset preserves that backing and the restart
// re-creates the scanout on it at the same geometry: nothing is allocated
// or freed, the pixels stay, and the framebuffer never has to move (GpuInit
// holds no CompositorLock). A fresh scanout at another size is refused
// while the backing awaits its restore.
void TestRestartAfterModesetRestoresLiveBacking()
{
    using namespace duetos::drivers::gpu;
    const Snapshot boot = BootFakeFunction();
    g_fb_width = 800;
    g_fb_height = 600;

    EXPECT_TRUE(VirtioGpuResetScanout(1024, 768)); // DisplaySetMode ...
    const VirtioScanoutInfo mode = VirtioGpuScanoutInfo();
    g_fb_virt = mode.backing_va; // ... rebinds and drops the shadow
    g_fb_width = 1024;
    g_fb_height = 768;
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 8, 8));
    EXPECT_FALSE(RunLiveForVa(boot.va));
    std::memset(mode.backing_va, 0x5A, 64); // the composed desktop

    const usize runs_before = g_runs.size();
    const usize live_before = LiveRuns();
    const u32 creates_before = g_creates;
    EXPECT_TRUE(VirtioGpuShutdown());
    EXPECT_TRUE(RunLiveForVa(mode.backing_va));
    EXPECT_FALSE(VirtioGpuFlushScanout(0, 0, 8, 8));
    EXPECT_TRUE(RunLiveForVa(mode.backing_va)); // not retired, not freed

    (void)VirtioGpuProbe(0, 3, 0);
    EXPECT_TRUE(VirtioGpuBringUp());
    EXPECT_FALSE(VirtioGpuSetupScanout(640, 480)); // would strand the framebuffer
    EXPECT_EQ(g_creates, creates_before);

    EXPECT_TRUE(VirtioGpuRestoreScanout() == VirtioGpuRestoreResult::kRestored);
    const auto& sc = VirtioGpuScanoutInfo();
    EXPECT_TRUE(sc.ready);
    EXPECT_EQ(sc.width, 1024u);
    EXPECT_EQ(sc.height, 768u);
    EXPECT_EQ(sc.pitch, 1024u * 4u);
    EXPECT_TRUE(sc.backing_va == mode.backing_va);
    EXPECT_EQ(sc.backing_phys, mode.backing_phys);
    EXPECT_EQ(g_creates, creates_before + 1);
    EXPECT_EQ(g_runs.size(), runs_before); // no backing allocated
    EXPECT_EQ(LiveRuns(), live_before);    // nothing freed
    EXPECT_EQ(static_cast<const u8*>(mode.backing_va)[0], u8(0x5A));
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 8, 8));
    EXPECT_TRUE(RunLiveForVa(mode.backing_va));
    EXPECT_TRUE(VirtioGpuRestoreScanout() == VirtioGpuRestoreResult::kNothingPreserved);

    // The restored scanout owns the run again: the next modeset retires it
    // and frees it once the framebuffer is rebound, exactly once.
    EXPECT_TRUE(VirtioGpuResetScanout(800, 600));
    g_fb_virt = VirtioGpuScanoutInfo().backing_va;
    g_fb_width = 800;
    g_fb_height = 600;
    g_watch_phys = mode.backing_phys;
    g_release_calls_old = 0;
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 8, 8));
    EXPECT_FALSE(RunLiveForVa(mode.backing_va));
    EXPECT_EQ(g_release_calls_old, 1u);
    g_watch_phys = 0;
}

// A restore the device refuses keeps the preserved backing allocated and
// preserved (the framebuffer still draws into it); a later restore works.
void TestRestoreFailureKeepsPreservedBacking()
{
    using namespace duetos::drivers::gpu;
    const Snapshot boot = BootFakeFunction();
    g_fb_width = 800;
    g_fb_height = 600;

    EXPECT_TRUE(VirtioGpuShutdown());
    (void)VirtioGpuProbe(0, 3, 0);
    EXPECT_TRUE(VirtioGpuBringUp());
    const usize live_before = LiveRuns();
    g_fail_create_from = g_creates + 1; // RESOURCE_CREATE_2D refused
    EXPECT_TRUE(VirtioGpuRestoreScanout() == VirtioGpuRestoreResult::kFailed);
    EXPECT_FALSE(VirtioGpuScanoutInfo().ready);
    EXPECT_TRUE(RunLiveForVa(boot.va));
    EXPECT_EQ(LiveRuns(), live_before);
    EXPECT_FALSE(VirtioGpuSetupScanout(800, 600));

    g_fail_create_from = 0xFFFFFFFFu;
    EXPECT_TRUE(VirtioGpuRestoreScanout() == VirtioGpuRestoreResult::kRestored);
    EXPECT_TRUE(VirtioGpuScanoutInfo().backing_va == boot.va);
    EXPECT_EQ(static_cast<const u8*>(boot.va)[0], u8(0xA5));
}

// A framebuffer that is not on the scanout's backing at its geometry (here
// the geometry disagrees) leaves nothing to preserve: the backing is
// retired as before and the restart sets up a fresh scanout.
void TestResetRetiresBackingFramebufferDoesNotMatch()
{
    using namespace duetos::drivers::gpu;
    const Snapshot boot = BootFakeFunction();
    g_fb_width = 640; // stale geometry: not the 800x600 scanout
    g_fb_height = 480;
    EXPECT_TRUE(VirtioGpuShutdown());
    (void)VirtioGpuProbe(0, 3, 0);
    EXPECT_TRUE(VirtioGpuBringUp());
    EXPECT_TRUE(VirtioGpuRestoreScanout() == VirtioGpuRestoreResult::kNothingPreserved);
    EXPECT_TRUE(VirtioGpuSetupScanout(640, 480));
    EXPECT_TRUE(RunLiveForVa(boot.va)); // still mapped: kept
    g_fb_virt = VirtioGpuScanoutInfo().backing_va;
    EXPECT_TRUE(VirtioGpuFlushScanout(0, 0, 8, 8));
    EXPECT_FALSE(RunLiveForVa(boot.va));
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

void* MapMmio(PhysAddr phys, u64 bytes)
{
    ++g_map_calls;
    if (phys == kBarPhys)
        g_mapped_bar_page0 = true;
    const bool second = phys >= kBar2Phys;
    const u64 base = second ? kBar2Phys : kBarPhys;
    if (phys < base || bytes > kBarSize || phys - base > kBarSize - bytes)
        return nullptr;
    return (second ? g_bar2 : g_bar) + (phys - base);
}

// The driver maps its cap windows through the shared table. Model the
// reuse: a window already handed out is returned without a new MapMmio.
void* MapMmioShared(PhysAddr phys, u64 bytes)
{
    struct Win
    {
        PhysAddr phys;
        u64 bytes;
        void* virt;
    };
    static Win s_wins[16];
    static u32 s_count = 0;
    for (u32 i = 0; i < s_count; ++i)
    {
        if (s_wins[i].phys == phys && s_wins[i].bytes == bytes)
            return s_wins[i].virt;
    }
    void* virt = MapMmio(phys, bytes);
    if (virt != nullptr && s_count < 16)
        s_wins[s_count++] = Win{phys, bytes, virt};
    return virt;
}

} // namespace duetos::mm

namespace duetos::drivers::pci
{
namespace
{
const u8* CfgFor(DeviceAddress a)
{
    return a.device == kSecondDevice ? g_pci_cfg2 : g_pci_cfg;
}
} // namespace
u32 PciConfigRead32(DeviceAddress a, u8 off)
{
    u32 v = 0xFFFFFFFFu;
    if (off <= sizeof(g_pci_cfg) - sizeof(v))
        std::memcpy(&v, CfgFor(a) + off, sizeof(v));
    return v;
}
u16 PciConfigRead16(DeviceAddress a, u8 off)
{
    u16 v = 0xFFFFu;
    if (off <= sizeof(g_pci_cfg) - sizeof(v))
        std::memcpy(&v, CfgFor(a) + off, sizeof(v));
    return v;
}
u8 PciConfigRead8(DeviceAddress a, u8 off)
{
    return CfgFor(a)[off];
}
Bar PciReadBar(DeviceAddress a, u8 bir)
{
    if (bir != 0)
        return Bar{};
    return Bar{a.device == kSecondDevice ? kBar2Phys : kBarPhys, kBarSize, false, false, false, false};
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
    fb.width = g_fb_width;
    fb.height = g_fb_height;
    fb.pitch = g_fb_width * 4;
    fb.bpp = 32;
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
    TestProbeRejectsShortCommonCap();
    TestReprobeDropsStaleDeviceState();
    TestReprobeRecoversFaultedControlq();
    TestShutdownReleasesAndReusesRings();
    TestUnconfirmedResetFreesNothing();
    TestReprobeWithoutCommonCapKeepsBoundState();
    TestSecondFunctionLeavesBoundDeviceAlone();
    TestSecondFunctionTakesOverIdleDriver();
    TestRestartAfterModesetRestoresLiveBacking();
    TestRestoreFailureKeepsPreservedBacking();
    TestResetRetiresBackingFramebufferDoesNotMatch();
    ReleaseAllHostMemory();
    return finish_main("virtio_gpu_scanout_lifetime");
}
