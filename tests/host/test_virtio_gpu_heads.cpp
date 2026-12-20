// test_virtio_gpu_heads.cpp -- virtio-gpu multi-head -> display topology.
//
// Links the real bridge (kernel/drivers/gpu/virtio_gpu_heads.cpp), the real
// topology (display_connector.cpp) and the real modeset glue (modeset.cpp)
// against a fake virtio-gpu device: num_scanouts, GET_DISPLAY_INFO enabled
// bits, the display event flag, GET_EDID bytes and mirror SET_SCANOUTs.
// The driver side of those primitives is covered against a fake controlq in
// test_virtio_gpu_scanout_lifetime.cpp.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/gpu/display_connector.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/gpu_domain.h"
#include "drivers/gpu/modeset.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/gpu/virtio_gpu_heads.h"
#include "drivers/video/framebuffer.h"
#include "log/klog.h"

#include <cstring>
#include <string>
#include <vector>

using namespace duetos_host_test;
using namespace duetos::drivers::gpu;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

// ---- Fake virtio-gpu device ------------------------------------------------
struct FakeDevice
{
    u32 num_scanouts = 0;
    VirtioDisplayInfo info{};
    bool queue_up = true;
    bool event = false;
    bool edid_ok = true;
    u32 edid_w_head1 = 1280u;
    u32 edid_h_head1 = 800u;
    bool mirror_ok = true;
    bool scanout_enabled = true;
    u32 desired_mirror_mask = 0;
    u32 bound_mirror_mask = 0;
    bool mirror_rebind_needed = false;
    u32 display_info_calls = 0;
    u32 edid_calls = 0;
    u32 flushes = 0;
    std::vector<std::pair<u32, bool>> mirror_calls;
    VirtioScanoutInfo scanout{};
    duetos::drivers::video::FramebufferInfo fb{};
};

FakeDevice g_dev;
std::string g_serial;
u8 g_pixels[16] = {};

// A valid 128-byte EDID base block whose first detailed timing is
// `w` x `h` (pixel clock and blanking are plausible, not exact).
void BuildEdid(u8* e, u32 w, u32 h)
{
    std::memset(e, 0, 128);
    const u8 hdr[8] = {0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00};
    std::memcpy(e, hdr, 8);
    e[8] = 0x49; // manufacturer "RHT"
    e[9] = 0x14;
    e[18] = 1; // EDID 1.4
    e[19] = 4;
    e[20] = 0xA5; // digital input
    e[24] = 0x02; // preferred timing is DTD 1
    const u32 hblank = 160;
    const u32 vblank = 30;
    const u32 pclk_10khz = ((w + hblank) * (h + vblank) * 60u) / 10000u;
    u8* d = e + 54;
    d[0] = static_cast<u8>(pclk_10khz & 0xFF);
    d[1] = static_cast<u8>(pclk_10khz >> 8);
    d[2] = static_cast<u8>(w & 0xFF);
    d[3] = static_cast<u8>(hblank & 0xFF);
    d[4] = static_cast<u8>(((w >> 8) << 4) | (hblank >> 8));
    d[5] = static_cast<u8>(h & 0xFF);
    d[6] = static_cast<u8>(vblank & 0xFF);
    d[7] = static_cast<u8>(((h >> 8) << 4) | (vblank >> 8));
    d[8] = 48;    // hsync offset
    d[9] = 32;    // hsync width
    d[10] = 0x35; // vsync offset 3, width 5
    d[17] = 0x1E; // digital separate sync, +h +v
    u8 sum = 0;
    for (u32 i = 0; i < 127; ++i)
        sum = static_cast<u8>(sum + e[i]);
    e[127] = static_cast<u8>(0u - sum);
}

void Boot(u32 num_scanouts, u32 enabled_mask)
{
    g_dev = FakeDevice{};
    g_serial.clear();
    g_dev.num_scanouts = num_scanouts;
    g_dev.info.valid = true;
    for (u32 i = 0; i < kVirtioGpuMaxScanouts; ++i)
        g_dev.info.enabled[i] = ((enabled_mask >> i) & 1u);
    g_dev.scanout.ready = true;
    g_dev.scanout.width = 1024;
    g_dev.scanout.height = 768;
    g_dev.scanout.pitch = 4096;
    g_dev.scanout.resource_id = 1;
    g_dev.scanout.backing_va = g_pixels;
    g_dev.fb.virt = g_pixels;
    g_dev.fb.width = 1024;
    g_dev.fb.height = 768;
    g_dev.fb.pitch = 4096;
    g_dev.fb.bpp = 32;
    DisplayResetTopology();
    VirtioGpuHeadsResetForTest();
}

void SetEnabled(u32 mask)
{
    for (u32 i = 0; i < kVirtioGpuMaxScanouts; ++i)
        g_dev.info.enabled[i] = ((mask >> i) & 1u);
    g_dev.event = true;
}

bool SerialHas(const char* s)
{
    return g_serial.find(s) != std::string::npos;
}

// ---- Pure helpers ------------------------------------------------------------
void TestMaskAndDiff()
{
    const u32 en[6] = {1, 0, 1, 1, 1, 1};
    EXPECT_EQ(VirtioHeadsEnabledMask(en, 6), 0b1101u); // clamped to kDisplayMaxConnectors
    EXPECT_EQ(VirtioHeadsEnabledMask(en, 2), 0b01u);
    EXPECT_EQ(VirtioHeadsEnabledMask(nullptr, 4), 0u);

    VirtioHeadChange c[4] = {};
    // head 0 goes away while head 1 arrives: the connect is listed first.
    EXPECT_EQ(VirtioHeadsDiff(0b01u, 0b10u, 2, c, 4), 2u);
    EXPECT_EQ(c[0].scanout, 1u);
    EXPECT_TRUE(c[0].connected);
    EXPECT_EQ(c[1].scanout, 0u);
    EXPECT_FALSE(c[1].connected);
    EXPECT_EQ(VirtioHeadsDiff(0b11u, 0b11u, 2, c, 4), 0u);
    EXPECT_EQ(VirtioHeadsDiff(0u, 0b1111u, 4, c, 2), 2u); // bounded by cap
    EXPECT_EQ(VirtioHeadsDiff(0u, 0b100u, 2, c, 4), 0u);  // beyond num_heads
    EXPECT_EQ(VirtioHeadsDiff(0u, 1u, 1, nullptr, 4), 0u);
}

void TestFormatHeadLine()
{
    char buf[48];
    EXPECT_EQ(DisplayFormatHeadLine(buf, sizeof(buf), 1, true, true, 1024, 768, "Display", "disconnected", "primary"),
              u32(std::strlen("Display 1: 1024 x 768 (primary)")));
    EXPECT_TRUE(std::strcmp(buf, "Display 1: 1024 x 768 (primary)") == 0);
    (void)DisplayFormatHeadLine(buf, sizeof(buf), 2, true, false, 1280, 800, "Display", "disconnected", "primary");
    EXPECT_TRUE(std::strcmp(buf, "Display 2: 1280 x 800") == 0);
    (void)DisplayFormatHeadLine(buf, sizeof(buf), 3, false, true, 5, 5, "Display", "disconnected", "primary");
    EXPECT_TRUE(std::strcmp(buf, "Display 3: disconnected") == 0);
    char tiny[8];
    EXPECT_EQ(DisplayFormatHeadLine(tiny, sizeof(tiny), 1, true, false, 1, 1, "Display", "x", "p"), 7u);
    EXPECT_TRUE(std::strcmp(tiny, "Display") == 0); // truncated, terminated
    EXPECT_EQ(DisplayFormatHeadLine(nullptr, 8, 1, true, false, 1, 1, "D", "x", "p"), 0u);
}

// ---- Bridge -> real topology ---------------------------------------------------

// One output, the common boot: one connector, connected, primary, at the
// scanout geometry; no duplicate synthetic connector; one sentinel.
void TestSingleHeadBoot()
{
    Boot(1, 0b1);
    EXPECT_EQ(VirtioGpuHeadsRegistered(), 0u);
    EXPECT_TRUE(VirtioGpuHeadsPoll(100)); // first poll syncs without a host event
    EXPECT_EQ(VirtioGpuHeadsRegistered(), 1u);
    EXPECT_EQ(DisplayConnectorCount(), 1u);
    EXPECT_EQ(DisplayConnectedCount(), 1u);
    EXPECT_EQ(DisplayPrimaryConnectorIndex(), 0u);
    DisplayConnectorTiming active{};
    EXPECT_TRUE(DisplayConnectorModeInfo(0, &active, nullptr));
    EXPECT_EQ(u32(active.width), 1024u);
    EXPECT_EQ(u32(active.height), 768u);
    EXPECT_TRUE(SerialHas("[display] heads=1 connected=1 primary=virtio-0 mirror="));
    EXPECT_TRUE(g_dev.mirror_calls.empty());

    // Nothing changed: the next poll is one event read, no device command.
    const u32 calls = g_dev.display_info_calls;
    g_serial.clear();
    EXPECT_FALSE(VirtioGpuHeadsPoll(150));
    EXPECT_EQ(g_dev.display_info_calls, calls);
    EXPECT_TRUE(g_serial.empty());
}

// modeset.cpp synthesised "Virtual-1" for the live scanout before the first
// sync (Settings opened early): head 0 adopts it instead of adding a twin,
// and still fetches its initial EDID.
void TestAdoptsSynthesisedConnector()
{
    Boot(2, 0b01);
    EXPECT_EQ(DisplayConnectorCount(), 1u); // the query synthesises the connector
    const DisplayConnector* pre = DisplayTopologyGetConnector(DisplayTopologyGlobal(), 0);
    EXPECT_TRUE(pre != nullptr && !pre->edid_valid);
    (void)VirtioGpuHeadsPoll(100);
    EXPECT_EQ(VirtioGpuHeadsRegistered(), 2u);
    EXPECT_EQ(DisplayConnectorCount(), 2u); // not 3
    EXPECT_EQ(DisplayConnectedCount(), 1u);
    const DisplayConnector* post = DisplayTopologyGetConnector(DisplayTopologyGlobal(), 0);
    EXPECT_TRUE(post != nullptr && post->edid_valid); // EDID acquired on adoption
    EXPECT_TRUE(SerialHas("[display] heads=2 connected=1 primary=virtio-0"));
}

// Two outputs, the second plugged later: hot-plug event -> EDID fetched ->
// topology connect -> mirror bound -> full flush; then unplugged again.
void TestHotplugSecondHead()
{
    Boot(2, 0b01);
    (void)VirtioGpuHeadsPoll(100);
    EXPECT_EQ(DisplayConnectorCount(), 2u);
    EXPECT_EQ(DisplayConnectedCount(), 1u);
    EXPECT_EQ(g_dev.bound_mirror_mask, 0u);

    SetEnabled(0b11);
    const u32 flushes = g_dev.flushes;
    g_serial.clear();
    EXPECT_TRUE(VirtioGpuHeadsPoll(500));
    EXPECT_EQ(DisplayConnectedCount(), 2u);
    EXPECT_EQ(DisplayPrimaryConnectorIndex(), 0u); // primary does not move
    EXPECT_EQ(g_dev.bound_mirror_mask, 0b10u);
    EXPECT_EQ(g_dev.flushes, flushes + 1u);
    DisplayConnectorTiming active{};
    DisplayConnectorTiming preferred{};
    EXPECT_TRUE(DisplayConnectorModeInfo(1, &active, &preferred));
    EXPECT_EQ(u32(preferred.width), 1280u); // from the head's GET_EDID bytes
    EXPECT_EQ(u32(preferred.height), 800u);
    EXPECT_EQ(u32(active.width), 1024u); // active mirrors scanout 0 geometry
    EXPECT_EQ(u32(active.height), 768u);
    EXPECT_TRUE(DisplayGetTopologySnapshot().layout_mode == DisplayLayoutMode::Mirror);
    const DisplayConnector* c1 = DisplayTopologyGetConnector(DisplayTopologyGlobal(), 1);
    EXPECT_TRUE(c1 != nullptr && c1->edid_valid);
    EXPECT_TRUE(SerialHas("[display] head connected: virtio-"));
    EXPECT_TRUE(SerialHas("[display] heads=2 connected=2 primary=virtio-0"));

    SetEnabled(0b01);
    g_serial.clear();
    EXPECT_TRUE(VirtioGpuHeadsPoll(900));
    EXPECT_EQ(DisplayConnectedCount(), 1u);
    EXPECT_EQ(g_dev.bound_mirror_mask, 0u);
    EXPECT_FALSE(DisplayConnectorModeInfo(1, nullptr, nullptr));
    EXPECT_TRUE(SerialHas("[display] heads=2 connected=1 primary=virtio-0"));
}

// No EDID from the host (feature not negotiated): the head still connects,
// on the topology's fallback timing.
void TestHeadWithoutEdid()
{
    Boot(2, 0b01);
    g_dev.edid_ok = false;
    (void)VirtioGpuHeadsPoll(100);
    SetEnabled(0b11);
    EXPECT_TRUE(VirtioGpuHeadsPoll(200));
    EXPECT_EQ(DisplayConnectedCount(), 2u);
    const DisplayConnector* c1 = DisplayTopologyGetConnector(DisplayTopologyGlobal(), 1);
    EXPECT_TRUE(c1 != nullptr && !c1->edid_valid);
    DisplayConnectorTiming preferred{};
    EXPECT_TRUE(DisplayConnectorModeInfo(1, nullptr, &preferred));
    EXPECT_EQ(u32(preferred.width), u32(kDisplayFallbackWidth));
}

// A refused mirror bind schedules bounded automatic retries without requiring
// a manual resync or unrelated host event, and stops after the retry budget.
void TestMirrorFailureRetried()
{
    Boot(2, 0b11);
    g_dev.mirror_ok = false;
    (void)VirtioGpuHeadsPoll(100);
    EXPECT_EQ(DisplayConnectedCount(), 2u); // the topology still knows the head
    EXPECT_EQ(g_dev.bound_mirror_mask, 0u);
    g_dev.mirror_ok = true;
    // No manual VirtioGpuHeadsRequestResync() here: SyncMirrors armed the retry.
    EXPECT_TRUE(VirtioGpuHeadsPoll(200));
    EXPECT_EQ(g_dev.bound_mirror_mask, 0b10u);
    EXPECT_EQ(g_dev.desired_mirror_mask, 0b10u);

    // Exhausting the retry budget stops polling until a new event arrives.
    Boot(2, 0b11);
    g_dev.mirror_ok = false;
    (void)VirtioGpuHeadsPoll(100);
    const u32 after_initial = g_dev.display_info_calls;
    for (u32 i = 0; i < 10; ++i)
        (void)VirtioGpuHeadsPoll(200 + i * 10u);
    const u32 calls_after_budget = g_dev.display_info_calls;
    EXPECT_TRUE(calls_after_budget > after_initial);
    EXPECT_TRUE(calls_after_budget <= after_initial + 4u);
    // Further polls are idle until a host event resets the budget.
    EXPECT_FALSE(VirtioGpuHeadsPoll(500));
    EXPECT_EQ(g_dev.display_info_calls, calls_after_budget);
}

// Mirrors beyond a reduced num_heads are detached during reconciliation, and
// a failed GET_DISPLAY_INFO never fabricates head 0 from sc.ready.
void TestReducedNumHeadsAndFailedDisplayInfo()
{
    Boot(3, 0b111);
    (void)VirtioGpuHeadsPoll(100);
    EXPECT_EQ(g_dev.bound_mirror_mask, 0b110u);

    // Host reduces num_scanouts to 2: head 2 disconnects AND mirror 2 detaches.
    g_dev.num_scanouts = 2;
    SetEnabled(0b011);
    EXPECT_TRUE(VirtioGpuHeadsPoll(300));
    EXPECT_EQ(g_dev.bound_mirror_mask, 0b010u);
    EXPECT_EQ(g_dev.desired_mirror_mask, 0b010u);

    // Failed GET_DISPLAY_INFO even with sc.ready == true must NOT report connected=1.
    Boot(2, 0b01);
    g_dev.queue_up = false; // GET_DISPLAY_INFO returns invalid
    g_serial.clear();
    EXPECT_FALSE(VirtioGpuHeadsPoll(100));
    EXPECT_EQ(DisplayConnectedCount(), 0u);
    EXPECT_FALSE(SerialHas("connected=1"));
}

// Driver-domain restart: the reset dropped the driver's mirror set. The
// resync re-binds it, registers nothing twice and bounces no connector.
void TestRestartRebindsWithoutDuplicates()
{
    Boot(2, 0b11);
    (void)VirtioGpuHeadsPoll(100);
    EXPECT_EQ(g_dev.bound_mirror_mask, 0b10u);
    const u32 generation = DisplayGetTopologySnapshot().generation;

    g_dev.desired_mirror_mask = 0; // HandleDeviceReset
    g_dev.bound_mirror_mask = 0;
    VirtioGpuHeadsRequestResync(); // GpuShutdown / GpuInit
    g_dev.mirror_calls.clear();
    EXPECT_TRUE(VirtioGpuHeadsPoll(300));
    EXPECT_EQ(VirtioGpuHeadsRegistered(), 2u);
    EXPECT_EQ(DisplayConnectorCount(), 2u);
    EXPECT_EQ(DisplayConnectedCount(), 2u);
    EXPECT_EQ(g_dev.bound_mirror_mask, 0b10u);
    EXPECT_EQ(g_dev.desired_mirror_mask, 0b10u);
    EXPECT_EQ(g_dev.mirror_calls.size(), size_t(1));
    EXPECT_EQ(DisplayGetTopologySnapshot().generation, generation); // no hot-plug churn
}

// While a restart owns the drivers/gpu domain the poll does not wait and
// does not lose the request; it syncs once the domain is free.
void TestPollDefersWhileDomainBusy()
{
    Boot(2, 0b01);
    (void)VirtioGpuHeadsPoll(100);
    SetEnabled(0b11);
    GpuDomainLockCore& lock = GpuDomainLockForTest();
    constexpr u64 kForeign = 0x7E57ull;
    EXPECT_TRUE(lock.TryAcquire(kForeign));
    const u32 calls = g_dev.display_info_calls;
    EXPECT_FALSE(VirtioGpuHeadsPoll(200));
    EXPECT_EQ(g_dev.display_info_calls, calls);
    EXPECT_EQ(DisplayConnectedCount(), 1u);
    EXPECT_TRUE(lock.Release(kForeign));
    EXPECT_TRUE(VirtioGpuHeadsPoll(250)); // the event was consumed; the request survived
    EXPECT_EQ(DisplayConnectedCount(), 2u);
}

// L17 r3 (I1 + I2 + I10): Restart starting AFTER the pre-lock check must still
// be caught by the post-acquire re-check under GpuDomainScope, and a deferred
// host display event with unchanged connected mask must preserve its EDID
// refresh once the restart ends.
void TestRestartPostAcquireDeferralPreservesEdidRefresh()
{
    Boot(2, 0b11);
    (void)VirtioGpuHeadsPoll(100);
    EXPECT_EQ(DisplayConnectedCount(), 2u);
    const u32 edid_before = g_dev.edid_calls;
    const u32 info_before = g_dev.display_info_calls;

    // Simulate a display event (EDID changed on head 1, same connected mask)
    // racing with a restart that starts BETWEEN pre-check (call 1 -> false)
    // and post-acquire check under GpuDomainScope (call 2 -> true).
    static u32 s_check_calls = 0;
    s_check_calls = 0;
    VirtioGpuHeadsSetRestartCheckForTest([]() -> bool { return (++s_check_calls == 2u); });
    g_dev.edid_w_head1 = 1600u;
    g_dev.edid_h_head1 = 900u;
    g_dev.event = true;

    EXPECT_FALSE(VirtioGpuHeadsPoll(200));
    EXPECT_EQ(s_check_calls, 2u);                     // both pre-check and post-acquire check ran
    EXPECT_EQ(g_dev.display_info_calls, info_before); // deferred before GET_DISPLAY_INFO
    EXPECT_EQ(g_dev.edid_calls, edid_before);         // EDID refresh not lost or run mid-restart

    // Restart finished: next poll MUST still carry host_event and refresh EDID
    // even though g_dev.event was already acked and connected mask is unchanged.
    VirtioGpuHeadsSetRestartCheckForTest(nullptr);
    (void)VirtioGpuHeadsPoll(250);
    EXPECT_TRUE(g_dev.display_info_calls > info_before);
    EXPECT_TRUE(g_dev.edid_calls > edid_before);
    const DisplayConnector* c1 = DisplayTopologyGetConnector(DisplayTopologyGlobal(), 1u);
    EXPECT_TRUE(c1 != nullptr && c1->edid_valid);
    if (c1 != nullptr)
    {
        EXPECT_EQ(c1->preferred_mode.width, u32(1600));
        EXPECT_EQ(c1->preferred_mode.height, u32(900));
    }
}

// L17 r3 (I3 + I10): Disconnecting a desired-but-unbound mirror (after a failed
// wake rebind) clears the stale desired bit so it cannot resurrect on the next
// wake, and a wake/modeset rebind-needed hint triggers bounded retry.
void TestDesiredUnboundDisconnectAndRebindHint()
{
    Boot(2, 0b11);
    (void)VirtioGpuHeadsPoll(100);
    EXPECT_EQ(g_dev.desired_mirror_mask, 0b10u);
    EXPECT_EQ(g_dev.bound_mirror_mask, 0b10u);

    // Model a failed wake mirror rebind: primary enabled, desired=0b10, bound=0,
    // rebind hint raised. Next poll must re-attempt binding head 1.
    g_dev.bound_mirror_mask = 0u;
    g_dev.mirror_rebind_needed = true;
    g_dev.mirror_calls.clear();
    EXPECT_TRUE(VirtioGpuHeadsPoll(200));
    EXPECT_FALSE(g_dev.mirror_rebind_needed);
    EXPECT_EQ(g_dev.bound_mirror_mask, 0b10u);
    EXPECT_EQ(g_dev.mirror_calls.size(), size_t(1));

    // Now model desired=0b10, bound=0 (rebind rejected) followed by head 1
    // disconnecting while primary is enabled: SyncMirrors must STILL call
    // VirtioGpuSetMirrorScanout(1, false) to clear desired_mirror_mask!
    g_dev.bound_mirror_mask = 0u;
    g_dev.mirror_calls.clear();
    SetEnabled(0b01);
    EXPECT_TRUE(VirtioGpuHeadsPoll(300));
    EXPECT_EQ(g_dev.desired_mirror_mask, 0u);
    EXPECT_EQ(g_dev.bound_mirror_mask, 0u);
    EXPECT_EQ(g_dev.mirror_calls.size(), size_t(1));
    if (!g_dev.mirror_calls.empty())
    {
        EXPECT_EQ(g_dev.mirror_calls[0].first, 1u);
        EXPECT_FALSE(g_dev.mirror_calls[0].second);
    }
}

// The device died (restart failed: no queue, no scanout): its outputs leave
// the topology instead of staying advertised.
void TestDeadDeviceDropsHeads()
{
    Boot(2, 0b11);
    (void)VirtioGpuHeadsPoll(100);
    EXPECT_EQ(DisplayConnectedCount(), 2u);
    g_dev.queue_up = false;
    g_dev.scanout = VirtioScanoutInfo{};
    g_dev.num_scanouts = 0;
    g_dev.desired_mirror_mask = 0;
    g_dev.bound_mirror_mask = 0;
    VirtioGpuHeadsRequestResync();
    EXPECT_TRUE(VirtioGpuHeadsPoll(400));
    EXPECT_EQ(DisplayConnectorCount(), 2u); // connectors persist
    EXPECT_FALSE(DisplayConnectorModeInfo(0, nullptr, nullptr));
    EXPECT_FALSE(DisplayConnectorModeInfo(1, nullptr, nullptr));
    EXPECT_TRUE(SerialHas("connected=0 primary=none"));
}

// More scanouts than the topology has slots: clamped, no out-of-range head.
void TestClampsToTopologyCapacity()
{
    Boot(16, 0xFFFF);
    (void)VirtioGpuHeadsPoll(100);
    EXPECT_EQ(VirtioGpuHeadsRegistered(), kDisplayMaxConnectors);
    EXPECT_EQ(DisplayConnectorCount(), kDisplayMaxConnectors);
    EXPECT_EQ(DisplayConnectedCount(), kDisplayMaxConnectors);
    EXPECT_EQ(g_dev.bound_mirror_mask, 0b1110u);
}

} // namespace

// ---- Kernel services the linked TUs reference -------------------------------

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    g_serial += s;
}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::drivers::video
{
FramebufferInfo FramebufferGet()
{
    return g_dev.fb;
}
bool FramebufferRebindExternal(void*, u64, u32, u32, u32, u8)
{
    return true;
}
void FramebufferDropComposeBuffers() {}
} // namespace duetos::drivers::video

namespace duetos::drivers::gpu
{
bool DpmsReapply()
{
    return true;
}

const VirtioScanoutInfo& VirtioGpuScanoutInfo()
{
    return g_dev.scanout;
}

bool VirtioGpuScanoutSnapshot(VirtioScanoutInfo* out)
{
    if (out == nullptr)
        return false;
    *out = g_dev.scanout;
    return true;
}

bool VirtioGpuScanoutEnabled()
{
    return g_dev.scanout_enabled;
}

bool VirtioGpuResetScanout(u32, u32)
{
    return false;
}

u32 VirtioGpuNumScanouts()
{
    return g_dev.num_scanouts;
}

bool VirtioGpuConsumeDisplayEvent()
{
    const bool ev = g_dev.event;
    g_dev.event = false;
    return ev;
}

const VirtioDisplayInfo& VirtioGpuGetDisplayInfo()
{
    static const VirtioDisplayInfo kInvalid{};
    ++g_dev.display_info_calls;
    return g_dev.queue_up ? g_dev.info : kInvalid;
}

u32 VirtioGpuGetEdid(u32 scanout_id, u8* out, u32 cap)
{
    ++g_dev.edid_calls;
    if (!g_dev.edid_ok || cap < 128u)
        return 0;
    BuildEdid(out, scanout_id == 0u ? 1024u : g_dev.edid_w_head1, scanout_id == 0u ? 768u : g_dev.edid_h_head1);
    return 128;
}

bool VirtioGpuSetMirrorScanout(u32 scanout_id, bool enable)
{
    if (scanout_id == 0u || scanout_id >= kVirtioGpuMaxScanouts)
        return false;
    const u32 bit = 1u << scanout_id;
    const bool need_hw = enable ? g_dev.scanout_enabled : ((g_dev.bound_mirror_mask & bit) != 0u);
    if (need_hw && !g_dev.mirror_ok)
        return false;
    g_dev.mirror_calls.emplace_back(scanout_id, enable);
    if (need_hw)
        g_dev.bound_mirror_mask = enable ? (g_dev.bound_mirror_mask | bit) : (g_dev.bound_mirror_mask & ~bit);
    g_dev.desired_mirror_mask = enable ? (g_dev.desired_mirror_mask | bit) : (g_dev.desired_mirror_mask & ~bit);
    return true;
}

u32 VirtioGpuMirrorMask()
{
    return g_dev.scanout_enabled ? g_dev.bound_mirror_mask : g_dev.desired_mirror_mask;
}

u32 VirtioGpuDesiredMirrorMask()
{
    return g_dev.desired_mirror_mask;
}

u32 VirtioGpuBoundMirrorMask()
{
    return g_dev.bound_mirror_mask;
}

bool VirtioGpuMirrorRebindNeeded()
{
    return g_dev.mirror_rebind_needed;
}

void VirtioGpuClearMirrorRebindNeeded()
{
    g_dev.mirror_rebind_needed = false;
}

bool VirtioGpuFlushScanout(u32, u32, u32, u32)
{
    ++g_dev.flushes;
    return true;
}
} // namespace duetos::drivers::gpu

int main()
{
    TestMaskAndDiff();
    TestFormatHeadLine();
    TestSingleHeadBoot();
    TestAdoptsSynthesisedConnector();
    TestHotplugSecondHead();
    TestHeadWithoutEdid();
    TestMirrorFailureRetried();
    TestRestartRebindsWithoutDuplicates();
    TestPollDefersWhileDomainBusy();
    TestRestartPostAcquireDeferralPreservesEdidRefresh();
    TestDesiredUnboundDisconnectAndRebindHint();
    TestDeadDeviceDropsHeads();
    TestClampsToTopologyCapacity();
    TestReducedNumHeadsAndFailedDisplayInfo();
    return finish_main("virtio_gpu_heads");
}
