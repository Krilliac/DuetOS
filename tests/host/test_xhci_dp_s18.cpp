// Hosted regression tests for Deep Pass lane FIX-dp-xhci-usb:
//   - gm:s18:00: XhciShutdownLocked MMIO bounds (mmio_size, caplen, cmd, rtsoff)
//                and surprise-removal guard (no +4 GiB wild write, frames
//                quarantined rather than freed when shutdown aborts).
//   - gm:s18:01: AC64=0 32-bit DMA pin across Bulk, Interrupt-IN, and
//                Interrupt-OUT endpoint configuration (ring + staging buffer).
//   - gm:s18:02: Locked ring dereference, device_gen validation across poll
//                sleeps, exact ring bounds/alignment (no trb_idx=0 fallback),
//                and TSan race coverage for XhciBulkPoll / XhciInterruptInPoll
//                / XhciInterruptOutPoll.
//
// Real code: kernel/drivers/usb/xhci_{ring,event,xfer,control,ep_recover}.cpp
// plus verbatim host_kernel_function extraction of XhciShutdownLocked from
// kernel/drivers/usb/xhci_init.cpp.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "diag/cleanroom_trace.h"
#include "diag/fma/ereport.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/msc_usb.h"
#include "drivers/usb/rndis.h"
#include "drivers/usb/usb.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/usb/usb_audio_isoch.h"
#include "drivers/usb/xhci.h"
#include "drivers/usb/xhci_frames.h"
#include "drivers/usb/xhci_internal.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "util/result.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string_view>
#include <thread>
#include <vector>

namespace
{

// Frame allocator fake with programmable address sequence for AC64 testing
// and frame-free tracking.
std::array<duetos::u8, 4096> g_alloc_pages[4]{};
duetos::u32 g_alloc_next_slot = 0;
std::vector<duetos::mm::PhysAddr> g_alloc_script;
duetos::u32 g_alloc_script_idx = 0;
std::vector<duetos::mm::PhysAddr> g_freed_frames;

// SchedSleepTicks hook so poll tests can bump device_gen or mutate MMIO while
// a poller is parked.
void (*g_on_sleep_tick)() = nullptr;

// Fake PCI HostController table for XhciShutdownLocked tests.
duetos::drivers::usb::HostControllerInfo g_fake_hcs[4]{};
duetos::u64 g_fake_hc_count = 0;

// ReleaseControllerFrames audit record for XhciShutdownLocked.
struct ReleaseRecord
{
    bool called = false;
    bool free_frames = false;
    bool rt_stuck = false;
};
ReleaseRecord g_release_records[4]{};

// Optional hook fired inside PollUntil when HCH=1 is observed, allowing
// deterministic simulation of surprise-removal right after HCH=1.
void (*g_after_hch_hook)() = nullptr;

} // namespace

namespace duetos::drivers::usb
{

u64 HostControllerCount()
{
    return g_fake_hc_count;
}

const HostControllerInfo& HostController(u64 index)
{
    return g_fake_hcs[index < 4u ? index : 0u];
}

bool CdcEcmDetachDevice(u64, bool)
{
    return false;
}
bool RndisDetachDevice(u64, bool)
{
    return false;
}
bool BtusbDetachDevice(u64, bool)
{
    return false;
}
bool UsbAudioIsochDetachDevice(u64, bool)
{
    return false;
}
bool UsbAudioDetachSlot(u8)
{
    return false;
}

namespace msc
{
bool MscDetachDevice(u64, bool)
{
    return false;
}
} // namespace msc

} // namespace duetos::drivers::usb

namespace duetos::drivers::usb::xhci::internal
{

constinit ControllerInfo g_controllers[kMaxControllers] = {};
constinit u32 g_controller_count = 0;
constinit bool g_init_done = false;
constinit DeviceState g_devices[kMaxDevicesTotal] = {};
constinit u32 g_device_count = 0;
constinit PollTaskArg g_poll_args[kMaxControllers] = {};
constinit Runtime g_poll_rt[kMaxControllers] = {};

void BuildConfigureEndpointInputContext(void*, u32, u8, u8, u8, u32, u32, u32, u64, u8) {}
const char* CompletionCodeName(u32)
{
    return "stub";
}
void XhciResetHotplugPrimed() {}
bool IsDeviceDrainQuarantined(const DeviceState&)
{
    return false;
}
bool TryReclaimDrainQuarantinedDevice(DeviceState&, bool, bool, u64*)
{
    return true;
}
bool ResetDeviceState(DeviceState&, bool)
{
    return true;
}
bool TeardownDeviceState(DeviceState&, bool, bool, u64)
{
    return true;
}

} // namespace duetos::drivers::usb::xhci::internal

namespace duetos::mm
{

core::Result<PhysAddr> AllocateFrame()
{
    if (g_alloc_script_idx < g_alloc_script.size())
    {
        return g_alloc_script[g_alloc_script_idx++];
    }
    const u32 idx = g_alloc_next_slot++ % 4u;
    return reinterpret_cast<PhysAddr>(g_alloc_pages[idx].data());
}

void FreeFrame(PhysAddr phys)
{
    g_freed_frames.push_back(phys);
}

void* PhysToVirt(PhysAddr phys)
{
    if (phys >= 0x100000000ULL)
        return g_alloc_pages[0].data();
    if (phys == 0x0020'0000ULL)
        return g_alloc_pages[1].data();
    return reinterpret_cast<void*>(phys);
}

void FrameAllocatorDrainPools() {}

u64 FreeFramesCount()
{
    return 1000u;
}

} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::drivers::input
{
void GamepadDisconnect(u32) {}
} // namespace duetos::drivers::input

namespace duetos::sched
{
void SchedSleepTicks(u64)
{
    if (g_on_sleep_tick != nullptr)
        g_on_sleep_tick();
}
u64 WaitQueueWakeAll(WaitQueue*)
{
    return 0;
}
WaitQueueBlockResult WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(WaitQueue*, const u64*, u64, u64)
{
    std::fprintf(stderr, "unexpected timed sequence wait (no worker runs here)\n");
    std::abort();
}
} // namespace duetos::sched

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::diag::fma
{
void EreportPost(EreportClass, EreportSeverity, u64, u64, u64, const char*) {}
} // namespace duetos::diag::fma

namespace duetos::core
{
void CleanroomTraceRecord(const char*, const char*, u64, u64, u64) {}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
} // namespace duetos::core

// Compile verbatim production XhciShutdownLocked inside its real namespace
// with controlled host stubs.
namespace duetos::drivers::usb::xhci
{

using namespace internal;

constinit XhciControllerQuarantineTable g_ctrlr_quarantine = {};
constinit u32 g_last_shutdown_frames_freed = 0;
constinit u64 g_last_shutdown_allocator_delta = 0;
constinit u64 g_last_shutdown_freed_xor = 0;
constinit u64 g_last_shutdown_freed_sum = 0;
constinit u32 g_last_shutdown_freed_stored = 0;

u32 ReleaseControllerFrames(ControllerInfo& c, Runtime&, bool free_frames, bool rt_stuck)
{
    const u32 idx = static_cast<u32>(&c - g_controllers);
    if (idx < kMaxControllers)
    {
        g_release_records[idx].called = true;
        g_release_records[idx].free_frames = free_frames;
        g_release_records[idx].rt_stuck = rt_stuck;
    }
    return free_frames ? 4u : 0u;
}

// Wrap PollUntil locally inside XhciShutdownLocked so a test can inject
// surprise-removal (RTSOFF -> 0xFFFFFFFF) immediately after HCH=1 is seen.
bool ShutdownPollUntil(volatile u8* base, u64 reg_off, u32 mask, u32 match, u64 iters)
{
    const bool ok = internal::PollUntil(base, reg_off, mask, match, iters);
    if (ok && g_after_hch_hook != nullptr)
        g_after_hch_hook();
    return ok;
}

#define PollUntil ShutdownPollUntil
#include "xhci_shutdown_locked.inc"
#undef PollUntil

} // namespace duetos::drivers::usb::xhci

namespace
{

using namespace duetos;
using namespace duetos::drivers::usb;
using namespace duetos::drivers::usb::xhci;
using namespace duetos::drivers::usb::xhci::internal;

constexpr u32 kEvtSlots = 32;
std::array<Trb, kEvtSlots> g_evt{};
std::array<Trb, 16> g_cmd{};
std::array<u32, 64> g_db{};
std::array<u64, 64> g_dcbaa{};
std::array<u8, 4096> g_input_ctx{};

u64 PhysOf(const void* p)
{
    return reinterpret_cast<u64>(p);
}

Runtime& ResetRuntime()
{
    g_evt = {};
    g_cmd = {};
    g_db = {};
    g_dcbaa = {};
    g_input_ctx = {};
    g_alloc_next_slot = 0;
    g_alloc_script.clear();
    g_alloc_script_idx = 0;
    g_freed_frames.clear();
    g_on_sleep_tick = nullptr;
    g_after_hch_hook = nullptr;
    for (u32 i = 0; i < kMaxControllers; ++i)
    {
        g_controllers[i] = {};
        g_poll_rt[i] = {};
        g_poll_args[i] = {};
        g_release_records[i] = {};
    }
    g_controllers[0].init_ok = true;
    g_controllers[0].bus = 0;
    g_controllers[0].device = 4;
    g_controllers[0].function = 0;
    g_controller_count = 1;
    g_ctrlr_quarantine = {};
    g_init_done = true;

    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
        g_devices[i] = {};
    g_device_count = 0;

    Runtime& rt = g_poll_rt[0];
    rt.evt_ring = g_evt.data();
    rt.evt_phys = PhysOf(g_evt.data());
    rt.evt_slots = kEvtSlots;
    rt.evt_cycle = 1;
    rt.cmd_ring = g_cmd.data();
    rt.cmd_phys = PhysOf(g_cmd.data());
    rt.cmd_slots = static_cast<u32>(g_cmd.size());
    rt.cmd_cycle = 1;
    rt.db_base = g_db.data();
    rt.dcbaa = g_dcbaa.data();
    rt.max_slots = 32;
    rt.ctx_bytes = 32;
    rt.ac64 = true;
    rt.info = &g_controllers[0];
    return rt;
}

void SetupFakeControllerMmio(u8* mmio_buf, u64 mmio_size)
{
    g_fake_hc_count = 1;
    g_fake_hcs[0] = {};
    g_fake_hcs[0].kind = HciKind::Xhci;
    g_fake_hcs[0].bus = 0;
    g_fake_hcs[0].device = 4;
    g_fake_hcs[0].function = 0;
    g_fake_hcs[0].mmio_virt = mmio_buf;
    g_fake_hcs[0].mmio_size = mmio_size;
}

void WriteLe32(u8* base, u64 off, u32 v)
{
    std::memcpy(base + off, &v, sizeof(v));
}

void WriteLe64(u8* base, u64 off, u64 v)
{
    std::memcpy(base + off, &v, sizeof(v));
}

u32 ReadLe32(const u8* base, u64 off)
{
    u32 v = 0;
    std::memcpy(&v, base + off, sizeof(v));
    return v;
}

u64 ReadLe64(const u8* base, u64 off)
{
    u64 v = 0;
    std::memcpy(&v, base + off, sizeof(v));
    return v;
}

// =========================================================================
// gm:s18:00 -- XhciShutdownLocked MMIO bounds & surprise-removal
// =========================================================================

void TestShutdownValidController()
{
    (void)ResetRuntime();
    std::vector<u8> mmio(0x1000u, 0u);
    constexpr u32 kCapLen = 0x20u;
    constexpr u32 kRtsOff = 0x40u;
    WriteLe32(mmio.data(), kCapHciVersion, 0x01200000u | kCapLen);
    WriteLe32(mmio.data(), kCapRtsOff, kRtsOff);
    WriteLe32(mmio.data(), kCapLen + kOpUsbCmd, kCmdRunStop | kCmdIntrEnable);
    WriteLe32(mmio.data(), kCapLen + kOpUsbSts, kStsHcHalted);
    WriteLe64(mmio.data(), kCapLen + kOpDcbaap, 0x11223344ULL);
    WriteLe64(mmio.data(), kCapLen + kOpCrcr, 0x55667788ULL);
    WriteLe32(mmio.data(), kRtsOff + 0x20u + 0x08u, 1u);
    WriteLe64(mmio.data(), kRtsOff + 0x20u + 0x10u, 0xAABBCCDDULL);
    WriteLe64(mmio.data(), kRtsOff + 0x20u + 0x18u, 0xEEFF0011ULL);
    SetupFakeControllerMmio(mmio.data(), mmio.size());

    const auto res = XhciShutdownLocked();
    EXPECT_TRUE(res.has_value());
    EXPECT_EQ(ReadLe32(mmio.data(), kCapLen + kOpUsbCmd) & kCmdRunStop, 0u);
    EXPECT_EQ(ReadLe64(mmio.data(), kCapLen + kOpDcbaap), 0ULL);
    EXPECT_EQ(ReadLe64(mmio.data(), kCapLen + kOpCrcr), 0ULL);
    EXPECT_EQ(ReadLe32(mmio.data(), kRtsOff + 0x20u + 0x08u), 0u);
    EXPECT_EQ(ReadLe64(mmio.data(), kRtsOff + 0x20u + 0x10u), 0ULL);
    EXPECT_EQ(ReadLe64(mmio.data(), kRtsOff + 0x20u + 0x18u), 0ULL);
    EXPECT_TRUE(g_release_records[0].called);
    EXPECT_TRUE(g_release_records[0].free_frames);
    EXPECT_FALSE(g_release_records[0].rt_stuck);
    EXPECT_FALSE(g_ctrlr_quarantine.IsRuntimeQuarantined(0u));
}

u8* g_surprise_mmio = nullptr;

void TestShutdownRtsoffGoneMidShutdown()
{
    (void)ResetRuntime();
    std::vector<u8> mmio(0x1000u, 0u);
    constexpr u32 kCapLen = 0x20u;
    WriteLe32(mmio.data(), kCapHciVersion, 0x01200000u | kCapLen);
    WriteLe32(mmio.data(), kCapRtsOff, 0x40u);
    WriteLe32(mmio.data(), kCapLen + kOpUsbCmd, kCmdRunStop);
    WriteLe32(mmio.data(), kCapLen + kOpUsbSts, kStsHcHalted);
    SetupFakeControllerMmio(mmio.data(), mmio.size());

    // Controller vanishes right after HCH=1 is observed: RTSOFF reads 0xFFFFFFFF.
    // Before the fix, intr0 = mmio + 0xFFFFFFE0 + 0x20 = mmio + 4 GiB (crash!).
    g_surprise_mmio = mmio.data();
    g_after_hch_hook = []() { WriteLe32(g_surprise_mmio, kCapRtsOff, kXhciMmioGone); };

    const auto res = XhciShutdownLocked();
    g_after_hch_hook = nullptr;
    EXPECT_FALSE(res.has_value());
    EXPECT_TRUE(XhciIsControllerGone(g_poll_rt[0]));
    EXPECT_TRUE(g_release_records[0].called);
    EXPECT_FALSE(g_release_records[0].free_frames);
    EXPECT_TRUE(g_release_records[0].rt_stuck);
    EXPECT_TRUE(g_ctrlr_quarantine.IsRuntimeQuarantined(0u));
}

void TestShutdownRtsoffOutOfBounds()
{
    (void)ResetRuntime();
    // Exact 4 KiB heap buffer under ASan: RTSOFF=0x2000 (or 0x0FE0 where
    // 0x0FE0 + 0x40 > 0x1000) writes past the allocation if unchecked.
    std::vector<u8> mmio(0x1000u, 0u);
    constexpr u32 kCapLen = 0x20u;
    WriteLe32(mmio.data(), kCapHciVersion, 0x01200000u | kCapLen);
    WriteLe32(mmio.data(), kCapRtsOff, 0x0FE0u);
    WriteLe32(mmio.data(), kCapLen + kOpUsbCmd, kCmdRunStop);
    WriteLe32(mmio.data(), kCapLen + kOpUsbSts, kStsHcHalted);
    SetupFakeControllerMmio(mmio.data(), mmio.size());

    const auto res = XhciShutdownLocked();
    EXPECT_FALSE(res.has_value());
    EXPECT_TRUE(g_release_records[0].called);
    EXPECT_FALSE(g_release_records[0].free_frames);
    EXPECT_TRUE(g_release_records[0].rt_stuck);
    EXPECT_TRUE(g_ctrlr_quarantine.IsRuntimeQuarantined(0u));
}

void TestShutdownCaplenOutOfBounds()
{
    (void)ResetRuntime();
    // 256-byte heap buffer with caplen=0xE0 -> op+kOpUsbSts is at 0xE4 (in-bounds,
    // reporting HCH=1), while op+kOpDcbaap is at 0x110..0x117 > 0x100 (OOB!).
    std::vector<u8> mmio(0x100u, 0u);
    WriteLe32(mmio.data(), kCapHciVersion, 0x01200000u | 0xE0u);
    WriteLe32(mmio.data(), kCapRtsOff, 0x40u);
    WriteLe32(mmio.data(), 0xE0u + kOpUsbSts, kStsHcHalted);
    SetupFakeControllerMmio(mmio.data(), mmio.size());

    const auto res = XhciShutdownLocked();
    EXPECT_FALSE(res.has_value());
    EXPECT_TRUE(g_release_records[0].called);
    EXPECT_FALSE(g_release_records[0].free_frames);
    EXPECT_TRUE(g_release_records[0].rt_stuck);
    EXPECT_TRUE(g_ctrlr_quarantine.IsRuntimeQuarantined(0u));
}

void TestShutdownTinyMmioAndCmdGone()
{
    // Subcase A: mmio_size < 0x20 must fail before touching MMIO.
    {
        (void)ResetRuntime();
        std::vector<u8> tiny(0x10u, 0xAAu);
        SetupFakeControllerMmio(tiny.data(), tiny.size());
        const auto res = XhciShutdownLocked();
        EXPECT_FALSE(res.has_value());
        EXPECT_FALSE(g_release_records[0].free_frames);
        EXPECT_TRUE(g_release_records[0].rt_stuck);
    }

    // Subcase B: USBCMD reads 0xFFFFFFFF -> must NOT write 0xFFFFFFFE back!
    {
        (void)ResetRuntime();
        std::vector<u8> mmio(0x1000u, 0u);
        constexpr u32 kCapLen = 0x20u;
        WriteLe32(mmio.data(), kCapHciVersion, 0x01200000u | kCapLen);
        WriteLe32(mmio.data(), kCapRtsOff, 0x40u);
        WriteLe32(mmio.data(), kCapLen + kOpUsbCmd, kXhciMmioGone);
        WriteLe32(mmio.data(), kCapLen + kOpUsbSts, kStsHcHalted);
        SetupFakeControllerMmio(mmio.data(), mmio.size());

        const auto res = XhciShutdownLocked();
        EXPECT_FALSE(res.has_value());
        EXPECT_EQ(ReadLe32(mmio.data(), kCapLen + kOpUsbCmd), kXhciMmioGone);
        EXPECT_TRUE(XhciIsControllerGone(g_poll_rt[0]));
        EXPECT_FALSE(g_release_records[0].free_frames);
        EXPECT_TRUE(g_release_records[0].rt_stuck);
    }
}

// =========================================================================
// gm:s18:01 -- AC64=0 regression pin across Bulk, Interrupt-IN, Interrupt-OUT
// =========================================================================

void TestAc64EndpointConfigurePin()
{
    Runtime& rt = ResetRuntime();
    rt.ac64 = false;

    DeviceState& dev = g_devices[0];
    dev.in_use = true;
    dev.ctrlr_idx = 0;
    dev.slot_id = 2;
    dev.port_num = 1;
    dev.speed = 3;
    dev.device_gen = 1;
    dev.input_ctx_virt = g_input_ctx.data();
    dev.input_ctx_phys = PhysOf(g_input_ctx.data());
    dev.ctx_entries_high_water = 1;
    g_device_count = 1;
    const u64 tok = XhciMakeDeviceToken(0, 1);

    // 1. Bulk ring >4 GiB rejected on AC64=0.
    g_alloc_script = {0x1'0000'1000ULL};
    g_alloc_script_idx = 0;
    EXPECT_FALSE(XhciConfigureBulkEndpointByToken(tok, 0x81, 512));

    // 2. Interrupt-IN ring >4 GiB rejected on AC64=0.
    g_alloc_script = {0x1'0000'2000ULL};
    g_alloc_script_idx = 0;
    EXPECT_FALSE(XhciConfigureInterruptInEndpointByToken(tok, 0x82, 64, 4));

    // 3. Interrupt-OUT ring >4 GiB rejected on AC64=0.
    g_alloc_script = {0x1'0000'3000ULL};
    g_alloc_script_idx = 0;
    EXPECT_FALSE(XhciConfigureInterruptOutEndpointByToken(tok, 0x03, 64, 4));

    // 4. Interrupt-OUT ring <4 GiB but staging buf >4 GiB rejected on AC64=0.
    g_alloc_script = {0x0020'0000ULL, 0x1'0000'4000ULL};
    g_alloc_script_idx = 0;
    EXPECT_FALSE(XhciConfigureInterruptOutEndpointByToken(tok, 0x03, 64, 4));
    EXPECT_FALSE(dev.int_out_ready);
}

// =========================================================================
// gm:s18:02 -- Poll ring bounds/alignment, device_gen check, and TSan lock test
// =========================================================================

DeviceState& SetupPollDevice(std::array<Trb, 16>& bulk_in, std::array<Trb, 16>& bulk_out, std::array<Trb, 16>& evt_in,
                             std::array<Trb, 16>& int_out)
{
    bulk_in = {};
    bulk_out = {};
    evt_in = {};
    int_out = {};
    // Sentinel length in slot 0: if out-of-range trb_phys wrongly falls back
    // to trb_idx=0, compute_bytes returns 512 instead of 0!
    bulk_in[0].status = 512u;
    bulk_out[0].status = 512u;
    evt_in[0].status = 512u;
    int_out[0].status = 512u;
    // Valid transfer length in slot 3.
    bulk_in[3].status = 256u;
    bulk_out[3].status = 256u;
    evt_in[3].status = 256u;
    int_out[3].status = 256u;

    DeviceState& dev = g_devices[0];
    dev = {};
    dev.in_use = true;
    dev.ctrlr_idx = 0;
    dev.slot_id = 1;
    dev.device_gen = 7;

    dev.bulk_in_ready = true;
    dev.bulk_in_ep_addr = 0x81;
    dev.bulk_in_dci = 3;
    dev.bulk_in_ring = bulk_in.data();
    dev.bulk_in_ring_phys = PhysOf(bulk_in.data());
    dev.bulk_in_ring_slots = static_cast<u32>(bulk_in.size());
    dev.bulk_in_ring_cycle = 1;

    dev.bulk_out_ready = true;
    dev.bulk_out_ep_addr = 0x02;
    dev.bulk_out_dci = 4;
    dev.bulk_out_ring = bulk_out.data();
    dev.bulk_out_ring_phys = PhysOf(bulk_out.data());
    dev.bulk_out_ring_slots = static_cast<u32>(bulk_out.size());
    dev.bulk_out_ring_cycle = 1;

    dev.evt_in_ready = true;
    dev.evt_in_ep_addr = 0x83;
    dev.evt_in_dci = 7;
    dev.evt_in_ring = evt_in.data();
    dev.evt_in_ring_phys = PhysOf(evt_in.data());
    dev.evt_in_ring_slots = static_cast<u32>(evt_in.size());
    dev.evt_in_ring_cycle = 1;

    dev.int_out_ready = true;
    dev.int_out_ep_addr = 0x04;
    dev.int_out_dci = 8;
    dev.int_out_ring = int_out.data();
    dev.int_out_ring_phys = PhysOf(int_out.data());
    dev.int_out_ring_slots = static_cast<u32>(int_out.size());
    dev.int_out_ring_cycle = 1;

    g_device_count = 1;
    return dev;
}

void TestPollOutOfRangeAndMisalignedTrb()
{
    (void)ResetRuntime();
    std::array<Trb, 16> bulk_in{}, bulk_out{}, evt_in{}, int_out{};
    (void)SetupPollDevice(bulk_in, bulk_out, evt_in, int_out);
    const u64 tok = XhciMakeDeviceToken(0, 7);

    // Valid in-range TRB (slot 3, len=256, residual=16 -> 240 bytes).
    {
        const u64 trb_bi = PhysOf(&bulk_in[3]);
        const u64 trb_bo = PhysOf(&bulk_out[3]);
        const u64 trb_ei = PhysOf(&evt_in[3]);
        const u64 trb_io = PhysOf(&int_out[3]);
        TrbEventCacheStash(trb_bi, kCompletionCodeShortPacket, 16u, 0u);
        TrbEventCacheStash(trb_bo, kCompletionCodeSuccess, 16u, 0u);
        TrbEventCacheStash(trb_ei, kCompletionCodeShortPacket, 16u, 0u);
        TrbEventCacheStash(trb_io, kCompletionCodeSuccess, 16u, 0u);
        u32 b_bi = 0, b_bo = 0, b_ei = 0, b_io = 0;
        EXPECT_TRUE(XhciBulkPollByToken(tok, 0x81, trb_bi, &b_bi, 0));
        EXPECT_TRUE(XhciBulkPollByToken(tok, 0x02, trb_bo, &b_bo, 0));
        EXPECT_TRUE(XhciInterruptInPollByToken(tok, 0x83, trb_ei, &b_ei, 0));
        EXPECT_TRUE(XhciInterruptOutPollByToken(tok, 0x04, trb_io, &b_io, 0));
        EXPECT_EQ(b_bi, 240u);
        EXPECT_EQ(b_bo, 240u);
        EXPECT_EQ(b_ei, 240u);
        EXPECT_EQ(b_io, 240u);
    }

    // Out-of-range TRB (from a different/reused ring past ring end): MUST
    // return 0 bytes, NEVER silently default to trb_idx=0 (which holds 512).
    {
        const u64 bad_bi = PhysOf(&bulk_in[0]) + 0x2000ULL;
        const u64 bad_bo = PhysOf(&bulk_out[0]) + 0x2000ULL;
        const u64 bad_ei = PhysOf(&evt_in[0]) + 0x2000ULL;
        const u64 bad_io = PhysOf(&int_out[0]) + 0x2000ULL;
        TrbEventCacheStash(bad_bi, kCompletionCodeSuccess, 0u, 0u);
        TrbEventCacheStash(bad_bo, kCompletionCodeSuccess, 0u, 0u);
        TrbEventCacheStash(bad_ei, kCompletionCodeSuccess, 0u, 0u);
        TrbEventCacheStash(bad_io, kCompletionCodeSuccess, 0u, 0u);
        u32 b_bi = 999u, b_bo = 999u, b_ei = 999u, b_io = 999u;
        EXPECT_TRUE(XhciBulkPollByToken(tok, 0x81, bad_bi, &b_bi, 0));
        EXPECT_TRUE(XhciBulkPollByToken(tok, 0x02, bad_bo, &b_bo, 0));
        EXPECT_TRUE(XhciInterruptInPollByToken(tok, 0x83, bad_ei, &b_ei, 0));
        EXPECT_TRUE(XhciInterruptOutPollByToken(tok, 0x04, bad_io, &b_io, 0));
        EXPECT_EQ(b_bi, 0u);
        EXPECT_EQ(b_bo, 0u);
        EXPECT_EQ(b_ei, 0u);
        EXPECT_EQ(b_io, 0u);
    }

    // Misaligned TRB inside the ring span (+8 bytes): MUST return 0 bytes.
    {
        const u64 mis_bi = PhysOf(&bulk_in[0]) + 8ULL;
        const u64 mis_ei = PhysOf(&evt_in[0]) + 8ULL;
        const u64 mis_io = PhysOf(&int_out[0]) + 8ULL;
        TrbEventCacheStash(mis_bi, kCompletionCodeSuccess, 0u, 0u);
        TrbEventCacheStash(mis_ei, kCompletionCodeSuccess, 0u, 0u);
        TrbEventCacheStash(mis_io, kCompletionCodeSuccess, 0u, 0u);
        u32 b_bi = 999u, b_ei = 999u, b_io = 999u;
        EXPECT_TRUE(XhciBulkPollByToken(tok, 0x81, mis_bi, &b_bi, 0));
        EXPECT_TRUE(XhciInterruptInPollByToken(tok, 0x83, mis_ei, &b_ei, 0));
        EXPECT_TRUE(XhciInterruptOutPollByToken(tok, 0x04, mis_io, &b_io, 0));
        EXPECT_EQ(b_bi, 0u);
        EXPECT_EQ(b_ei, 0u);
        EXPECT_EQ(b_io, 0u);
    }

    // Wrong endpoint address on BulkPoll must fail closed immediately.
    {
        const u64 trb_bi = PhysOf(&bulk_in[3]);
        TrbEventCacheStash(trb_bi, kCompletionCodeSuccess, 0u, 0u);
        u32 bytes = 999u;
        EXPECT_FALSE(XhciBulkPollByToken(tok, 0x85, trb_bi, &bytes, 0));
        EXPECT_TRUE(TrbEventCacheTake(trb_bi, nullptr, nullptr, nullptr));
    }
}

u64 g_gen_bump_stash_trb = 0;

void TestPollDetectsDeviceGenBumpDuringSleep()
{
    (void)ResetRuntime();
    std::array<Trb, 16> bulk_in{}, bulk_out{}, evt_in{}, int_out{};
    DeviceState& dev = SetupPollDevice(bulk_in, bulk_out, evt_in, int_out);

    auto run_case = [&](auto poll_fn, u64 trb_phys)
    {
        __atomic_store_n(&dev.device_gen, 7u, __ATOMIC_RELEASE);
        const u64 tok = XhciMakeDeviceToken(0, 7);
        g_gen_bump_stash_trb = trb_phys;
        g_on_sleep_tick = []()
        {
            // Simulate concurrent detach advancing device_gen while the
            // poller is sleeping, then a late/reused completion landing.
            __atomic_add_fetch(&g_devices[0].device_gen, 1u, __ATOMIC_ACQ_REL);
            TrbEventCacheStash(g_gen_bump_stash_trb, kCompletionCodeSuccess, 0u, 0u);
        };
        u32 bytes = 999u;
        EXPECT_FALSE(poll_fn(tok, trb_phys, &bytes));
        g_on_sleep_tick = nullptr;
        (void)TrbEventCacheTake(trb_phys, nullptr, nullptr, nullptr);
    };

    run_case([](u64 tok, u64 trb, u32* b) { return XhciBulkPollByToken(tok, 0x81, trb, b, 30'000); },
             PhysOf(&bulk_in[3]));
    run_case([](u64 tok, u64 trb, u32* b) { return XhciInterruptInPollByToken(tok, 0x83, trb, b, 30'000); },
             PhysOf(&evt_in[3]));
    run_case([](u64 tok, u64 trb, u32* b) { return XhciInterruptOutPollByToken(tok, 0x04, trb, b, 30'000); },
             PhysOf(&int_out[3]));
}

// late_poller: the poller takes its first turn only after the writer's kIters
// rounds, which is what a busy host does to this test now and then.
void TestPollConcurrentRingLockTsan(bool late_poller)
{
    (void)ResetRuntime();
    std::array<Trb, 16> bulk_in{}, bulk_out{}, evt_in{}, int_out{};
    DeviceState& dev = SetupPollDevice(bulk_in, bulk_out, evt_in, int_out);
    const u64 tok = XhciMakeDeviceToken(0, 7);
    const u64 bi_trb = PhysOf(&bulk_in[0]);
    const u64 ei_trb = PhysOf(&evt_in[0]);

    constexpr u32 kIters = 4000;
    // Polls of each ring that must have run next to the writer. One shared
    // round shows the thread sanitizer next to nothing.
    constexpr u32 kMinHits = 64;
    std::atomic<u32> ready{0};
    std::atomic<bool> stop{false};
    std::atomic<bool> rounds_done{false};
    // Relaxed on purpose: no ordering here that could hide a race from TSan.
    std::atomic<u32> bulk_hits{0};
    std::atomic<u32> evt_hits{0};

    // Writer thread updates ring TRB status and ready flags strictly under the
    // matching endpoint spinlocks (mirroring Submit / Configure / Reset).
    std::thread writer(
        [&]()
        {
            ready.fetch_add(1u, std::memory_order_release);
            while (ready.load(std::memory_order_acquire) < 2u)
                std::this_thread::yield();

            // On a busy host all rounds can pass before the poller first runs,
            // so go on until it has polled both rings kMinHits times, for 20 s
            // at most. Each hit takes a round of its own: a poll consumes the
            // completion that one round stashed.
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
            const auto overlapped = [&]()
            {
                return bulk_hits.load(std::memory_order_relaxed) >= kMinHits &&
                       evt_hits.load(std::memory_order_relaxed) >= kMinHits;
            };
            for (u32 i = 0; i < kIters || (!overlapped() && std::chrono::steady_clock::now() < deadline); ++i)
            {
                if (i == kIters)
                    rounds_done.store(true, std::memory_order_release);
                {
                    XhciSpinLockGuard g(dev.bulk_in_lock);
                    bulk_in[0].status = (i & 1u) ? 128u : 256u;
                }
                {
                    XhciSpinLockGuard g(dev.evt_in_lock);
                    evt_in[0].status = (i & 1u) ? 64u : 96u;
                    dev.evt_in_ready = true;
                }
                TrbEventCacheStash(bi_trb, kCompletionCodeSuccess, 0u, 0u);
                TrbEventCacheStash(ei_trb, kCompletionCodeSuccess, 0u, 0u);
            }
            stop.store(true, std::memory_order_release);
        });

    std::thread poller(
        [&]()
        {
            ready.fetch_add(1u, std::memory_order_release);
            while (ready.load(std::memory_order_acquire) < 2u)
                std::this_thread::yield();
            while (late_poller && !rounds_done.load(std::memory_order_acquire) && !stop.load(std::memory_order_acquire))
                std::this_thread::yield();

            while (!stop.load(std::memory_order_acquire))
            {
                u32 bytes = 0;
                if (XhciBulkPollByToken(tok, 0x81, bi_trb, &bytes, 0))
                {
                    EXPECT_TRUE(bytes == 128u || bytes == 256u || bytes == 512u);
                    bulk_hits.fetch_add(1u, std::memory_order_relaxed);
                }
                if (XhciInterruptInPollByToken(tok, 0x83, ei_trb, &bytes, 0))
                {
                    EXPECT_TRUE(bytes == 64u || bytes == 96u || bytes == 512u);
                    evt_hits.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        });

    writer.join();
    poller.join();
    EXPECT_TRUE(bulk_hits.load() >= kMinHits);
    EXPECT_TRUE(evt_hits.load() >= kMinHits);
    (void)TrbEventCacheTake(bi_trb, nullptr, nullptr, nullptr);
    (void)TrbEventCacheTake(ei_trb, nullptr, nullptr, nullptr);
}

} // namespace

int main(int argc, char** argv)
{
    const std::string_view filter = (argc > 1 && argv[1] != nullptr) ? std::string_view(argv[1]) : std::string_view{};
    auto want = [&](std::string_view name) { return filter.empty() || filter == name; };

    if (want("shutdown_valid"))
        TestShutdownValidController();
    if (want("shutdown_rtsoff_gone"))
        TestShutdownRtsoffGoneMidShutdown();
    if (want("shutdown_rtsoff_oob"))
        TestShutdownRtsoffOutOfBounds();
    if (want("shutdown_caplen_oob"))
        TestShutdownCaplenOutOfBounds();
    if (want("shutdown_tiny_mmio"))
        TestShutdownTinyMmioAndCmdGone();
    if (want("ac64_pin"))
        TestAc64EndpointConfigurePin();
    if (want("poll_oob_trb"))
        TestPollOutOfRangeAndMisalignedTrb();
    if (want("poll_gen_bump"))
        TestPollDetectsDeviceGenBumpDuringSleep();
    if (want("poll_tsan_race"))
        TestPollConcurrentRingLockTsan(false);
    if (want("poll_tsan_race_late_poller"))
        TestPollConcurrentRingLockTsan(true);

    return duetos_host_test::finish_main("xhci_dp_s18");
}
