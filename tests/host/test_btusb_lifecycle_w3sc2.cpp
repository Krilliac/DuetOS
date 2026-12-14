// Hosted regression test for the btusb binding lifecycle (deep-pass wave 3
// security lane w3s-c2, S11). Real code under test:
//   kernel/drivers/usb/btusb.cpp, built WITHOUT DUETOS_HOST_TEST so the live
//   driver (BringUp, probe, ACL TX, detach, RetireBinding) is compiled in,
//   and kernel/drivers/usb/usb_class_gate.h.
//
//   S11  btusb binds to the xHCI device token it brought up: once the slot
//        names another device incarnation, ACL TX fails closed without a
//        bulk submit
//   S11  BtusbDetachDevice for that exact token takes the adapter offline,
//        unhooks the HID ACL sink, unregisters the diag adapter and frees its
//        three DMA buffers (or quarantines them when the controller kept the
//        slot); a detach for another token changes nothing
//   S11  an adapter whose token changes during bring-up is not bound and its
//        buffers go straight back
//   S11  a TX worker stuck inside the gate past the drain bound leaves the
//        buffers quarantined and no probe rebinds until it has left
//   B30-class  a timed-out ACL bulk-OUT keeps the TX buffer: later packets
//        are refused without a submit until the TRB is reaped, and
//        BtusbSendAcl reports its own transfer's result
//
// Every surface btusb.cpp reaches outside itself (xHCI, frame allocator,
// scheduler, Bluetooth host stack, diag, firmware loader) is a recording
// fake below. The pump tasks are never started (SchedCreate is a fake), so
// only the TX / probe / detach paths run.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/xhci.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "net/bluetooth/bt_host.h"
#include "net/bluetooth/diag.h"
#include "net/bluetooth/hci.h"
#include "net/bluetooth/hid.h"
#include "net/bluetooth/l2cap.h"
#include "sched/sched.h"

#include <array>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <thread>
#include <vector>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ---- frame allocator: a counting pool ----
constexpr u32 kPoolFrames = 16;
constexpr duetos::mm::PhysAddr kPoolBase = 0x300000;
alignas(4096) std::array<std::array<u8, 4096>, kPoolFrames> g_frames{};
std::array<bool, kPoolFrames> g_used{};
u32 g_bad_frees = 0;

u32 FramesInUse()
{
    u32 n = 0;
    for (bool u : g_used)
        n += u ? 1u : 0u;
    return n;
}

// ---- fake xHCI device ----
constexpr u8 kSlot = 2;
std::atomic<u64> g_token{duetos::drivers::usb::xhci::XhciMakeDeviceToken(0, 1)};
u32 g_token_calls = 0;
u32 g_token_flip_on_call = 0; // 1-based XhciDeviceToken call that returns a new token; 0 = never
u64 g_next_trb = 0x9000;
std::vector<u64> g_submits;
bool g_complete_submits = true;
std::atomic<bool> g_block_poll{false};
std::atomic<bool> g_in_poll{false};

// ---- fake host stack ----
u32 g_sink_sets = 0;
u32 g_sink_clears = 0;
u32 g_diag_registered = 0;
u32 g_diag_unregistered = 0;

// A Bluetooth primary interface: interrupt-IN 0x81 (events), bulk-IN 0x82,
// bulk-OUT 0x02 (ACL).
constexpr u8 kConfig[] = {
    9, 2, 39,   0,    1,  1,    0,    0x80, 50, // configuration, wTotalLength = 39
    9, 4, 0,    0,    3,  0xE0, 0x01, 0x01, 0,  // interface 0: E0/01/01
    7, 5, 0x81, 0x03, 16, 0,    1,              // interrupt-IN events
    7, 5, 0x82, 0x02, 64, 0,    0,              // bulk-IN ACL
    7, 5, 0x02, 0x02, 64, 0,    0,              // bulk-OUT ACL
};
static_assert(sizeof(kConfig) == 39);

} // namespace

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    for (u32 i = 0; i < kPoolFrames; ++i)
    {
        if (!g_used[i])
        {
            g_used[i] = true;
            return core::Result<PhysAddr>(kPoolBase + PhysAddr(i) * 0x1000);
        }
    }
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeFrame(PhysAddr frame)
{
    const u32 i = static_cast<u32>((frame - kPoolBase) / 0x1000);
    if (frame < kPoolBase || i >= kPoolFrames || !g_used[i])
    {
        ++g_bad_frees;
        return;
    }
    g_used[i] = false;
}
void* PhysToVirt(PhysAddr phys)
{
    if (phys < kPoolBase || phys >= kPoolBase + PhysAddr(kPoolFrames) * 0x1000)
        return nullptr;
    return g_frames[(phys - kPoolBase) / 0x1000].data();
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::abort();
}
Result<FwBlob> FwLoad(const FwLoadRequest&)
{
    return Err{ErrorCode::NotFound};
}
void FwRelease(const FwBlob&) {}
} // namespace duetos::core

namespace duetos::sched
{
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
void SchedSleepTicks(u64) {}
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{true, 1};
}
} // namespace duetos::sched

namespace duetos::net::bluetooth
{
core::Result<u32> BluetoothDiagRegisterAdapter(BluetoothTransport)
{
    ++g_diag_registered;
    return core::Result<u32>(0u);
}
void BluetoothDiagUnregisterAdapter(u32)
{
    ++g_diag_unregistered;
}
void BluetoothDiagStampLocalVersion(u32, const HciReadLocalVersion&) {}
void BluetoothDiagStampBdAddr(u32, const HciReadBdAddr&) {}
void BluetoothDiagSetName(u32, const char*) {}
void BluetoothDiagRecordEvent(u32, const HciEventHeader&) {}
const BluetoothAdapter& BluetoothDiagAdapter(u32)
{
    static BluetoothAdapter adapter{};
    return adapter;
}
void BtHidInit() {}
core::Result<void> BtHidRegisterLeKeyboard(u16, u16)
{
    return {};
}
void BtHidUnregister(u16) {}
void BtHidDeliverAcl(const u8*, u32) {}
void BtHidSetAclSink(BtHidAclSink sink)
{
    if (sink != nullptr)
        ++g_sink_sets;
    else
        ++g_sink_clears;
}
bool BtHidParseAclHeader(const u8*, u32, BtHidAclHeader*, const u8**, u32*)
{
    return false;
}
u32 BtHidConnectionCount()
{
    return 0;
}
bool BtHostAttach()
{
    return true;
}
void L2capMux::DropAclConnection(u16) {}
L2capMux& BtL2capGlobalMux()
{
    static L2capMux mux;
    return mux;
}
u32 HciBuildCmd(u8*, u32, u8, u16)
{
    return 0;
}
u32 HciBuildCmdWithParams(u8*, u32, u8, u16, const u8*, u8)
{
    return 0;
}
u32 HciBuildCmdReset(u8*, u32)
{
    return 0;
}
u32 HciBuildCmdLeSetScanEnable(u8*, u32, u8, u8)
{
    return 0;
}
bool HciParseEventHeader(const u8*, u32, HciEventHeader*)
{
    return false;
}
bool HciParseCommandComplete(const u8*, u32, HciCommandComplete*)
{
    return false;
}
bool HciParseReadLocalVersion(const u8*, u32, HciReadLocalVersion*)
{
    return false;
}
bool HciParseReadBdAddr(const u8*, u32, HciReadBdAddr*)
{
    return false;
}
} // namespace duetos::net::bluetooth

namespace duetos::drivers::usb::xhci
{
u64 XhciDeviceToken(u8 slot_id)
{
    if (slot_id != kSlot)
        return 0;
    ++g_token_calls;
    if (g_token_flip_on_call != 0 && g_token_calls == g_token_flip_on_call)
        g_token.store(g_token.load() + 1);
    return g_token.load();
}
u8 XhciFindDeviceByClass(u8 class_code, u8)
{
    return class_code == 0xE0 ? kSlot : 0;
}
u32 XhciEnumerateDevices(u8*, u32)
{
    return 0;
}
u8 XhciSlotSpeed(u8)
{
    return 3;
}
u32 XhciIntervalFromBInterval(u8, u8)
{
    return 4;
}
bool XhciControlIn(u8, u8, u8, u16 wValue, u16, void* buf, u16 len)
{
    auto* out = static_cast<u8*>(buf);
    if ((wValue >> 8) == 0x02)
    {
        for (u16 i = 0; i < len && i < sizeof(kConfig); ++i)
            out[i] = kConfig[i];
        return true;
    }
    return false; // device descriptor: vendor classification just records nothing
}
bool XhciControlOut(u8, u8, u8, u16, u16, const void*, u16)
{
    return true;
}
bool XhciConfigureBulkEndpoint(u8, u8, u16)
{
    return true;
}
bool XhciConfigureInterruptInEndpoint(u8, u8, u16, u8)
{
    return true;
}
u64 XhciBulkSubmit(u8, u8, u64, u32)
{
    const u64 trb = (g_next_trb += 0x10);
    g_submits.push_back(trb);
    return trb;
}
bool XhciBulkPoll(u8, u8, u64, u32* out_bytes, u64)
{
    if (g_block_poll.load())
    {
        g_in_poll.store(true);
        while (g_block_poll.load())
            std::this_thread::yield();
        g_in_poll.store(false);
        return false;
    }
    if (!g_complete_submits)
        return false; // still in flight: out_bytes untouched, like the real poll
    if (out_bytes != nullptr)
        *out_bytes = 8;
    return true;
}
u64 XhciInterruptInSubmit(u8, u8, u64, u32)
{
    return 0;
}
bool XhciInterruptInPoll(u8, u8, u64, u32*, u64)
{
    return false;
}
} // namespace duetos::drivers::usb::xhci

namespace
{

using namespace duetos::drivers::usb;

const u8 kAcl[8] = {0x40, 0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00};

void TestBindAndTxKeepsTimedOutBuffer()
{
    EXPECT_TRUE(BtusbProbe());
    EXPECT_TRUE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 3u); // ACL RX, ACL TX, event RX
    EXPECT_EQ(g_sink_sets, 1u);
    EXPECT_EQ(g_diag_registered, 1u);
    EXPECT_TRUE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_submits.size(), 1u);
    // The next transfer times out: reported as a failure, buffer kept.
    g_complete_submits = false;
    EXPECT_FALSE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_submits.size(), 2u);
    // Still pending: refused without touching the buffer or the ring.
    EXPECT_FALSE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_submits.size(), 2u);
    // Reaped: TX resumes.
    g_complete_submits = true;
    EXPECT_TRUE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_submits.size(), 3u);
}

void TestStaleTokenFailsClosedThenDetachRetires()
{
    const u64 bound = g_token.load();
    // A detach for another device leaves btusb bound.
    EXPECT_FALSE(BtusbDetachDevice(bound + 7, /*dma_released=*/true));
    EXPECT_TRUE(BtusbStatsRead().online);
    // The slot now names a different incarnation: TX fails closed.
    g_token.store(bound + 1);
    const size_t submits = g_submits.size();
    EXPECT_FALSE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_submits.size(), submits);
    // The detach for the bound incarnation retires everything.
    EXPECT_TRUE(BtusbDetachDevice(bound, /*dma_released=*/true));
    EXPECT_FALSE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_sink_clears, 1u);
    EXPECT_EQ(g_diag_unregistered, 1u);
    EXPECT_FALSE(BtusbDetachDevice(bound, /*dma_released=*/true));
    EXPECT_EQ(g_bad_frees, 0u);
}

void TestDetachQuarantinesWhenSlotKept()
{
    EXPECT_TRUE(BtusbProbe()); // binds the incarnation the slot names now
    EXPECT_EQ(FramesInUse(), 3u);
    EXPECT_TRUE(BtusbDetachDevice(g_token.load(), /*dma_released=*/false));
    EXPECT_FALSE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 3u); // the controller may still DMA into them
    g_used.fill(false);
}

void TestTokenChangeDuringBringUpIsNotBound()
{
    const u32 unregistered = g_diag_unregistered;
    g_token_calls = 0;
    g_token_flip_on_call = 2; // the re-check just before the gate opens
    EXPECT_FALSE(BtusbProbe());
    g_token_flip_on_call = 0;
    EXPECT_FALSE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 0u); // never used by a transfer: freed
    EXPECT_EQ(g_diag_unregistered, unregistered + 1u);
    EXPECT_FALSE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_bad_frees, 0u);
}

void TestDrainTimeoutQuarantinesAndBlocksRebind()
{
    EXPECT_TRUE(BtusbProbe());
    const u64 bound = g_token.load();
    EXPECT_EQ(FramesInUse(), 3u);
    g_block_poll.store(true);
    std::thread tx([] { (void)BtusbSendAcl(kAcl, sizeof(kAcl)); });
    while (!g_in_poll.load())
        std::this_thread::yield();
    EXPECT_TRUE(BtusbDetachDevice(bound, /*dma_released=*/true));
    EXPECT_FALSE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 3u); // a worker is still inside: quarantined
    EXPECT_FALSE(BtusbProbe());   // and nothing rebinds until it leaves
    g_block_poll.store(false);
    tx.join();
    EXPECT_TRUE(BtusbProbe());
    EXPECT_TRUE(BtusbStatsRead().online);
    EXPECT_EQ(FramesInUse(), 6u);
    EXPECT_TRUE(BtusbSendAcl(kAcl, sizeof(kAcl)));
    EXPECT_EQ(g_bad_frees, 0u);
}

} // namespace

int main()
{
    TestBindAndTxKeepsTimedOutBuffer();
    TestStaleTokenFailsClosedThenDetachRetires();
    TestDetachQuarantinesWhenSlotKept();
    TestTokenChangeDuringBringUpIsNotBound();
    TestDrainTimeoutQuarantinesAndBlocksRebind();
    return duetos_host_test::finish_main("btusb_lifecycle_w3sc2");
}
