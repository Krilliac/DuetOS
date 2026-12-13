// Hosted regression test for the USB Ethernet class drivers (deep-pass
// wave 3, lane w3c-4). Real code under test:
//   kernel/drivers/usb/cdc_ecm.cpp, rndis.cpp, usb_net.h
// driven through the public CdcEcmProbe / RndisProbe entry points and
// the TX callback each driver hands NetStackBindInterface. The xHCI,
// mm, net and sched surfaces below are recording fakes.
//
//   B29  each driver binds the highest free net-stack slot (never slot
//        0, never a slot another NIC holds) and backs out when no slot
//        can be bound
//   B30  a bulk-OUT that times out keeps owning the TX buffer: later
//        frames are dropped without a new submit until it completes
//   B31  RNDIS INITIALIZE advertises the 2 KiB RX buffer actually
//        posted; TX is capped by the device's MaxTransferSize, and a
//        device max below the 44-byte header admits no frame at all
//   B47  CDC-ECM sends SET_ETHERNET_PACKET_FILTER to the comm interface
//        the CDC Union descriptor names
//   B48  a half-allocated rx/tx DMA pair is freed on failure
//
// Driver state is file-local and latches "online", so the scenarios run
// in a fixed order: failing bring-ups first, then the one successful
// bring-up per driver, then TX. The tiny-MaxTransferSize RNDIS case
// needs its own bring-up and runs as a separate ctest entry
// (argv[1] == "rndis-small-max").

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/rndis.h"
#include "drivers/usb/xhci.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "net/stack.h"
#include "sched/sched.h"

#include <array>
#include <cstring>
#include <vector>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ---- mm: a small frame pool with an injectable allocation failure ----
constexpr u32 kPoolFrames = 8;
constexpr duetos::mm::PhysAddr kPoolBase = 0x100000;
alignas(16) std::array<std::array<u8, 4096>, kPoolFrames> g_frames{};
std::array<bool, kPoolFrames> g_frame_used{};
u32 g_alloc_calls = 0;
u32 g_fail_alloc_call = 0; // 1-based AllocateFrame call that fails; 0 = none
std::vector<duetos::mm::PhysAddr> g_freed;

u32 FramesInUse()
{
    u32 n = 0;
    for (bool used : g_frame_used)
        n += used ? 1u : 0u;
    return n;
}

// ---- net: slot table + recorded binds ----
std::array<bool, duetos::net::kMaxNetInterfaces> g_bound{};
bool g_refuse_all_binds = false;
struct BindRecord
{
    u32 slot;
    duetos::net::NetTxFn tx;
};
std::vector<BindRecord> g_binds;

// ---- xhci: the fake device ----
enum class Device
{
    None,
    CdcEcm,
    Rndis,
};
Device g_device = Device::None;
std::vector<u8> g_config;      // configuration descriptor served for GET_DESCRIPTOR(Config)
u32 g_rndis_dev_max_xfer = 0;  // INITIALIZE_CMPLT MaxTransferSize
u32 g_rndis_init_host_max = 0; // MaxTransferSize the host advertised in INITIALIZE_MSG
std::vector<u8> g_rndis_reply; // pending GET_ENCAPSULATED_RESPONSE payload

struct ControlOutRecord
{
    u8 bm_request_type;
    u8 b_request;
    u16 w_value;
    u16 w_index;
};
std::vector<ControlOutRecord> g_control_out;

struct BulkSubmitRecord
{
    u64 buf_phys;
    u32 len;
    u64 trb;
    std::vector<u8> bytes; // buffer contents at submit time
};
std::vector<BulkSubmitRecord> g_bulk_submits;
u64 g_next_trb = 0x9000;
bool g_complete_new_submits = false; // fake controller completes each new TRB at once
std::vector<u64> g_completed_trbs;   // TRBs whose completion the next poll will report
u32 g_polls_with_zero_timeout = 0;

constexpr u8 kSlot = 1;
const u8 kMac[6] = {0x02, 0x00, 0x00, 0xAA, 0xBB, 0xCC};

void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
    p[2] = static_cast<u8>(v >> 16);
    p[3] = static_cast<u8>(v >> 24);
}

u32 LoadLe32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

// Answer one RNDIS control message the way a compliant device would.
void RndisDeviceHandle(const u8* msg, u16 len)
{
    if (len < 12)
        return;
    const u32 type = LoadLe32(msg);
    const u32 request_id = LoadLe32(msg + 8);
    g_rndis_reply.clear();
    if (type == 0x00000002u && len >= 24) // INITIALIZE_MSG
    {
        g_rndis_init_host_max = LoadLe32(msg + 20);
        g_rndis_reply.assign(52, 0);
        StoreLe32(&g_rndis_reply[0], 0x80000002u);
        StoreLe32(&g_rndis_reply[4], 52);
        StoreLe32(&g_rndis_reply[8], request_id);
        StoreLe32(&g_rndis_reply[16], 1); // MajorVersion
        StoreLe32(&g_rndis_reply[32], 1); // MaxPacketsPerTransfer
        StoreLe32(&g_rndis_reply[36], g_rndis_dev_max_xfer);
    }
    else if (type == 0x00000005u) // SET_MSG
    {
        g_rndis_reply.assign(16, 0);
        StoreLe32(&g_rndis_reply[0], 0x80000005u);
        StoreLe32(&g_rndis_reply[4], 16);
        StoreLe32(&g_rndis_reply[8], request_id);
    }
    else if (type == 0x00000004u) // QUERY_MSG (permanent address)
    {
        g_rndis_reply.assign(30, 0);
        StoreLe32(&g_rndis_reply[0], 0x80000004u);
        StoreLe32(&g_rndis_reply[4], 30);
        StoreLe32(&g_rndis_reply[8], request_id);
        StoreLe32(&g_rndis_reply[16], 6);  // InformationBufferLength
        StoreLe32(&g_rndis_reply[20], 16); // InformationBufferOffset (from RequestID)
        for (u32 i = 0; i < 6; ++i)
            g_rndis_reply[24 + i] = kMac[i];
    }
}

} // namespace

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    ++g_alloc_calls;
    if (g_alloc_calls == g_fail_alloc_call)
        return core::Err{core::ErrorCode::OutOfMemory};
    for (u32 i = 0; i < kPoolFrames; ++i)
    {
        if (!g_frame_used[i])
        {
            g_frame_used[i] = true;
            g_frames[i].fill(0);
            return core::Result<PhysAddr>(kPoolBase + PhysAddr(i) * 0x1000);
        }
    }
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeFrame(PhysAddr frame)
{
    g_freed.push_back(frame);
    if (frame >= kPoolBase && frame < kPoolBase + PhysAddr(kPoolFrames) * 0x1000)
        g_frame_used[(frame - kPoolBase) / 0x1000] = false;
}
void* PhysToVirt(PhysAddr phys)
{
    if (phys < kPoolBase || phys >= kPoolBase + PhysAddr(kPoolFrames) * 0x1000)
        return nullptr;
    return g_frames[(phys - kPoolBase) / 0x1000].data();
}
} // namespace duetos::mm

namespace duetos::net
{
void NetStackInjectRx(u32, const void*, u64) {}
bool InterfaceIsBound(u32 iface_index)
{
    return iface_index < g_bound.size() && g_bound[iface_index];
}
bool NetStackBindInterface(u32 iface_index, MacAddress, Ipv4Address, NetTxFn tx)
{
    if (g_refuse_all_binds || iface_index >= g_bound.size() || g_bound[iface_index])
        return false;
    g_bound[iface_index] = true;
    g_binds.push_back(BindRecord{iface_index, tx});
    return true;
}
bool DhcpStart(u32)
{
    return true;
}
} // namespace duetos::net

namespace duetos::sched
{
// The RX poll tasks are `for (;;)` loops: never start them.
TaskCreateResult SchedCreate(TaskEntry, void*, const char*, TaskPriority)
{
    return TaskCreateResult{false, 0};
}
void SchedSleepTicks(u64) {}
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

namespace duetos::drivers::usb::xhci
{
bool XhciControlInActual(u8, u8 bmRequestType, u8 bRequest, u16 wValue, u16, void* buf, u16 len, u16* out_actual)
{
    auto* out = static_cast<u8*>(buf);
    std::vector<u8> reply;
    if (bmRequestType == 0x80 && bRequest == 0x06 && (wValue >> 8) == 0x02)
    {
        reply = g_config;
    }
    else if (bmRequestType == 0x80 && bRequest == 0x06 && (wValue >> 8) == 0x03)
    {
        // iMACAddress: 12 ASCII-hex chars as UTF-16LE.
        static const char kHex[] = "0123456789ABCDEF";
        reply.assign(26, 0);
        reply[0] = 26;
        reply[1] = 0x03;
        for (u32 i = 0; i < 6; ++i)
        {
            reply[2 + (i * 2 + 0) * 2] = static_cast<u8>(kHex[kMac[i] >> 4]);
            reply[2 + (i * 2 + 1) * 2] = static_cast<u8>(kHex[kMac[i] & 0xF]);
        }
    }
    else if (bmRequestType == 0xA1 && bRequest == 0x01)
    {
        reply = g_rndis_reply;
    }
    const u32 n = reply.size() < len ? static_cast<u32>(reply.size()) : len;
    for (u32 i = 0; i < len; ++i)
        out[i] = i < n ? reply[i] : 0;
    if (out_actual != nullptr)
        *out_actual = static_cast<u16>(n);
    return true;
}
bool XhciControlIn(u8 slot_id, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len)
{
    return XhciControlInActual(slot_id, bmRequestType, bRequest, wValue, wIndex, buf, len, nullptr);
}
bool XhciControlOut(u8, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, const void* buf, u16 len)
{
    g_control_out.push_back(ControlOutRecord{bmRequestType, bRequest, wValue, wIndex});
    if (bmRequestType == 0x21 && bRequest == 0x00 && buf != nullptr)
        RndisDeviceHandle(static_cast<const u8*>(buf), len);
    return true;
}
bool XhciConfigureBulkEndpoint(u8, u8, u16)
{
    return true;
}
u64 XhciBulkSubmit(u8, u8, u64 buf_phys, u32 len)
{
    const auto* virt = static_cast<const u8*>(duetos::mm::PhysToVirt(buf_phys));
    const u64 trb = g_next_trb;
    g_next_trb += 0x10;
    BulkSubmitRecord rec{buf_phys, len, trb, {}};
    if (virt != nullptr)
        rec.bytes.assign(virt, virt + len);
    g_bulk_submits.push_back(rec);
    if (g_complete_new_submits)
        g_completed_trbs.push_back(trb);
    return trb;
}
// Reports a completion only for TRBs the fake controller has finished;
// a timeout returns false WITHOUT writing out_bytes, like the real one.
bool XhciBulkPoll(u8, u8, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    if (timeout_us == 0)
        ++g_polls_with_zero_timeout;
    for (size_t i = 0; i < g_completed_trbs.size(); ++i)
    {
        if (g_completed_trbs[i] != trb_phys)
            continue;
        g_completed_trbs.erase(g_completed_trbs.begin() + static_cast<long>(i));
        u32 len = 0;
        for (const BulkSubmitRecord& rec : g_bulk_submits)
        {
            if (rec.trb == trb_phys)
                len = rec.len;
        }
        if (out_bytes != nullptr)
            *out_bytes = len;
        return true;
    }
    return false;
}
u8 XhciFindDeviceByClass(u8 cls, u8 subclass)
{
    return (g_device == Device::CdcEcm && cls == 0x02 && subclass == 0x06) ? kSlot : 0;
}
u32 XhciEnumerateDevices(u8* out, u32 max)
{
    // CDC-ECM is found by class above; only RNDIS walks the device list.
    if (g_device != Device::Rndis || max == 0)
        return 0;
    out[0] = kSlot;
    return 1;
}
} // namespace duetos::drivers::usb::xhci

namespace
{

using namespace duetos::drivers::usb;

duetos::net::NetTxFn g_cdc_tx = nullptr;
u32 g_cdc_slot = 0;
duetos::net::NetTxFn g_rndis_tx = nullptr;

void ResetFakes(Device device)
{
    g_device = device;
    g_alloc_calls = 0;
    g_fail_alloc_call = 0;
    g_freed.clear();
    g_control_out.clear();
    g_bulk_submits.clear();
    g_completed_trbs.clear();
    g_complete_new_submits = false;
    g_polls_with_zero_timeout = 0;
    g_refuse_all_binds = false;
}

// Comm interface 5 (Union names it as data interface 1's controller),
// so the old "data iface - 1" guess (0) is wrong for this device.
std::vector<u8> CdcEcmConfig()
{
    std::vector<u8> c = {
        9,  0x02, 0,    0,    2,    1,    0,    0x80, 50,                  // configuration (wTotalLength patched below)
        9,  0x04, 5,    0,    0,    0x02, 0x06, 0,    0,                   // comm iface 5: CDC / ECM
        5,  0x24, 0x06, 5,    1,                                           // Union: control 5, subordinate 1
        13, 0x24, 0x0F, 4,    0,    0,    0,    0,    0xEA, 0x05, 0, 0, 0, // Ethernet functional, iMACAddress = 4
        9,  0x04, 1,    0,    0,    0x0A, 0,    0,    0,                   // data iface 1 alt 0
        9,  0x04, 1,    1,    2,    0x0A, 0,    0,    0,                   // data iface 1 alt 1
        7,  0x05, 0x81, 0x02, 0x00, 0x02, 0,                               // bulk IN
        7,  0x05, 0x02, 0x02, 0x00, 0x02, 0,                               // bulk OUT
    };
    c[2] = static_cast<u8>(c.size());
    c[3] = static_cast<u8>(c.size() >> 8);
    return c;
}

std::vector<u8> RndisConfig()
{
    std::vector<u8> c = {
        9, 0x02, 0,    0,    2,    1,    0,    0x80, 50, // configuration
        9, 0x04, 0,    0,    1,    0x02, 0x02, 0xFF, 0,  // comm iface 0: RNDIS
        9, 0x04, 1,    0,    2,    0x0A, 0,    0,    0,  // data iface 1
        7, 0x05, 0x81, 0x02, 0x00, 0x02, 0,              // bulk IN
        7, 0x05, 0x02, 0x02, 0x00, 0x02, 0,              // bulk OUT
    };
    c[2] = static_cast<u8>(c.size());
    c[3] = static_cast<u8>(c.size() >> 8);
    return c;
}

std::vector<u8> Frame(u8 fill, u32 len)
{
    return std::vector<u8>(len, fill);
}

void TestCdcFreesHalfAllocatedDmaPair()
{
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    g_fail_alloc_call = 3; // 1 = config descriptor, 2 = rx, 3 = tx
    EXPECT_FALSE(CdcEcmProbe());
    EXPECT_EQ(FramesInUse(), 0u);
    EXPECT_EQ(g_freed.size(), 2u); // the config frame and the orphaned rx frame
    EXPECT_TRUE(g_binds.empty());
}

void TestCdcBindFailureBacksOut()
{
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    g_refuse_all_binds = true;
    EXPECT_FALSE(CdcEcmProbe());
    EXPECT_FALSE(CdcEcmStatsRead().online);
    EXPECT_EQ(FramesInUse(), 0u);
}

void TestCdcBindsFreeSlotAndUsesUnionCommIface()
{
    ResetFakes(Device::CdcEcm);
    g_config = CdcEcmConfig();
    g_bound[3] = true; // another NIC already holds the top slot
    EXPECT_TRUE(CdcEcmProbe());
    EXPECT_EQ(g_binds.size(), 1u);
    if (g_binds.empty())
        return;
    EXPECT_EQ(g_binds.back().slot, 2u);
    g_cdc_slot = g_binds.back().slot;
    g_cdc_tx = g_binds.back().tx;
    u32 filter_requests = 0;
    for (const ControlOutRecord& r : g_control_out)
    {
        if (r.bm_request_type != 0x21 || r.b_request != 0x43)
            continue;
        ++filter_requests;
        EXPECT_EQ(r.w_index, 5u);
    }
    EXPECT_EQ(filter_requests, 1u);
    EXPECT_EQ(FramesInUse(), 2u); // rx + tx
}

void TestCdcTxKeepsTimedOutBufferOwned()
{
    ResetFakes(Device::CdcEcm);
    EXPECT_TRUE(g_cdc_tx != nullptr);
    if (g_cdc_tx == nullptr)
        return;
    const std::vector<u8> a = Frame(0x11, 60);
    const std::vector<u8> b = Frame(0x22, 60);
    const std::vector<u8> c = Frame(0x33, 60);
    // Frame A's bulk-OUT times out: the TRB stays queued.
    EXPECT_FALSE(g_cdc_tx(g_cdc_slot, a.data(), a.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    if (g_bulk_submits.size() != 1)
        return;
    const BulkSubmitRecord first = g_bulk_submits[0];
    // Frame B: A is still outstanding, so B is dropped without a submit
    // and without touching the buffer the controller may still read.
    EXPECT_FALSE(g_cdc_tx(g_cdc_slot, b.data(), b.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    EXPECT_EQ(g_polls_with_zero_timeout, 1u); // a non-blocking reap of A
    const auto* tx_buf = static_cast<const u8*>(duetos::mm::PhysToVirt(first.buf_phys));
    EXPECT_TRUE(tx_buf != nullptr && tx_buf[0] == 0x11);
    // A completes; frame C goes out normally.
    g_completed_trbs.push_back(first.trb);
    g_complete_new_submits = true;
    EXPECT_TRUE(g_cdc_tx(g_cdc_slot, c.data(), c.size()));
    EXPECT_EQ(g_bulk_submits.size(), 2u);
    if (g_bulk_submits.size() == 2)
        EXPECT_EQ(g_bulk_submits[1].bytes[0], 0x33u);
}

} // namespace

namespace
{

constexpr u32 kRndisHeader = 44;
constexpr u32 kRndisDeviceMax = 1000;

void TestRndisFreesHalfAllocatedDmaPair()
{
    ResetFakes(Device::Rndis);
    g_config = RndisConfig();
    g_rndis_dev_max_xfer = kRndisDeviceMax;
    const u32 before = FramesInUse();
    const size_t binds_before = g_binds.size();
    g_fail_alloc_call = 3; // 1 = config descriptor, 2 = rx, 3 = tx
    EXPECT_FALSE(RndisProbe());
    EXPECT_EQ(FramesInUse(), before);
    EXPECT_EQ(g_freed.size(), 2u);
    EXPECT_EQ(g_binds.size(), binds_before);
}

void TestRndisAdvertisesRxBufferAndBindsFreeSlot()
{
    ResetFakes(Device::Rndis);
    g_config = RndisConfig();
    g_rndis_dev_max_xfer = kRndisDeviceMax;
    const size_t binds_before = g_binds.size();
    EXPECT_TRUE(RndisProbe());
    EXPECT_EQ(g_rndis_init_host_max, 2048u); // the RX buffer actually posted
    EXPECT_EQ(g_binds.size(), binds_before + 1);
    if (g_binds.size() != binds_before + 1)
        return;
    // Slot 3 is another NIC's and slot 2 is CDC-ECM's.
    EXPECT_EQ(g_binds.back().slot, 1u);
    EXPECT_NE(g_binds.back().slot, g_cdc_slot);
    g_rndis_tx = g_binds.back().tx;
}

void TestRndisTxCappedByDeviceMaxTransfer()
{
    ResetFakes(Device::Rndis);
    EXPECT_TRUE(g_rndis_tx != nullptr);
    if (g_rndis_tx == nullptr)
        return;
    g_complete_new_submits = true;
    const std::vector<u8> fits = Frame(0x44, kRndisDeviceMax - kRndisHeader);
    const std::vector<u8> too_big = Frame(0x45, kRndisDeviceMax - kRndisHeader + 1);
    EXPECT_TRUE(g_rndis_tx(1, fits.data(), fits.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    if (!g_bulk_submits.empty())
        EXPECT_EQ(g_bulk_submits[0].len, kRndisDeviceMax);
    EXPECT_FALSE(g_rndis_tx(1, too_big.data(), too_big.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
}

void TestRndisTxKeepsTimedOutBufferOwned()
{
    ResetFakes(Device::Rndis);
    if (g_rndis_tx == nullptr)
        return;
    const std::vector<u8> a = Frame(0x11, 60);
    const std::vector<u8> b = Frame(0x22, 60);
    const std::vector<u8> c = Frame(0x33, 60);
    EXPECT_FALSE(g_rndis_tx(1, a.data(), a.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    if (g_bulk_submits.size() != 1)
        return;
    const BulkSubmitRecord first = g_bulk_submits[0];
    EXPECT_FALSE(g_rndis_tx(1, b.data(), b.size()));
    EXPECT_EQ(g_bulk_submits.size(), 1u);
    EXPECT_EQ(g_polls_with_zero_timeout, 1u);
    const auto* tx_buf = static_cast<const u8*>(duetos::mm::PhysToVirt(first.buf_phys));
    EXPECT_TRUE(tx_buf != nullptr && tx_buf[kRndisHeader] == 0x11);
    g_completed_trbs.push_back(first.trb);
    g_complete_new_submits = true;
    EXPECT_TRUE(g_rndis_tx(1, c.data(), c.size()));
    EXPECT_EQ(g_bulk_submits.size(), 2u);
    if (g_bulk_submits.size() == 2)
        EXPECT_EQ(g_bulk_submits[1].bytes[kRndisHeader], 0x33u);
}

// Separate process (own ctest entry): a device whose MaxTransferSize
// is smaller than the RNDIS_PACKET_MSG header admits no frame, and the
// size check must not underflow into accepting one.
void TestRndisTinyMaxTransferRefusesTx()
{
    ResetFakes(Device::Rndis);
    g_config = RndisConfig();
    g_rndis_dev_max_xfer = 40;
    EXPECT_TRUE(RndisProbe());
    EXPECT_FALSE(g_binds.empty());
    if (g_binds.empty())
        return;
    g_complete_new_submits = true;
    const std::vector<u8> one = Frame(0x55, 1);
    EXPECT_FALSE(g_binds.back().tx(g_binds.back().slot, one.data(), one.size()));
    EXPECT_EQ(g_bulk_submits.size(), 0u);
}

} // namespace

int main(int argc, char** argv)
{
    if (argc > 1 && std::strcmp(argv[1], "rndis-small-max") == 0)
    {
        TestRndisTinyMaxTransferRefusesTx();
        return duetos_host_test::finish_main("usbnet_w3c4_rndis_small_max");
    }
    TestCdcFreesHalfAllocatedDmaPair();
    TestCdcBindFailureBacksOut();
    TestCdcBindsFreeSlotAndUsesUnionCommIface();
    TestCdcTxKeepsTimedOutBufferOwned();
    TestRndisFreesHalfAllocatedDmaPair();
    TestRndisAdvertisesRxBufferAndBindsFreeSlot();
    TestRndisTxCappedByDeviceMaxTransfer();
    TestRndisTxKeepsTimedOutBufferOwned();
    return duetos_host_test::finish_main("usbnet_w3c4");
}
