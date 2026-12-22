// RTL8125 data path: the real StackTx and Poll (rtl8125.cpp) over a register
// window that records every access. Register facts are from Linux v6.12
// drivers/net/ethernet/realtek/r8169_main.c (rtl8169_doorbell,
// rtl_init_rxcfg, rtl_set_tx_config_registers, rtl_set_rx_mode).

#include "host_test_helper.h"

#include "debug/probes.h"
#include "drivers/net/net.h"
#include "drivers/net/nic_absent.h"
#include "drivers/net/rtl8125.h"
#include "drivers/net/rtl8125_contract.h"
#include "drivers/net/wireless_watch.h"
#include "drivers/pci/pci.h"
#include "nic_path_stubs.h"

#include <cstring>
#include <memory>

namespace duetos::drivers::net
{
namespace
{
using namespace rtl8125::contract;

// clang-format off
#include "nrp_command_bits.inc"
// clang-format on

// clang-format off
#include "nrp_descriptor.inc"
#include "nrp_context.inc"
// clang-format on

Context g_context{};

struct Access
{
    u32 bits;
    u32 offset;
    u32 value;
    bool gate_open; // could another CPU already send at this point?
};
std::vector<Access> g_writes;
u8 g_registers[kMinimumMmioBytes];
u16 g_pci_command = 0;
bool g_function_absent = false; // config space reads all ones
bool g_bus_master_stuck = false;
bool g_bind_succeeds = true;
u32 g_dhcp_starts = 0;

void Record(const Context& c, u32 bits, u32 offset, u32 value)
{
    g_writes.push_back({bits, offset, value, DriverOperationGateIsOpen(&c.operations)});
    if (offset == kRegChipCmd)
        value &= ~0x10u; // the reset bit clears itself
    if (offset != kRegTxPoll8125)
        std::memcpy(g_registers + offset, &value, bits / 8);
}
void Write8(const Context& c, u32 offset, u8 value)
{
    Record(c, 8, offset, value);
}
void Write16(const Context& c, u32 offset, u16 value)
{
    Record(c, 16, offset, value);
}
void Write32(const Context& c, u32 offset, u32 value)
{
    Record(c, 32, offset, value);
}
u8 Read8(const Context&, u32 offset)
{
    return g_registers[offset];
}
u16 Read16(const Context&, u32 offset)
{
    u16 value = 0;
    std::memcpy(&value, g_registers + offset, sizeof(value));
    return value;
}
u32 Read32(const Context&, u32 offset)
{
    u32 value = 0;
    std::memcpy(&value, g_registers + offset, sizeof(value));
    return value;
}

void Rtl8125MarkGone(Context& c, u32, const char*)
{
    __atomic_store_n(&c.gone, true, __ATOMIC_RELEASE);
}
bool LiveIdentityMatches(const pci::DeviceAddress&, const NicInfo&)
{
    return true;
}
bool AllocateDmaStorage(Context& c)
{
    c.rx_ring_dma.phys = 0x01000000u;
    c.tx_ring_dma.phys = 0x02000000u;
    return true;
}
void ReleaseDmaStorage(Context&) {}
void DisableInterruptsLockedOrIdle(Context&) {}
void ConfigureInterrupts(Context&) {}

// clang-format off
#include "nrp_is_gone.inc"
#include "nrp_reclaim_tx.inc"
#include "nrp_stack_tx.inc"
#include "nrp_poll.inc"
#include "nrp_free_dma.inc"
#include "nrp_restore_command.inc"
#include "nrp_abort.inc"
// clang-format on

} // namespace
} // namespace duetos::drivers::net

namespace duetos::drivers::pci
{
u8 PciConfigRead8(DeviceAddress, u8)
{
    return ::duetos::drivers::net::g_function_absent ? u8{0xFF} : u8{0};
}
u16 PciConfigRead16(DeviceAddress, u8 offset)
{
    if (::duetos::drivers::net::g_function_absent)
        return 0xFFFF;
    const u16 stuck = ::duetos::drivers::net::g_bus_master_stuck ? u16{0x0004} : u16{0};
    return offset == 0x04 ? static_cast<u16>(::duetos::drivers::net::g_pci_command | stuck) : u16{0};
}
u32 PciConfigRead32(DeviceAddress, u8 offset)
{
    if (::duetos::drivers::net::g_function_absent)
        return 0xFFFFFFFFu;
    return offset == 0x00 ? 0x812510ECu : 0u;
}
void PciConfigWrite32(DeviceAddress, u8 offset, u32 value)
{
    if (offset == 0x04)
        ::duetos::drivers::net::g_pci_command = static_cast<u16>(value);
}
} // namespace duetos::drivers::pci

namespace duetos::net
{
bool NetStackBindInterfaceOwned(u32 iface_index, MacAddress, Ipv4Address, NetTxContextFn, void*,
                                NetInterfaceBinding* out_binding)
{
    if (!::duetos::drivers::net::g_bind_succeeds)
        return false;
    *out_binding = {iface_index, 1};
    return true;
}
NetInterfaceUnbindResult NetStackUnbindInterface(NetInterfaceBinding, u64)
{
    return NetInterfaceUnbindResult::Unbound;
}
bool DhcpStart(u32)
{
    ++::duetos::drivers::net::g_dhcp_starts;
    return true;
}
} // namespace duetos::net

namespace duetos::drivers::net
{
// clang-format off
#include "nrp_bring_up.inc"
#include "nrp_quiesce.inc"
// clang-format on

namespace
{

struct Fixture
{
    std::vector<u8> rx_ring = std::vector<u8>(kRingSlots * sizeof(Descriptor) + 256);
    std::vector<u8> tx_ring = std::vector<u8>(kRingSlots * sizeof(Descriptor) + 256);
    std::vector<u8> rx_buffers = std::vector<u8>(u64(kRingSlots) * kBufferStrideBytes);
    std::vector<u8> tx_buffers = std::vector<u8>(u64(kRingSlots) * kBufferStrideBytes);
    Context& context = g_context;

    static Descriptor* AlignRing(std::vector<u8>& bytes)
    {
        const auto raw = reinterpret_cast<std::uintptr_t>(bytes.data());
        return reinterpret_cast<Descriptor*>((raw + 255u) & ~std::uintptr_t{255u});
    }

    Fixture()
    {
        nic_path::ResetServices();
        g_writes.clear();
        g_context = {};
        context.rx_ring = AlignRing(rx_ring);
        context.tx_ring = AlignRing(tx_ring);
        context.rx_buffers = rx_buffers.data();
        context.tx_buffers = tx_buffers.data();
        // Bus addresses the descriptors carry; nothing dereferences them.
        context.rx_buf_dma.phys = 0x10000000u;
        context.tx_buf_dma.phys = 0x20000000u;
        for (u32 i = 0; i < kRingSlots; ++i)
        {
            context.rx_ring[i].address = context.rx_buf_dma.phys + u64(i) * kBufferStrideBytes;
            context.rx_ring[i].options1 = EncodeRx(context.rx_ring[i].address, kBufferBytes, i == kRingSlots - 1);
        }
        context.iface = 1;
        context.online = true;
        EXPECT_TRUE(DriverOperationGateOpen(&context.operations));
    }
};

void TestSendKicksQueueZero()
{
    auto fixture = std::make_unique<Fixture>();
    u8 frame[60];
    std::memset(frame, 0xA5, sizeof(frame));
    EXPECT_TRUE(StackTx(&fixture->context, 1, frame, sizeof(frame)));
    EXPECT_TRUE((fixture->context.tx_ring[0].options1 & kDescOwn) != 0);
    EXPECT_EQ(g_writes.size(), 1u);
    if (g_writes.empty())
        return;
    // Offset 0x90 is a 16-bit doorbell on this family, one bit per TX queue.
    EXPECT_EQ(g_writes[0].offset, 0x90u);
    EXPECT_EQ(g_writes[0].bits, 16u);
    EXPECT_EQ(g_writes[0].value, 0x0001u);
}

// Brings up a card whose TxConfig revision field says `xid`.
bool BringUp(u32 xid, bool link_up, NicInfo& nic)
{
    nic_path::ResetServices();
    g_writes.clear();
    g_context = {};
    g_bind_succeeds = true;
    g_dhcp_starts = 0;
    g_pci_command = 0;
    g_function_absent = false;
    g_bus_master_stuck = false;
    std::memset(g_registers, 0, sizeof(g_registers));
    const u32 tx_config = xid << 20;
    std::memcpy(g_registers + kRegTxConfig, &tx_config, sizeof(tx_config));
    const u8 mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    std::memcpy(g_registers + kRegMac0, mac, sizeof(mac));
    g_registers[kRegPhyStatus] = link_up ? 0x13 : 0x00;
    nic = {};
    nic.vendor_id = rtl8125::contract::kVendorRealtek;
    nic.device_id = kDeviceRtl8125;
    nic.revision_id = 5;
    nic.mmio_virt = g_registers;
    nic.mmio_size = kMinimumMmioBytes;
    return Rtl8125BringUp(nic, 1);
}

const Access* LastWrite(u32 offset)
{
    const Access* found = nullptr;
    for (const Access& access : g_writes)
        if (access.offset == offset)
            found = &access;
    return found;
}

void ExpectFinalWrite(u32 offset, u32 value)
{
    const Access* const access = LastWrite(offset);
    EXPECT_TRUE(access != nullptr);
    if (access == nullptr)
        return;
    EXPECT_EQ(access->bits, 32u);
    EXPECT_EQ(access->value, value);
    EXPECT_FALSE(access->gate_open); // before the first frame can be sent
}

void TestBringUpProgramsReceiveAndTransmit()
{
    constexpr u32 kAccept = 0x0Eu; // broadcast, multicast, own address
    constexpr u32 kFetchAndBurst = (8u << 27) | (7u << 8);
    constexpr u32 kPauseSlot = 1u << 11;
    const struct
    {
        u32 xid;
        u32 rx_config;
    } cases[] = {
        {0x609, kFetchAndBurst | kAccept},              // RTL8125A
        {0x641, kFetchAndBurst | kPauseSlot | kAccept}, // RTL8125B
        {0x64A, kFetchAndBurst | kPauseSlot | kAccept}, // RTL8126A
        {0x688, kFetchAndBurst | kAccept},              // RTL8125D: not in Linux v6.12
        {0x7C0, kFetchAndBurst | kAccept},              // unknown revision
    };
    for (const auto& c : cases)
    {
        NicInfo nic{};
        EXPECT_TRUE(BringUp(c.xid, true, nic));
        ExpectFinalWrite(0x44, c.rx_config);
        ExpectFinalWrite(0x40, (7u << 8) | (3u << 24));
        ExpectFinalWrite(0x08, 0xFFFFFFFFu);
        ExpectFinalWrite(0x0C, 0xFFFFFFFFu);
    }
}

void RetireOnFirstSleep()
{
    DriverWorkerLease& lease = g_context.worker;
    (void)DriverWorkerLeaseRequestRetire(&lease, DriverWorkerLeaseActiveGeneration(&lease));
}

// A ring that is still full after one pass is drained before the worker
// sleeps. The gate and the CPU are given up between passes.
void TestFullRingIsDrainedBeforeTheFirstSleep()
{
    auto fixture = std::make_unique<Fixture>();
    constexpr u32 kFrames = 200;
    for (u32 i = 0; i < kFrames; ++i)
    {
        std::memset(fixture->rx_buffers.data() + u64(i) * kBufferStrideBytes, static_cast<int>(i + 1), 60);
        fixture->context.rx_ring[i].options1 = kDescFirst | kDescLast | (i == 7 ? kRxCrcError : 0u) | 64u;
    }
    EXPECT_TRUE(DriverWorkerLeasePrepare(&fixture->context.worker) != 0);
    nic_path::g_on_sleep = &RetireOnFirstSleep;
    Poll(&fixture->context);
    EXPECT_EQ(nic_path::g_sleeps, 1u);
    EXPECT_EQ(nic_path::g_delivered.size(), kFrames - 1u); // all but the damaged one
    EXPECT_TRUE(nic_path::g_yields >= 2u);
    EXPECT_EQ(DriverOperationGatePinCount(&fixture->context.operations), 0u);
}

void TestWorkerOfAVanishedCardCanStillBeJoined()
{
    auto fixture = std::make_unique<Fixture>();
    DriverWorkerLease& lease = fixture->context.worker;
    const u64 generation = DriverWorkerLeasePrepare(&lease);
    EXPECT_TRUE(generation != 0);
    fixture->context.gone = true;
    nic_path::g_on_sleep = &RetireOnFirstSleep; // shutdown asks only now
    Poll(&fixture->context);
    EXPECT_TRUE(DriverWorkerLeaseIsAcknowledged(&lease, generation));
    EXPECT_TRUE(DriverWorkerLeaseRelease(&lease, generation));
}

// Stands in for the worker thread: it answers once it is asked to stop.
void AcknowledgeWhenAsked()
{
    DriverWorkerLease& lease = g_context.worker;
    (void)DriverWorkerLeaseAcknowledge(&lease, DriverWorkerLeaseActiveGeneration(&lease));
}

void TestVanishedCardIsTornDownAndCanComeBack()
{
    NicInfo nic{};
    EXPECT_TRUE(BringUp(0x641, true, nic));
    nic_path::g_on_sleep = &AcknowledgeWhenAsked;
    std::memset(g_registers, 0xFF, sizeof(g_registers));
    g_function_absent = true;
    Rtl8125MarkGone(g_context, kMmioGone, "test");
    EXPECT_TRUE(Rtl8125QuiesceAll());
    EXPECT_FALSE(g_context.quarantined);
    EXPECT_TRUE(BringUp(0x641, true, nic));
}

// All ones from the registers alone can be a card that lost its link for a
// moment. While its config space answers, it may still write to memory.
void TestSilentRegistersAloneProveNothing()
{
    NicInfo nic{};
    EXPECT_TRUE(BringUp(0x641, true, nic));
    nic_path::g_on_sleep = &AcknowledgeWhenAsked;
    Rtl8125MarkGone(g_context, kMmioGone, "test");
    EXPECT_FALSE(Rtl8125QuiesceAll());
    EXPECT_TRUE(g_context.quarantined);

    EXPECT_TRUE(BringUp(0x641, true, nic));
    nic_path::g_on_sleep = &AcknowledgeWhenAsked;
    g_bus_master_stuck = true;
    EXPECT_FALSE(Rtl8125QuiesceAll());
    EXPECT_TRUE(g_context.quarantined);
}

void ReleasePinOnSecondSleep()
{
    AcknowledgeWhenAsked();
    if (nic_path::g_sleeps == 2)
        EXPECT_TRUE(DriverOperationGateRelease(&g_context.operations));
}

// A send that is still inside the driver finishes within microseconds.
void TestShutdownWaitsForASendInProgress()
{
    NicInfo nic{};
    EXPECT_TRUE(BringUp(0x641, true, nic));
    EXPECT_TRUE(DriverOperationGateTryAcquire(&g_context.operations));
    nic_path::g_sleeps = 0;
    nic_path::g_on_sleep = &ReleasePinOnSecondSleep;
    EXPECT_TRUE(Rtl8125QuiesceAll());
}

// The cable can come later; the client repeats its request until then.
void TestDhcpStartsWithoutACable()
{
    NicInfo nic{};
    EXPECT_TRUE(BringUp(0x641, false, nic));
    EXPECT_FALSE(nic.link_up);
    EXPECT_EQ(g_dhcp_starts, 1u);
}

void TestFailedStackBindCanBeRetried()
{
    NicInfo nic{};
    EXPECT_TRUE(BringUp(0x641, true, nic));
    nic_path::g_on_sleep = &AcknowledgeWhenAsked;
    EXPECT_TRUE(Rtl8125QuiesceAll());
    g_bind_succeeds = false;
    g_registers[kRegTxConfig + 3] = 0x64; // the quiesced card reads as an 8125B again
    EXPECT_FALSE(Rtl8125BringUp(nic, 1));
    g_bind_succeeds = true;
    EXPECT_TRUE(Rtl8125BringUp(nic, 1));
}

} // namespace

} // namespace duetos::drivers::net

int main()
{
    using namespace duetos::drivers::net;
    TestSendKicksQueueZero();
    TestBringUpProgramsReceiveAndTransmit();
    TestFullRingIsDrainedBeforeTheFirstSleep();
    TestWorkerOfAVanishedCardCanStillBeJoined();
    TestVanishedCardIsTornDownAndCanComeBack();
    TestSilentRegistersAloneProveNothing();
    TestShutdownWaitsForASendInProgress();
    TestDhcpStartsWithoutACable();
    TestFailedStackBindCanBeRetried();
    return ::duetos_host_test::finish_main("nic_rtl8125_path");
}
