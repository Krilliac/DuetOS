// PCnet receive path: the real DrainRx and RxPollEntry (pcnet.cpp) over a
// descriptor ring filled the way the chip fills it: a frame that finds no
// descriptor with OWN set is lost (the chip counts it in CSR112).

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/net/pcnet.h"
#include "drivers/net/wireless_watch.h"
#include "drivers/pci/pci.h"
#include "nic_path_stubs.h"

#include <cstring>
#include <memory>

namespace duetos::drivers::net
{
namespace
{
namespace stack = ::duetos::net;
namespace contract = ::duetos::drivers::net::pcnet_contract;

#include "npp_context.inc"

void AckRuntimeCauses(PcnetCtx&) {}

// clang-format off
#include "npp_acquire.inc"
#include "npp_release.inc"
#include "npp_is_gone.inc"
#include "npp_drain_rx.inc"
#include "npp_poll_entry.inc"
// clang-format on

struct Fixture
{
    std::vector<contract::PcnetDescriptor> ring = std::vector<contract::PcnetDescriptor>(contract::kRxRingSlots);
    std::vector<u8> buffers = std::vector<u8>(u64(contract::kRxRingSlots) * contract::kBufferBytes);
    PcnetCtx context{};
    u32 device_slot = 0;
    u32 missed = 0;

    Fixture()
    {
        nic_path::ResetServices();
        context.rx_ring = ring.data();
        context.rx_buffers = buffers.data();
        context.rx_buf_dma.phys = 0x10000000u; // carried in descriptors only
        context.online = true;
        for (u32 i = 0; i < contract::kRxRingSlots; ++i)
        {
            ring[i].address = static_cast<u32>(context.rx_buf_dma.phys + u64(i) * contract::kBufferBytes);
            ring[i].buffer_count = contract::EncodeBufferCount(contract::kBufferBytes);
            ring[i].status = contract::kDescriptorOwn;
        }
        EXPECT_TRUE(DriverOperationGateOpen(&context.operations));
        EXPECT_TRUE(DriverWorkerLeasePrepare(&context.rx_worker) != 0);
    }

    void Receive(u8 tag, u32 frame_bytes, bool error = false)
    {
        contract::PcnetDescriptor& descriptor = ring[device_slot];
        if ((descriptor.status & contract::kDescriptorOwn) == 0)
        {
            ++missed;
            return;
        }
        std::memset(buffers.data() + u64(device_slot) * contract::kBufferBytes, tag, frame_bytes);
        descriptor.message = frame_bytes + contract::kEthernetFcsBytes;
        descriptor.status = static_cast<u16>(contract::kDescriptorStart | contract::kDescriptorEnd |
                                             (error ? contract::kDescriptorError : 0));
        device_slot = (device_slot + 1) % contract::kRxRingSlots;
    }
};

Fixture* g_fixture = nullptr;
size_t g_delivered_at_first_sleep = 0;

void RetireOnFirstSleep()
{
    if (nic_path::g_sleeps != 1)
        return;
    g_delivered_at_first_sleep = nic_path::g_delivered.size();
    DriverWorkerLease& lease = g_fixture->context.rx_worker;
    EXPECT_TRUE(DriverWorkerLeaseRequestRetire(&lease, DriverWorkerLeaseActiveGeneration(&lease)));
}

void RunWorkerUntilFirstSleep(Fixture& fixture)
{
    g_fixture = &fixture;
    g_delivered_at_first_sleep = 0;
    nic_path::g_on_sleep = &RetireOnFirstSleep;
    RxPollEntry(&fixture.context);
    EXPECT_EQ(nic_path::g_sleeps, 1u);
}

// 22 full frames fit into one 10 ms tick at under 30 Mbit/s.
void TestBurstBetweenTwoLooksSurvives()
{
    auto fixture = std::make_unique<Fixture>();
    for (u32 i = 0; i < 22; ++i)
        fixture->Receive(static_cast<u8>(i + 1), contract::kMaximumFrameBytes);
    EXPECT_EQ(fixture->missed, 0u);
    RunWorkerUntilFirstSleep(*fixture);
    EXPECT_EQ(g_delivered_at_first_sleep, 22u);
    for (size_t i = 0; i < nic_path::g_delivered.size(); ++i)
    {
        EXPECT_EQ(nic_path::g_delivered[i].bytes.size(), contract::kMaximumFrameBytes);
        EXPECT_EQ(nic_path::g_delivered[i].bytes[0], static_cast<u8>(i + 1));
    }
}

// A damaged frame uses up a descriptor like any other. The worker must not
// take a pass with one in it for an idle ring.
void TestDamagedFrameDoesNotCauseASleep()
{
    auto fixture = std::make_unique<Fixture>();
    const u32 frames = contract::kRxRingSlots;
    for (u32 i = 0; i < frames; ++i)
        fixture->Receive(static_cast<u8>(i + 1), 60, i == 1);
    u32 passes = 0; // that the worker follows with another one at once
    while (DrainRx(fixture->context) == contract::kPollBudget)
        ++passes;
    EXPECT_EQ(passes, frames / contract::kPollBudget);
    EXPECT_EQ(nic_path::g_delivered.size(), static_cast<size_t>(frames - 1));
}

// The chip vanished before anybody asked the worker to stop. Shutdown asks
// later, and must then get its answer.
void TestWorkerOfAVanishedChipCanStillBeJoined()
{
    auto fixture = std::make_unique<Fixture>();
    fixture->context.gone = true;
    g_fixture = fixture.get();
    nic_path::g_on_sleep = &RetireOnFirstSleep;
    DriverWorkerLease& lease = fixture->context.rx_worker;
    const u64 generation = DriverWorkerLeaseActiveGeneration(&lease);
    RxPollEntry(&fixture->context);
    EXPECT_TRUE(DriverWorkerLeaseIsAcknowledged(&lease, generation));
    EXPECT_TRUE(DriverWorkerLeaseRelease(&lease, generation));
}

} // namespace
} // namespace duetos::drivers::net

int main()
{
    using namespace duetos::drivers::net;
    TestBurstBetweenTwoLooksSurvives();
    TestDamagedFrameDoesNotCauseASleep();
    TestWorkerOfAVanishedChipCanStillBeJoined();
    return ::duetos_host_test::finish_main("nic_pcnet_path");
}
