// virtio-net data path: the real DrainRx (virtio_net.cpp) over the real split
// ring code (virtio_queue.cpp), against a device modelled from the virtio 1.x
// text: with VIRTIO_F_VERSION_1 the header in front of every frame is 12
// bytes, num_buffers included, whether or not MRG_RXBUF was negotiated.

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/net/net.h"
#include "drivers/net/wireless_watch.h"
#include "drivers/virtio/virtio_net.h"
#include "nic_path_stubs.h"

#include <cstring>

#if __has_include("drivers/irq_poll_gate.h")
#include "drivers/irq_poll_gate.h"
#endif

namespace
{
duetos::u32 g_marked_offline = 0;

// Guest memory. The bus address of a page is its hosted address.
void* DmaPages(duetos::u64 bytes)
{
    void* const memory = std::aligned_alloc(4096, (bytes + 4095u) & ~duetos::u64{4095u});
    std::memset(memory, 0, (bytes + 4095u) & ~duetos::u64{4095u});
    return memory;
}
} // namespace

namespace duetos::drivers::net
{
void NetRegistryMarkOffline(u32)
{
    ++g_marked_offline;
}
} // namespace duetos::drivers::net

namespace duetos::mm
{
::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64 bytes, Zone zone)
{
    DmaBuffer buffer{};
    buffer.virt = DmaPages(bytes);
    buffer.phys = reinterpret_cast<u64>(buffer.virt);
    buffer.bytes = bytes;
    buffer.zone = zone;
    return buffer;
}
::duetos::core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice&, u64 bytes, Zone zone)
{
    return AllocDmaCoherent(bytes, zone);
}
} // namespace duetos::mm

namespace duetos::drivers::virtio
{
bool VirtioDmaAllocPage(const VirtioPciLayout*, u64* phys_out, void** virt_out)
{
    *virt_out = DmaPages(4096);
    *phys_out = reinterpret_cast<u64>(*virt_out);
    return true;
}
bool VirtioPciDeviceGone(const VirtioPciLayout* layout)
{
    return *reinterpret_cast<volatile u8*>(layout->common_cfg + 0x14u) == 0xFFu;
}

inline constexpr u64 kCcDeviceStatus = 0x14;
#include "nvp_queue_publish.inc"
#include "nvp_queue_try_pop.inc"

namespace
{
namespace driver_lifetime = ::duetos::drivers::net;
namespace stack = ::duetos::net;
namespace contract = ::duetos::drivers::virtio::virtio_net_contract;

// clang-format off
#include "nvp_lifecycle_phase.inc"
#include "nvp_rx_buffers_per_frame.inc"
#include "nvp_rx_frames.inc"
#include "nvp_net_state.inc"
#include "nvp_alloc_buffers.inc"
// clang-format on

// clang-format off
#include "nvp_mark_faulted.inc"
#include "nvp_post_rx.inc"
#include "nvp_release_operation.inc"
#include "nvp_drain_rx.inc"
// clang-format on

// Guest memory for one split queue plus the device's own view of it.
struct FakeRing
{
    VirtqDesc desc[64];
    VirtqAvailHdr avail_hdr;
    u16 avail_ring[64];
    VirtqUsedHdr used_hdr;
    VirtqUsedElem used_ring[64];
    u16 device_avail; // next avail entry the device will take

    void Attach(VirtioQueue& queue, u16 index, u16 size)
    {
        std::memset(static_cast<void*>(this), 0, sizeof(*this));
        queue = {};
        queue.up = true;
        queue.queue_index = index;
        queue.queue_size = size;
        queue.desc = desc;
        queue.avail_hdr = &avail_hdr;
        queue.avail_ring = avail_ring;
        queue.used_hdr = &used_hdr;
        queue.used_ring = used_ring;
    }
    bool Take(u16 size, u16* head)
    {
        if (device_avail == avail_hdr.idx)
            return false;
        *head = avail_ring[device_avail++ % size];
        return true;
    }
    void Complete(u16 size, u32 head, u32 used_bytes)
    {
        used_ring[used_hdr.idx % size] = {head, used_bytes};
        used_hdr.idx = static_cast<u16>(used_hdr.idx + 1);
    }
};

FakeRing g_rx_ring;
FakeRing g_tx_ring;
alignas(64) u8 g_common_cfg[0x40];
alignas(64) u8 g_notify[0x40];
NetState g_state;

void ResetState(NetState& state)
{
    nic_path::ResetServices();
    g_marked_offline = 0;
    std::memset(g_common_cfg, 0, sizeof(g_common_cfg));
    state.operations = {};
    state.phase = LifecyclePhase::Running;
    state.dma_published = true;
    state.device_faulted = false;
    state.rx_posted_mask = 0;
    state.layout = {};
    state.layout.present = true;
    state.layout.common_cfg = g_common_cfg;
    state.layout.common_cfg_length = sizeof(g_common_cfg);
    state.layout.notify = g_notify;
    state.layout.notify_length = sizeof(g_notify);
    state.layout.notify_off_multiplier = 4;
    g_rx_ring.Attach(state.rxq, 0, contract::kRxSlots);
    g_tx_ring.Attach(state.txq, 1, kVirtqDefaultSize);
    EXPECT_TRUE(AllocatePacketBuffers(state)); // leaked: the test is short
    EXPECT_TRUE(driver_lifetime::DriverOperationGateOpen(&state.operations));
    for (u16 slot = 0; slot < contract::kRxSlots; ++slot)
        PostRxDescriptor(state, slot);
}

// What a VERSION_1 device writes: ten zero bytes, num_buffers, the frame.
// A device older than QEMU 10 leaves num_buffers alone when MRG_RXBUF is off.
void DeviceReceive(const u8* frame, u32 length, bool writes_num_buffers, u16 num_buffers)
{
    u16 head = 0;
    EXPECT_TRUE(g_rx_ring.Take(contract::kRxSlots, &head));
    u8* const buffer = reinterpret_cast<u8*>(g_rx_ring.desc[head].addr);
    std::memset(buffer, 0, 10);
    if (writes_num_buffers)
        std::memcpy(buffer + 10, &num_buffers, sizeof(num_buffers));
    std::memcpy(buffer + 12, frame, length);
    g_rx_ring.Complete(contract::kRxSlots, head, 12 + length);
}

void FillFrame(u8* frame, u32 length, u8 seed)
{
    for (u32 i = 0; i < length; ++i)
        frame[i] = static_cast<u8>(seed + i * 7u);
}

void ExpectDelivered(u32 index, const u8* frame, u32 length)
{
    if (index >= nic_path::g_delivered.size())
        return; // the caller's count check already failed
    const auto& got = nic_path::g_delivered[index].bytes;
    EXPECT_EQ(got.size(), length);
    EXPECT_TRUE(got.size() >= length && std::memcmp(got.data(), frame, length) == 0);
}

void TestReceivedFrameStartsAfterTwelveByteHeader()
{
    ResetState(g_state);
    u8 frame[60];
    FillFrame(frame, sizeof(frame), 0x11);
    DeviceReceive(frame, sizeof(frame), true, 1);
    EXPECT_EQ(DrainRx(g_state, 16), 1u);
    EXPECT_EQ(nic_path::g_delivered.size(), 1u);
    ExpectDelivered(0, frame, sizeof(frame));
    EXPECT_EQ(sizeof(contract::NetHeader), 12u);
}

// The specification says a device sets num_buffers to 1 here. QEMU before
// 10.0 does not write the field, so it keeps the zero from the buffer.
void TestDeviceThatLeavesNumBuffersAlone()
{
    ResetState(g_state);
    u8 frame[1514];
    FillFrame(frame, sizeof(frame), 0x42);
    DeviceReceive(frame, sizeof(frame), false, 0);
    EXPECT_EQ(DrainRx(g_state, 16), 1u);
    EXPECT_EQ(nic_path::g_delivered.size(), 1u);
    ExpectDelivered(0, frame, sizeof(frame));
}

// A frame spread over several buffers cannot happen without MRG_RXBUF: the
// first part alone must not reach the stack, and the link must stay up.
void TestFrameClaimingMoreBuffersIsDropped()
{
    ResetState(g_state);
    u8 frame[60];
    FillFrame(frame, sizeof(frame), 0x77);
    DeviceReceive(frame, sizeof(frame), true, 2);
    DeviceReceive(frame, sizeof(frame), true, 1);
    EXPECT_EQ(DrainRx(g_state, 16), 2u);
    EXPECT_EQ(nic_path::g_delivered.size(), 1u);
    ExpectDelivered(0, frame, sizeof(frame));
    EXPECT_TRUE(driver_lifetime::DriverOperationGateIsOpen(&g_state.operations));
}

} // namespace
} // namespace duetos::drivers::virtio

int main()
{
    using namespace duetos::drivers::virtio;
    TestReceivedFrameStartsAfterTwelveByteHeader();
    TestDeviceThatLeavesNumBuffersAlone();
    TestFrameClaimingMoreBuffersIsDropped();
    return ::duetos_host_test::finish_main("nic_virtio_net_path");
}
