// tests/host/test_net_wg_udp_ring.cpp
//
// Pure ring used by the WireGuard UDP worker (lane L13a): FIFO order, wrap,
// full-drop and oversize-drop accounting, payload integrity.

#include "host_test_helper.h"

#include "net/wg_udp_ring.h"

using namespace duetos;
using namespace duetos::net;

namespace
{
WgUdpRing g_ring;


void TestRing()
{
    WgUdpRingReset(g_ring);
    WgUdpRxSlot out{};
    EXPECT_TRUE(!WgUdpRingPop(g_ring, &out));

    u8 buf[kWgUdpMaxDatagram + 1];
    for (u32 i = 0; i < sizeof(buf); ++i)
        buf[i] = static_cast<u8>(i * 7u);

    // Fill, then overflow is dropped and counted.
    for (u32 i = 0; i < kWgUdpRingSlots; ++i)
        EXPECT_TRUE(WgUdpRingPush(g_ring, Ipv4Address{{10, 0, 0, static_cast<u8>(i)}}, static_cast<u16>(1000 + i), buf,
                                  10 + i));
    EXPECT_TRUE(!WgUdpRingPush(g_ring, Ipv4Address{{1, 1, 1, 1}}, 1, buf, 4));
    EXPECT_TRUE(g_ring.dropped_full == 1);

    // Oversize and empty are rejected after a slot frees.
    EXPECT_TRUE(WgUdpRingPop(g_ring, &out));
    EXPECT_TRUE(out.src_ip.octets[3] == 0 && out.src_port == 1000 && out.len == 10);
    EXPECT_TRUE(!WgUdpRingPush(g_ring, Ipv4Address{{1, 1, 1, 1}}, 1, buf, kWgUdpMaxDatagram + 1));
    EXPECT_TRUE(g_ring.dropped_oversize == 1);
    EXPECT_TRUE(!WgUdpRingPush(g_ring, Ipv4Address{{1, 1, 1, 1}}, 1, buf, 0));

    // Wrap: the freed slot is reused at the tail, order stays FIFO, bytes intact.
    EXPECT_TRUE(WgUdpRingPush(g_ring, Ipv4Address{{9, 9, 9, 9}}, 77, buf, kWgUdpMaxDatagram));
    for (u32 i = 1; i < kWgUdpRingSlots; ++i)
    {
        EXPECT_TRUE(WgUdpRingPop(g_ring, &out));
        EXPECT_TRUE(out.src_ip.octets[3] == i && out.len == 10 + i);
        for (u32 b = 0; b < out.len; ++b)
            EXPECT_TRUE(out.data[b] == buf[b]);
    }
    EXPECT_TRUE(WgUdpRingPop(g_ring, &out));
    EXPECT_TRUE(out.src_port == 77 && out.len == kWgUdpMaxDatagram &&
                out.data[kWgUdpMaxDatagram - 1] == buf[kWgUdpMaxDatagram - 1]);
    EXPECT_TRUE(!WgUdpRingPop(g_ring, &out));
}

void TestUnderLoadHysteresis()
{
    bool load = false;
    load = WgUdpNextUnderLoad(load, 0, false);
    EXPECT_TRUE(!load);
    load = WgUdpNextUnderLoad(load, kWgUdpLoadHigh - 1, false);
    EXPECT_TRUE(!load); // below the high mark: stay normal
    load = WgUdpNextUnderLoad(load, kWgUdpLoadHigh, false);
    EXPECT_TRUE(load);
    load = WgUdpNextUnderLoad(load, kWgUdpLoadLow + 1, false);
    EXPECT_TRUE(load); // hysteresis: still loaded between the marks
    load = WgUdpNextUnderLoad(load, kWgUdpLoadLow, false);
    EXPECT_TRUE(!load);
    load = WgUdpNextUnderLoad(load, 0, true); // a full-ring drop forces under load
    EXPECT_TRUE(load);
}
} // namespace

int main()
{
    TestRing();
    TestUnderLoadHysteresis();
    return duetos_host_test::finish_main("test_net_wg_udp_ring");
}
