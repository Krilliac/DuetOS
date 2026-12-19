// LG-net-dns-firewall B35: the e1000 driver clears the multicast table, so
// the receive-control word must enable Multicast Promiscuous (RCTL.MPE) or
// IPv6 Neighbor Solicitations sent to the solicited-node group (33:33:ff:..)
// never reach the stack. Pins the exact RCTL word written at datapath enable.

#include "drivers/net/e1000_rctl.h"
#include "host_test_helper.h"

using duetos::drivers::net::E1000RxControlWord;

int main()
{
    constexpr duetos::u32 kMpe = 1u << 4;
    constexpr duetos::u32 kEn = 1u << 1;
    constexpr duetos::u32 kBam = 1u << 15;
    constexpr duetos::u32 kSecrc = 1u << 26;
    const duetos::u32 rctl = E1000RxControlWord();
    EXPECT_EQ(rctl & kMpe, kMpe);
    EXPECT_EQ(rctl & kEn, kEn);
    EXPECT_EQ(rctl & kBam, kBam);
    EXPECT_EQ(rctl & kSecrc, kSecrc);
    // Unicast promiscuous (UPE, bit 3) must stay off: only multicast widens.
    EXPECT_EQ(rctl & (1u << 3), 0u);
    // Exactly the four documented bits; BSIZE/BSEX stay 0 (2048-byte buffers).
    EXPECT_EQ(rctl, kEn | kMpe | kBam | kSecrc);
    return duetos_host_test::finish_main("e1000_rctl_mpe");
}
