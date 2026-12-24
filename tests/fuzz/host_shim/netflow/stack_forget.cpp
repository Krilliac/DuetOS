// kernel/net/stack.cpp as it ships, plus a way back to its state after
// NetStackInit for fuzz_net_flow. Unbinding an interface retires its
// connections and client transactions, but the counters that name them, the
// UDP bindings, the DNS cache and the interface generation live as long as the
// machine and are private to stack.cpp. They decide the TCP hash bucket, the
// slot of a binding and whether a name is asked for at all, so an input would
// run differently after others. Build this file instead of stack.cpp.
//
// A new global in stack.cpp belongs in EachStackState too:
// tests/host/test_fuzz_net_flow_order.cpp fails when a seed can see it.

// The C library first: util/string.h declares memcpy again, without noexcept.
#include <cstring>
#include <vector>

#include "net/stack.cpp"

#include "net/removable_iface.h"

namespace duetos::net
{

namespace
{

// Everything stack.cpp keeps between calls. Left out: its locks (free between
// inputs; a ticket lock only counts), g_dns_wait (nobody waits here) and the
// statics of the boot self-test inside NetStackInit.
template <typename Fn> void EachStackState(Fn&& each)
{
    const auto one = [&each](auto& object) { each(reinterpret_cast<u8*>(&object), sizeof object); };
    one(g_interface_count);
    one(g_static_ipv4_config);
    one(g_static_ipv4_enabled);
    one(g_arp_cache);
    one(g_arp_hash_heads);
    one(g_arp_stats);
    one(g_ipv4_stats);
    one(g_icmp_stats);
    one(g_ipv4_egress_hook);
    one(g_ping_pending);
    one(g_ping_replied);
    one(g_ping_id);
    one(g_ping_seq);
    one(g_ping_send_ticks);
    one(g_ping_reply_ticks);
    one(g_ping_reply_ip);
    one(g_ping_iface_index);
    one(g_ping_binding_generation);
    one(g_interfaces);
    one(g_udp_bindings);
    one(g_udp_stats);
    one(g_dhcp);
    one(g_dhcp_next_xid);
    one(g_dhcp_next_transaction);
    one(g_dns_slots);
    one(g_dns_next_transaction);
    one(g_dns_cache);
    one(g_dns_cache_epoch);
    one(g_dns_event_seq);
    one(g_dns_route_hook);
    one(g_ntp_pending);
    one(g_ntp_starting);
    one(g_ntp_synced);
    one(g_ntp_result);
    one(g_ntp_iface_index);
    one(g_ntp_binding_generation);
    one(g_ntp_server_ip);
    one(g_ntp_transaction);
    one(g_ntp_next_transaction);
    one(g_ntp_request_cookie);
    one(g_ntp_udp_binding);
    one(removable_iface_detail::g_generation);
}

std::vector<u8> g_fuzz_after_init;

} // namespace

// Once, right after NetStackInit.
void FuzzRememberStack()
{
    g_fuzz_after_init.clear();
    EachStackState([](const u8* p, usize n) { g_fuzz_after_init.insert(g_fuzz_after_init.end(), p, p + n); });
}

// Only between inputs: single thread, no interface bound.
void FuzzForgetStack()
{
    for (const Interface& iface : g_interfaces)
        KASSERT(!iface.bound && !iface.retiring, "fuzz", "interface still bound");
    const u8* saved = g_fuzz_after_init.data();
    EachStackState(
        [&saved](u8* p, usize n)
        {
            std::memcpy(p, saved, n);
            saved += n;
        });
    KASSERT(saved == g_fuzz_after_init.data() + g_fuzz_after_init.size(), "fuzz", "FuzzRememberStack did not run");
}

} // namespace duetos::net
