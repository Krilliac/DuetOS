// tests/host/test_shell_wg.cpp
//
// The kernel shell `wg` command (kernel/shell/shell_wireguard.cpp) against the real WireGuard
// engine, the real UDP transport and the real stack (wg_host_rig.h).
//
//   - admin gate: every verb except `status` is refused for a non-admin line and changes nothing;
//   - `wg status` redaction: a non-admin line sees no public key and no peer endpoint;
//   - `wg peer` rollback: a refused AllowedIPs insert leaves no half-configured peer behind;
//   - argument validation (port, interface id, key, CIDR) with a usage exit code;
//   - `wg up` / `wg down` / `wg unblock` / `wg del` drive the transport, and `wg del` of another
//     interface leaves the active transport alone.

#include "wg_host_rig.h"

#include "shell/shell_wireguard.h"

#include <string>

namespace
{

using namespace wg_rig;
using duetos::core::shell::internal::CmdWg;
using duetos::core::shell::internal::SetShellWgHostFailNextAllowedIp;
using duetos::core::shell::internal::SetShellWgHostHooks;

bool g_admin = false;
std::string g_out;
i32 g_exit = -99;

bool IsAdmin()
{
    return g_admin;
}

void Capture(const char* text, void*)
{
    g_out += text;
}

bool Has(const char* needle)
{
    return g_out.find(needle) != std::string::npos;
}

// Run `wg <args...>`; returns the exit code the command set.
template <typename... A> i32 Wg(A... args)
{
    const char* list[] = {"wg", args...};
    char storage[8][160];
    char* argv[8];
    const u32 argc = static_cast<u32>(sizeof(list) / sizeof(list[0]));
    for (u32 i = 0; i < argc; ++i)
    {
        std::snprintf(storage[i], sizeof(storage[i]), "%s", list[i]);
        argv[i] = storage[i];
    }
    g_out.clear();
    g_exit = -99;
    CmdWg(argc, argv);
    return g_exit;
}

std::string HexOf(const u8* key)
{
    static const char kHex[] = "0123456789abcdef";
    std::string s;
    for (u32 i = 0; i < wireguard::kWgKeyBytes; ++i)
    {
        s += kHex[key[i] >> 4];
        s += kHex[key[i] & 0x0F];
    }
    return s;
}

u32 LiveInterfaces()
{
    u32 n = 0;
    for (u32 i = 0; i < wireguard::kWgMaxInterfaces; ++i)
        n += (wireguard::InterfaceGeneration(i) != 0) ? 1u : 0u;
    return n;
}

void TestAdminGate()
{
    wireguard::Reset();
    g_admin = false;
    const char* kHexKey = "0102030405060708091011121314151617181920212223242526272829303132";

    EXPECT_EQ(Wg("new", "51820"), 1);
    EXPECT_TRUE(Has("WG: DENIED (admin role required)"));
    EXPECT_EQ(LiveInterfaces(), 0u);

    // Give the denied verbs something real to act on.
    g_admin = true;
    EXPECT_EQ(Wg("new", "51820"), 0);
    EXPECT_TRUE(Has("WG: created wg0"));
    EXPECT_EQ(LiveInterfaces(), 1u);
    g_admin = false;

    EXPECT_EQ(Wg("peer", "0", kHexKey, "10.0.0.2", "51821", "10.9.0.0/24"), 1);
    EXPECT_TRUE(Has("DENIED"));
    Ipv4Address ep{};
    u16 ep_port = 0;
    EXPECT_FALSE(wireguard::GetPeerEndpoint(0, 0, &ep, &ep_port));

    EXPECT_EQ(Wg("up", "0", "0"), 1);
    EXPECT_TRUE(Has("DENIED"));
    EXPECT_FALSE(wg_udp::WgUdpActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(51820));

    EXPECT_EQ(Wg("del", "0"), 1);
    EXPECT_TRUE(Has("DENIED"));
    EXPECT_EQ(LiveInterfaces(), 1u);

    // A non-admin cannot stop or unblock a running transport either.
    g_admin = true;
    EXPECT_EQ(Wg("peer", "0", kHexKey, "10.0.0.2", "51821", "10.9.0.0/24"), 0);
    EXPECT_EQ(Wg("up", "0", "0"), 0);
    EXPECT_TRUE(Has("WG: transport UP"));
    EXPECT_TRUE(wg_udp::WgUdpActive());
    g_admin = false;
    EXPECT_EQ(Wg("down"), 1);
    EXPECT_TRUE(Has("DENIED"));
    EXPECT_TRUE(wg_udp::WgUdpActive());
    EXPECT_EQ(Wg("unblock"), 1);
    EXPECT_TRUE(Has("DENIED"));
    // An unknown verb is denied before it is parsed (no usage oracle for a non-admin line).
    EXPECT_EQ(Wg("frobnicate"), 1);
    EXPECT_TRUE(Has("DENIED"));

    g_admin = true;
    EXPECT_EQ(Wg("down"), 0);
    EXPECT_FALSE(wg_udp::WgUdpActive());
    EXPECT_EQ(Wg("unblock"), 0);
    EXPECT_EQ(Wg("del", "0"), 0);
    EXPECT_EQ(LiveInterfaces(), 0u);
}

void TestStatusRedaction()
{
    wireguard::Reset();
    g_admin = true;
    EXPECT_EQ(Wg("new", "51820"), 0);
    const char* kHexKey = "aa02030405060708091011121314151617181920212223242526272829303132";
    EXPECT_EQ(Wg("peer", "0", kHexKey, "10.0.0.2", "51821", "10.9.0.0/24"), 0);
    EXPECT_TRUE(Has("WG: peer 0 added"));
    u8 pub[wireguard::kWgKeyBytes];
    EXPECT_TRUE(wireguard::GetInterfacePublicKey(0, pub));
    const std::string pub_hex = HexOf(pub);

    // Admin: full detail.
    EXPECT_EQ(Wg("status"), 0);
    EXPECT_TRUE(Has("WG: transport off"));
    EXPECT_TRUE(Has(("  wg0 port 51820 pub " + pub_hex).c_str()));
    EXPECT_TRUE(Has("    peer 0 endpoint 10.0.0.2:51821 no session"));
    EXPECT_TRUE(Has("hs_tx="));
    EXPECT_TRUE(Has("blocked="));

    // Non-admin: counts and session state only. No key material, no endpoint, no address at all.
    g_admin = false;
    EXPECT_EQ(Wg("status"), 0);
    EXPECT_TRUE(Has("  wg0 port 51820 pub (admin only)"));
    EXPECT_TRUE(Has("    peer 0 no session"));
    EXPECT_FALSE(Has(pub_hex.c_str()));
    EXPECT_FALSE(Has(pub_hex.substr(0, 16).c_str()));
    EXPECT_FALSE(Has("endpoint"));
    EXPECT_FALSE(Has("10.0.0.2"));
    EXPECT_FALSE(Has("51821"));
    // Bare `wg` is `wg status`.
    const std::string status_out = g_out;
    g_out.clear();
    char name[] = "wg";
    char* argv1[] = {name};
    CmdWg(1, argv1);
    EXPECT_TRUE(g_out == status_out);

    g_admin = true;
    EXPECT_EQ(Wg("del", "0"), 0);
}

void TestPeerRollbackAndValidation()
{
    wireguard::Reset();
    g_admin = true;
    EXPECT_EQ(Wg("new", "51820"), 0);
    const char* kHexKey = "bb02030405060708091011121314151617181920212223242526272829303132";
    Ipv4Address ep{};
    u16 ep_port = 0;

    // The AllowedIPs insert is refused: the peer added a moment earlier must be gone again.
    SetShellWgHostFailNextAllowedIp(true);
    EXPECT_EQ(Wg("peer", "0", kHexKey, "10.0.0.2", "51821", "10.9.0.0/24"), 1);
    EXPECT_TRUE(Has("WG: peer: failed (allowed-ip rejected, peer removed)"));
    EXPECT_FALSE(wireguard::GetPeerEndpoint(0, 0, &ep, &ep_port));
    EXPECT_TRUE(wireguard::LookupAllowedIp4(0, kOwnedIp) < 0);
    // The slot is reusable and the next attempt is whole.
    EXPECT_EQ(Wg("peer", "0", kHexKey, "10.0.0.2", "51821", "10.9.0.0/24"), 0);
    EXPECT_TRUE(wireguard::GetPeerEndpoint(0, 0, &ep, &ep_port));
    EXPECT_EQ(ep_port, 51821u);
    EXPECT_EQ(wireguard::LookupAllowedIp4(0, kOwnedIp), 0);

    // Argument validation: nothing is created or changed, exit code 2.
    EXPECT_EQ(Wg("new", "0"), 2);
    EXPECT_EQ(Wg("new", "65536"), 2);
    EXPECT_EQ(Wg("new", "51x"), 2);
    EXPECT_EQ(LiveInterfaces(), 1u);
    EXPECT_EQ(Wg("peer", "9", kHexKey, "10.0.0.2", "51821", "10.9.0.0/24"), 2);       // no such interface slot
    EXPECT_EQ(Wg("peer", "0", "abcd", "10.0.0.2", "51821", "10.9.0.0/24"), 2);        // short key
    EXPECT_EQ(Wg("peer", "0", kHexKey, "10.0.0.256", "51821", "10.9.0.0/24"), 2);     // bad address
    EXPECT_EQ(Wg("peer", "0", kHexKey, "10.0.0.2", "70000", "10.9.0.0/24"), 2);       // bad port
    EXPECT_EQ(Wg("peer", "0", kHexKey, "10.0.0.2", "51821", "10.9.0.0/33"), 2);       // bad prefix length
    EXPECT_EQ(Wg("peer", "0", kHexKey, "10.0.0.2", "51821", "10.9.0.0/24x"), 2);      // trailing junk
    EXPECT_FALSE(wireguard::GetPeerEndpoint(0, 1, &ep, &ep_port));
    EXPECT_EQ(Wg("up", "7"), 2);
    EXPECT_EQ(Wg("del", "x"), 2);
    EXPECT_EQ(Wg("peer", "0"), 2); // too few arguments -> usage
    EXPECT_TRUE(Has("WG: usage:"));

    EXPECT_EQ(Wg("del", "0"), 0);
    EXPECT_EQ(Wg("del", "0"), 1); // already gone
    EXPECT_TRUE(Has("WG: del: no such interface"));
}

void TestTransportVerbs()
{
    wireguard::Reset();
    (void)wg_udp::WgUdpClearHold();
    g_admin = true;
    EXPECT_EQ(Wg("new", "51820"), 0);
    EXPECT_EQ(Wg("new", "51830"), 0);
    const char* kHexKey = "cc02030405060708091011121314151617181920212223242526272829303132";
    EXPECT_EQ(Wg("peer", "0", kHexKey, "10.0.0.2", "51821", "10.9.0.0/24"), 0);

    // `wg up IF` with no L2 argument picks the configured interface.
    EXPECT_EQ(Wg("up", "0"), 0);
    EXPECT_TRUE(wg_udp::WgUdpActive());
    EXPECT_TRUE(NetUdpPortBoundByKernel(51820));
    EXPECT_EQ(Wg("status"), 0);
    EXPECT_TRUE(Has("WG: transport UP"));
    // A second `up` is refused while one transport is active.
    EXPECT_EQ(Wg("up", "1"), 1);
    EXPECT_TRUE(Has("WG: up: failed"));
    EXPECT_EQ(Wg("unblock"), 1); // nothing is blocked while UP

    // Deleting another interface leaves the active transport alone.
    EXPECT_EQ(Wg("del", "1"), 0);
    EXPECT_TRUE(wg_udp::WgUdpActive());
    EXPECT_TRUE(NetUdpPortBoundByKernel(51820));

    // `wg down`: stopped, and the interface's routes are held until `wg unblock`.
    EXPECT_EQ(Wg("down"), 0);
    EXPECT_TRUE(Has("tunnel routes stay blocked"));
    EXPECT_FALSE(wg_udp::WgUdpActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(51820));
    EXPECT_EQ(Wg("status"), 0);
    EXPECT_TRUE(Has("WG: transport off (tunnel routes blocked"));
    ClearWire();
    const i32 s = SocketAlloc(kSocketDomainInet, kSocketTypeDgram);
    const u8 payload[2] = {1, 2};
    (void)SocketSendDgram(static_cast<u32>(s), kOwnedIp, 9, payload, sizeof(payload));
    EXPECT_EQ(g_rig.clear_to_owned, 0u);
    EXPECT_EQ(Wg("unblock"), 0);
    EXPECT_TRUE(Has("WG: tunnel routes unblocked"));
    (void)SocketSendDgram(static_cast<u32>(s), kOwnedIp, 9, payload, sizeof(payload));
    EXPECT_EQ(g_rig.clear_to_owned, 1u);
    SocketRelease(static_cast<u32>(s));
    EXPECT_EQ(Wg("unblock"), 0);
    EXPECT_TRUE(Has("WG: unblock: nothing was blocked"));

    // `wg del` of the served interface stops the transport first.
    EXPECT_EQ(Wg("up", "0", "0"), 0);
    EXPECT_EQ(Wg("del", "0"), 0);
    EXPECT_TRUE(Has("WG: interface destroyed"));
    EXPECT_FALSE(wg_udp::WgUdpActive());
    EXPECT_FALSE(NetUdpPortBoundByKernel(51820));
    EXPECT_EQ(Wg("unblock"), 0);
}

} // namespace

int main()
{
    SetupStack();
    SetShellWgHostHooks(&IsAdmin, &Capture, nullptr, &g_exit);
    TestAdminGate();
    TestStatusRedaction();
    TestPeerRollbackAndValidation();
    TestTransportVerbs();
    SetShellWgHostHooks(nullptr, nullptr, nullptr, nullptr);
    return ::duetos_host_test::finish_main("shell_wg");
}
