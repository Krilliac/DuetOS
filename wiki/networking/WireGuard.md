# WireGuard

Noise_IKpsk2 engine (`kernel/net/wireguard.cpp`, host-tested) plus an optional UDP transport
(`kernel/net/wireguard_udp.cpp`). Off by default: nothing is bound until `wg up`.

## Shell

All changes need the admin role; `wg status` is read-only.

| Command | Effect |
|---|---|
| `wg status` | transport state, interfaces (public key hex), peers, engine and UDP counters |
| `wg new PORT` | create an interface with a generated private key (never printed; needs a seeded entropy pool) |
| `wg peer IF PUBKEY64HEX IPV4 PORT CIDR` | add a peer with its endpoint and one IPv4 AllowedIPs entry |
| `wg up IF [L2]` | start the UDP transport on interface `IF`, carrier network interface `L2` (default: first configured) |
| `wg down` | stop the transport and release the port |
| `wg del IF` | stop the transport and destroy the interface |

## Behaviour notes

- Cryptokey routing is enforced on both ends: the destination of outbound packets and the source of
  decrypted packets must match the peer's AllowedIPs. The inner IPv4 header must be self-consistent
  (IHL >= 20, total length covers the header and fits the plaintext) or the packet is rejected.
- Only the session initiator renews on time (REKEY_AFTER_TIME); the responder steps in after an extra
  REKEY_TIMEOUT in case the initiator is gone.
- The top strip and Control Center show "wg up" only while a peer has a live session
  (`AnyPeerActiveSession`), not from cumulative counters.
- `IsTunnelExemptIpv4` lets only limited broadcast, source 0.0.0.0 and 224.0.0.0/24 bypass the tunnel.

## Gaps

- No tunnel netif: the inner source address is the NIC address (the remote AllowedIPs must include it).
- Inner packets larger than 1420 bytes are dropped; IPv6 inner traffic is not routed.
- A two-node QEMU smoke has not been written; the engine is proved by `test_net_wireguard_seam` (two
  interfaces over an in-memory loopback) and the worker ring by `test_net_wg_udp_ring`.
