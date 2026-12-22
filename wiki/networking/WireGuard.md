# WireGuard

Noise_IKpsk2 engine (`kernel/net/wireguard.cpp`, host-tested) plus an optional UDP transport
(`kernel/net/wireguard_udp.cpp`). Off by default: nothing is bound until `wg up`.

## Shell

All changes need the admin role; `wg status` is read-only, and shows the public key and peer endpoints to admins only.

| Command | Effect |
|---|---|
| `wg status` | transport state, interfaces (public key hex, admin only), peers, engine and UDP counters |
| `wg new PORT` | create an interface with a generated private key (never printed; needs a seeded entropy pool) |
| `wg peer IF PUBKEY64HEX IPV4 PORT CIDR` | add a peer with its endpoint and one IPv4 AllowedIPs entry |
| `wg up IF [L2]` | start the UDP transport on interface `IF`, carrier network interface `L2` (default: first configured) |
| `wg down` | stop the transport and release the port; the served interface's IPv4 AllowedIPs stay blocked (see "Fail-closed hold") |
| `wg unblock` | lift the hold: former tunnel destinations may leave on the carrier link in clear again |
| `wg del IF` | stop the transport when it serves `IF` (same hold), then destroy the interface |

The command lives in `kernel/shell/shell_wireguard.cpp` and is host-tested by `test_shell_wg`
(admin gate before verb parsing, status redaction, peer rollback, argument validation, transport verbs).

## Behaviour notes

- Cryptokey routing is enforced on both ends: the destination of outbound packets and the source of
  decrypted packets must match the peer's AllowedIPs. The inner IPv4 header must be self-consistent
  (IHL >= 20, total length covers the header and fits the plaintext) or the packet is rejected.
- With no secure random source (`RandomIsSeeded()` false) no handshake is sent or answered, not
  even with a cookie reply: `NoEntropy`. The cookie secret of an interface made in that state is drawn by the
  first timer tick after the pool is seeded.
- Only the session initiator renews on time (REKEY_AFTER_TIME); the responder steps in after an extra
  REKEY_TIMEOUT in case the initiator is gone.
- The top strip and Control Center show "wg up" only while a peer has a live session
  (`AnyPeerActiveSession`), not from cumulative counters.
- `IsTunnelExemptIpv4` keys on the destination only: limited broadcast and 224.0.0.0/24 bypass the tunnel. A
  source of 0.0.0.0 is not an exemption by itself (a unicast packet from an unconfigured source to an AllowedIPs
  destination is still tunnel traffic).
- Packets injected from the tunnel never reach the DHCP client: an injected UDP datagram from port 67 or to
  port 68 is dropped before dispatch, so a peer cannot play DHCP server from inside the tunnel
  (`test_net_stack_hooks`).
- The worker task is a precondition of `wg up`: if it cannot be created, nothing is bound and no hook is installed.
- Plaintext is wiped after use: the decrypted inner packet, the delivery buffer, the worker's RX/TX scratch and
  every ring slot (on dequeue and on release).

## Fail-closed hold

When the transport stops for any reason (`wg down`, `wg del`, the interface generation changing under the worker)
the egress hook stays installed and keeps owning the IPv4 AllowedIPs the served interface had. Packets for those
destinations are dropped and counted (`egress_blocked` in `wg status`) instead of leaving on the carrier link in
clear. The hold is refreshed at start, on every one-second service pass (routes added later are covered) and
right before a stop; it ends with `wg unblock` or the next successful `wg up`. The table holds 64 prefixes; past
that the hold blocks every non-exempt destination rather than letting the overflow leak.

The same table closes the window before the worker notices a change. While the transport still counts as active,
a destination whose live AllowedIPs lookup fails (the interface was destroyed by `wg del`, or its peer was
removed) but which is in the table is still claimed by the egress hook and dropped, not sent in clear. A destroyed
interface turns into the hold on the worker's next pass; a removed peer's range is released on the next
one-second refresh. When the interface has more than 64 prefixes, the overflowed table does not claim anything
while the interface is alive (the live lookup decides, so carrier traffic no peer owns is not black-holed); once
the interface is destroyed, every non-exempt destination is claimed and dropped until the worker turns it into
the hold.
- Outbound packets for an AllowedIPs destination are checked against the egress firewall first (Deny rules and a
  default-deny policy apply to tunnel traffic), then encrypted. Oversize UDP that would be fragmented is dropped,
  never sent in clear. The transport's own datagrams skip the tunnel hook by construction, not by port.
- `wg up` refuses a port a datagram socket already holds; datagram sockets cannot bind or auto-pick the port while
  the transport owns it.
- Decrypted packets are injected into the IPv4 path without touching the carrier ARP cache.

## Gaps

- Live interoperability against a reference WireGuard peer (wg-quick, boringtun) is PROOF pending: the engine is
  tested against itself only.
- IPv6 leaks: only IPv4 is offered to the tunnel hook. With AllowedIPs 0.0.0.0/0 every IPv6 packet (ICMPv6, UDP,
  TCP over `ipv6.cpp`) still leaves on the carrier link in clear, and the fail-closed hold does not cover it. Do
  not treat the tunnel as a full-tunnel VPN on a dual-stack link until IPv6 egress goes through the hook.
- The hold covers the interface the transport last served. Destinations of a peer removed while the transport was
  running are released on the next service pass, and a reboot clears the hold (it is not persisted).
- No ingress reverse-path check for tunnel addresses: a cleartext packet that arrives on the carrier link with a
  source address inside a peer's AllowedIPs is accepted like any other packet (subject to the ingress firewall).
  Only the decrypt path checks that an inner source belongs to the sending peer. A host on the carrier link can
  therefore spoof a tunnel address towards this node; replies go into the tunnel, so it cannot read them, but
  connectionless services (UDP, ICMP) see the spoofed source. Add ingress firewall rules for the tunnel ranges
  until the stack drops such packets itself.
- The single 16-slot receive ring is shared by handshake and transport datagrams, so a flood of garbage to the listen
  port can starve legitimate packets; there is no per-source handshake rate limit yet.
- The worker handles at most 8 datagrams per tick (100 Hz), so sustained throughput is capped near 800 datagrams
  a second per direction and bursts beyond the ring are dropped (counted).
- No tunnel netif: the inner source address is the NIC address (the remote AllowedIPs must include it).
- Inner packets larger than 1420 bytes are dropped; IPv6 inner traffic is not routed.
- A two-node QEMU smoke has not been written. What runs instead: `test_net_wg_udp_transport` drives the real
  `wireguard_udp.cpp` against the real stack (`stack.cpp`, `socket.cpp`, the TCP files) with a scripted peer engine
  on a fake NIC: bind ownership, start/stop state, UDP, ICMP echo request and reply, TCP SYN / RST / SYN-ACK through
  the tunnel with no cleartext frame for an owned destination, the hold, and generation release. The engine alone
  is proved by `test_net_wireguard_seam`, the ring by `test_net_wg_udp_ring`, the stack hooks (firewall on inner
  packets, fragments, ARP, port ownership, injected DHCP) by `test_net_stack_hooks`. None of that exercises a
  real NIC driver, the timer IRQ or two kernels.
