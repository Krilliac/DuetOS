# Network Stack

> **Audience:** Net stack hackers, driver authors
>
> **Execution context:** Kernel — RX in per-NIC polling tasks, TX in the sender's context
>
> **Maturity:** v1 TCP (multi-connection, sliding-window, retransmit)
> + v0 of every other protocol; Winsock async (`WSAEventSelect`,
> `WSAAsyncSelect`, IOCP socket completion) landed — see Known Limits

## Overview

`kernel/net/` is the single kernel-owned net stack. It is reached from
two ABI front-ends:

- **Native sockets**: `SYS_SOCK_*` syscalls
- **Win32 sockets**: `userland/libs/ws2_32/` translates the Winsock
  API to `SYS_SOCK_*`

The live driver adapters include e1000, PCnet, VirtIO-net, Realtek
RTL8125/RTL8126, USB CDC-ECM, and USB RNDIS. See
[Networking Drivers](../drivers/Networking-Drivers.md).

## Layered Composition

```
[ socket API (native or ws2_32 translator) ]
        |
[ syscall dispatch ]                       SYS_SOCK_*
        |
[ kernel net stack ]                       kernel/net/
        |
[ ARP / IPv4 / IPv6 / UDP / TCP / DNS / DHCP / HTTP / TLS ]
        |
[ netif ]                                  driver-side adapter
        |
[ device adapter ]                         e1000 / USB ECM / USB RNDIS
        |
[ link ]
```

## Protocols Live Today

- **Ethernet** + ARP
- **IPv4** with TTL handling and TX fragmentation; inbound fragments
  are dropped (no reassembly)
- **ICMP** (ping)
- **UDP**
- **TCP v1** — full RFC-793 state machine, sliding window,
  retransmit with RFC-6298 RTO, out-of-order reassembly, CUBIC
  congestion control (Reno-floored). Up to 256 concurrent TCBs per
  host. See [TCP State Machine](TCP-State-Machine.md) for the
  design + RFC mapping.
- **TCP SACK (both sides)** — when a peer negotiates SACK-Permitted
  on the SYN, every ACK from us that carries out-of-order RX state
  emits up to 4 SACK blocks (RFC 2018), most-recent-first, sourced
  directly from the reassembly queue. Sender-side, inbound SACK
  blocks feed the RFC 6675 hole scoreboard
  (`kernel/net/tcp_sack.{h,cpp}`) that drives pipe-based fast
  recovery: `IsLost()` / `SetPipe()` / `NextSeg()` per §3–§4,
  immediate first retransmit + hole filling while
  `cwnd − pipe ≥ SMSS`, partial-ACK handling to `RecoveryPoint`
  (§5.1), and a full scoreboard flush on RTO (RFC 2018 §8).
- **TCP ECN (AccECN + RFC 3168)** — the SYN offers AccECN
  (AE+CWR+ECE). An AccECN peer gets RFC 9768 feedback; an RFC 3168 peer
  answers ECE only and the connection uses classic ECN; a peer that
  clears the bits gets none. On classic-ECN connections outbound data
  segments carry ECT(0); an inbound CE-marked segment schedules the ECE
  echo on every outgoing ACK until the peer's CWR retires it; an inbound
  ECE halves cwnd through the same CA hooks as loss (once per window of
  data) and the next data segment announces CWR. ECN works over IPv4 and
  IPv6.
- **IPv4 configuration** — per-interface DHCP plus strict boot-configured
  static address, prefix, gateway, and DNS state
- **DNS resolver** — `getaddrinfo`-equivalent

## Static IPv4 boot configuration

The stack parses static configuration once, before any NIC driver may publish
an interface. The default target is interface 0; select another enumerated
slot explicitly when the wired adapter is not first:

```text
net.static=10.77.0.2/30 net.static-iface=1 net.gateway=10.77.0.1 net.dns=1.1.1.1
```

`net.static` is required. `net.static-iface`, `net.gateway`, and `net.dns` are
optional; the interface defaults to 0. The parser rejects duplicate keys,
malformed or non-unicast addresses, unusable network/broadcast host values,
prefixes outside 1–32, and gateways outside the configured subnet. Invalid
configuration is reported on the boot log and falls back to ordinary DHCP.

The configured address is substituted only when the selected driver binds
with `0.0.0.0`; an explicit nonzero driver address is never overwritten.
`DhcpStart` becomes a successful no-op for a statically configured interface,
so drivers may keep their normal bring-up flow without emitting a DISCOVER or
creating UDP port-68 state. `InterfaceIpv4ConfigRead` reports whether the live
source is `None`, `Driver`, `Dhcp`, or `Static`; static state is never presented
as a fabricated DHCP lease. Off-subnet static UDP, TCP, and ICMP traffic resolves
the configured gateway, while same-subnet traffic ARPs the destination directly.

Consumers select interfaces by capability rather than assuming slot 0:
resolver callers require a nonzero DNS address, public NTP callers require a
gateway, and sockets choose a known-prefix on-link route before a gateway or a
legacy unknown-prefix fallback. This matters when an inventory-only Wi-Fi NIC
or a driver-supplied address occupies a lower slot than the static wired link.
The forced live network smoke uses the same active-route selector, so a valid
static boot is tested directly instead of being misreported as a DHCP failure.

### DHCP over time

`DhcpTick` runs from `NetHealthPoll`, once a second, for every bound interface
(USB adapters included). It follows RFC 2131:

- DISCOVER and REQUEST are repeated after about 4, 8, 16, 32 and then every 64
  seconds, each time moved by up to one second. The transaction ID stays.
- A REQUEST without an answer three times (28 s), or a NAK, starts over with a
  new DISCOVER, so a host that offers an address and then stays silent does not
  block the real server.
- At half of the lease (T1, option 58) the client asks its server by unicast to
  renew. At 7/8 (T2, option 59) it asks every server. Each option counts by
  itself; when the two times do not satisfy T1 < T2 < lease, both defaults
  apply. When the lease runs out, or
  the server refuses the renewal, the address, gateway and DNS server are taken
  off the interface and the search starts again.
- Time asleep in S3 counts towards all of this: `DhcpNowTicks` is the tick count
  plus `BoottimeOffsetNs()`. An address whose lease ran out while the machine
  slept goes at the first poll after the resume.
- DHCP never enters a tunnel, the unicast renewal included.

`DhcpStart` (shell `dhcp renew`, the network panel) replaces a transaction older
than 2 seconds. It does not extend the old lease: the address still goes when its
time is up. A NIC whose link comes up starts DHCP by itself, if its driver passes
packets; a driver that only reports the link (Intel I2xx/I219) starts nothing.

GAP: a new link always starts with DISCOVER; the client does not first ask for
its last address (RFC 2131 INIT-REBOOT).

## Native Socket ABI (`SYS_SOCKET_OP`)

`SYS_SOCKET_OP = 153` is the native ABI front-end into the stack — a
multi-op syscall whose `rdi` selects the operation. `userland/libs/ws2_32/`
translates Winsock onto the same op table. Defined in
`kernel/syscall/syscall.h`, dispatched in `kernel/syscall/syscall.cpp`:

| Op | Name | Purpose |
|----|------|---------|
| 1 | `kSockOpCreate` | Create a socket (`AF_INET`, or `AF_INET6` as Win32 23 / Linux 10) |
| 2 | `kSockOpBind` | Bind to a `sockaddr_in` |
| 3 | `kSockOpConnect` | Connect to a `sockaddr_in` |
| 4 | `kSockOpListen` | Listen with a backlog |
| 5 | `kSockOpAccept` | Accept; fills peer `sockaddr_in` |
| 6 | `kSockOpSendto` | Send to a buffer / address |
| 7 | `kSockOpRecvfrom` | Receive into a buffer |
| 8 | `kSockOpShutdown` | Half/full shutdown (how 0/1/2) |
| 9 | `kSockOpClose` | Close the socket |
| 10 | `kSockOpGetSock` | Read local `sockaddr` |
| 11 | `kSockOpGetPeer` | Read peer `sockaddr` |
| 12 | `kSockOpResolveA` | Blocking A-record lookup. Waits 3 s at most for the DNS answer; with DoH or DoQ on, the wait for the encrypted exchange comes on top. -ENOENT: no such name; -ETIMEDOUT: no answer; -EAGAIN: no free place, or the resolver failed; -EINVAL: not sent |
| 13 | `kSockOpGetLease` | Snapshot the active IPv4 configuration and source (legacy op name) |
| 14 | `kSockOpPollEvents` | Non-blocking readiness probe (FD_READ / FD_WRITE / FD_ACCEPT / FD_CLOSE), backs the Winsock event surface (`net::SocketPollEvents`) |
| 19 | `kSockOpSetOpt` | Set Winsock socket option (`SO_KEEPALIVE`, `SO_REUSEADDR`, `TCP_NODELAY`, `SO_RCVTIMEO`, `SO_SNDTIMEO`; timeouts in DWORD milliseconds, 0 or `0xFFFFFFFF` = none, expiry returns `-ETIMEDOUT`) |
| 20 | `kSockOpGetOpt` | Query Winsock socket option |
| 21 | `kSockOpAcceptFlags` | Accept with explicit `r8` flags (`kSockAcceptNonblock = 0x1` -> `-EAGAIN` when no connection is queued; unknown bits -> `-EINVAL`) |

**Ownership and lifetime.** The op table hands userland a raw pool index,
so the index is never trusted on its own. `kSockOpCreate`, `kSockOpAccept`,
and `kSockOpAcceptFlags` stamp the new socket's creation reference as the calling
process's *native handle* (`SocketSetOwner`). Every other op resolves the
index through `SocketOwnedPin` (live, native handle owned by the caller's
PID, operation pin taken in one pool-lock transaction) and returns
`-EBADF` otherwise; `kSockOpClose` goes through `SocketReleaseOwned`, and
`kSockOpPollEvents` reports 0 for a socket the caller does not own. A
process therefore cannot read, inject into, accept on, or close another
process's socket, a Linux-fd-held socket, or a kernel-owned one (DRSH).
Linux sockets never get a native handle: their creation reference belongs
to the `KFile`, `fork` inheritance retains it, and the last `close`
releases it. Process teardown (`SocketReleaseByOwner`) drops only the
exiting process's own native-handle reference, so a socket a forked child
still holds survives its parent's exit. `kSockOpResolveA` starts its query
with a `DnsQueryReceipt` owned by the caller's PID and reads only that
receipt's answer; a dropped query is retried (bounded) instead of
returning another caller's IP. Host tests:
`tests/host/test_net_socket_ownership_deep.cpp`; source contract:
`tools/test/test-socket-ownership-dns-receipt-contract.py`.

## HTTP Client

`kernel/net/http.cpp` is the in-kernel HTTP/1.1 client used by the browser
and the install/revocation fetchers. It drives a TCP (or TLS, via the TLS
client below) socket and sends the request line and headers; `Host:` carries
the non-default port, keeping IPv6 brackets. It decodes the response body via
`Content-Length` or chunked transfer-encoding, and surfaces chunked trailers
through `HttpResult::trailers`, with forbidden fields filtered. Interim 1xx
responses (100, 103, ...) are skipped, at most `kMaxInterimResponses`, and
their `Set-Cookie` is not applied. 101 is final and is never reused.
`ParseUrl` splits authority, path, query and fragment (RFC 3986): the request
target is path plus query, and the fragment never goes on the wire (shell
`wget`'s `ParseUrl` in `kernel/shell/shell_wget.cpp` follows the same rule).
Redirects follow absolute and relative `Location` values; relative references
resolve against the base path, not its query. Response and trailer field names must be RFC 9110 tokens (RFC 9112 5.1): whitespace before the colon, or any other non-token byte, fails the response closed. The caller's `If-None-Match`
goes to the first hop only. Cookies are rebuilt for every same-origin hop
through `HttpRequestSpec::cookie_provider`, so a login 302 that sets the
session cookie is carried to the landing page. The browser's
`BuildHopCookies` also re-keys `Set-Cookie` to the hop's path, and sends
nothing once the auth session has changed during the chain (E-S7). A
cross-origin hop (host, port or scheme differs) always drops the caller's
static `cookie_header` and `authorization`; the provider and `on_set_cookie`
follow it only when the caller sets `cross_origin_cookies` (the browser does):
the provider re-keys to the new origin, so that origin gets only its own jar
entries and its `Set-Cookie` lands under it. The browser taints SameSite
stickily once the chain crosses a site (schemeful: an http to https upgrade
counts as a site change), so Strict cookies are withheld on later hops. `http_pool.{h,cpp}` (keep-alive pool plus RFC 9111 cache) is
wired into `kernel/apps/browser.cpp::FetchUrl` via `HttpCachedPooledRequest`
(W4-3 / US13). It replays only GET on a stale pooled connection, caches only
`GET` responses without `Set-Cookie` (recorded in `HttpResult::has_set_cookie`
even when consumed by `on_set_cookie`) for requests without `Authorization`
or `Cookie` headers, never when `Cache-Control` includes `no-store` or
`private` (including `304` refreshes), never when the response carries
chunked trailers (`trailer_count > 0`, which also causes `304` refreshes to
drop the entry), never when headers would be dropped or truncated past
`kMaxCacheHeaders`/`kMaxCacheHeaderValueLen`, skips `Vary` and redirected
responses, counts `Age` in freshness, refreshes only from a first-hop `304`
(dropping and scrubbing any cached entry when the `304` request carried a
cookie), falls back to the network when a cached body exceeds `body_cap`
without a `body_sink`, delivers `body_sink` strictly outside the cache lock,
and re-sends unconditionally when a `304` cannot refresh its entry. Cache
keys and pooled connection slots both carry the auth-session generation;
`ScrubDesktopState` calls `BrowserPurgeHttpState` beside `CookieJarClear()`
on login, logout and `su`, purging both pool and cache and rejecting late
releases from older sessions. Purges, resets, invalidations, `no-store`
evictions, and dropped `304` entries detach slots under a `scrubbing` guard
(skipped by concurrent `Store` calls) and volatile-zero cached bodies,
headers, and ETags outside the cache lock. Privileged (pinned) origins
bypass the response cache and reuse a pooled TLS connection only when
its recorded leaf SPKI matches a pin. `TlsState` is owned by the connection
and freed in `BrowserHttpClose` (`HttpClose`). Both tables and the session
latch are protected by lockdep-registered spinlocks (`kLockClassNetHttpPool`,
`kLockClassNetHttpCache`, `kLockClassBrowserHttpGen`) never held across
network I/O, `on_close`, or `body_sink`.

Limits against a hostile server:

- **Headers.** `Content-Length`, `Transfer-Encoding`, `Location`, `Connection`,
  `Content-Type`, `Content-Encoding` and `Content-Disposition` are critical. An
  oversized one fails the response. When the 32-slot table is full, a late
  framing header fails the response and any other critical header takes the slot
  of a non-critical one. Other oversized or surplus headers are dropped and set
  `had_truncated_header`; such a response is never cached, never refreshes a
  cached entry, and evicts the entry it would have replaced, because the
  dropped header may have been `Cache-Control: no-store`.
- **Body size.** `HttpRequestSpec::stop_at_cap` returns the prefix that fits
  (`body_truncated`) and stops reading; the connection is then closed, not
  pooled. The browser uses it for pages (384 KiB). A file longer than that is
  refused, never saved as a prefix.
- **Body coding.** `net/http_content.cpp` decodes gzip and deflate and checks the
  CRC-32 / ISIZE or Adler-32. A page that stays encoded (`br`, `zstd`, damaged,
  cut off, over the cap) is neither rendered nor saved.
- **Time.** `apps/browser/fetch_guard.h` gives each fetch one deadline that covers
  DNS, redirects, handshakes and body: 60 s for a navigation, 20 s for an image
  or favicon, 180 s for an assistant request. 30 s without a byte ends a fetch
  earlier, except an assistant request that has been sent: its server may be silent for
  the whole 180 s (`TlsSocketSetIdleLimit`). Socket reads wake every 250 ms
  (`net/stream_poll.h`) and ask the guard, so Stop and logout also end a fetch
  that is waiting for data. The TLS layer asks through
  `TlsSocketSetInterruptCheck`. `SocketRecvStream` honours the receive timeout on
  a loopback pair too: with a timeout it polls the pipe once per tick, without
  one it parks. Two waits do not ask the guard. A TCP connect in progress ends at
  its own 10 s limit. A send blocks only while its buffer is full (32 KiB for
  TCP, 4 KiB for a loopback pair); a request head is at most 4 KiB.
- **URLs.** The browser holds URLs of up to 255 characters. A longer one is
  refused, never cut, because a cut URL asks for something else and a cut host is
  compared as another site. `ResolveUrl` reports `TooLong` and gives no URL: a
  clicked link shows "Link not opened: URL too long" in a toast and the page
  stays, and an image is not loaded. `StartFetch`, the address bar, searches,
  favicon links and redirects refuse in the same way. A host has at most 127
  characters: a redirect to a longer one is refused too, and a relative link on a
  page whose own address does not parse gives no URL. A click on a link into the
  same page (`#section`) does nothing yet.
- **Assistant replies.** `AssistantHttpReplyEnd` says when a reply is whole: all of
  `Content-Length`, the last chunk, or, with neither, an orderly close. A reply that
  was reset, cut off or longer than its 5 KiB buffer is dropped, and the on-device
  assistant answers instead.
- **Stack.** `HttpResult` is 37 KiB. Reset one with `HttpResultReset`; never
  assign `HttpResult{}`. `kernel/CMakeLists.txt` refuses frames over 16 KiB in
  the files of the fetch call chain.

## Cookie Jar

`kernel/net/cookies.cpp` is the per-host cookie jar consumed by the HTTP
client and browser. It parses `Set-Cookie`, honours expiry / `Max-Age` /
`Path` / domain matching, and persists to a FAT32 volume when one is mounted.
Path matching follows RFC 6265 §5.1.4 on the path without query or fragment
(`Path=/app/` matches `/app/page`; `Path=/app` matches `/app/x` but not
`/application`). A malformed `Max-Age` is ignored rather than expiring the
cookie. `CookieJarSave` replaces `COOKIES.TXT` through
`Fat32ReplaceAtPathPreservingOld` with a verified `COOKIES.TMP` staging copy.
A leftover `COOKIES.TMP` is dropped before each save, so one failed commit
cannot block later saves. Saving an empty jar removes both names without
writing, so the logout/su scrub (`CookieJarClear` + `CookieJarSave`) never
depends on a write succeeding. `CookieJarLoad` prefers `COOKIES.TXT`,
dropping a stale `COOKIES.TMP`, and loads and promotes `COOKIES.TMP` when it
is the only copy, the same rule as `SessionRestoreApply`.

Domain= scoping and the schemeful same-site test use the full Mozilla Public
Suffix List (ICANN + PRIVATE sections, wildcard and exception rules, IDN
labels as punycode), generated into `kernel/net/psl_data.inc` by
`tools/build/gen-psl.py` (D-S6; MPL-2.0 data, header kept). A Domain=
attribute must lie inside the request host's registrable domain (same
eTLD+1, as Chrome and Firefox require), so `Domain=blogspot.com` from
`x.blogspot.com` and `Domain=amazonaws.com` from `x.s3.amazonaws.com` are
both refused. At send time a domain cookie only reaches hosts with its
Domain's registrable domain, which also covers jar-file entries. Tenants of
a shared suffix are cross-site. Under an exception rule such as
`!city.kobe.jp`, the exception name is the registrable domain. `__Secure-` /
`__Host-` prefixes and SameSite are enforced: a plain-HTTP response cannot
create or overwrite a Secure cookie (D-S4), and the browser passes each
request's initiator site and top-level-navigation flag (D-S8).

GAP: the PSL is a build-time snapshot (version line in `psl_data.inc`).
Regenerate with `tools/build/gen-psl.py <public_suffix_list.dat> -o
kernel/net/psl_data.inc` when it ages.

## TLS Client

The HTTPS path layers `kernel/net/tls.{h,cpp}` (a TLS 1.2 client) over
the TCP socket. See [TLS Client](TLS-Roadmap.md) for the handshake state
machine, the embedded root store, and the cert-verification GAPs.

## Live Verification

DuetOS reaches Google over a real connection:

1. e1000 link comes up.
2. DHCP OFFER + ACK acquire an IP.
3. DNS query for `www.google.com` resolves.
4. TCP connect to port 80 succeeds.
5. HTTP `GET /` returns a real response.

See [Live Internet Verification](Live-Internet.md).

## Shell Commands

The kernel shell exposes:

- `ifconfig` — list netifs + addresses
- `dhcp` — kick the DHCP client
- `route` — route table
- `netscan` — local scan
- `net <up|status|test|ipv6|nfs|print>` (admin) — `net test` is the
  end-to-end check; to reach one address use `ping <addr>`

See [Shell Commands](../reference/Shell-Commands.md) for the full list.

## Threading & Locking Model

- **Boot publication boundary:** scheduler bring-up and passive PCI enumeration
  complete before `NetStackInit`. That call parses the cached network boot
  configuration, initializes every protocol table,
  starts the TCP timer task, and finishes its built-in interface self-tests
  synchronously before `VirtioInit` or `drivers::net::NetInit` may publish an
  interface, start an RX worker, or begin DHCP. It cannot move ahead of the
  scheduler because `tcp::Init` creates the timer task.
- **RX:** each NIC driver has a kernel task that polls its RX ring and
  calls `NetStackInjectRx`, which copies the frame and hands it to the
  protocol demux. ARP / IPv4 / IPv6 dispatch, TCP reassembly, and UDP
  delivery all run in that task, not in an interrupt. RX code still must
  not sleep, as a rule, because it takes IRQ-save spinlocks and would
  stall the ring.
  The copy is the rule, not a convenience: drivers hand up their DMA
  buffer, which the device can write to until the driver reuses it, and
  the layers below read header fields more than once (firewall, checksum,
  demux). `InjectRxInternal` therefore copies each frame once, after the
  length checks, into a buffer on the RX task's stack (at most
  `kEthFrameMaxBytes` = 1514 bytes of the 128 KiB stack) and every parser
  reads only that copy; a driver need not copy again. Cost, measured as
  one `memcpy` on a 2.1 GHz Xeon build host: 2 ns for a 64-byte frame and
  17 ns for a 1514-byte one when the buffer is in cache, 16 ns and 200 ns
  when it is not (the first reader of a cold buffer pays those misses in
  any case). A full gigabit of 1514-byte frames (81,274 per second) costs
  0.14 % to 1.6 % of one core. Jumbo frames are refused before the copy.
- **Socket syscalls** (`SYS_SOCKET_OP`) run in the calling process's
  context. Blocking ops (`kSockOpConnect`, `kSockOpAccept`,
  `kSockOpRecvfrom`, `kSockOpResolveA`) park the thread on a wait queue;
  `kSockOpPollEvents` never blocks.
- The **socket pool** (`kernel/net/socket.cpp`) is guarded by one
  file-local `sync::SpinLock` taken IRQ-off, because the IRQ RX path
  (`SocketUdpDispatch`) and the process-context syscall path both touch
  it. It covers the pool array and the stats counters; it is never held
  across a scheduling point, so a blocking recv drops it, parks on the
  socket's wait queue with a bounded timeout, and re-tests.
- **Pool quota.** Every slot is charged to the process that asked for it
  (`SocketAllocForOwner`; accepted children are charged to the listener's
  process). One process may hold at most `kSocketPerOwnerCap` (128) of the
  256 slots, and the last `kSocketKernelReserve` (32) go only to kernel
  callers, so a program with `kCapNet` cannot stop drsh, RDP or DoQ from
  opening a socket. A Linux `socket()` / `socketpair()` refused at the
  per-process cap returns `EMFILE`, one refused by the shared pool
  `ENFILE`. Known limit: several cooperating processes can still fill the
  non-reserved share between them.
- The protocol-global **ARP cache**, **IPv4 / ICMP / IPv6 counters and ping
  transaction**, kernel **UDP binding table + stats**, **DHCP / DNS / NTP
  transaction records**, and **firewall state** use separate IRQ-save ticket
  locks. Those locks are deliberately never nested. A lock owns only its
  fixed table or record: packet parsing, socket dispatch, RX handlers, TX
  callbacks, interface operations, tick reads, logging, notifications, and
  scheduler waits all happen after it is released. Stats and table readers
  copy a complete snapshot under the owning lock.
- UDP dispatch snapshots a handler and pins its binding generation before
  the callout. Task-context unbind closes admission, drops the lock, and
  drains the snapshotted callbacks before the slot can be reused. DHCP,
  DNS, and NTP similarly snapshot an exact interface generation plus a
  monotonic transaction token, then revalidate both before committing a
  result. Interface teardown purges the exact ARP generation and clears
  matching protocol transactions before allowing a replacement binding.
- A socket slot is free for reuse as soon as `g_sock_lock` is dropped, while
  the close hooks (`SocketRegisterCloseHook`) run afterwards without a lock.
  A hook therefore gets the slot number and the socket's generation, and state
  kept per slot is dropped only when it was recorded for that generation:
  `sock_iocp.cpp` stores the generation with each completion-port and event
  binding (`SocketOwnedBy` reports it under the lock), so the close of an old
  socket leaves the bindings of the socket that took its slot, and a
  completion is posted only to a port bound by the socket that is there now.
  The loopback and AF_UNIX connect paths check the listener's generation in
  the same way after they dropped the lock.
- Wildcard TCP/UDP sockets retain the selected interface index after their
  first route decision. Explicitly bound source addresses are matched to the
  owning interface before publication; static UDP sends resolve the real next
  hop and never broadcast an off-subnet IP datagram.
- `ArpLookup` is copy-out only (`bool ArpLookup(u32, Ipv4Address, ArpEntry*)`
  under `g_arp_lock`, lockdep class `kLockClassNetArp`); the legacy
  two-argument internal-pointer overload has been retired so cache
  eviction cannot race a caller's dereference.
- TCP has its own locking and lifetime model; see
  [TCP State Machine → Known limits](TCP-State-Machine.md) for its current
  state rather than inferring it from the protocol-global locks above.
- **TLS / HTTP / cookies** run entirely in the caller's process context
  on top of a socket — they may block on socket reads and never run from
  IRQ.

## Capability Surface

- `kCapNet` — `SYS_SOCK_*`, raw socket, listen, connect.
- `kCapNetAdmin` — firewall edit operations (`FwAdd`,
  `FwRemove`, `FwToggle`, `FwSetDefaultPolicy`). Read access
  to the rule table and per-iface counters is unprivileged.

## Spoofing resistance

- **TCP ISN** is generated with an RFC-6528-style keyed hash over the
  connection 4-tuple plus a boot-seeded CSPRNG secret (`core::RandomU64`),
  not the old tick-seeded LCG — an off-path attacker can no longer predict
  the initial sequence number to forge in-window segments, while the
  per-4-tuple keying keeps `TIME-WAIT` old-duplicate monotonicity.
  (Security audit ML-02, CWE-330.)
- **DNS** now uses a random transaction ID and a random ephemeral source
  port per query, and `DnsOnUdp` validates the reply's source IP
  (resolver), source port (53), and destination port before accepting it —
  blind cache poisoning now requires guessing ~30 bits instead of zero.
  Concurrent/restartable callers use `DnsQueryReceipt` and the exact-result
  overload: the receipt carries both interface generation and monotonic query
  transaction, so a later answer can never satisfy an older caller. It also
  carries the owner (a PID, or `kDnsOwnerKernel`), and a receipt that can
  no longer get an answer reads back `superseded = true` so its caller stops
  waiting at once. Parallel lookups and the answer cache are described under
  [DNS lookups and cache](#dns-lookups-and-cache-netstackcpp-netdns_cachecpp).
  Every caller uses the receipt API. The browser's `ResolveHost` and the
  revocation fetcher share `net/dns_retry.h`: a superseded lookup is asked for
  again after 150 ms, at most four times, unless the resolver said that the
  name does not exist; the browser re-sends a silent query twice (1.2 s apart),
  then waits 5 s. The receipt-less `NetDnsQueryA(iface, ip, name)` / `NetDnsResultRead()`
  pair (which returned whichever query was latest, even another PID's) no
  longer exists, and the contract test fails if one is reintroduced.
  (Security audit ML-03, CWE-290.)
- **NTP** places a random cookie in the client transmit timestamp and
  accepts a response only when the server echoes it as the originate
  timestamp, in addition to matching the exact server, port, interface
  generation, and transaction token. `NtpQueryReceipt` gives callers the
  same fail-closed exact-result contract as DNS.
- **DHCP** accepts replies only on UDP 67→68 with Ethernet BOOTP type/length,
  the exact bound client MAC, transaction ID, interface generation, and a
  nonzero option-54 server identifier. An ACK is accepted only after REQUEST and
  must repeat the chosen OFFER's server identifier and `yiaddr`; an unsolicited
  or cross-offer ACK is dropped. A NAK counts only from the server that was
  asked, or from any server while rebinding.
- **IPv4-mapped IPv6 addresses** (`::ffff:a.b.c.d`, RFC 4291 2.5.5.2) are a
  notation inside the host: an AF_INET6 socket uses them to name an IPv4 peer,
  and such traffic travels as IPv4. `Ipv6HandleIncoming` drops an IPv6 packet
  from the wire whose source or destination is mapped (RFC 4942 2.2), for every
  next header. A sender can therefore not appear to a socket as an IPv4 host
  that the IPv4 firewall rules never judged.
- **Router Advertisements** are not authenticated, so `SlaacTable::ApplyRa`
  (`net/ipv6_wire.cpp`) limits what one can take away. Lifetimes of an address
  in use follow RFC 4862 5.5.3 (e): the valid lifetime is taken as advertised
  when it is above two hours or extends what is left; otherwise it is cut to
  two hours, or left alone when less than that remains. The preferred lifetime
  is always taken, so a withdrawn prefix is deprecated at once: source
  selection avoids a deprecated address while another one is preferred
  (RFC 6724 rule 3 before rule 8) and still uses it when nothing else is left.
  Among the good addresses, one on the destination's own prefix is taken for an
  on-link peer; for everything else the address comes from a prefix that the
  default router in use announced (rule 5.5), so traffic does not leave from a
  prefix which that router would not route back. Of several such prefixes the
  most recently announced one counts.
  The table holds five addresses per interface. Any advertisement may fill the
  first four places, and an address there stays until its valid lifetime ends.
  The fifth place takes the first preferred prefix of a default router's
  advertisement when none of the preferred prefixes in it is configured, so
  that senders who came first cannot keep the network's own router out. Only
  the address in that place can be replaced, by the next such advertisement;
  a sender with router lifetime 0 replaces nothing. The claim goes by the
  prefixes announced, not by the sender's address, which can be forged.
  `NetStackUnbindInterface` forgets the addresses, the default router and the
  neighbour cache of the interface (`Ipv6InterfaceReset`): what one network
  announced is not used on the next. GAP: no RA-Guard or SEND. What a
  host on the link can still do, with one or many source addresses:
  - fill the free places with invented prefixes of unlimited lifetime. A router
    heard after that gets one address, not one for each of its prefixes;
  - take the fifth place again after every advertisement of a router whose only
    address is there. That address goes and comes back, and connections on it
    break. Addresses in the first four places are not affected;
  - become the default router, deprecate addresses, or set the link MTU and the
    DNS servers, until the real router advertises its own value again.

  The fifth place also changes hands without an attacker when four other
  addresses are live and two or more default routers have no other address in
  the table: each of their advertisements then replaces the other's prefix.
  Revisit with router preference (RFC 4191).

## Operator Surface

The kernel shell exposes the firewall via a `firewall`
command (`firewall list / stats / add / del / toggle /
default / reset`) — see the Firewall page for syntax and
examples.

## Firewall (v0)

A static rule table in `kernel/net/firewall.{h,cpp}` runs at
two hook points:

- **Ingress:** `Ipv4HandleIncoming` consults the firewall
  after IPv4 header validation and drops a Deny verdict
  before any per-protocol dispatch.
- **Egress:** `IfaceTx` (the helper every TX site routes
  through) parses the IPv4 header, runs the firewall, and
  bumps `tx_dropped_firewall` on a Deny.

Rules are evaluated first-match-wins on the 5-tuple
`(direction, proto, src_prefix, dst_prefix, src_port_range,
dst_port_range)`. Default policies are configurable per
direction and default to Allow / Allow at boot so existing
DHCP / DNS / TCP smoke paths keep working without explicit
allow-list rules.

Rules, hit/stat counters, the denial ring, conntrack table, exception counts,
and toast rate-limit state publish through one IRQ-save firewall lock.
`FwEvaluate` obtains the tick before entering the critical section, commits a
verdict plus any conntrack/log record atomically, and releases the lock before
calling the desktop notification surface. Snapshot APIs copy bounded arrays
under the lock; they never expose live table entries.

## Per-interface Counters

`InterfaceCountersRead(iface_index)` returns a snapshot of
`{ rx_packets, rx_bytes, tx_packets, tx_bytes,
tx_dropped_firewall, tx_dropped_unbound }`. Counters are
bumped at `NetStackInjectRx` (rx side) and `IfaceTx` (tx
side). The Network Status app polls them for per-iface
throughput display.

## Known Limits / GAPs

- **IPv6 dual-stack, extension headers, wire NDP/TCP demux & HTTP/1.1 trailer hardening.**
  `kernel/net/ipv6.cpp` + `kernel/net/socket.{h,cpp}` support real `AF_INET6`
  sockets (Linux `AF_INET6=10`, Win32 `AF_INET6=23` `sockaddr_in6`), `::1`
  loopback UDP/TCP, dual-stack `::ffff:a.b.c.d` (`IPV6_V6ONLY`), wire IPv6 UDP
  TX/RX, ICMPv6 echo (every received ICMPv6 message is classified by
  `FwEvaluateIcmpv6` before processing, and the echo reply, NA and RS sends
  are classified on egress; the NS sent by `NdpResolveWithSolicit` is not
  evaluated because its verdict would always be Allow; NS/NA with hop limit 255 are always allowed, RS/RA/Redirect obey
  explicit `icmp` rules only), and bounded RFC 8200 extension header parsing
  (`Ipv6ParseExtensionHeaders`: Hop-by-Hop, Dest Options, Routing with
  RH0/non-zero `Segments Left` rejection, Fragment header drop/accounting).
  Wave 22 adds `kernel/net/ipv6_wire.{h,cpp}` (link-local EUI-64, RFC 4861
  NS/NA Neighbor Cache wired into `Ipv6HandleIncoming`, wire IPv6 TCP/UDP
  pseudo-header demux, `[net-ipv6-wire-selftest] PASS`) and HTTP/1.1 chunked
  trailer + redirect/NUL hardening (`kernel/net/http.{h,cpp}`,
  `shell_network.cpp`, `tests/host/test_net_ipv6_http_wave22.cpp`). Wave 23 added
  SLAAC (RS/RA/PIO), native IPv6 TCP TCBs and the HTTP/1.1 keep-alive pool /
  RFC 7234 cache; the socket layer drives IPv6 wire TCP since w3u-d2 (next
  bullet). MLD multicast and IPv6 fragment reassembly remain deferred.
- **Socket addressing and TCB ownership rules (w3u-d2, triage D-BS13..BS20).**
  UDP: `NetUdpDispatchTo` (stack.cpp) accepts a datagram only when it is
  addressed to the interface's unicast address, limited broadcast, the
  subnet's directed broadcast or multicast (anything while the interface has
  no address, for DHCP). A socket bound to a specific address takes only
  datagrams sent to that address, and a connected UDP socket takes only
  datagrams from its peer, on every path (wire IPv4/IPv6, loopback,
  IPv4-mapped). Local datagram sends (AF_UNIX, 127/8, ::1) larger than
  `kSocketDgramPayloadCap` (1500) fail with -EMSGSIZE and queue nothing. Wire
  sends larger than one frame (1472 bytes IPv4, 1452 IPv6) are fragmented on TX (`net/ip_fragment.h`: RFC 791 / RFC 8200
  Fragment header, 1500-byte link MTU, random fragment ID); only a datagram past the IP length field (65507 IPv4, 65527
  IPv6) gets -EMSGSIZE. The egress firewall classifies the real ports once on fragment 0 (IPv4: a bounded admission
  table admits the later fragments of that one datagram; a forged non-first fragment is denied; IPv6: one
  `FwEvaluateV6` for the whole datagram). GAP: no RX reassembly (inbound fragments are dropped) and no path-MTU
  discovery. IPv6 wire UDP uses an
  RFC 6724 source address and the NDP neighbour's MAC, or the RA default
  router's MAC for off-link destinations; with neither it returns
  -EHOSTUNREACH once a bounded solicit-and-wait (`Ipv6ResolveNeighbor`, `net/ndp_resolve.h`:
  3 Neighbor Solicitations, one retransmit timer each) gets no Neighbor
  Advertisement. A global destination is never assumed on-link (RFC 4943); an
  off-link one resolves the router. GAP: no pending-packet queue, so the first
  datagram after a miss waits inline in `connect`/`sendto` rather than parking.
  TCP: a port picked by bind() is the connection's source port. A pure IPv6
  listener (IPV6_V6ONLY or a native address) holds a `tcp::ListenV6` TCB; a
  dual-stack `[::]` listener holds an IPv4 TCB plus `Socket::tcb6`, both
  released on close and closed by `shutdown(SHUT_WR)`. When either half of a
  dual-stack listener retires with its interface, the whole listener stops
  listening and the surviving half is released. With an interface up,
  `listen()` fails (EINVAL) when either wire TCB is refused instead of
  returning a loopback-only listener. A loopback-bound listener holds no TCB,
  so the socket layer keeps its port exclusive itself: `listen()` fails when
  another IPv4-reachable listener already serves the port, and a wire
  listener cannot take a port a TCB-less listener serves. A stream socket that listens, is
  connected or holds a TCB refuses a further `connect()` / `listen()`, so no
  TCB is ever overwritten and leaked; an `AF_UNIX` stream socket refuses both
  the same way, so no pipe pair is lost either. `listen()` reports EINVAL as
  POSIX does, but the bool `SocketConnect{,V6,Unix}` result makes `connect()`
  report ENETDOWN / ECONNREFUSED instead of EISCONN (GAP). `SocketConnectV6` runs
  `tcp::ConnectV6` for non-loopback peers (GAP: the bound IPv6 address does
  not pin the source; IPv6 uses the first bound NIC because there is no IPv6
  route table). A blocking `accept()` parks on `SocketPollWaitQueue()` with a
  `SocketPollSequence()` check: a loopback client, a listener that closes, and
  (after `g_tcb_lock` release, through `tcp::SetAcceptWakeCallback`) an IPv4 or
  IPv6 child that hits `ESTABLISHED` all move the sequence before they wake. A
  blocking datagram receive parks on its socket's `read_wq` with `read_seq`
  the same way. A kill ends both with -4 (`tests/host/test_tcp_stream_wait.cpp`). DRSH writes are non-blocking, so a zero-window peer is
  cut off after `kWriteStallMaxTicks`. Tests:
  `tests/host/test_net_socket_w3u_d2.cpp`,
  `tests/host/test_security_pentest_hardening.cpp`.
- **`WSAEventSelect` / `WSAEnumNetworkEvents` /
  `WSAWaitForMultipleEvents` shipped** with a real producer
  side — `kSockOpPollEvents` (op 14 on `SYS_SOCKET_OP = 153`)
  reports the current FD_READ / FD_WRITE / FD_ACCEPT / FD_CLOSE
  bitmask per socket; event binding is kernel-direct
  (`kSockOpBindEvent`, op 15) and `WSAWaitForMultipleEvents` parks on the
  socket wait queues (`kSockOpWaitEvents`, op 16) with no polling sleep.
  **`WSAAsyncSelect` shipped** on
  the same producer: a lazily-spawned per-process poller thread in
  `ws2_32.dll` posts `wMsg` to the registered HWND via
  `SYS_WIN_POST_MSG` (one FD_* event per message, Winsock
  `WSAMAKESELECTREPLY` shape), with the real re-arm contract —
  FD_READ re-arms on `recv`, FD_ACCEPT on `accept`, FD_WRITE on a
  `WSAEWOULDBLOCK` send; FD_CONNECT is posted synchronously from
  the `connect` hook with the real error in the high word.
  `WSAAsyncSelect` / `FIONBIO` also put the socket in DLL-emulated
  non-blocking mode: `recv` / `send` / `accept` consult the poll
  bitmask first and fail fast with `WSAEWOULDBLOCK` (readiness is exact
  for wire TCP, loopback and UDP). **IOCP overlapped socket readiness/completion
  shipped** through `kernel/subsystems/win32/sock_iocp.{h,cpp}`;
  zero-copy `AcceptEx` / `TransmitFile` / RIO remain out of scope.
- **TCP congestion control: CUBIC (Reno-floored) + full SACK
  recovery + ECN.** CUBIC (RFC 9438) is the default CA with a NewReno
  floor and per-TCB kill switch; RFC 6675 SACK fast recovery and the ECN
  data plane both route reductions through the same CA hooks. A BBR v1
  state machine exists but cannot be selected and has no pacer; every
  connection uses CUBIC. See the [Roadmap](../reference/Roadmap.md) and
  [TCP State Machine](TCP-State-Machine.md#known-limits--gaps-v1) for the
  v1 GAP list.
- **No TCP Fast Open (RFC 7413).** Middlebox interference (~6%
  of paths drop SYN-data) plus disabled-by-default at major
  CDNs (Cloudflare, Fastly, Google Frontends) means the
  cost/benefit doesn't pencil. Deferred indefinitely; QUIC 0-RTT
  is the modern replacement.
- Conntrack and the recent-denial log ring (`kFwLogCap = 32`) have
  landed; see [Firewall Roadmap](Firewall-Roadmap.md) for the live
  state machine and capacity. Default-deny inbound is still off by
  policy choice (Allow by default), not by missing infrastructure.

## Troubleshooting

- **No IPv4 address** — check `ifconfig` for a link-up netif. For DHCP, run
  `dhcp` to re-kick the client. For static boots, verify the selected
  `net.static-iface` matches the driver's published slot and inspect the boot
  log for an invalid-config warning. `kSockOpGetLease` (op 13) returns the
  active DHCP, static, or driver-provided IPv4 state and records the source in
  byte 31 of its fixed 40-byte result.
- **DNS resolves but TCP connect hangs** — confirm a route exists
  (`route`) and that no firewall Deny rule is shadowing the egress;
  `firewall log` lists recent denials with the matched rule index.
- **HTTPS fails where HTTP works** — a handshake refused with "no cert
  verifier installed" means the `tls_socket` caller did not call
  `TlsSocketSetVerifier` first; only the browser installs one today, on
  its first HTTPS use. Cert-chain rejects for unsupported algorithms fail
  closed (see the TLS Client Known Limits).
- **A socket reports readable but recv returns 0** — that is a peer FIN /
  `FD_CLOSE`; re-check `kSockOpPollEvents` (op 14) for the `FD_CLOSE` bit.

## WireGuard UDP transport (`net/wireguard_udp.cpp`)

`wg_udp::WgUdpStart(l2_iface, wg_iface)` binds the WireGuard interface's listen port through
`NetUdpBindRx`, queues datagrams in a 16-slot ring (`net/wg_udp_ring.h`, drops counted when full or
oversize) and drains them on the `wg-worker` task into `wireguard::InputDatagram`; the worker also
runs `ServiceTimers` once a second. TX resolves the next hop with `NetResolveIpv4Destination` and
sends with `NetUdpSendOuter` (the one UDP send that is never offered to the egress hook) from the
worker or the `WgUdpSendInner` caller, never the RX task. Off by default: no port is bound until
Start succeeds (and the worker task exists), and the binding is released (never an unrelated
service's) on Stop or when the interface is destroyed (the worker compares
`wireguard::InterfaceGeneration`). After a stop the hook stays installed as a fail-closed hold on
the former AllowedIPs until `wg unblock` or the next start. Cookie DoS defence: the worker drives `SetUnderLoad` from ring
occupancy with hysteresis (on at 12 queued or any full-ring drop, off at 4). The worker handles at
most 8 datagrams per pass and still runs timers and egress every pass.

Stack integration: `NetStackSetIpv4EgressHook` is called by the UDP, ICMP echo, ICMP echo-reply and
TCP builders with the finished IPv4 packet. The WireGuard hook claims packets whose destination a
peer owns (AllowedIPs), except limited-broadcast and 224.0.0.0/24 destinations
(`IsTunnelExemptIpv4`; there is no exemption for the transport's own datagrams, which never reach
the hook because they leave through `NetUdpSendOuter`), queues them and returns; the worker clamps SYN MSS, then `SendInner`.
Inbound decrypted packets reach `NetStackInjectIpv4`, which wraps them in a synthetic Ethernet frame
for the normal IPv4 RX path.

## Name resolution (`net/name_resolver.cpp`, `net/name_resolver_kernel.cpp`)

Every kernel A lookup asks the system resolver (`NetDnsRouteFor`, whose hook
`resolver::ResolverInit` installs at boot) where the name goes before a packet is built: kernel
callers (browser, `wget`, `nslookup`, revocation fetches, the net smoke) in `NetDnsQueryA`, program
lookups (the DNS syscall) once per lookup in `NetDnsResolveA` (`net/dns_resolve.cpp`), the only
place that may call `NetDnsQueryRouted`. `tools/test/check-resolver-wiring.sh` pins the wiring.

1. An IPv4 literal is answered with no packet.
2. `*.local` goes to a one-shot mDNS query (RFC 6762 5.1): UDP to 224.0.0.251:5353 at
   01:00:5e:00:00:fb from an ephemeral port, no flags. It is never sent to the unicast resolver.
   The answer is accepted only from a source address inside the interface's own subnet (an
   interface with no known prefix accepts none), source port 5353, to exactly that port, with the
   query ID and question checked and the cache-flush bit masked; while the query is outstanding
   that one on-link reply is exempt from the ingress default policy (it comes from the responder's
   unicast address, so connection tracking cannot match it). An off-link source gets neither the
   exemption nor a hearing. `resolver mdns off` sends `.local` to DNS instead.
3. With DoQ on (`resolver doq on IPV4 HOST [PORT] [fallback]`, default port 853), the lookup runs
   an RFC 9250 DNS-over-QUIC exchange (`kernel/net/doq.{h,cpp}`) over an ephemeral connected UDP
   socket (zero listening sockets) using real QUIC v1 Initial, Handshake, and 1-RTT packet
   protection (`kernel/net/quic.{h,cpp}`) and the TLS 1.3 QUIC CRYPTO-frame handshake
   (`kernel/net/tls13.{h,cpp}` with ALPN `"doq"`, mandatory `quic_transport_parameters` CID
   validation, RFC 9001 level checks, and `x509::Verify` against `HOST` using
   `time::RealtimeUnixFloored()`, so DoQ verifies certificates from boot without waiting for the
   browser). Off by default and strict by default: a transport, TLS, or certificate failure refuses
   the lookup rather than falling back to UDP/53; `fallback` opts into UDP/53 fallback. Valid
   negative answers are final. Takes precedence over DoH when both are enabled; shares the
   single-in-flight re-entrancy guard with DoH so nested lookups never recurse or leak to UDP/53.
4. With DoH on (`resolver doh on IPV4 HOST [PORT] [fallback]`), the lookup is an RFC 8484 POST over
   `tls_socket` to the given bootstrap address, verified against `HOST`. Off by default and strict
   by default: a transport failure refuses the lookup rather than falling back to UDP/53;
   `fallback` opts into that. A valid negative answer is final. One encrypted exchange at a time; a
   lookup the TLS layer makes during the exchange (revocation) is refused under the strict policy.
5. Otherwise the plain UDP/53 query.

The mDNS responder (`net/mdns_service.cpp`) is a separate, opt-in listener: `resolver mdns respond
on [LABEL]` binds UDP 5353 and answers for `LABEL.local` (default `duetos`) with the interface
address; multicast for a 5353 query, unicast with no cache-flush bit and a 10 s TTL cap for a
legacy query from an on-link host, nothing for an off-link source, at most 8 replies a second.
Policy changes and the responder need the admin role; `resolver status` and `resolver lookup NAME`
do not. Host tests: `test_net_doq` (QUIC Handshake/1-RTT protection, TLS 1.3 QUIC CRYPTO seam,
RFC 9250 loopback + adversarial negatives with real X.509) and `test_net_resolver_stack` (real
stack with real UDP/QUIC/TLS-1.3/X.509 DoQ, mDNS, and scripted-TLS DoH).

GAP: A records only on the system resolver hook (no AAAA path in `NetDnsQueryA`, though
`doq::DoqResolve` supports `DohRecordType::AAAA`); the DoH connection fails closed until a TLS
verifier is installed (today only the browser installs one, so DoH works after the browser has
started); the mDNS querier takes the first answer and does no conflict handling; the responder does
not probe or announce and sends with the default IP TTL instead of 255. DoQ uses one short-lived
QUIC v1 connection per query (`DOQ_NO_ERROR` close on completion) with no 0-RTT, Retry, key-phase
rotation, or connection migration; live internet DoQ interop against a public resolver is PROOF
pending (see Design Decisions).

## DNS lookups and cache (`net/stack.cpp`, `net/dns_cache.cpp`)

Plain DNS lookups (step 5 above) run in `kDnsSlots = 8` query slots, each with its own random port
and transaction id.

- **Identical lookups share a query.** Every principal gets its own receipt, and only its owner can
  read it. This also keeps one id and port per question, so asking repeatedly gives a forger no more
  chances (RFC 5452 5). A lookup repeated after 1 s without an answer sends the same packet again.
- **Fairness.** No process can end another principal's lookup. A process waits for at most 4 names;
  the fifth replaces its oldest lookup that nobody else waits for. If others wait for all four, the
  process leaves the oldest and that query stays on the wire for them. Processes keep at most 6
  slots busy together and hold 7 of the 8 places on one query, so the kernel's own lookups
  (certificate revocation among them) always get in. When that share is used up, a further process
  lookup gets `Busy` instead of pushing one out. `NetDnsResolveA` (`net/dns_resolve.h`, behind
  `kSockOpResolveA`) then sleeps until some lookup is decided or given up (`NetDnsPlaceWait`; a
  cancel signals too), looks again every 100 ms for a place that freed without an event, and
  returns -EAGAIN when its 3 s are over. The 3 s start once the policy has decided: with DoH or DoQ on, up to 5 s for a turn and then
  the exchange itself come first (DoQ gives up on a silent server after 3 s, DoH on a connected one
  after 30 s), so a dead encrypted server with `fallback` still leaves the plain query its full
  wait, and an address found late is still returned. What is left: two processes that keep six
  threads between them asking for names nobody answers can hold all six places and so delay or fail
  other processes' lookups for as long as they go on, but not the kernel's. With DoH or DoQ on there
  is a tighter limit: all lookups that go there take turns on one encrypted exchange, in no order
  and without a share per process, so one program that keeps asking slow names can delay or fail the
  lookups of all others, the kernel's included (after 5 s without a turn: plain DNS with `fallback`,
  else refused, which a program sees as "host not found", not as "try again"). One process alone holds at most four; a fifth name pushes out its own oldest
  lookup, which asks again after 100 ms, 400 ms and 1.6 s. The name-resolution policy
  (`NetDnsRouteFor`) is asked once per program lookup, not per retry, so counters and encrypted
  exchanges are per lookup; a policy changed meanwhile applies from the next lookup on. The browser
  and the certificate revocation check repeat `NetDnsQueryA` instead, and each repeat asks the
  policy again.
- **Ports.** A lookup never draws a port whose UDP binding still exists, also not one that is just
  being given back: it would share that binding and lose it.
- **A lookup ends with its last waiter.** Receipts are counted per principal. `NetDnsQueryCancel`
  gives one back, and when nobody else waits, the query leaves the wire and its place is free at
  once. `DnsQueryHold` does that on every way out of a wait; a killed thread unwinds its system call
  and so runs it too. Asking again with the older receipt still in hand keeps the query, its id and
  its port. The 10 s life of a query is only a backstop, and an expired one counts for nobody.
- **Waiting.** `NetDnsResultWait` parks until the lookup is decided instead of polling every tick.
- **"No such name"** (RCODE 3, or no A record, with AA or RA set) ends the wait at once:
  `superseded` with `no_such_name`.
- **Server failure.** SERVFAIL or REFUSED from the resolver we asked, after the same source, port, id
  and question checks as an answer, ends the wait with `server_failed`. It says nothing about the
  name and is not cached. mDNS ignores it: one host of many cannot speak for the others.
- **Windows names for it.** `gethostbyname` and `getaddrinfo` map -EAGAIN and -ETIMEDOUT to
  WSATRY_AGAIN and the rest to WSAHOST_NOT_FOUND; `DnsQuery` returns DNS_ERROR_RCODE_SERVER_FAILURE,
  ERROR_TIMEOUT or DNS_ERROR_RCODE_NAME_ERROR. WinHTTP and WinINet map -ETIMEDOUT to their timeout
  error (12002) and the rest to "name not resolved" (12007).

`DnsCache` keeps 128 names with up to 4 addresses that take turns. An entry belongs to a lower-case
name, a resolver, and one generation of one interface. It is filled only by `DnsOnUdp`, after the
source, port, id and question checks, with the addresses of the asked name or its CNAME chain; other
records in the message are ignored. The TTL is the shortest of the chain, clamped to 5 s to 1 h; 0
is not cached; "no such name" lasts 5 s. mDNS, DoH and DoQ answers are never cached, and the cache
is consulted only after the policy chose plain DNS, so it cannot answer around strict DoH.

It is emptied by a new DHCP lease, a leased address that is dropped, an interface unbind, any
`resolver` policy change, a change of login session (checked at the next lookup or `resolver
cache`), and `resolver flush`. A renewed lease keeps it while address, router and DNS server stay
the same. A query on the wire at that moment still
reaches its caller but is not cached. `resolver cache` lists the names; both commands need the admin
role, because the names tell which sites other users visited. Processes share the cache, so a
process with network access can tell by timing that a name was looked up recently, not by whom.

A successful forgery now lasts up to the TTL cap instead of one lookup. The checks a forger must
pass are unchanged; `net_dns_cache` covers wrong source, port, id, question and late replies.

## RDP listener (`net/rdp_listener.cpp`, `net/rdp_listener_service.cpp`)

Off by default. `rdp listen start [PORT] [--external]` (admin) binds TCP 3389 or `PORT`, mints a
32-byte access key and prints it once; `rdp listen stop` closes it and drops the client; `rdp
status` shows the transport line. Loopback peers only unless `--external`. One client at a time
(there is one global RDP session).

A connection starts with a DuetOS pre-handshake: the server sends `DRDP`, a version byte and a
32-byte nonce; the client answers HMAC-SHA256(access key, label || nonce). Nothing reaches the RDP
session before that verifies; five failures in a row (a silent client counts) lock the listener
for 30 s. After it, the stream is the RDP PDU stream of `rdp_server.cpp`: X.224, MCS, channel
joins, then the listener activates the session, which still requires that an admin ran `rdp init`
and `rdp bind` on an unlocked, verified login session. Fast-path input is injected as
remote-tagged key events (`kKeySourceRemote`) and relative mouse packets; framebuffer changes go
out as tile envelopes when the framebuffer is 32-bpp and matches the session geometry.
Host tests: `test_net_rdp_listener` (real socket layer and session), `test_pkg_rdp_ops_wave22`
(shell verbs and the status line).

GAP: no transport encryption or integrity after the pre-handshake (there is no server-side TLS),
so stock clients (mstsc, FreeRDP) cannot connect and SSL/HYBRID requests get RDP_NEG_FAILURE; an
on-path attacker can read or hijack an authenticated session, so `--external` belongs on a trusted
link only. Tile output is the DuetOS tile codec, not MS-RDPBCGR bitmap updates.

Without `--external` the listening socket is bound to 127.0.0.1, so no wire TCB exists and a LAN
host gets no SYN-ACK; the accept-time peer check (`refused_external`) stays as a second gate. Only
`--external` binds the wildcard address. `test_net_rdp_listener` covers both with a wire TCP peer.

GAP: there is no tunnel netif, so the inner source address is the NIC's address; the remote peer's
AllowedIPs must include it. Inner packets over 1420 bytes (a full 1500-byte segment) are dropped and
counted (`egress_failed`); only SYN MSS clamping avoids them for TCP. IPv6 inner traffic is not
routed. DHCP and ARP never enter the hook. Operator surface: `wg status | new PORT | peer ... |
up IF | down | del IF` (see [WireGuard](WireGuard.md)).

## Related Pages

- [TCP State Machine](TCP-State-Machine.md) — TCB layout, RFC-793 state
  diagram, retransmit + reassembly + congestion-control internals.
- [Networking Drivers](../drivers/Networking-Drivers.md)
- [Live Internet Verification](Live-Internet.md)
- [SMB2 Client](SMB2-Client.md) - SMB2/3 VFS client: signing, negotiate validation
- [Win32 PE Subsystem](../subsystems/Win32-PE-Subsystem.md) — `ws2_32`
  end of the stack
- [Linux Networking Port Opportunities](../advanced/Linux-Networking-Port-Opportunities.md)
