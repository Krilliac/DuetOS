# TCP v1 State Machine

> **Audience:** Net stack hackers, socket-layer authors
>
> **Execution context:** Kernel — segment dispatch from the NIC
> driver's RX task; timer task runs every 50 ms while a connection exists
>
> **Maturity:** v1 — full RFC-793 state machine + per-TCB retransmit
> + sliding window + out-of-order reassembly + full SACK (RFC 2018
> RX + RFC 6675 sender recovery) + CUBIC (Reno-floored) + AccECN
> (RFC 9768) with classic ECN (RFC 3168) fallback.

## What lives here

`kernel/net/tcp.{h,cpp}` and its sibling TUs (`tcp_segment.cpp`,
`tcp_timer.cpp`, `tcp_cubic.cpp`, `tcp_sack.{h,cpp}`,
`tcp_selftest.cpp`, `tcp_internal.h`) host the in-kernel TCP
implementation. There is **one** TCP stack in DuetOS;
every caller — kernel shells, native syscalls, Linux subsystem,
Win32 subsystem, DRSH — reaches it through `net/socket.h` or
directly through the `duetos::net::tcp::` namespace.

The v0 single-slot machine that used to live in `kernel/net/stack.cpp`
is gone. The wiki/reference/Design-Decisions.md log records the
choice to replace it with a TCB-table machine rather than scaling
the slot count.

## TCB layout

A TCB (transmission control block) holds the per-connection state:

| Field | Purpose |
|---|---|
| `state` | RFC-793 lifecycle marker. See state table below. |
| `iface_index`, `local_ip`/`port`, `peer_ip`/`port`, `peer_mac` | Identity. |
| `iss`, `irs` | Initial seq numbers. |
| `snd_una`, `snd_nxt`, `snd_wnd` | Send-side bookkeeping. |
| `rcv_nxt`, `rcv_wnd` | Receive-side bookkeeping. |
| `mss_send`, `snd_wscale`, `rcv_wscale` | Negotiated options. |
| `peer_supports_timestamps`, `ts_recent` | RFC-7323 timestamps. |
| `cwnd`, `ssthresh`, `dup_acks`, `in_fast_recovery` | Congestion control (CUBIC with Reno floor; `cubic.*` holds the RFC 9438 state). |
| `sack_high`, `sack` | RFC 6675 sender scoreboard: highest SACKed edge + hole list / HighRxt / RecoveryPoint (`tcp_sack.{h,cpp}`). |
| `ecn_ok`, `peer_ce_pending`, `sent_cwr`, `ecn_react_seq` | RFC 3168 ECN: negotiation result + CE→ECE echo obligation + one-shot CWR + once-per-window reduction mark. |
| `srtt_ticks`, `rttvar_ticks`, `rto_ticks`, `retries` | RFC-6298 RTT estimator. |
| `rtx_deadline`, `timewait_deadline`, `delack_deadline`, `keepalive_deadline` | Timer fields, all in scheduler ticks. |
| `sndbuf`, `rcvbuf`, `rtx_queue` | Heap-allocated buffers; `rcvbuf_cap` is the size of the receive ring. |
| `oo_ranges`, `oo_count`, `oo_newest` | Out-of-order runs already stored in `rcvbuf`. |
| `read_wq`, `write_wq`, `connect_wq`, `accept_wq` | Wait queues for blocking I/O. |
| `event_seq` | Bumped before every wake of the first three queues; survives reuse of the slot. |
| `backlog_ring` | Listener-only: queue of accepted children. |

A TCB slot holds metadata only. The data buffers (`sndbuf`, `rcvbuf`,
`rtx_queue`) are heap-allocated lazily — a fresh TCB without traffic
costs nothing beyond its slot. With both buffers at their first size
plus the rtx queue, a TCB uses about 88 KiB of heap; the receive ring
can grow to `kRcvBufMaxBytes` (512 KiB).

The table holds `kTcbCap = 256` slots, indexed via a 64-bucket hash
on `(iface, local_ip, local_port, peer_ip, peer_port)`. Listeners
are excluded from the hash and live in a separate linear scan.

`TcbId` is a 64-bit handle that packs `(generation << 16) | (idx + 1)`.
The generation bumps on every allocation/free, so stale handles can't
resurrect a freed slot. A socket may keep the id of a connection that ended
long ago, and remote peers decide how often a slot is reused, so the
generation is wide enough (48 bits) not to come round.

## State table

```
CLOSED ─SYN(active)──> SYN_SENT
        SYN(passive)─> SYN_RCVD ───────────┐
                                            │
SYN_SENT ─SYN+ACK──> ESTABLISHED  <──ACK── ┘
                       │
                       │ user Close()    peer FIN
                       ▼                   ▼
                    FIN_WAIT_1         CLOSE_WAIT
                       │                   │ user Close()
                       │ ACK               ▼
                       ▼                LAST_ACK
                    FIN_WAIT_2             │ ACK
                       │                   ▼
                       │ peer FIN       CLOSED
                       ▼
                    TIME_WAIT
                       │ 2 * MSL
                       ▼
                    CLOSED
```

Simultaneous close: `FIN_WAIT_1` + peer FIN → `CLOSING` → `TIME_WAIT`.
Simultaneous open: `SYN_SENT` + peer SYN → `SYN_RCVD` → `ESTABLISHED`.

### Destination address

TCP answers only for the interface's own address. `OnSegment` gets the
destination from the IPv4 header and drops a segment for any other address
(another host, broadcast, multicast, or an interface that has no address yet)
without a reply. The ingress firewall judges a packet by that same address, so
a rule for our address covers everything TCP accepts. IPv6 makes the same check
in `Ipv6WireDstAllowedOnInterface`, which knows the interface's IPv6 addresses
only: the IPv4-mapped form of our IPv4 address is not accepted from the wire.

### Handshake acknowledgements

Our SYN is the only thing in flight in `SYN_SENT` and `SYN_RCVD`, so the
only acceptable acknowledgement is `ack == snd_nxt` (`iss + 1`). Any other
ACK is answered with `<SEQ=SEG.ACK><CTL=RST>` and the half-open TCB is left
as it was (RFC 9293 3.10.7.3 and 3.10.7.4). An old duplicate or a blind
SYN+ACK therefore cannot open the connection.

### Which segments may change a connection

`DeliverSegment` checks the sequence number first (`SegmentSeqAcceptable`),
then the ACK (`SegmentAckAcceptable`). In a synchronized state the ACK must lie
in `[snd_una - max window, snd_nxt]` (RFC 5961 section 5): an older ACK in that
range is normal for reordered data. Only a segment that passes both moves the
peer MAC, `ts_recent` or the keep-alive state, or delivers data or a FIN. One
without an ACK flag is dropped in silence. One with an unacceptable ACK is
answered with our current state, at most ten times in five seconds per
connection, so two ends that disagree cannot answer each other for ever.
`tcp::Stats` counts these drops: `dst_not_ours`, `ack_missing`,
`ack_unacceptable` and `ack_replies_suppressed`.

### Close, the deferred FIN, and leaving the FIN states

- **The FIN is queued behind unsent data** (RFC 9293 3.10.4). `Close()`
  and the last `Release()` only set `tx_closed` and call
  `DrainSendBuffer`. The TCB stays `ESTABLISHED` / `CLOSE_WAIT` until
  `sndbuf` is empty; `DrainSendBuffer` then sends the FIN at `snd_nxt`
  and moves to `FIN_WAIT_1` / `LAST_ACK`. The FIN also needs one byte
  of peer window; behind a zero window the persist timer probes until
  the peer reopens it (a waiting FIN counts as queued data).
- **Only an ACK of the FIN retires it.** In `FIN_WAIT_1`, `CLOSING` and
  `LAST_ACK` the FIN is the last sequence number (`snd_nxt - 1`), so the
  state advances only when `ack == snd_nxt`. An ACK of the last data
  byte leaves the state alone and re-arms the FIN retransmit, which the
  timer runs in all three states.
- **Orphans are bounded.** Once nobody holds a reference (`refs == 0`)
  and the TCB is closed, a zero-window persist is capped at
  `kMaxRetries` probes, and `FIN_WAIT_2` at `kFinWait2OrphanTimeoutMs`
  (60 s, as Linux `tcp_fin_timeout`). Either limit sends a RST and frees
  the slot (RFC 6429). A referenced socket keeps probing as long as the
  peer answers (RFC 1122 4.2.2.17).

### Accept queue

A child joins its listener's accept ring once its handshake
completes. `AcceptNonblocking` / `AcceptNonblockingV6` / `BacklogCount`
treat `ESTABLISHED` **and** `CLOSE_WAIT` children as acceptable, so a
peer that sends data and FIN before `accept()` still hands over its
bytes and then EOF. A queued child found in any other live state is
reset and dropped when popped, never left holding a slot.

### Blocking connect, send and recv

Blocked callers park on the connection's own wait queue; nothing polls
per tick. The socket loop takes a `StreamWait` snapshot
(`RecvWaitSnapshot` / `SendWaitSnapshot`: queue + `event_seq`), makes the
non-blocking attempt, re-checks its own conditions (socket closed, shut
down, receive timeout), then calls `StreamWaitPark`. The scheduler
compares `event_seq` under its lock, so an event that lands between the
attempt and the park ends the wait at once. `SignalTcb` is the only place
that wakes these queues: data, FIN, ACK room, reset, TIME_WAIT, slot
teardown, and (through `WakeStreamWaiters`) a local shutdown or the last
close of the socket. `event_seq` is never reset, so a reader whose slot was
freed and handed to another connection wakes, finds its `TcbId` dead and
returns. One park lasts at most `kStreamParkMaxTicks` (10 s), below the
hung-task threshold. A killed task gets `Cancelled` and unwinds with
`-EINTR`. `connect` counts any state from `ESTABLISHED` on as success, so a
server that answers and closes at once is not reported as a timeout.

Measured with `bench tcp` on an 8 MiB download (QEMU WHPX, user
networking, release-lab build): 1.7 MiB/s with one-tick sleeps, about
9 MiB/s with event waits.

### Loopback listeners and martians

- A socket bound to 127/8 (or `::ffff:127/8`) never gets a wire TCB:
  `SocketListen` only marks it listening and the loopback
  short-circuit in `SocketConnect` serves it.
- `OnSegment` matches a listener only if it is bound to the wildcard or
  to the interface address; a SYN for a listener bound elsewhere gets a
  RST like a closed port.
- `Ipv4HandleIncoming` drops packets with a 127/8 source or destination,
  and the ethertype dispatch drops IPv6 packets with `::1` or
  `::ffff:127/8` in either address, before the firewall or any
  transport (RFC 1122 3.2.1.3(g), RFC 4291 2.5.3). Once-WARN plus DEBUG
  detail. See the
  [Design-Decisions entry](../reference/Design-Decisions.md).

## Segment dispatch

```
NIC RX ──> NetStackInjectRx ──> Ipv4HandleIncoming
                                       │
                                       ▼
                         tcp::OnSegment(iface, mac, src, dst, hdr, len, ecn)
                                       │
                                       ▼  dst is our address?  ── no ──> drop, no reply
                                       │ yes
                                       ▼  exact 5-tuple match?
                            ┌──────────┴──────────┐
                          yes                    no
                            │                     │
                            ▼                     ▼
                       Deliver to TCB        SYN to listener?
                            │            ┌────────┴────────┐
                            ▼          yes                 no
                       state machine     │                  │
                                         ▼                  ▼
                                  HandleListenSyn       send RST
```

## Sliding window

The receive window is the free space of the receive ring
(`rcvbuf_cap - rcvbuf_count`). We offer a shift of 4 on every SYN and
answer it on a SYN+ACK only to a peer that offered the option; the shift
applies once both sides have sent it (`rcv_wscale`), and never to the
window field of a SYN. A peer without the option gets at most 65535
bytes, unscaled. The right edge never moves back, except for the up to 15
bytes that the shift rounds away (RFC 7323 2.4); acceptance uses the
exact window.

The ring starts at 32 KiB (`kRcvBufBytes`) and doubles, up to 512 KiB
(`kRcvBufMaxBytes`; 64 KiB without scaling). Once per round trip
`RcvGrowthTarget` checks what the reader took: at least half the ring
means the reader keeps up and the window is the limit. The round trip is
`srtt_ticks` when our own data gave a sample, else the handshake's. An
idle or slow reader never grows, so a peer cannot make the ring grow by
sending alone. All growth together stays under
`kRcvGrowthBudgetBytes` (8 MiB); beyond it, or when the heap is out, a
connection keeps the ring it has. The swap copies the bytes in use,
out-of-order runs included, under `g_tcb_lock` with interrupts off: little
with a reader that keeps up, 256 KiB at worst on the last doubling, and at
most four times per connection.

Measured with `bench tcp`, 4 MiB with 50 ms of added delay (QEMU
`filter-buffer`): 546 to 562 KiB/s with the fixed 32 KiB ring, 1077 to
1090 KiB/s now. QEMU user networking answers our SYN with an MSS option
only, so that is the 64 KiB unscaled limit; windows above it are covered
by the host test `tcp_rwin_scale` alone, not by a live run.

The sender's effective window is `min(snd_wnd, cwnd) - in_flight`;
`DrainSendBuffer` slices data out of `sndbuf` into the rtx queue under
this cap.

A read sends a window update when it opened at least one segment and
either the window the peer knows is below half the ring or the step is at
least a quarter of it. Smaller steps travel on the next ACK.

## Retransmit

`rtx_queue` holds at most `kRtxQueueMax = 16` in-flight segments.
Each segment carries its send seq and timestamp. The timer task walks
every TCB every 50 ms; when `now >= rtx_deadline`:

- Flush the SACK scoreboard (`SackOnRto` — RFC 2018 §8: the receiver
  may have reneged, so every `sacked` bit and hole is untrustworthy).
- Collapse `cwnd` to `mss_send`; `ssthresh` comes from the CA hook
  (CUBIC beta when enabled, `(snd_nxt - snd_una) / 2` RFC-5681 §4.2
  otherwise).
- Double `rto_ticks` (bounded by `kMaxRtoMs = 60_000`).
- Resend the lowest-seq unacked segment.
- Increment `retries`; once `retries > kMaxRetries = 7`, the TCB
  sends a final RST and tears down.

RTT samples come from the RFC-7323 timestamp echo: when an ACK
carries `tsecr`, we compute `now - tsecr`. Karn's algorithm is
honoured by ignoring samples on retransmitted segments (the
timestamp echo guarantees this — a peer ACK only echoes a tsval we
sent without a retransmit).

## Congestion control: CUBIC (Reno-floored) + SACK / ECN reactions

Slow-start while `cwnd < ssthresh`: `cwnd += mss_send` per ACK. In
congestion avoidance, CUBIC (RFC 9438, integer-only port of Linux
`tcp_cubic.c` in `tcp_cubic.cpp`) computes the window, floored to
the NewReno candidate via `max(cubic, reno)`; `cubic.enabled` is the
per-TCB kill switch back to pure NewReno.

Fast retransmit fires on the third duplicate ACK. What happens next
depends on the SACK scoreboard (`tcp_sack.{h,cpp}`):

- **SACK recovery (RFC 6675)** — when the scoreboard holds holes
  (the peer negotiated SACK and sent blocks), the episode is
  pipe-driven: `ssthresh` comes from the CA hook (CUBIC beta or Reno
  halving), `cwnd` holds at `ssthresh`, the first presumed-lost
  segment is retransmitted immediately (§5 step 3), then
  `SackRecoveryTransmit` keeps sending — `NextSeg()` holes first,
  new data second — while `cwnd − SetPipe() ≥ SMSS`. Partial ACKs
  (below `RecoveryPoint`, §5.1) keep the episode open, trim covered
  holes and re-run the loop without growing `cwnd`; the episode ends
  when the cumulative ACK reaches `RecoveryPoint`.
- **NewReno fallback** — without SACK information:
  `cwnd = ssthresh + 3 * mss_send`, retransmit the oldest unacked
  segment, inflate `cwnd` by one MSS per further dup-ACK, exit on
  the first advancing ACK (the pre-SACK behaviour, unchanged).

**ECN (RFC 3168)** is a third congestion signal: an inbound ECE on an
`ecn_ok` connection routes through the same CA hooks (CUBIC beta /
Reno halving) but retransmits nothing; `ecn_react_seq` limits the
reaction to once per window of data, and the next outbound data
segment announces CWR. Outbound data segments carry ECT(0) in the IP
TOS ECN field; an inbound CE mark schedules the ECE echo on every
ACK until the peer's CWR arrives. That is the classic path: the SYN
offers AccECN (AE+CWR+ECE), an AccECN peer gets RFC 9768 feedback, an
RFC 3168 peer answers ECE only, and a peer that clears the bits gets no
ECN. Inbound ECN reactions
(`peer_ce_pending`, CWR retirement, and `EcnOnEce`) are gated behind
both the RFC 793 §3.9 / RFC 9293 §3.10.7.4 sequence-number
acceptability check (`SegmentSeqAcceptable`) and `AckInWindow` so
spoofed out-of-window ECE/CE segments cannot collapse `cwnd` or forge
ECE-echo obligations.

## Out-of-order reassembly

Out-of-order data goes straight to its final place in the receive ring:
everything inside the window has a slot there, because the window never
exceeds the free space. The TCB remembers only the runs, sorted and
merged, in `oo_ranges[kReassRangesMax = 32]` (8 bytes each), so a peer
cannot make us allocate by sending gaps. `DeliverPayload` trims a segment
to the window on both sides, then either records a run or advances
`rcv_nxt` over the data and every run it reaches. A segment that would
need a 33rd run is dropped and counted in `reass_drops`.

Out-of-order data, and data that fills a gap, is acknowledged at once
(RFC 5681 4.2). One lost segment therefore costs one retransmit.

## Options

| Option | Negotiated on | Honoured by v1? |
|---|---|---|
| MSS (RFC 879) | SYN | Yes — caps `mss_send`. Data segments carry at most `mss_send` minus the 12 timestamp bytes when timestamps are on (RFC 6691 / RFC 9293 3.7.1); SACK blocks and the AccECN option shrink to the frame room left, so every frame fits 1514 bytes and a retransmit always fits too. |
| Window scale (RFC 7323) | SYN | Yes, both directions. We offer shift 4 and use it only when the peer sent the option too (see Sliding window). |
| SACK-permitted (RFC 2018) | SYN | Yes — `peer_supports_sack` captured both sides; the SYN+ACK carries it only if the SYN did; SACK blocks are emitted from `oo_ranges` on every ACK while a gap exists. |
| SACK (RFC 2018 / RFC 6675) | Any non-SYN ACK | Yes, both directions — RX emits up to 4 blocks per ACK, the run with the newest segment first; TX consumes inbound blocks into the per-segment `sacked` bits + the RFC 6675 hole scoreboard that drives pipe-based fast recovery (see Congestion control below). |
| Timestamps (RFC 7323) | SYN, every seg | Yes — drives RTT estimation + PAWS. Settled in the handshake only: the option on a connection that did not negotiate it is ignored, and our SYN+ACK carries it only if the SYN did. `ts_recent` moves only for a segment at or below `rcv_nxt` whose TSval is not older (4.3), so reordered data is not mistaken for an old duplicate. |
| ECN (RFC 3168) | SYN flag bits + IP TOS | Yes (negotiation **and** data plane) — connector sends SYN with AE+CWR+ECE (AccECN offer); a classic RFC 3168 peer echoes ECE only and the connection falls back to classic ECN; on `ecn_ok` connections data segments leave with ECT(0), an inbound CE mark schedules the ECE echo, and an inbound ECE halves cwnd through the CA hooks + announces CWR. AccECN (RFC 9768) is negotiated and carried too (see the `rfc9768 accecn` self-test). |

The selftest covers the option-encoder/decoder round-trip and
explicitly asserts SACK block emission from the OoO queue,
SACK-suppression when the peer didn't negotiate, the ECN flag-bit
encoding round-trip, the RFC 6675 scoreboard (hole rebuild, IsLost,
SetPipe, NextSeg, cumulative-ACK trim, teardown free) and the
RFC 3168 data plane (CE→ECE echo, once-per-window ECE reduction,
one-shot CWR, ECT(0)-on-data-only).

## Capabilities

TCP doesn't introduce new capability gates — `kCapNet` still gates
`SYS_SOCK_*` syscalls. The cross-cutting item to split
`kCapNet` into `kCapNetConnect` / `kCapNetBind` / `kCapNetBindPriv` /
`kCapNetListen` / `kCapNetRaw` is not done; it is tracked here, not in
the Roadmap.

## Self-test

`DUETOS_BOOT_SELFTEST(duetos::net::tcp::SelfTest())` runs at boot:

- `TcbId` encode/decode round-trip (catches generation drift).
- Bucket insert + lookup + remove for the 5-tuple hash.
- `AckInWindow` wrap-around math.
- Out-of-order reassembly: deliver seg2 first, then seg1, assert
  the rcv buffer holds both segments contiguously.
- RTO backoff math stays within `[kMinRtoMs, kMaxRtoMs]`.
- `StateName` covers every enum value.
- RFC 6675 sender scoreboard: hole rebuild from SACK blocks,
  `IsLost` / `SetPipe` / `NextSeg` rules (1)/(3), HighRxt-preserving
  rebuild, cumulative-ACK trim, teardown free. Emits its own
  `[net/tcp-selftest] PASS (rfc6675 sack scoreboard)` sentinel.
- RFC 3168 ECN data plane: CE→ECE echo until CWR, once-per-window
  ECE reduction through the CA hook, one-shot CWR, ECT(0) on data
  segments only. Emits `[net/tcp-selftest] PASS (rfc3168 ecn data
  plane)`.

On pass: one explicit `[net/tcp-selftest] PASS (...)` line (plus the
two sentinels above). On any failure: `[net/tcp-selftest] FAIL
(<which>)` + `kBootSelftestFail` probe fire.

## Known limits / GAPs (v1)

These limits are tracked here, not in the Roadmap; future slices retire
them one at a time.

- **ECT(0) on retransmits.** RFC 3168 §6.1.5 prefers not-ECT on
  retransmitted segments; `EcnApplyTx` doesn't distinguish them.
  Revisit if ECN blackholing shows up against real middleboxes.
- **No SYN cookies.** SYN flood defense is a backlog-overflow drop
  in v1. A follow-up slice adds RFC-4987 SYN cookies.
- **Persist probes are unbounded for a referenced socket.** RFC 1122
  4.2.2.17 behaviour: only orphaned TCBs are capped (see Close above).
- **The receive ring never shrinks.** A connection that grew keeps its
  ring until it is freed; the growth budget bounds the total.
- **The send buffer is fixed** at `kSndBufBytes` (32 KiB), and at most
  `kRtxQueueMax` segments are in flight, so uploads stay limited on long
  paths.
- **Single global IRQ-save TCB spinlock** (`g_tcb_lock`, lockdep class
  `kLockClassNetTcb`). All public TCP APIs, the segment RX path, the
  periodic timer task, and `tcp::SelfTest()` serialize through this
  IRQ-save spinlock with zero raw `arch::Cli`/`arch::Sti` calls
  (`tools/test/test-net-tcp-irqsave-contract.py`); per-bucket spinlocks
  remain a future contention optimization.
- **Keep-alive tunables are fixed.** `TCP_KEEPIDLE` / `TCP_KEEPINTVL` /
  `TCP_KEEPCNT` (Linux, accepted and dropped) and Win32
  `SIO_KEEPALIVE_VALS` do not exist; the RFC 1122 defaults below are
  the only values. ws2_32 `setsockopt` / `getsockopt` reach the kernel for
  `SO_KEEPALIVE`, `SO_REUSEADDR`, `TCP_NODELAY`, `SO_RCVTIMEO` and
  `SO_SNDTIMEO` through `SYS_SOCKET_OP` sub-ops `kSockOpSetOpt` (19) /
  `kSockOpGetOpt` (20); other options are accepted and ignored. The two
  timeouts are DWORD milliseconds (0 or `0xFFFFFFFF` = none, rounded up to
  scheduler ticks); a blocking send or recv that outlasts one returns
  `-ETIMEDOUT`. For a Linux program it is `EAGAIN`: a send turns the code
  round (`SocketTimeoutToEagain`), a receive has its own wait
  (`ReceiveOrSleep`), which a caught signal also ends.

## Sender policy (Nagle + silly-window avoidance)

`DrainSendBuffer` gates every segment on `SenderMaySend`
([`tcp_send_policy.h`](../../kernel/net/tcp_send_policy.h), pure and
host-tested). With D = queued bytes, U = usable window, Fs = half of
`Max(SND.WND)` the peer ever offered, a segment goes out when:

1. `min(D, U)` fills a maximum-sized segment, or
2. all of D fits in U and either nothing is in flight or `TCP_NODELAY`
   (or a queued close) pushes it (Nagle, RFC 9293 3.7.4 SHLD-7), or
3. `min(D, U) >= Fs` (MUST-38, RFC 9293 3.8.6.2.1), or
4. the override timeout fired.

Nagle is on by default for every stream socket (POSIX / Winsock
parity); `TCP_NODELAY` lifts only condition 2's wait, never MUST-38.
The in-kernel TLS, HTTP, wget, NFS, revocation-fetch and DRSH senders
call `SocketSetTcpNodelay(idx, true)` so they never wait on the peer's
delayed ACK. Switching NODELAY on pushes a tail Nagle was holding.

A tail held by SWS avoidance with nothing in flight gets no ACK to
re-enter the drain, so the persist deadline doubles as the override
timeout (`kSwsOverrideMs` = 500 ms, bounded by the RTO): when it fires
with the window open `TimerTick` releases one segment.

## Keep-alive

`SO_KEEPALIVE` (Linux `setsockopt`) is stored on the socket
(`opt_keepalive`), forwarded to every TCB the socket commits (connect,
and accept; a child inherits the listener's value), and applied by
`tcp::SetKeepAlive`, which is idempotent. After 2 h
(`kKeepAliveIdleMs`) without an acceptable segment from the peer the
timer sends an empty ACK at `snd_una - 1` every 75 s; the 9th
unanswered probe is followed by RST and the TCB is freed. Any segment
that passes the RFC 9293 3.10.7.4 acceptability test re-arms the idle
deadline and clears the unanswered count (`NoteKeepAliveActivity`,
before the dup-ACK legs, so a probe reply counts). It never fires
while data is outstanding: the retransmit timer owns liveness then.

## Reading the source

- [`tcp.h`](../../kernel/net/tcp.h) — public surface (`Listen`, `Connect`, `Accept`, `Send`, `Recv`, `Close`).
- [`tcp_internal.h`](../../kernel/net/tcp_internal.h) — TCB layout, internal helpers.
- [`tcp.cpp`](../../kernel/net/tcp.cpp) — TCB table, public API, allocation/release.
- [`tcp_segment.cpp`](../../kernel/net/tcp_segment.cpp) — segment build/parse, state machine, reassembly.
- [`tcp_timer.cpp`](../../kernel/net/tcp_timer.cpp) — timer task: every 50 ms while
  a non-listening TCB is in use, parked otherwise. `MarkTcbLive` puts a slot in
  use and unparks it.
- [`tcp_selftest.cpp`](../../kernel/net/tcp_selftest.cpp) — boot-time self-test.

## Wave 23 IPv6 SLAAC/TCP & HTTP/1.1 Connection Pool / Cache

- `kernel/net/ipv6.h` (`Ipv6TcpSelfTest`), `ipv6.{h,cpp}`, `ipv6_wire.{h,cpp}`, and `tcp*.{h,cpp}` extend IPv6 SLAAC/wire TCP coverage alongside `kernel/net/http_pool.{h,cpp}` (`HttpConnectionPool` keep-alive pooling and RFC 7234 response cache validation, wired via `HttpPoolSelfTest` in `boot_bringup.cpp`, `test_net_ipv6_http_wave23`).

## Related pages

- [Network Stack](Network-Stack.md) — overall stack overview.
- [DRSH Remote Access](DRSH-Remote-Access.md) — the kernel's remote-shell protocol, now able to host multiple concurrent sessions on top of v1.
- [Design Decisions](../reference/Design-Decisions.md) — why a TCB table over
  slot scaling, why CUBIC replaced Reno, etc.
