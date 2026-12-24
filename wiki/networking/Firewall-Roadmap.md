# Firewall

> **Audience:** Net stack hackers, QA
>
> **Execution context:** Kernel — verdicts run on the IPv4 and IPv6
> ingress (NIC RX polling tasks) and egress (TX) paths; edits run in
> process context
>
> **Maturity:** active — stateful packet filter with conntrack, denial
> ring, and a `firewall` shell command, wired into the IPv4 and IPv6 hooks

## Overview

DuetOS ships a packet filter in `kernel/net/firewall.{h,cpp}`, wired into
the IPv4 ingress path (`Ipv4HandleIncoming`) and the IPv4 egress helper
(`IfaceTx`), plus the IPv6 TCP/UDP/ICMPv6 send and receive paths in
`kernel/net/ipv6.cpp`. The Start menu's **FIREWALL** entry renders the live rule
table — direction, protocol, src/dst prefixes, action, and per-rule hit
counters.

## Today (landed)

- **Connection tracking** for TCP / UDP with a real TCP
  state machine. An allowed egress packet of a flow that this
  host opens registers a conntrack entry keyed on
  `(proto, local_ip, local_port, peer_ip, peer_port)`. On
  ingress, if no rule matches AND the default policy is
  Deny, the firewall consults conntrack for the reverse-
  direction tuple before denying — a hit yields Allow.
  No entry is made for a packet that cannot open a flow of
  ours (a TCP reset, or the SYN+ACK that answers a peer), nor
  for one whose return direction an ingress rule already
  decides: rules are asked before the table, so that entry
  would never be read. Answers to the peers of an open
  service therefore take no slots.
  Each TCP entry rides a four-state machine
  (NEW / Established / FinWait / Closed): SYN egress
  inserts NEW; SYN+ACK ingress graduates to Established;
  FIN moves to FinWait; RST collapses to Closed. UDP
  entries stay in Established. Per-state expiry replaces
  fixed proto TTLs — NEW=30s, Established=300s, FinWait=
  60s, Closed=10s. Capacity 64. A full table reuses an
  expired entry, then a closed one, then the least recently
  used entry that is not established TCP (half-open, closing,
  UDP) once there are 8 of those, and an established TCP flow
  last: a burst of new flows replaces its own kind. GAP: the
  table is shared by all programs, with no per-process or
  per-peer share. A flow whose entry is gone is tracked again
  by its next outgoing packet.
- **Recent-denial ring** (`kFwLogCap = 32`) captures
  every Deny verdict (timestamp ticks, direction,
  protocol, src/dst IP+port, matched rule index — or
  `kFwMaxRules` for default-policy denies). Surface via
  `FwLogSnapshot` / `FwLogTotalCount` and the
  `firewall log` shell command.
- **Static rule table** at `kernel/net/firewall.{h,cpp}`,
  capacity 32, evaluated first-match-wins.
- **Tuple:** direction (Ingress / Egress), protocol
  (Any / ICMP / TCP / UDP), source prefix, destination
  prefix, source port range, destination port range,
  action (Allow / Deny). Port ranges only match for
  TCP / UDP — ICMP / Any rules ignore them.
- **Default policies** are configurable per direction and
  default to Allow / Allow at boot so the existing DHCP
  / DNS / TCP smoke paths keep working without explicit
  allow-list rules.
- **Hooks:**
  - **Ingress:** `Ipv4HandleIncoming` runs the firewall after
    header validation but before any per-protocol dispatch.
    A Deny verdict drops the frame and returns false; the
    rest of the stack never sees it.
  - **Egress:** `IfaceTx` parses the IPv4 header out of the
    frame the per-protocol senders already laid down, runs
    the firewall, and bumps `tx_dropped_firewall` on a Deny.
    Every TX site (UDP send, TCP segment, ICMP echo
    request, ICMP echo reply, ARP request, ARP reply) routes
    through this helper — the firewall cannot be bypassed
    from inside the stack.
  - **IPv6:** `Ipv6SendTcpSegment`, `Ipv6SendUdp` (egress) call
    `FwEvaluate` for IPv4-mapped address pairs and the exact 128-bit
    `FwEvaluateV6` for native IPv6. `Ipv6HandleIncoming` (ingress
    TCP/UDP) calls `FwEvaluateV6` only: a packet from the wire whose
    source or destination is IPv4-mapped is dropped before any rule is
    asked (see [Network Stack](Network-Stack.md#spoofing-resistance)),
    so an IPv4 rule is never side-stepped by writing the IPv4 address
    in mapped form.
  - **ICMPv6:** `FwEvaluateIcmpv6` classifies native ICMPv6 on ingress
    (`Ipv6HandleIncoming`, before `HandleIcmpv6`) and on egress (echo
    reply, Neighbor Advertisement and Router Solicitation sends; the
    Neighbor Solicitation sent by `NdpResolveWithSolicit` is not
    evaluated, its verdict would always be Allow). Neighbor
    Solicitation / Advertisement with hop limit 255 are always allowed
    (the ND allowance), so `firewall add in icmp ... deny` and
    `firewall default in deny` do NOT stop ND. Router Solicitation,
    Router Advertisement and Redirect with hop limit 255 obey explicit
    rules but NOT the default policy: a default-deny host still accepts
    an on-link RA (prefix, default router, RDNSS) unless an explicit
    `icmp` deny rule exists. Everything else (echo, errors, ND with a
    bad hop limit) is evaluated as `FwEvaluateV6(Proto::Icmp)`. No
    conntrack entry is made for ICMPv6.
- **Read access** (snapshot rules, observe per-rule hit
  counters, read aggregate `Stats`) is unprivileged — the
  rule list is configuration, not secrets, and the
  Network Status / Firewall apps poll without a cap.
- **Edit access** (`FwAdd`, `FwRemove`, `FwToggle`,
  `FwSetDefaultPolicy`) is gated on the new
  `kCapNetAdmin` capability so a sandboxed PE cannot
  disable a Deny rule that's blocking it. `kCapNetAdmin`
  is distinct from `kCapNet` — a process can be allowed
  to USE the network without being allowed to
  RECONFIGURE it. Both belong to the trusted profile.
- **Boot self-test** (`FwSelfTest`) exercises rule add /
  match / miss / default-policy flip / subnet-mask
  matching / hit-counter increment / toggle / remove.
  Runs at the same point as the other net subsystem
  self-tests.
- **NAT hook.** The NAT engine (`kernel/net/nat.{h,cpp}`: stateful
  SNAT/DNAT) and its firewall hook are registered at boot, but no
  packet passes through them: only `FwEvaluatePacket` calls the hook
  and nothing calls that function. No traffic is translated or dropped
  by NAT today; see the [Roadmap](../reference/Roadmap.md).
- **Boot-time exceptions.** The repeatable `fw-allow=` boot
  token installs exceptions without an operator present
  (grammar in `kernel/net/fw_exception.h`); `firewall except`
  lists the active exceptions and how many came from the
  boot command line.

## Shell command (landed)

The kernel shell exposes the firewall via a `firewall`
command:

```
firewall list                                   — show rules + per-rule hit counts
firewall stats                                  — aggregate ingress/egress + conntrack counters
firewall log                                    — recent denials (oldest first)
firewall conntrack                              — active conntrack entries
firewall add <in|out> <any|tcp|udp|icmp>
             <src/mask> <dst/mask>
             <sport|sport-range|any>
             <dport|dport-range|any>
             <allow|deny>                       — add a rule (returns its index)
firewall del <idx>                              — clear a rule slot
firewall toggle <idx>                           — flip the active flag
firewall default <in|out> <allow|deny>          — set per-direction default
firewall reset                                  — wipe rule table + conntrack + log; defaults=allow/allow
firewall except                                 — list operator exceptions (and how many came from `fw-allow=`)
firewall except <seq>                           — allow the denial with that log sequence (IPv4 ICMP/TCP/UDP lines only)
firewall except add <dir:proto:addr/mask:port>  — add an exception
```

Note: an `icmp` deny rule does not block IPv6 Neighbor Solicitation /
Advertisement (hop limit 255), and `default in deny` does not stop
RS/RA/Redirect: only an explicit `icmp` deny stops those (see the ICMPv6
hook above).

Examples:

```
firewall add in tcp 0.0.0.0/0 0.0.0.0/0 any 22-22 deny
firewall default in deny
firewall add in tcp 10.0.2.0/24 0.0.0.0/0 any 80 allow
firewall list
```

Every `firewall` subcommand, `list`, `stats` and `log` included, needs
an admin session on the same input line or a live `elevate NetAdmin`
lease; otherwise the shell prints DENIED. A future userland editor
issuing the same calls through a syscall surface will gate on the cap.

## Threading & Locking Model

- **Verdicts** (`FwEvaluate` / `FwEvaluateV6` / `FwEvaluateIcmpv6` from `Ipv4HandleIncoming`,
  `IfaceTx`, `Ipv6SendTcpSegment`, `Ipv6SendUdp` and
  `Ipv6HandleIncoming`) run on the network RX/TX path — the NIC
  driver's RX polling task for received frames, the sender's context on
  TX. They must not sleep.
- **Edits** (`FwAdd` / `FwRemove` / `FwToggle` / `FwSetDefaultPolicy`)
  run in process context. Today they come from the boot path (the ME/PSP
  guard's port blocks, and exceptions seeded from `fw-allow=` boot
  tokens) and from the kernel shell's admin-gated `firewall` command. The
  boot-time edits happen after the IP stack is up, so rule edits already
  race live traffic today.
- **Reads** (`FwLogSnapshot`, `Stats`, the conntrack snapshot) back the
  shell and the read-only Firewall app.
- **One lock publishes all related state.** A single IRQ-save ticket
  spinlock, `g_firewall_lock` (`kernel/net/firewall.cpp`), guards the
  rule table and per-rule hit counters, the per-direction default
  policies, aggregate stats, the denial ring, the conntrack table, the
  active-exception counts, and the denial-toast rate-limit state. A
  verdict runs the rule match (first match wins) and commits its hit
  counter, any conntrack insert or TCP state transition, and any denial
  record in one critical section, so a concurrent edit is either fully
  visible to that verdict or not visible at all. No further locking is
  needed before a userland editor lands; what that editor still needs is
  a `kCapNetAdmin`-gated syscall surface.
- **Nothing slow runs under the lock.** `g_firewall_lock` is never held
  across `TickCount`, klog output, desktop-notification delivery, or any
  network callback. `FwEvaluate` reads the tick before it takes the lock
  and raises the rate-limited denial toast only after releasing it;
  snapshot readers copy complete bounded arrays under the lock and never
  hand out pointers to live entries.
- **NAT hook.** The NAT hook (`FwRegisterNatHook`, registered at boot
  with `nat::NatFirewallHook` from `kernel/net/nat.cpp`) is read under
  `g_firewall_lock` (`FwGetNatHook`) and would be called strictly
  outside it, so the firewall lock and NAT's own lock never nest. Its
  only caller, `FwEvaluatePacket`, is not on any packet path.
- **Lockdep.** `g_firewall_lock` has no named lockdep class; its
  initializer uses `sync::kLockClassUnclassified`, so lockdep does not
  order it against other locks.
- The firewall lock is never nested with the other protocol-global net
  locks. See [Network Stack → Threading & Locking
  Model](Network-Stack.md#threading--locking-model).

## Planned (not committed yet)

1. **Desktop editor surface in `kernel/apps/firewall.cpp`.**
   The app now renders rules + recent denials + active
   conntrack entries (read-only). Editing from the desktop
   needs an interactive widget bound to `kCapNetAdmin` —
   the kernel shell's `firewall` command is the v0 edit
   path.
2. **Per-process socket policy.** Filter keyed off the
   owning Process's locked effective capability snapshot so a sandboxed Win32 PE can be
   denied network egress entirely regardless of the
   global rule table.

The placeholder text on the Firewall app stays accurate as
each item lands: today the app shows real rules, real
defaults, and real per-rule hit counters; the editor
surface is the next slice.

## Troubleshooting

- **Traffic that should pass is dropped** — run `firewall log` to see
  the recent denials with the matched rule index (or `kFwMaxRules` for a
  default-policy deny), then `firewall list` to inspect that rule.
- **A return packet is denied under default-deny inbound** — the egress
  packet must have registered a conntrack entry first; check
  `firewall conntrack` for the reverse-direction tuple and its state.
  A flow that an ingress rule covers has no entry on purpose: the rule
  decides it. After such a rule is removed or toggled off, the flow is
  tracked from its next outgoing packet.
- **Edits from the desktop app appear to do nothing** — the app is
  read-only today; edits go through the `firewall` shell command, gated
  on `kCapNetAdmin`.
- **Counters look stale** — `firewall stats` is a snapshot; re-run it.
  `firewall reset` wipes the rule table, conntrack, and log, restoring
  allow/allow defaults.
