# DRSH — DuetOS Remote SHell + Desktop

> **Audience:** Net stack hackers, operators enabling remote access
>
> **Execution context:** Kernel — server accept loop + per-session
> channel loop run in process context on a worker thread
>
> **Maturity:** active — encrypted PSK-authenticated shell + desktop
> over TCP; one channel at a time per session, no public-key auth (see
> v0 limits)

DRSH is DuetOS's native equivalent of SSH: a single authenticated,
encrypted carrier that multiplexes an interactive terminal channel and
a remote-desktop (framebuffer + input) channel. It is **not**
bit-compatible with SSH-2 and has no public-key login. The crypto exists
(`kernel/crypto`: RSA, P-256, X25519, Ed25519); what is missing is a DRSH
auth method and key storage.

| Property | Value |
|---|---|
| Default TCP port | 4322 |
| Symmetric cipher | AES-128-CTR |
| Frame integrity | HMAC-SHA256, 16-byte tag |
| Password KDF | PBKDF2-HMAC-SHA256, 100000 iters (SPAKE2+ verifier) |
| Auth | RFC 9383 SPAKE2+ over P-256 (v3, `0x0003`); legacy v2 (`0x0002`) disabled by default |
| Channels per session | One open at a time (shell or desktop); more in sequence after a close |
| Concurrent sessions | Up to 8 independent authenticated sessions, each with its own worker and key state. |

Source: [`kernel/net/drsh/`](../../kernel/net/drsh/). Shell command:
`drshd`.

## Quick start

The service is **off** by default. An admin enables it explicitly:

```text
$ drshd passwd hunter2
DRSHD: password updated
$ drshd start
DRSHD: listener started
$ drshd status
DRSH: listener=running, password=set, port=4322
DRSH: session=idle, authenticated=no
DRSH: connections=0, auth_failures=0, frames rx/tx=0/0
```

The default listener is local-only: non-loopback peers are rejected before
authentication. To admit peers arriving through a network interface, make the
exposure explicit as an admin:

```text
$ drshd stop
$ drshd start 4322 --external
DRSHD: listener started
```

`-g` is accepted as a short alias for `--external`. The selected access mode
is visible in `drshd status` as `access=local-only` or `access=external`.
Stop the listener with `drshd stop`; rotate the password with
`drshd passwd <newpass>` only after the listener and its active workers have
drained.

## Bare-metal direct link

An isolated point-to-point Ethernet link does not normally have a DHCP server.
Boot the selected wired interface with an explicit address, for example:

```text
net.static=10.77.0.2/30 net.static-iface=0 net.gateway=10.77.0.1
```

Choose `net.static-iface` from the DuetOS NIC inventory; the example uses 0
because the current Node RTL8125 is on PCI bus 1 ahead of its bus-2 Wi-Fi
adapter, but another machine may enumerate differently. The
normal DRSH service remains off after the interface binds: set the password
locally, then start `drshd ... --external`. A test-only
`DUETOS_DRSH_AUTOSTART=ON` image may be used on a physically isolated cable,
but its known test password is not a production credential and the image must
not be exposed to another network. Never put a DRSH password or other secret on
the kernel command line; the boot path logs that command line for diagnostics.

## Live DRSH agent campaign

The host-side agent campaign is a separate test surface from
`tools/security/drsh_attack.py` and `tools/security/drsh_os_attack.py`. It
boots a throwaway QEMU guest with the test-only `DUETOS_DRSH_AUTOSTART=ON`
build option, forwards DRSH to a loopback-only host port, and starts
independent `drsh_agent.py` processes. Each process performs a real DRSH
handshake, opens the shell channel, runs its command plan inside the guest,
and closes the session.

From a checkout on the Linux build host, with a build that already has the option enabled:

```text
python3 tools/security/drsh_host.py --agent recon --agent second-recon --jsonl
```

The kernel build must run on the Linux build host. From the repo root there:

```text
python3 tools/security/drsh_host.py --build --preset x86_64-debug --jsonl
```

Running `--build` from PowerShell is rejected deliberately: CMake caches and
kernel objects created through `/mnt/c` and `C:/` are different path domains.

The default plan is two non-destructive agents (`recon` and `operator`),
launched concurrently so the campaign exercises independent DRSH connections.
Only one shell channel may be open on the whole server, so if the two
agents' shells overlap, the second is refused (CHANNEL_DENIED) and the
campaign reports a failure.
The built-in `control` profile writes one marker under `/tmp`, reads it back, and
checks a capability-denied operation; select it only with the explicit guest
control acknowledgement:

```text
python tools/security/drsh_host.py --agent controller:control --agent observer:recon --i-understand-guest-control
```

For other custom commands, provide a JSON array and explicitly acknowledge that
commands can mutate, stop, or expose data from the guest:

```json
[
  {"name": "recon", "profile": "recon"},
  {"name": "controlled-operator", "commands": ["id", "drshd status", "policy show"]}
]
```

```text
python3 tools/security/drsh_host.py --plan agent-plan.json --i-understand-guest-control
```

The campaign keeps the guest endpoint on `127.0.0.1`, writes guest and
per-agent logs to a temporary campaign directory, and stops QEMU when
complete. Use
`--keep-guest` plus `--connect-only --host-port <port>` for a follow-up
campaign against the same locally running guest.

For a deliberately externally reachable QEMU test forward, add
`--allow-external` to `drsh_host.py`. That changes the host-side forward from
`127.0.0.1` to `0.0.0.0`; it is independent of, and should be paired with,
the guest's `drshd start --external` policy.

## Desktop capture and bounded control

`tools/security/drsh_desktop.py` is the host-side desktop client. It performs
the same authenticated handshake as the shell agent, requests a bounded
framebuffer stream, validates complete tile coverage, and writes a PNG or PPM
without third-party image dependencies. Supply the password through the
environment so it does not appear in shell history:

```text
DRSH_PASSWORD='<password>' python3 tools/security/drsh_desktop.py \
  --host 127.0.0.1 --port 4322 \
  --screenshot capture.png --jsonl
```

The default request is 256 x 192, downscaled by the guest before transmission.
Use `--width 0 --height 0` only when a native-size frame is required; a
1024 x 768 frame carries hundreds of encrypted tiles and is substantially
slower under TCG. The host rejects frames larger than 3840 x 2160 to bound
memory use. `--connect-timeout` and `--frame-timeout` bound the two phases
independently.

Input is an explicit opt-in. Provide a bounded JSON array and
`--allow-guest-control`; without that acknowledgement the client refuses to
send key or mouse events:

```json
[
  {"type": "mouse", "dx": 40, "dy": 20, "buttons": 0},
  {"type": "key", "code": 65, "modifiers": 0, "pressed": true},
  {"type": "key", "code": 65, "modifiers": 0, "pressed": false}
]
```

```text
DRSH_PASSWORD='<password>' python3 tools/security/drsh_desktop.py \
  --host 127.0.0.1 --port 4322 --screenshot after.png \
  --actions actions.json --allow-guest-control --jsonl
```

JSONL output records the authenticated login, each action followed by a
complete returned frame, and the final screenshot dimensions and SHA-256.
The client does not expose a listener or change `drshd` access policy; making
the guest reachable beyond loopback remains a separate operator decision.

## Threat model

DRSH defends against an attacker on the wire — passive eavesdropping and
active tampering — but **trusts the local host**. The kernel stores a SPAKE2+
verifier (random salt, w0, L), not the password; the plaintext is kept only
while legacy v2 is enabled. The admin rotates it. A compromised admin shell
trivially defeats this; that's outside the model and consistent with the way
SSH treats `/etc/shadow`.

Specifically, DRSH provides:

- **Confidentiality** of every byte after `AUTH_OK` (AES-CTR keys derived
  from a fresh SPAKE2+ `K_shared`; a password leaked later does not decrypt
  old captures).
- **Per-frame integrity** (HMAC-SHA256-128 over the cleartext header
  and the ciphertext; encrypt-then-MAC; constant-time tag compare).
- **Replay, reflection and drop protection** (protocol version 2): each
  direction has its own MAC key and a 64-bit frame sequence number that
  advances on every authenticated frame, zero-length ones included. The
  MAC input starts with a direction label and that sequence, so a
  replayed, reflected, dropped or reordered frame fails the MAC and the
  session is torn down. Cross-session replays fail because the session
  keys themselves are derived from fresh nonces. A version-1 client is
  refused at HELLO.
- **No password exfil**: the password never crosses the wire and a
  recorded handshake gives no offline guess. With legacy v2 enabled the
  older PBKDF2 / HMAC properties apply, without forward secrecy.
- **Brute-force lockout**: keyed **per peer IPv4 address**
  (`kernel/net/drsh/drsh_lockout.{h,cpp}`): after `kDrshLockoutThreshold`
  (5) consecutive handshakes from one address that complete AUTH with a
  wrong password, **that address** is refused — without running any
  crypto — for `kDrshLockoutDurationNs` (60 s), auto-thawing on expiry;
  other addresses are unaffected. A looser global cap
  (`kDrshGlobalLockoutThreshold` = 20 bad credentials per
  `kDrshGlobalWindowNs` = 60 s) locks only addresses that have not yet
  completed a good handshake under the current password, so distributed
  guessing cannot lock out an already-authenticated admin. Only genuine
  wrong-password handshakes feed the counters: malformed frames, version
  mismatches, and bare TCP connects that drop before AUTH do **not**
  count. The 16-slot peer table never evicts locked or in-flight entries
  (new peers fail closed when full). `drshd passwd` resets locks and
  trust; `drshd unlock` lifts locks and keeps trust. `DrshStatus` reports
  `locked_peers` alongside the global window fields.

DRSH does **not** provide:

- **Public-key auth**. There is no DRSH auth method or key storage for it.
- **Forward secrecy on legacy v2**. There the PMK is a deterministic
  function of `(password, nonce_s)`, so a compromised password decrypts
  captured v2 traffic.

## Threading & Locking Model

- The **accept loop** (`drsh_server.cpp`) runs in process context on a
  listener task, polling `SocketAcceptNonblocking` so `drshd stop` can be
  observed between accept probes. Each accepted connection reserves one of
  eight session slots and gets its own worker task and TCB.
- Each session's **channel loop** runs synchronously on its own worker: it
  drives the handshake, then services one channel at a time (shell or
  desktop), accepting another `CHANNEL_OPEN` after a close. A bounded receive
  timeout lets stop request workers without closing a socket from a foreign
  task.
- All socket I/O blocks in process context; nothing in DRSH runs from an
  IRQ handler. Session keys and counters live in per-connection slots;
  aggregate status and lockout state are protected by the DRSH state lock.
  The password verifier cannot rotate while the
  listener or any session worker is active.

While a line runs, the channel installs a stop hook on its Dispatch chain
(`DispatchStopHook`). Both `ShellStopRequested` and `ShellInterruptRequested`
ask it, so streaming commands, `pause`, `sleep`, `watch`, `repeat` and script
loops end once `drshd stop` flags the session or the connection is reset or
closed in both directions. If no chain slot is free the line is refused.

A client's FIN alone does not stop a command: it may have half-closed and
still read the result, and a full `close()` sends the same FIN. Data tells
the two apart: a system whose program closed the socket answers it with a
reset, a loopback pair fails the write with a broken pipe, and a half-closed
client just reads it. So once the FIN is in and a command is still running,
the hook hands the transport an **empty `CHANNEL_DATA` frame** on the shell
channel about once a second (`SendEmptyDataSoon` through the transport's
non-blocking `WriteSoon`; the hook may not wait). The reset makes
`SocketConnectionGone` true and the command ends on the next poll, so
`pause` or `while true` from a client that left no longer holds the shell
channel until `drshd stop`. A client that sent no FIN gets no such frame.
Clients must accept empty `CHANNEL_DATA` frames between a command and its
output (they add nothing to it). A frame the socket has no room for is kept
(at most one) and goes out before the next write; its sequence number is
spent only when the transport took it. Not covered: a peer that vanishes
after its FIN without a reset is noticed when the retransmissions of the
frame give up, and one that vanishes without a FIN only when output is sent.

## Wire protocol

### Frame format

```
+---+---+-------+-----------------+----------+
| t | c | length (BE u16) | payload (CT) | MAC (16) |
+---+---+-------+-----------------+----------+
```

| Field | Bytes | Description |
|---|---|---|
| `type` | 1 | Frame type (see below) |
| `channel` | 1 | 0 = control, 1 = shell, 2 = desktop |
| `length` | 2 BE | Payload length, 0..4096 |
| `payload` | `length` | AES-CTR ciphertext (cleartext pre-auth) |
| `MAC` | 16 | HMAC-SHA256(mac_key_dir, dir ‖ seq_be64 ‖ type ‖ channel ‖ length ‖ payload)[:16]; `dir` (`S`/`C`) and `seq` are implicit, never on the wire |

Pre-handshake frames (HELLO, CHALLENGE, AUTH, AUTH_FAIL) carry a
zero MAC — the keys to compute one don't exist yet. Their contents
are bound into the session keys via the KDF, so a man-in-the-middle
who tampers with them produces a session in which the two sides
derive different keys; the very first authenticated frame (AUTH_OK)
fails the receiver's MAC check.

### Frame types

| Value | Name | Direction |
|---|---|---|
| 1 | `kDrshFrameHelloC` | C → S |
| 2 | `kDrshFrameHelloS` | S → C |
| 3 | `kDrshFrameChallenge` | S → C (legacy v2 only) |
| 4 | `kDrshFrameAuth` | C → S |
| 5 | `kDrshFrameAuthOk` | S → C |
| 6 | `kDrshFrameAuthFail` | S → C |
| 7 | `kDrshFrameSpake2pC` | C → S |
| 8 | `kDrshFrameSpake2pS` | S → C |
| 10 | `kDrshFrameChannelOpen` | C → S |
| 11 | `kDrshFrameChannelOpenAck` | S → C |
| 12 | `kDrshFrameChannelDenied` | S → C |
| 13 | `kDrshFrameChannelData` | both |
| 14 | `kDrshFrameChannelClose` | both |
| 20 | `kDrshFrameDisconnect` | both |
| 30 | `kDrshFramePing` | both |
| 31 | `kDrshFramePong` | both |

### Handshake (v3, `0x0003`)

DRSH v3 uses RFC 9383 `SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256` (Owner Decision #8).
`DrshSetPassword` derives `{ salt[16], iterations=100000, w0[32], L = w1 * G }` and drops
the plaintext password and `w1` unless legacy v2 is explicitly opted in via
`DrshSetLegacyV2Enabled(true)`.

```
C -> S : HELLO_C       { magic(4 BE) | version=0x0003(2 BE) | nonce_c[16] }
S -> C : HELLO_S       { magic(4 BE) | version=0x0003(2 BE) | nonce_s[16] }
S -> C : SPAKE2P_S     { salt[16] | iters_be32(4) | shareV[65] }
C -> S : SPAKE2P_C     { shareP[65] }
C -> S : AUTH          { confirmP[32] }

  ctx       = "DRSH-v3-SPAKE2+-P256-SHA256-HKDF-SHA256-HMAC-SHA256" || nonce_s || nonce_c
  idP / idV = "drsh-client" / "drsh-server"
  K_main    = SHA-256(TT)
  K_confirmP || K_confirmV = HKDF-SHA256(nil, K_main, "ConfirmationKeys", 64)
  K_shared                 = HKDF-SHA256(nil, K_main, "SharedKey", 32)
  confirmP  = HMAC-SHA256(K_confirmP, shareV)
  confirmV  = HMAC-SHA256(K_confirmV, shareP)

S verifies confirmP (constant-time compare). On success it derives session
keys from K_shared (via DeriveSessionKeys, same DRSH-ENC/MSC/MCS/IVS/IVC labels):

  session_enc_key  = HMAC-SHA256(K_shared, "DRSH-ENC" || nonce_s || nonce_c)[:16]
  session_mac_s2c  = HMAC-SHA256(K_shared, "DRSH-MSC" || nonce_s || nonce_c)[:32]
  session_mac_c2s  = HMAC-SHA256(K_shared, "DRSH-MCS" || nonce_s || nonce_c)[:32]
  session_ctr_s2c  = HMAC-SHA256(K_shared, "DRSH-IVS" || nonce_s || nonce_c)[:16]
  session_ctr_c2s  = HMAC-SHA256(K_shared, "DRSH-IVC" || nonce_s || nonce_c)[:16]

S -> C : AUTH_OK { confirmV[32] }  (first authenticated frame, s2c seq 0)
```

Clients reject `iters < kDrshMinPbkdfIters` (100000) to prevent KDF downgrade.
Legacy v2 (`0x0002`, challenge-response with raised `kDrshPbkdfIters = 100000`) is
disabled by default; v1 (`0x0001`) is always rejected.

### Channels

Once authenticated:

```
C -> S : CHANNEL_OPEN  { kind(1) }   kind = 0 (shell) | 1 (desktop)
S -> C : CHANNEL_OPEN_ACK { channel_id(1) }
                                  channel_id = 1 (shell) | 2 (desktop)
... ChannelData frames flow until either side sends ChannelClose.
```

A session has one open channel at a time and can open others in
sequence after a close (the server runs each channel's service loop
synchronously). Only one shell channel may be open on the whole server: a
second shell open is answered with CHANNEL_DENIED reason 1, and that
session stays usable. Desktop channels have no such limit.

#### Shell channel (`channel_id = 1`)

Inbound `CHANNEL_DATA` is treated as one UTF-8 command line per frame
(trailing CRLF stripped). The server runs the line through the kernel
shell's `Dispatch()` and tees the resulting console writes back as
one `CHANNEL_DATA` frame, then sends a `"drsh$ "` prompt. Output past
about 4 KB per command is dropped with no marker. The line
`exit` / `quit` triggers a graceful `CHANNEL_CLOSE`.

#### Desktop channel (`channel_id = 2`)

Inbound `CHANNEL_DATA` carries input events; outbound `CHANNEL_DATA`
carries framebuffer tile updates. The payload's first byte is a
sub-type:

The desktop `CHANNEL_OPEN` payload is the legacy one-byte desktop kind,
`kind(1) width_be(2) height_be(2)`, or that plus `flags(1)` (0x01 =
accept partial frames). Non-zero dimensions request a nearest-neighbour
downscaled stream, clamped to the native framebuffer; the one-byte form
requests native dimensions. A `FrameStart` with flag 0x01 carries only
the changed 64x64 blocks; the first frame, a frame after a resize and
periodic refreshes are complete. The source framebuffer may be 24-bit or
any 32-bit layout; the wire is always BGRA8888.

| Sub-type | Direction | Payload (after sub-type byte) |
|---|---|---|
| 0 `TileBlit` | S → C | `x_be(2) y_be(2) w_be(2) h_be(2)` + `w*h*4` BGRA bytes |
| 1 `FrameStart` | S → C | `width_be(2) height_be(2) bpp flags(2)` |
| 2 `FrameEnd` | S → C | (empty) |
| 3 `InputKey` | C → S | `code_le(2) modifiers press(1)` |
| 4 `InputMouse` | C → S | `dx_be(i16) dy_be(i16) buttons` |
| 5 `ResizeAck` | C → S | `width_be(2) height_be(2)`; changes the stream size (0, 0 = native) |

Input events the channel injects (`InputKey`, `InputMouse`) are tagged
`InputSource::Remote` (`MakeRemoteKeyEvent` / `MakeRemoteMousePacket` in
`drsh_desktop_wire.h`) and dispatched on the Remote line, so a drsh desktop
client is never the local console: it cannot log out the console's session (its Ctrl+Alt+K is refused),
pass `AuthLocalConsoleIsAdmin`, type into an elevation prompt, or use the login
gate at all (the gate drops its keys and clicks, focus changes included, and
never opens a session for it). See
[Auth and Login](../security/Auth-and-Login.md).

A click is a press and a release, and the release runs the action, so the
mouse reader keeps button state per line (`drivers/input/pointer_line_guard.h`):
a press the client makes is released on the Remote line, also when the
machine's own mouse moves first (a zero-button Remote packet is dispatched
before the local one). While the local mouse holds a button, the client's
packets are dropped. Dialogs and drag-and-drop remember that a Remote line
opened, fed or dropped them and run their callback on the Remote line.

Remote input does not count as user activity: only the machine's own keyboard
and mouse hold off the idle auto-lock. When the local session locks, the
desktop client keeps its picture of the lock screen and cannot unlock it.

Text the client types into the kernel shell line (desktop Terminal, Quake
shell, on-screen keyboard, the fallback shell, a paste) marks that line as
Remote: it runs on the Remote line whoever presses Enter, and it is not stored
in shell history. Text the client copies to the clipboard keeps that origin:
when the person at the machine pastes it into the Terminal it goes in as
Remote text too, and a paste never submits a command by itself. The Quick Launcher, the Aero start menu and the popup menus (classic Start menu, context menus) do the same for
their query and selection: once the client opened or fed one, the action it
activates runs on the Remote line. A line that also carries COM1 text is
refused.

Known limits (GAP): text fields and selections inside the other desktop apps
are not tracked per line. The pointer is shared: the client can move it, so a
local user who clicks without looking clicks where the client left it.

Tile geometry is 32 × 30 pixels max per tile (chosen so
`32 * 30 * 4 + 9` ≤ `kDrshMaxPayload`); tail rows / columns of the
framebuffer come back as smaller tiles. The server sends a frame,
then drains one `Recv` of input before sending the next
frame — input is responsive, redraws are batched.

## v0 limits

These are intentional, documented limits. Each one points at a
future slice that lifts it.

- **Bounded authenticated session count.** DRSH admits up to eight
  independent authenticated sessions. Lifted by adding dynamic session
  allocation and a scheduler-backed worker pool when a larger fleet is
  needed.
- **Pre-shared password only.** No public-key auth. Lifted by adding a
  DRSH public-key auth method and key storage on top of `kernel/crypto`.
- **One open channel per session.** The service runs the channel
  loop synchronously. Lifted by adding per-channel kernel tasks
  with channel-multiplexing.
- **One shell channel per server.** Lifted by giving each session its own
  shell and console capture state.

## Self-test

`DrshSelfTest()` runs at boot, derives session keys from a known
PMK + nonces, encrypt-then-MACs a 13-byte message through an
in-memory transport, verifies the decrypt + MAC-check returns the original
plaintext, covers the brute-force lockout state machine and runs a
SPAKE2+ handshake. Emits one
explicit `PASS` line so CI can grep for it:

```
[net/drsh-selftest] PASS (frame round-trip + integrity + lockout + spake2p)
```

## Reading the source

- [`kernel/net/drsh/drsh.h`](../../kernel/net/drsh/drsh.h) — public surface, protocol constants.
- [`kernel/net/drsh/drsh_internal.h`](../../kernel/net/drsh/drsh_internal.h) — internal types, transport vtable.
- [`kernel/net/drsh/drsh_crypto.cpp`](../../kernel/net/drsh/drsh_crypto.cpp) — AES-CTR, HMAC, frame send/recv.
- [`kernel/net/drsh/drsh_auth.cpp`](../../kernel/net/drsh/drsh_auth.cpp) — handshake, PMK derivation, session keys.
- [`kernel/net/drsh/drsh_transport.cpp`](../../kernel/net/drsh/drsh_transport.cpp) — socket-backed transport wrapper.
- [`kernel/net/drsh/drsh_shell.cpp`](../../kernel/net/drsh/drsh_shell.cpp) — shell channel service.
- [`kernel/net/drsh/drsh_desktop.cpp`](../../kernel/net/drsh/drsh_desktop.cpp) — desktop channel service.
- [`kernel/net/drsh/drsh_desktop_wire.h`](../../kernel/net/drsh/drsh_desktop_wire.h) — validated desktop wire decoders and scaling helpers.
- [`kernel/net/drsh/drsh_server.cpp`](../../kernel/net/drsh/drsh_server.cpp) — accept loop, session orchestration, self-test.
- [`kernel/shell/shell_drsh.cpp`](../../kernel/shell/shell_drsh.cpp) — `drshd` shell command.
- [`tools/security/drsh_desktop.py`](../../tools/security/drsh_desktop.py) — authenticated host capture and bounded input client.
