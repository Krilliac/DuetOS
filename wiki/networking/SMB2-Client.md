# SMB2 / SMB3 Client

> **Audience:** Net stack hackers, filesystem / VFS authors, QA
>
> **Execution context:** Kernel, process context (the VFS `/smb/<name>`
> backend calls straight into the client; no IRQ-context entry points)
>
> **Maturity:** active - NTLMv2 auth, message signing on every dialect,
> negotiate-downgrade detection; no SMB3 encryption, no Kerberos

## Overview

`kernel/net/smb2.{h,cpp}` is a freestanding SMB2/SMB3 client (dialects
2.0.2, 2.1, 3.0, 3.0.2, 3.1.1) used by the VFS to mount network shares
under `/smb/<name>` (bounded registry, `kSmb2MaxMounts = 4`). Auth is
SPNEGO-wrapped NTLMv2 (`kernel/net/smb2_auth.{h,cpp}`). Message signing
lives in `kernel/net/smb2_sign.{h,cpp}` on top of `kernel/crypto/hmac`,
`kernel/crypto/aes` and `kernel/crypto/aes_cmac`. An in-memory loopback
server in the same TU backs the boot self-test and the host tests.

## Direct TCP transport and the shell mount

`kernel/net/smb2_tcp.{h,cpp}` carries SMB2 over direct TCP (MS-SMB2 2.1,
port 445). The client already frames every PDU with the 4-byte direct-TCP
header, so `Smb2TcpTransport` is a plain byte stream over a kernel socket,
using the generic socket ops table the NFS transport defined
(`nfs::NfsNetOps`, `nfs::MakeKernelNfsNetOps()` in the kernel, a fake in host
tests).

- A read or write that makes no progress for `timeout_ticks` (default
  1000 ticks, 10 s) fails, and so do EOF, a socket error, or a backend that
  reports more bytes than it was given. The failure is sticky
  (`Smb2TcpSession::failed`): the stream is then out of step with the PDU
  framing, so every later call fails at once rather than parsing the middle
  of a reply. A dead mount is detached and mounted again.
- At most `kSmb2TcpMaxPollIters` poll passes per call, so a backend whose
  clock never moves cannot spin forever.
- `Smb2TcpMount` runs connect, NEGOTIATE, NTLMv2 SESSION_SETUP (signing
  required, as above), TREE_CONNECT `\\<a.b.c.d>\<share>` and
  `Smb2RegisterMount`. On any failure it closes the socket and wipes the
  client's keys. The session is caller-owned and must stay at a fixed
  address until `Smb2UnregisterMount` has returned; only then may
  `Smb2TcpClose` run.

The production caller is the shell (`kernel/shell/shell_netfs_mount.cpp`),
behind the `mount` admin gate:

```
mount -t smb2 [-o ro|rw] //[<domain>;]<user>@<a.b.c.d>/<share> <mount-point> <password>
mount -u <mount-point>
```

- Read-only unless `-o rw`. Outbound only: nothing listens.
- Options come before operands: the parser refuses a `-t` or `-o` after the
  source, mount point or password (`mount <src> <mp> <pw> -t smb2` and
  `mount <src> -t smb2 <mp> <pw>` are syntax errors). With `-t` required
  first, the password is word 5 or later in every order the parser accepts.
  The `{"mount", nullptr, nullptr, 5}` row of `kShellSecretVerbs`
  (`kernel/shell/shell_secret_line.h`) echoes every `mount` line as `*` from
  word 5 on, whatever word 1 is (a `$NAME` there only becomes `-t` after the
  echo, when the dispatcher substitutes it), and keeps the line out of
  history. Other long `mount` lines are masked from word 5 too (over-masking
  fails safe), and no `mount` line is recorded in history. The password is used in place from argv and never
  copied; the shell wipes its line buffers after the command.
- Refused until the kernel RNG is seeded (`RandomIsSeeded`): the NTLMv2
  client challenge is drawn from it.
- `mount -u` drops the VFS entry, unregisters the mount (waits for an
  in-flight call, wipes the keys) and closes the socket. No LOGOFF is sent;
  closing the connection ends the session on the server.
- Server names are not resolved: the source takes a dotted IPv4 address,
  which is also the UNC host part.

## Threading & Locking Model

A `Smb2Client` is single-threaded: one caller drives it at a time.
Registered mounts are safe to call from several tasks:

- `Smb2RegisterMount` binds the slot to its own static wire buffer
  (`g_smb2_mount_io_bufs`, one per slot), replacing any caller-supplied
  `io_buf`, so calls on different mounts never share a buffer.
- `Smb2StatPath`, `Smb2ReadFile`, `Smb2WriteFile` and `Smb2ListDirStream`
  hold the slot's sleeping lock for the whole call, transport I/O
  included. A second call on the same mount waits; a mount that is gone
  (also one unmounted while the caller waited) fails.
- `Smb2UnregisterMount` and `Smb2ResetMounts` take the registry lock, then
  the slot lock, so a session is never wiped under an in-flight call.
- Mount handles are opaque and generation-tagged (slot + 1 in the low 3
  bits, a per-slot generation above). A handle kept past
  `Smb2UnregisterMount`, such as an open file's `VfsNode`, resolves to
  nothing once its mount is gone, even after `mount -u` and a new mount
  reuse the slot; a stale `Smb2UnregisterMount` unregisters nothing.
- The VFS lookups in `kernel/fs/mount.cpp` read a mount's read-only flag
  through `Smb2MountReadOnly`, under the slot lock. `Smb2GetMount` /
  `Smb2GetMountMut` stay unlocked (self-tests, setup); `VfsMapPathFromNode`
  in `vfs.cpp` still uses the unlocked read.
- A standalone client with no `io_buf` leases the module fallback buffer
  exclusively; another client waits for the holder's outermost call to
  finish, and the holder may re-enter (session setup's best-effort LOGOFF).

The locks are `NetfsSleepLock` (`kernel/net/netfs_sleep_lock.h`):
`sync::AdaptiveMutex` in the kernel, so task context only and never under
a spinlock. No allocation, every stack frame stays under 4 KiB.

## VFS-facing results

- `Smb2ReadFile` / `Smb2WriteFile` work in 32 KiB chunks. If a later chunk
  fails, they return the bytes that already moved (a short read or write),
  not -1, so `VfsWriteNode` commits the real size to the quota ledger. -1
  means nothing was transferred.
- `Smb2ListDirStream` pages QUERY_DIRECTORY until `STATUS_NO_MORE_FILES`.
  A success reply with no entries, or a listing the server does not end
  (limits in [VFS](../filesystem/VFS.md)), returns -1 (incomplete) rather
  than a truncated count. The directory handle is closed either way.

## Message signing

| Dialect | Signing key | Algorithm |
|---|---|---|
| 2.0.2, 2.1 | Session key | HMAC-SHA256, first 16 bytes |
| 3.0, 3.0.2 | SP800-108 KDF(session key, `"SMB2AESCMAC\0"`, `"SmbSign\0"`) | AES-128-CMAC |
| 3.1.1 | KDF(session key, `"SMBSigningKey\0"`, preauth SHA-512 hash) | AES-128-CMAC |

The client never sends `SMB2_SIGNING_CAPABILITIES`, so AES-CMAC is the
3.1.1 algorithm by definition. The expanded AES-CMAC key is cached per
session (`Smb2Client::signing_cmac`) and wiped with the other keys.

Policy (client side, all dialects):

- NEGOTIATE and SESSION_SETUP advertise SecurityMode
  `SIGNING_ENABLED | SIGNING_REQUIRED`, so the server enforces signing too.
- After SESSION_SETUP every request is signed. Every response must carry
  `SMB2_FLAGS_SIGNED` and a valid signature, checked before the status or
  body is used. There is no unsigned fallback, even when the server
  does not require signing.
- The final SESSION_SETUP response must be signed on every dialect
  (MS-SMB2 sec. 3.3.5.5.3 step 12: the server MUST sign it unless the
  session is guest or anonymous). Interop note: a server tested only
  against Linux cifs, which never checks this signature, may leave it
  unsigned; such a server is refused here.
- Exempt by spec and skipped without trusting their content: async
  interim responses (`SMB2_FLAGS_ASYNC_COMMAND` + `STATUS_PENDING`; the
  final response must carry the same AsyncId and verify) and unsolicited
  OPLOCK_BREAK notifications (MessageId all-ones; the client never asks
  for oplocks or leases). At most `kSmb2MaxInterimResponses` (4) of
  these are tolerated per request.

## Negotiate downgrade protection

NEGOTIATE itself is unsigned. For 3.1.1 the preauth hash feeds the signing
key, so any rewrite breaks the final SESSION_SETUP signature. Every older
dialect sends a signed `FSCTL_VALIDATE_NEGOTIATE_INFO` IOCTL right after
the first TREE_CONNECT, carrying the client's real capabilities, GUID,
SecurityMode and dialect list. The signed reply must repeat the
Capabilities, ServerGuid, SecurityMode and Dialect the client saw. On a
mismatch, an unsigned reply or any error, the session is logged off and
wiped and the call fails with `Smb2Error::kNegotiateValidationFailed`.
A signed `STATUS_NOT_SUPPORTED` / `INVALID_DEVICE_REQUEST` / `FILE_CLOSED`
is accepted only on 2.0.2 / 2.1 (genuine pre-3.0 servers), per Microsoft's
"SMB3 Secure Dialect Negotiation" guidance. It cannot be forged without the
session key. This is stricter than Linux cifs, which accepts
`STATUS_NOT_SUPPORTED` on 3.0 for some NetApp filers: such servers fail to
mount here.

## Refusals (`Smb2Client::last_error`)

| Value | When |
|---|---|
| `kNoSessionKey` | guest / anonymous session, or empty session key |
| `kSigningUnsupported` | no signing algorithm for the negotiated dialect |
| `kUnsignedResponse` | unsigned response on a signed session |
| `kBadSignature` | response signature did not verify |
| `kNegotiateValidationFailed` | validate-negotiate mismatch or failure |
| `kConnectionDesync` | more than 4 interim / break messages, or an AsyncId change mid-request: the stream is out of step, the session is dropped (no LOGOFF) |
| `kEncryptionRequired` | `SMB2_SESSION_FLAG_ENCRYPT_DATA`, `SMB2_SHAREFLAG_ENCRYPT_DATA`, or a transform-header (`0xFD 'SMB'`) frame |

`Smb2RegisterMount` takes ownership of the client: on success the session
moves into the mount slot and the caller's copy is wiped, so exactly one
live copy of the session and signing keys exists.

`last_error` is sticky until the next NEGOTIATE / SESSION_SETUP, so a
later successful CLOSE does not hide why a READ failed. A session refused
after the server accepted it gets a best-effort LOGOFF (signed when a key
was derived), and `session_id` is cleared.

## Self-test and expected log lines

`Smb2SelfTest()` runs at boot (`kernel/core/boot_bringup.cpp`) against the
loopback server. It checks MD4 / HMAC-MD5 / RFC 4493 AES-CMAC, runs a full
3.1.1 handshake and confirms the signing keys match, then rewrites one
byte of a signed READ response and expects it to be rejected. A healthy
boot therefore logs:

```
[smb2] response signature mismatch rejected (cmd=0x0000000000000008)
[smb2-selftest] PASS (md4+hmac-md5+aes-cmac+ntlmv2+smb311-preauth+signing+tamper-reject+io+dir)
```

The first line comes from the deliberate tamper check, not a fault.

Host tests: `tests/host/test_smb2_signing.cpp` covers RFC 4493,
RFC 4231, Microsoft's published SMB 3.0 / 3.1.1 KDF and signing examples,
an on-path tamper shim, validate-negotiate downgrades, encryption
refusal and async interims. `tests/host/test_smb2_client_wave19.cpp`
covers protocol, NTLMv2 and mount-registry behaviour.
`tests/host/test_smb2_vfs_io_lg.cpp` covers partial-progress results,
listings longer than 64 pages, per-mount buffers and same-mount
serialization (two threads over a gated loopback transport).
`tests/host/test_smb2_tcp_lg.cpp` runs `Smb2TcpMount` and share I/O over a
fake socket that splits every send and recv and answers `-EAGAIN` between
them, plus the failure, timeout and sticky-failure paths.
`tests/host/test_smb2_mount_lg.cpp` covers the `mount -t smb2` parser and
the password masking.

## Known Limits / GAPs

- `// GAP: SMB3 encryption` (`smb2.cpp`): transform headers are not
  implemented. 3.0 needs AES-128-CCM (absent from `kernel/crypto`), and
  3.1.1 needs the encryption negotiate context plus per-direction cipher
  keys and nonces. The capability bit (`SMB2_GLOBAL_CAP_ENCRYPTION`) is not
  advertised and encryption-required sessions or shares are refused (a
  refused share gets a TREE_DISCONNECT).
- NEGOTIATE advertises no capabilities (Capabilities = 0): DFS, leasing,
  large MTU, multichannel, persistent handles and directory leasing are
  not implemented.
- No Kerberos, no multichannel, no compounding, no credits beyond 1.
- The direct TCP transport is IPv4 only, and the shell mount takes a dotted
  address (no name resolution, no NetBIOS-over-TCP on port 139).
- Quote a password that contains a space, tab, `|`, `>` or `;`. Use single
  quotes if it contains `$` or a double quote. A password with both quote
  characters is typed as adjacent spans, for example `'a"b'"c'd"` (see
  [Shell Commands](../reference/Shell-Commands.md)).

## Related Pages

- [Network Stack](Network-Stack.md)
- [Mount Registry](../filesystem/Mount-Registry.md)
- [VFS](../filesystem/VFS.md)
- [Design Decisions](../reference/Design-Decisions.md) - SMB2 signing entry
