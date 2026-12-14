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

## Threading & Locking Model

None internally. A `Smb2Client` (and the module-static wire buffer it
falls back to when `io_buf` is unset) must be used by one thread at a
time; the VFS serialises calls per mount. No allocation, every stack
frame stays under 4 KiB.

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

## Related Pages

- [Network Stack](Network-Stack.md)
- [Mount Registry](../filesystem/Mount-Registry.md)
- [VFS](../filesystem/VFS.md)
- [Design Decisions](../reference/Design-Decisions.md) - SMB2 signing entry
