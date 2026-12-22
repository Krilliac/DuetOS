# Privileged-Origin Mode (claude.ai/code System Access)

> **Audience:** Kernel/security reviewers, browser hackers
>
> **Execution context:** Kernel — the policy core (`kernel/security/privilege/`)
> is pure and JS-free; the JS bridge (`kernel/web/priv_binding.cpp`) runs in the
> page's interpreter context; the chrome + lifecycle run in the browser app
> thread (`kernel/apps/browser.cpp`).
>
> **Maturity:** Phase 2a complete — the full security core + the broker
> execution path + the armed chrome are built and boot self-tested. Ships
> **dark** (compiled, off, no binding installed) unless the boot flag is set.

## What it is

Spec §13. An opt-in, off-by-default mode where an exact, TLS-pinned origin
listed in the signed origin policy (DP-22; the intended entry is
`https://claude.ai/code`) can be **armed** for a scoped, audited,
instantly-revocable system-access API exposed to page JS as `window.duetos.*`.

The load-bearing invariant (spec §13.1): **arming skips the interactive prompt,
not enforcement.** Every `window.duetos.*` call flows broker validator →
executor → audit. The browser runs as kernel threads without a `Process`,
so no capability gate applies to these calls. `ValidateRequest` (operation
and scope) and `CanonicalizeAndContain` (path containment) are the only
enforcement, followed by the audit record.

This is **Client A** of the "one Privilege Engine, many authenticated clients"
architecture: the engine core is client-agnostic so a future headless self-dev
agent (Client B) reuses the same validator, audit log, and kill switch with a
different authentication path. See [Subsystem Isolation](Subsystem-Isolation.md)
— a privileged page is still a guest; the kernel is the authority on every
effect.

## The boot flag (off by default)

The feature is fully off unless the kernel cmdline carries:

```
--allow-claude-system-access[=root1[:root2…]]
```

- absent → `PrivConfigCurrent().available == false`: the arm affordance is
  hidden, no binding is ever installed, `window.duetos === undefined`. Boot logs
  `[priv] config: disabled`.
- bare flag → available with the conservative default scoped root `/home/user`.
- `=…` → the colon-separated scoped roots (capped at 4). Boot logs
  `[priv] config: enabled (--allow-claude-system-access)`.

Parsed once at boot in `BootBringupDesktop` and published via
`security::privilege::PrivConfigSetCurrent` → `PrivConfigCurrent()` (the single
source of truth every client reads).

## Module map

| File | Responsibility |
|------|----------------|
| `kernel/apps/browser/privileged/origin_predicate.*` | Per-rule exact-origin + SPKI-pin + no-redirect predicate (Client-A auth). Pure; holds no origin of its own. |
| `kernel/web/priv_origin_policy*` | The signed origin policy (DP-22): parse + single-root verify + match, latched parse of the policy embedded in the kernel image, per-origin bindings, confirm-dialog text. |
| `kernel/security/privilege/scope.*` | `Cap` set + path canonicalisation + scoped-root containment + structural-invariant refusals. The **security keystone**. Pure. |
| `kernel/security/privilege/arm_state.*` | Per-tab `PrivTab` arm machine (Disarmed/Armed + scope); per-navigation auto-disarm. Pure. |
| `kernel/security/privilege/broker.*` | `ValidateRequest` — the pure yes/no validator (armed? cap in scope? contained? bounded?). Decides **without** executing. |
| `kernel/security/privilege/audit.*` | Client-tagged JSON audit-line formatter + the serial mirror + the durable `/AUDIT.LOG` fs sink. |
| `kernel/security/privilege/config.*` | Boot-flag parse + `PrivConfigCurrent()`. |
| `kernel/web/priv_binding.*` | The `window.duetos.*` host-object tree; marshals each call → `ValidateRequest` → direct `fs::fat32` / spawn call → audit. The JS bridge (engine stays JS-free). |
| `kernel/web/js_dom.cpp` | `JsDomContextInstallPrivBinding` — installs the binding onto a live page's JS global env on arm. |
| `kernel/apps/browser.cpp` | Armed crimson chrome, arm/disarm reconfirm, `Ctrl+Shift+Esc` kill switch, per-navigation lifetime. |

## Signed origin policy (DP-22)

Which origins may be armed, and which binding classes each may use, is **not
compiled into the kernel source**. It is a signed policy file authenticated
through the **firmware-package envelope**: the policy *is* a `DUETFWPK`
firmware envelope with an `FWSG` RSA-PKCS1-v1.5 trailer, verified by
`core::FwPackageParse`, and then accepted only if the trailer's key is **the
one privileged-origin root of this build**. No new crypto primitive, no new key
format. Code: `kernel/web/priv_origin_policy.{h,cpp}` (pure parse + match +
describe), `priv_origin_policy_trust.h` (root selection),
`priv_origin_policy_load.cpp` (latched parse of the embedded blob),
`priv_origin_policy_selftest.cpp`.

**Where it lives: only in the boot image.** The build embeds the file named by
the CMake cache var `DUETOS_PRIV_ORIGIN_POLICY` into the kernel ELF's
`.rodata` (root `CMakeLists.txt` generates a byte-array header at configure
time; size must be 1..4096). The blob is read-only for the whole boot, is part
of the kernel image the boot chain loads (and measures, where measurement is
on), and has **no file-system path**: no FAT32 volume, ramfs scratch dir or
other guest-writable store is consulted, so no process (native, Linux or
Win32, with or without FS-write) can install or replace a policy. A build
without the var has **no privileged origins**. (The tree has no initrd /
boot-module loader; the ramfs is constinit data inside the same kernel image,
so embedding the blob directly gives the same read-only, measured-with-the-
image property without a file path. Before the DP-22 review fix the policy was
read from `/boot/duetos/privorig.pol` on `Fat32Volume(0)`, which Linux
syscalls, shell `wget` and the Files app can write.)

**One signing root per build** (`priv_origin_policy_trust.h`):

| Build | `kPrivOriginTrustRoot` | Effect |
|---|---|---|
| Debug (`DUETOS_BUILD_FLAVOR=1`) | dev key, id 1 | Self-tests and dev images. The dev private key is committed (`tools/build/fw-signing-keys/`), so **a Debug image must never be deployed**. |
| Release, `-DDUETOS_FW_TRUST_ROOT_HEADER=/abs/prod_root.h` | that header's `kFwProductionTrustRoot` | Only policies signed by the production key are accepted. |
| Release, no header | none | Every policy is refused, dev-signed ones included (the dev key is no root at all there: `BadSignature`). |

The release branch never names the dev root, and two `static_assert`s fail the
build if the dev key (by id **or** modulus) becomes a release
privileged-origin root. The parser binds the trailer's `pubkey_id` to the
selected root's id (ids are unique, `static_assert` in
`firmware_package_trust.h`, so id equality means the RSA verify used that
root); the id itself is not in the signed bytes (the FWSG format signs
header + payload only, and changing that would break firmware). The
production header is public key material only; its contract is documented in
`firmware_package_trust.h`; the build requires a production root modulus of
exactly 2048, 3072 or 4096 bits (top bit set) that is odd, with an odd
exponent >= 65537.

**Firmware follows the same split.** `kFwTrustRoots` holds the dev root only
in Debug (plus the production root when supplied); in every other flavour it
holds the production root or nothing, and a `static_assert` fails a release
build that would trust the dev key. `DUETOS_FW_REQUIRE_SIGNATURE` is a real
root-CMake option, default OFF in Debug and ON otherwise, so a release build
without a production root refuses every `DUETFWPK` package, and the firmware
loader logs a `[W] core/fw-loader ... REFUSED` line with the reason for each
refused load. The default QEMU images embed no firmware (`/lib/firmware` is
empty unless `DUETOS_FIRMWARE_STAGING_DIR` is set), so debug boots are
unaffected. Raw (non-`DUETFWPK`) blobs are trusted by the image: the loader
refuses runtime-created ramfs nodes, so only image-baked blobs load
(`wiki/kernel/Loader.md` "Firmware Loader").

**When it loads.** Once per boot, on first browser use: `DoFetch` (the
browser-fetch worker, never under `CompositorLock`) calls
`PrivOriginPolicyLoadOnce()` before any page is fetched. While the
`--allow-claude-system-access` flag is absent it returns `FeatureOff` without
parsing or latching. Otherwise the first call latches the result for the rest
of the boot (atomic CAS; a racing reader sees the empty policy). Latching a
failure is deliberate: the source is immutable `.rodata`, present from the
first instruction, so a retry would parse the same bytes to the same verdict.

**Fail closed.** Any failure — no embedded policy, size outside
`[min, 4096]`, bad envelope/digest, **no trailer**, bad signature or unknown key
id, a valid signature by a key that is not this build's root (`UntrustedKey`),
wrong type tag, unauthenticated bytes (a gap before the payload, a byte
after the trailer, a non-zero `FWSG` reserved field), malformed table, version
below the floor — leaves **no privileged origin**, logs one
`KLOG_WARN [web/priv-policy] ... reason=<status>` line, and fires
`KBP_PROBE_V(kSandboxDenialCap, 0xD92200ss)` (`ss` = `PolicyStatus`). The
signature is required even when `DUETOS_FW_REQUIRE_SIGNATURE` is off.

**Envelope.** `DUETFWPK` v1, `header_bytes = payload_offset = 160`,
`family = 0`, `source_kind = 0`, `flags = 0`,
`short_name = "duetos-priv-origins"` (the signed type tag), trailer `FWSG`
v1 / SHA-256 / RSA-PKCS1-v1.5 / `sig_len` = trust-root modulus width /
reserved `0`, and the file ends exactly at the end of the signature.

**Payload** (little-endian; exact size `32 + count * 232`):

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | magic `DUETPOL1` |
| 8 | 2 | format version (`1`) |
| 10 | 2 | origin count (`1..4`) |
| 12 | 4 | policy version (`>= 1`, monotonic) |
| 16 | 16 | reserved, must be zero |
| 32 + 232·i | 232 | origin entry *i* |

Origin entry:

| Offset | Size | Field |
|---|---|---|
| 0 | 64 | host — lowercase DNS name `[a-z0-9.-]`, NUL-padded (no bytes after the first NUL) |
| 64 | 32 | path prefix — `/` + unreserved segments, no empty/`.`/`..` segment, no trailing `/` unless exactly `/` |
| 96 | 2 | port (`!= 0`; scheme is always `https`) |
| 98 | 2 | bindings — bit0 `fs.read`, bit1 `fs.write`, bit2 `proc.spawn`, bit3 `kernel.read`, bit4 `net` (non-zero, no other bits) |
| 100 | 1 | pin count (`1..4`) |
| 101 | 3 | reserved, zero |
| 104 | 128 | four SHA-256 server-leaf SPKI pins; used pins non-placeholder, unused slots zero |

Two entries for the same host + port whose prefixes **overlap** (equal, or one
a segment-boundary prefix of the other, and `/` overlaps everything) are
rejected, so at most one entry can match a URL and file order never decides
which bindings apply. The origin predicate per entry is the unchanged
`OriginMatchesRule` (exact host + port, segment-boundary prefix, dot/encoded
escape refusal, no redirect, leaf SPKI in the entry's pin set).

**Per-origin bindings.** `PrivArm` arms the tab with
`DefaultArmScope() ∩ entry.bindings`; the broker's existing `scope.Has(cap)` check
then denies every other binding class. A page that matches no entry (the
affordance gate makes this unreachable in practice) arms with an empty scope,
so every call fails closed. The tab records the entry it armed for: a
navigation target (lexical) or landed page (full predicate) that matches a
*different* entry auto-disarms, so one origin's caps never carry over to
another. The audit `origin` field and the armed ribbon show
the matched entry's label (`https://host[:port]prefix`).

**Confirm dialog.** Opening the "Arm privileged system access?" dialog records
the live page's policy entry and the bindings `PrivArm` would grant; the
dialog shows them via `PrivOriginPolicyDescribe` as the exact origin
`https://host:port` (port always spelled out) + path prefix, and the bindings
in words ("read files, write files, start programs, read kernel state, make
network requests"). **Arm access** arms only while the live page still matches
that same entry.

**Rollback.** A correctly signed policy whose version is below the compiled-in
floor `kPolicyMinVersion` is rejected. Because the policy is part of the boot
image, replaying an older signed policy means booting an older or re-built
image; detecting that is the job of measured boot and sealing (PCR-bound
baselines, `kernel/drivers/tpm/tpm_measure.h`), not of a policy counter, so
there is deliberately no persistent counter. _GAP: boot-image measurement is a
local tripwire today, not enforced, so an older image with an older signed
policy at or above the floor still boots and is accepted — revisit when
measured boot is enforced; until then bump `kPolicyMinVersion` to revoke._

**Producing a policy.** `tools/build/priv-origin-sign.py` builds the table and
signs it through `tools/build/fw-sign.py`'s `sign()` (same key handling, same
key ids; default key = the in-tree **dev** key, accepted by Debug kernels
only). A release policy is signed with the production private key and
`--pubkey-id <production id>`, and the kernel is configured with the matching
public root:

```bash
python3 tools/build/priv-origin-sign.py --version 1 --out privorig.pol \
  --key prod-private.pem --pubkey-id 2 \
  --origin "claude.ai:443/code caps=all pin-cert=leaf.pem"
cmake --preset x86_64-release -DDUETOS_FW_TRUST_ROOT_HEADER=/abs/prod_root.h \
  -DDUETOS_PRIV_ORIGIN_POLICY=/abs/privorig.pol
```

`--emit-test-fixture` regenerates `kernel/web/priv_origin_policy_test_vectors.h`
(valid, wrong-key, unsigned, signed-bad-entry, wrong-type and overlapping-prefix
fixtures, plus one signed by a throwaway "production" key with its public
modulus); `tools/test/test-priv-origin-policy-contract.py` fails if the header
drifts from the tool, if any origin literal returns to the enforcement path, if
an unsigned pin setter reappears, if the loader touches a file system, if a
release build could name the dev root, or if the confirm dialog stops naming
the origin. Host tests: `test_priv_origin_policy_dp22` (Debug flavour),
`test_priv_origin_policy_release_dp22b` and
`test_priv_origin_policy_release_prodroot_dp22b` (Release, without and with a
stand-in production root), `test_browser_parse_url_dp22b` (URL ports above
65535 are refused instead of wrapping). No build embeds a policy by default and
no SPKI pin for any real origin is in the tree, so a default image has no
privileged origin.

## The `window.duetos.*` surface

Installed onto the page's JS global env **only** when `available && tab.IsArmed()`:

- `duetos.armed` / `duetos.origin` / `duetos.scope` — read-only state.
- `duetos.fs.readFile(path)` → `{ok, data}` / `duetos.fs.writeFile(path, bytes)` → `{ok}`
  — validated + canonicalised + scope-contained, then executed via `fs::fat32`.
- `duetos.kernel.read()` → `{ok, uptimeNs}` — read-only introspection (monotonic
  uptime; no pointer / KASLR base / secret).
- `duetos.proc.spawn(path[, args])` → `{ok, pid}` — validated + canonicalised +
  **exec-root-contained** (v1: exec-roots = scoped-roots), audited, **re-contained
  immediately before the spawn** (TOCTOU re-check, symmetry with the fs path), then
  executed via an app-layer **executor hook**: read the image from FAT32, sniff
  PE/ELF, and spawn it with caps **derived strictly from the armed scope** (child ⊆
  broker — never trusted) into the **sandbox** ramfs namespace under **sandbox-class
  budgets** (tick: ~10 s auto-kill so a hostile page can't spawn an infinite-loop
  DoS; frame: bounded, well below the trusted ceiling). _GAP: `proc.spawn`
  does not forward `argv` yet. It is validated and audited; the spawn API can
  carry it (`SpawnElfFile` argv overload), but `PrivSpawnExec` does not use it._
- `duetos.net.fetch(url[, opts])` → `{ok, status, body}` — URL shape-validated
  (`http`/`https`, non-empty host), audited (url + method, never the body), then run
  over the **same page-fetch transport** a normal load uses (`OpenTransport` +
  `HttpRequest` + TLS), reusing the one firewall-governed net stack. Supports **GET
  and POST** (`opts.method` / `opts.body` / `opts.contentType` — the LLM seam). Body
  bounded by a 256 KiB bounce.
- `kernel.installHandler` — **intentionally absent in v1** (spec §13.6); there is
  deliberately no such capability in the `Cap` enum.

### Broker execution path (the most security-sensitive wire)

`FsValidate` → `ValidateRequest` (verdict + canonical path) → audit (allow AND
deny, client-tagged, real ISO-8601 timestamp) → **on a denied verdict, return
without executing** → **symlink-TOCTOU re-check** (`CanonicalizeAndContain` on the
canonical path immediately before the syscall, closing the validate→execute
window) → execute on the re-validated path. Write payloads are bounded by a
64 KiB binding-local bounce buffer: a larger write is denied with `E2BIG` (audited), never stored as a prefix, and `fs.read` of a file over 64 KiB returns `E2BIG` instead of a prefix (`web/priv_fs_limits.h`). The broker independently rejects
`> kMaxPrivWriteBytes` = 16 MiB).

## Unspoofable armed chrome + kill switch

When the active tab is armed the browser **chrome** (which a page can never draw)
renders the trust signal in `tokens::kAccentDanger` crimson: tinted omnibox, red
shield glyph, a full-width `[!] PRIVILEGED SYSTEM ACCESS ARMED — claude.ai/code
[Disarm]` ribbon, red tab accent, red content frame.

Disarm is total and instantaneous, by either path:

- the ribbon `[Disarm]` button, or
- **`Ctrl+Shift+Esc`** — routed at highest priority in the kernel input loop
  (`kernel/core/boot_tasks.cpp`), handled by the chrome **not** the page, so a
  hostile page can never swallow it. It revokes **all** armed clients (today: all
  browser tabs; a future client registry hooks the same switch).

Both clear the cap scope (so the broker fail-closes every call as
`"EPERM: not armed"`) and reload the page sandboxed. Disarm is also automatic on
any navigation that leaves the privileged origin (`PrivTab::OnNavigation`).

> **Why teardown is a no-op:** removing the host objects is unnecessary — the
> broker reads `tab.IsArmed()` on the **live** `PrivTab` on every call, so
> clearing the scope IS the atomic kill. A stale-but-installed `window.duetos.*`
> after disarm simply fail-closes.

## The audit trail

Every brokered call (allow and deny) emits one client-tagged JSON line:

```
[priv/audit] {"ts":"2026-06-04T13:43:09Z","client":"browser","origin":"https://claude.ai/code","tab":0,"cap":"fs.write","args":"path=/home/user/x","ok":true}
```

It is mirrored to serial **first** (a security audit must always be visible, even
if the file sink fails) and then appended to `/AUDIT.LOG` via a direct `fs::fat32`
write. `audit.log` is deliberately **outside** the fs scope and its basename is
refused by `CanonicalizeAndContain` case-insensitively, so page JS can neither
read, write, nor forge the trail. `args` records the path only — never payloads.

## Self-tests (boot-verified, headless)

All emit `[<name>] PASS` (or `FAIL check=N` + a `KBP_PROBE` fire):

`[priv-origin-selftest]`, `[priv-policy-selftest]` (dev-signed policy verify, tamper/truncate/unsigned/rollback/wrong-type, per-origin caps), `[priv-path-selftest]` (24-check adversarial battery),
`[priv-arm-selftest]`, `[priv-audit-selftest]`, `[priv-broker-selftest]`,
`[priv-config-selftest]`, `[priv-binding-selftest]` (brokered write invoke+audit,
disarmed fail-closed, ISO-8601 shape, volume-absent no-op),
`[priv-chrome-selftest]` (arm machine, auto-disarm, armed-chrome predicate,
`Ctrl+Shift+Esc` kill switch, affordance truth-table).

## Known limits / GAPs

- **Pixel layout of the armed chrome is unverified headless** — needs a VBox
  visual check (the self-test proves the logic, not the rendering).
- **Symlink-TOCTOU** is closed by string containment + a re-check, which is
  sufficient on FAT32 (no symlinks). A symlink-capable write backend (ext4) must
  re-enforce scope in the fs layer **after** path resolution.
- **`proc.spawn` argv** is validated and audited but **not forwarded** to the
  child. The `SpawnElfFile` argv overload can carry it; `PrivSpawnExec` does
  not use it.
- **Assistant `RemoteLlm` backend is not reachable.** The `RemoteLlm` backend
  and the sealed key store exist, but nothing calls
  `BrowserConfigureRemoteAssistantFromSealed` yet, so the local heuristic
  (`assistant_heuristic.cpp`) is the only live path.
- **SPKI pins** come only from the signed origin policy (none compiled in); whether the
  live page reports a verified leaf SPKI and redirect history is up to the browser fetch
  path (`page_has_spki` / `page_redirected`); no leaf SPKI => never privileged.
  The fetch path reads the pin back from a record its own task's handshake wrote
  (`BrowserCertVerify` stamps `sched::CurrentTaskId`, `TakeVerifiedSpki` checks it):
  the main fetch, image worker and favicon fetch share the process-wide verifier, and
  a record another task overwrote reads as "no pin", never as that connection's pin.
  Reset and Take touch the record only when the calling task wrote it, so the losing
  task never destroys the winner's record.
- **No persistent anti-rollback counter** for the policy version (only the compiled-in
  floor); see "Signed origin policy".
- **`kernel.installHandler`** is specified (§13.6) but withheld from v1.

See also: [In-Kernel Web Engine](Web-Engine.md) · [Subsystem Isolation](Subsystem-Isolation.md)
