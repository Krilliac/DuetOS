# Security Exceptions

Two gates in DuetOS can refuse something an operator actually wants: the
**image guard** (`kernel/security/guard.cpp`) blocks a PE or ELF whose
static analysis looks like injection tooling, and the **firewall**
(`kernel/net/firewall.cpp`) drops a packet no rule permits. Both now
offer the same escape hatch — an *exception* — and both keep the same
property that makes the gate worth having: **nothing is allowed unless
someone explicitly said so.**

## The rule that does not bend

An image or packet with no matching exception, on a boot with nobody at
the console, is **denied**. The guard prompt default-denies on timeout;
the firewall drops on its default policy. There is no permissive mode,
no "allow on timeout" switch, and no blanket allow-everything token.
Every widening of the gate is per-item, explicit, and logged.

## Image guard boot mode

The guard boots in **Enforce** (deep-pass A-S8, 2026-12-12). A Warn or
Deny verdict opens the prompt above, which default-denies after 10 s. The
mode comes from `GuardResolveBootMode` in
`kernel/security/guard_boot_policy.h`:

| Cmdline | Mode | Boot log |
|---|---|---|
| (none) | Enforce | `[guard] init (mode=enforce, source=default)` |
| `guard=enforce` | Enforce | `source=operator cmdline` |
| `guard=advisory` | Advisory (operator choice) | `source=operator cmdline` plus a `[W]` line; a Deny verdict is logged as `would DENY ... operator choice` and the image loads |
| any other `guard=` value | Enforce | `source=default; unrecognised guard= value ignored` plus a `[W]` line |

There is no cmdline route to `Off`. The last `guard=` token wins. The
runtime switches need the same authority: the shell `guard
advisory|enforce|off` needs `kCapDebug`, and the Control Center guard
toggle needs an admin session (`AuthIsAdmin`).
`[guard-default-mode-selftest] PASS` proves a Deny verdict is enforced in
the default mode (it prints SKIP on an operator `guard=advisory` boot).

**Kernel-embedded images.** A **Warn** verdict on image bytes that lie
inside the kernel's read-only `[_rodata_start, _rodata_end)` range (for
example the embedded `ring3-hello-pe` smoke binary) is allowed without a
prompt and logged as `allowed without prompt (kernel provenance)`. Those
bytes are covered by the kernel image's own integrity. A **Deny** verdict
on them still prompts. Bytes loaded from any filesystem never take this
path.

**`block_unsigned` fails closed.** DuetOS has no Authenticode verifier,
so a PE with a certificate table is not treated as signed:
`PeMitigationInfo::has_cert_table` records only that the directory is
present, `authenticode_verified` is never set, and a rule with
`block_unsigned` flags every PE as `kViolationUnsigned`. The **default**
mitigation policy is still `Permissive`, which does not set
`block_unsigned`. Unsigned images therefore still load under Enforce
unless a per-image rule (keyed by image name) sets it. Making the default
block them would refuse every PE in the tree, all of which are unsigned,
until an Authenticode verifier exists (`// GAP:` in
`guard_mitigations.h`). The decision
table and the boot-mode parser are pinned by
`tests/host/test_w2g_guard_policy.cpp`.

## Per-process Exploit Guard rules at load time

The per-image Exploit Guard table (`ExploitGuardTable`, keyed by the
**host** process's main image, by case-insensitive basename) is enforced
when a PE is loaded (deep-pass A-S13, 2026-12-13). Before this it was
consulted only by self-tests, so a rule changed nothing.

- **Source.** `guard-exploit=<image>:<profile>` on the kernel command
  line, one rule per token. Profiles:
  - `permissive`: nothing enforced.
  - `signed-dlls`: the unsigned-DLL block alone. Only kernel-embedded
    DLLs may join the process; the host image itself is not judged.
  - `hardened`: strict W^X plus the Baseline static flags (NX, ASLR,
    no W+X section).
  - `strict`: everything, including the static `block_unsigned` flag.
    With no Authenticode verifier that refuses **every disk image**
    (a disk .exe as well as every disk DLL). A kernel-embedded image
    passes the signature part and must still carry NX, ASLR, high
    entropy VA, CFG and CET.
  `GuardInit` seeds the rules after the stored exceptions. Malformed
  tokens are counted and reported with a `[W]` line. With no token,
  every process gets the `Permissive` default and nothing is refused.
  `*` as the image sets the default rule for **every** process, so
  `guard-exploit=*:strict` refuses every PE read from disk.
- **Which name a rule matches.** `SpawnPeCommon` picks one host name
  per process (`ExploitGuardHostName`): the image's origin path when the
  spawner read it from disk (Start-menu shortcuts, Files-app FAT32
  launches, `SpawnPeFromFat32`), otherwise the spawner's label. A menu
  display label or a Files-app tag cut to 39 characters therefore never
  decides the rule when a path exists.
  The guard takes the leaf after the last `/`, `\` or `:`, so
  `fat32-launch:GAME.EXE`, `ramfs-launch:game.exe`, `C:\Games\game.exe`
  and `/APPS/GAME.EXE` all match `guard-exploit=game.exe:strict`. A
  rule name containing `:` is rejected, because no host leaf can
  contain one. Embedded images launched from the desktop menu or the
  smoke harness carry no file name; their rule must name the spawn
  label (for example `ring3-hello-pe`).
- **Fail closed on unmatchable names.** While any rule is installed (or
  the default rule enforces anything), a host whose leaf cannot be
  normalized (empty, whitespace inside, 64 bytes or longer) is refused
  under Enforce with violation bit `kEgViolationUnidentifiedHost`.
- **Rename defeats a rule.** Rules are keyed by name only. Copying or
  renaming the .exe escapes its rule. The table also accepts SHA-256
  keys, but no load path hashes the host image (a streamed PE has only
  its header prefix in memory, and a runtime `LoadLibrary` knows the
  host only by the name recorded at spawn), so a digest rule never
  matches a load. `// GAP:` at `GuardAdmitHostImage`.
- **Spawn.** `PeLoad` / `PeLoadStream` call
  `ExploitGuardAdmitsLoadSet` right after `Gate`. The main image is
  checked against its own rule (strict W^X: no writable+executable
  section, and a section table the walk could not finish counts as
  W+X; the rule's static mitigation flags). Every DLL the spawner
  already mapped (the kernel-embedded set, `/LIB`, side-by-side
  imports) is checked against the same host rule, which adds the
  unsigned-DLL block. One refusal fails the whole spawn.
- **Runtime `LoadLibrary`.** After `PeLoad` succeeds, `SpawnPeCommon`
  records the normalized leaf of that same host name in
  `Process::exploit_guard_host` (`RecordExploitGuardHostIdentity`;
  empty when it cannot be normalized). `SYS_DLL_LOAD_FROM_PATH` keys
  the host rule on that record, never on `Process::name` (the display
  label): the side-by-side branch sets `SxsSource::host_image` to it,
  so `SxsLoadNamed` (through `SxsExploitGuardAdmits`) checks every DLL
  it maps, transitive imports included; the ramfs `/lib` branch passes
  its bytes to `GuardAdmitDllImage` and fails with last error 577
  (`ERROR_INVALID_IMAGE_HASH`) on refusal. Spawn time and run time
  therefore resolve the same rule, and an unidentified host fails
  closed at run time exactly as it did at spawn.
  `tools/test/test-runtime-dll-load-contract.py` pins those call
  sites.
- **Signed.** Only bytes inside the kernel's `.rodata` count as signed,
  for the unsigned-DLL block and for the static `block_unsigned` flag
  alike. With no Authenticode verifier, a `block_unsigned_dll` rule
  (`signed-dlls`, `strict`) refuses every disk DLL.
- **Mode.** The live guard mode applies: Enforce refuses (`[W]
  exploit-guard DENY ...` plus an `ImageRejected` event), Advisory logs
  `would DENY` and allows, Off allows. Each check takes the table lock
  once, so the rule that decides which flags to evaluate is the rule
  that judges them. A host with no enforcing rule is not parsed; with
  one, the bounded PE header walk runs under the lock.
- **Proof.** The `[guard-mitigation-selftest] PASS` line now ends with
  `load-time unsigned-DLL block enforced`, covering a launcher-tagged
  host name too. Its failure leg fires `kBootSelftestFail` with value
  15. The Exploit Guard self-test legs run on a private table under
  their own lock, because `guard test` re-runs them from the shell at
  runtime: they never add rules to, or count hits in, the live table.
  `tests/host/test_w3sa4_exploit_guard_load.cpp` runs the shared
  decision (`EvaluateExploitLoad`) and compiles the real
  `ExploitGuardAdmitsLoadSet` out of `pe_loader.cpp` and
  `SxsExploitGuardAdmits` out of `sxs_dll.cpp`.

Not wired yet, and marked `// GAP:` in `guard.cpp`:
`GuardValidateIndirectCallTarget` (CFG) has no caller because the loader
does not publish a CFG target bitmap from `GuardCFFunctionTable` (and
the 4096-target bitmap is too small for real images).
`GuardCheckStackPivot` has no caller because its hook point is the
native/NT syscall dispatcher in `kernel/syscall/`. Stack bounds are
recorded for the PE main thread (`Process::stack`, `user_stack_va`)
and for Win32 threads (`user_stack_va`, `stack_slot_lo`). Linux
`clone()` threads run on stacks the caller supplies, with no recorded
range, and Win32 fibers legitimately move RSP onto heap stacks. A check
therefore needs a per-task record of the current stack that fiber
switches update.

## Image guard exceptions

### Identity

An exception is keyed on the **SHA-256 digest of the image bytes**, not
its path. `/UNITYPLA.DLL` is a label; the digest is the identity.
Dropping a different file at an excepted path does not inherit the
exception — see [Design-Decisions](../reference/Design-Decisions.md) for
why a path-keyed list is a bypass rather than a convenience, and for the
cost this accepts (an updated binary must be re-approved).

### The three ways in

| Route | Who can use it | When |
|---|---|---|
| Answer `a` + Enter at the prompt | an authenticated **admin** session, login gate / lock screen down | Enforce mode, Warn or Deny verdict |
| `guard except add <sha256>` | `kCapDebug` | any time |
| `guard-allow=<sha256>[,...]` boot token | whoever sets the cmdline | boot, unattended |

The prompt reads raw PS/2 and COM1, so who may answer it is checked first
(`GuardPromptAuthorized` in `kernel/security/guard_boot_policy.h`). With
no session, a non-admin session, or the login gate or lock screen up,
the guard logs `prompt suppressed ... no admin session at the console -
default-deny` and refuses without prompting. Only the console that owns
the admin session may answer (`GuardPromptAcceptsChannel`): a session
opened at the COM1 login gate answers on COM1 only, any other console
session on the local keyboard only, so a serial line (IPMI SOL, a BMC)
cannot approve for a local admin. A drsh (network) admin session gets no
prompt and a default-deny, since neither console belongs to it. A gate login counts as a COM1 session only if
every key typed into the gate since it came up came from COM1; mixed
input is a local session. The owning console is checked again at the
moment of decision. Known limit: the prompt reads the raw PS/2 ring, so a
USB (HID) keyboard cannot answer and the prompt times out to deny on
USB-only machines (`// GAP:` in `guard.cpp`). Input buffered before the prompt is flushed.
Allow needs a sequence ordinary typing cannot produce: at least 1 s with
no key at all (from the prompt appearing, and from every key since),
then a lone `y` or `a`, then Enter with no key in between. Any other key
disarms and restarts the quiet second. `n` denies at once. Authority is
checked again at the moment of decision. All of this is pinned by
`tests/host/test_w2g_guard_policy.cpp`, including typed streams such as
`ls -la`, `today`, `say` and `a` early and late.

COM1 is read through `arch::SerialReadByteNonblocking`, the same read the
serial-input pump and the sealing console use: a line status of 0xFF
means no UART decodes 0x3F8 (the floating bus; `SerialLsrRxReady` in
`kernel/arch/x86_64/serial.h`), so it reports no byte and the receive
register is never read. A machine without COM1 therefore never feeds the
prompt a phantom serial byte, and the pump's drain loop still reaches its
sleep there. Every pass takes one byte from COM1 and one from the PS/2
ring, so a busy serial line never starves the keyboard, and the console
that does not own the session is drained and ignored. The pre-prompt
flush runs until the PS/2 ring is empty (`Ps2KeyboardRawPending`), so a
key release in the queue does not end it early. The real `PromptUser`
and `FlushPromptInput`, compiled over faked ports, are pinned by
`tests/host/test_guard_prompt_gp.cpp`.

```
[guard]  Wait 1s, then: Allow once [y, Enter] / Always - add exception [a, Enter] / Deny [n] - 10s default-deny. >
```

`y` lets this one load through and stores nothing. `a` also records a
persistent exception. They are separate keys on purpose: before this
split, "allow" silently created a standing exception, so an operator who
only wanted to get past one load left a permanent hole behind without
being asked.

### Shell surface

```
guard                         status, incl. exception count and how many were seeded at boot
guard except                  list exceptions (unprivileged — an allowlist is configuration, not a secret)
guard except add <sha256>     add one            (kCapDebug)
guard except del <index>      revoke one         (kCapDebug)
```

### Unattended boots

`guard-allow=` is repeatable and each occurrence takes a comma-separated
list of 64-character hex digests:

```
guard-allow=b47552e3…cf36,e6420b2e…efa8 guard-allow=<another>
```

Every seeded digest is echoed, malformed entries (including empty tokens,
over-long fields with trailing garbage, path-like strings, and wildcards)
raise a warning and are rejected (a typo means an image the operator meant
to approve gets denied instead), and a boot that ran pre-authorised says so:

```
[guard] cmdline exception seeded: sha256=b47552e397a82e2a…
[guard] NOTICE: boot cmdline pre-authorised images — guard exceptions ARE in force
```

The same count appears on the `guard` status line, so an operator who
did not read the boot log still cannot mistake a pre-authorised system
for a clean one.

For automated PE runs (`tools/test/run-exe.sh`), set `DUETOS_GUARD_ALLOW`
to one or more comma- or whitespace-separated 64-character SHA-256 digests
(for example, the hash of a staged companion DLL such as `UnityPlayer.dll`)
instead of weakening the default-deny prompt; `run-exe.sh` passes the
`guard-allow=` token(s) through and preserves any caller-supplied
`DUETOS_EXTRA_CMDLINE`. Parsing, case-insensitive exact-length digest
matching, path/wildcard rejection, and the 256-entry capacity bound are
pinned in `tests/host/test_image_guard_preauth.cpp` (exercising
`kernel/security/guard_preauth.h`).

### Storage and durability

**In-memory (per-boot):** the live list lives in RamVol at
`/run/guard-allowed`, one hex digest per line. This is the
authoritative store for the running system.

**On-disk (cross-reboot):** exceptions are also persisted to `GUARD.DAT`
on the DuetOS-owned FAT32 volume (identified by BPB serial
`kDuetOsVolumeId` + label "DUETOS"; see [Hardware-Safety](Hardware-Safety.md)).
The file format is simple binary: raw 32-byte SHA-256 digests
concatenated, no header. File size is always a multiple of 32.

- **Load:** `GuardLoadDiskExceptions()` runs in `boot_bringup.cpp` after
  FAT32 volumes are probed and mounted. Digests already known from the
  RamVol or cmdline path are not duplicated.
- **Save:** every `GuardRememberAllow` (interactive `a` prompt or shell
  `guard except add`) and `GuardForgetException` rewrites `GUARD.DAT`
  via delete-and-create. `Fat32Sync` flushes the write to stable media.
- **No DuetOS volume:** if no DuetOS-owned volume exists (CI images,
  pre-installer boots), the disk path is a silent no-op and the boot
  cmdline (`guard-allow=`) remains the durable channel.

> **Historical note.** The original store was tmpfs-backed, which capped
> at 512 bytes (seven digest lines), silently dropped everything past
> the seventh, and cut the last survivor mid-digest. RamVol replaced it
> as the in-memory tier; GUARD.DAT now provides cross-reboot durability.

## Firewall exceptions

### Why the shape differs

The guard prompts synchronously because an image load can afford to
block. `FwEvaluate` cannot: it runs on the packet path, so a ten-second
modal per dropped packet would let any port scan stall the network
stack. The firewall therefore asks the question **asynchronously** — a
denial raises a rate-limited toast naming what was blocked and the
command that allows it:

```
firewall blocked in 10.0.2.2:445 — 'firewall except 7' to allow
```

Everything else matches the guard: same three routes in, same cap gate,
same loud logging.

### The three ways in

| Route | Who can use it | Effect |
|---|---|---|
| `firewall except <seq>` | `kCapNetAdmin` | promote a logged denial to a standing allow, `/32`, that exact port |
| `firewall except add <spec>` | `kCapNetAdmin` | install a spec directly (this is how you widen to a subnet) |
| `fw-allow=<spec>[,...]` boot token | whoever sets the cmdline | seed at `FwInit` |

Promoting a denial deliberately produces the *narrowest* rule that
unblocks it — exactly the host that was blocked, exactly that port.
Widening is a separate, deliberate act.

### Spec grammar

```
<in|out> : <any|icmp|tcp|udp> : <A.B.C.D>/<0-32> : <port|*>

in:tcp:10.0.2.2/32:8080     accept inbound TCP to local port 8080 from that host
out:udp:0.0.0.0/0:53        permit outbound DNS to anywhere
in:icmp:192.168.1.0/24:*    accept inbound ping from the LAN
```

The address is the **peer** (source for ingress, destination for
egress); the port is the destination port. Source ports are always
wildcard — they are ephemeral, so pinning one produces an exception that
matches a single connection and never again.

The parser is **fail-closed**: an unrecognised protocol does not fall
back to `any`, a mask above 32 is not clamped, and a malformed spec is
rejected outright rather than partly applied. A half-understood firewall
exception is a hole of unknown shape, which is worse than no exception.
Grammar and rejection cases are pinned in
`tests/host/test_fw_exception.cpp`.

## Verifying it still works

Both mechanisms are self-tested on every boot, and both tests are
**two-sided** — they gate an excepted item and a non-excepted item of
the same verdict on the same boot, because a test that only shows the
allow path cannot tell a working exception apart from a disabled gate.

The guard's proof is one grep-able line:

```
[guard-exception-selftest] PASS (excepted image allowed; non-excepted image still default-denied)
```

Its failure legs fire `kBootSelftestFail` and are picked up by
`tools/test/boot-log-analyze.sh` as a non-deliberate FAIL, so the
self-test doubles as a CI gate. The firewall's equivalent checks live in
`FwSelfTest` and assert that an exception does not generalise to another
peer, port, or protocol.

To confirm the guard test can actually fail, pre-authorise its *control*
fixture and watch it trip:

```
guard-allow=e6420b2efd342cd736b57fe1570f04cf5d9c6ff4dc095fad2261bc5a1ebdefa8
→ [guard-exception-selftest] FAIL: non-excepted image was ALLOWED (gate is not enforcing)
→ boot-log-analyze.sh exits 1
```

## Can a guest reach any of this?

No, and this is the reviewable signal for the slice. Every route in is
either a kernel-side console command behind a capability
(`kCapDebug` for the guard, `kCapNetAdmin` for the firewall), a
physical-presence prompt, or a boot token set before any guest exists. A
PE or ELF has no syscall that adds an exception for itself, so it cannot
do anything a native DuetOS process could not — the property
[Subsystem-Isolation](../kernel/Subsystem-Isolation.md) requires.

## Known limits

- **Cross-reboot persistence requires a DuetOS-owned FAT32 volume.**
  GUARD.DAT is written to the volume identified by `Fat32VolumeIsDuetOsOwned`.
  CI images and pre-installer boots that lack this volume fall back to
  the boot cmdline (`guard-allow=`) as the durable channel.
- **No exception expiry.** An exception lasts until it is revoked or the
  machine reboots. Time-boxed grants exist for capabilities (the
  elevation broker's leases) but are not modelled here.
- **Firewall exceptions are not stored.** They are re-derived each boot
  from `fw-allow=` or re-added by the operator; unlike the guard list
  there is no `/run` file, because a rule table that half-survives a
  reboot is more confusing than one that plainly does not.
- **The blocked packet that raised the toast is lost.** TCP retries and
  the new rule catches the retransmit; a lone UDP datagram is not
  recovered.
