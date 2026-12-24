# Security Exceptions

Two gates in DuetOS can refuse something an operator actually wants: the
**image guard** (`kernel/security/guard.cpp`) blocks a PE or ELF whose
static analysis looks like injection tooling, and the **firewall**
(`kernel/net/firewall.cpp`) drops a packet that a Deny rule or a deny
default matches. Both offer the same escape hatch: an *exception*.

## The rule that does not bend

An image with a Warn or Deny verdict and nobody at the console is
**denied**: the guard prompt default-denies on timeout, and there is no
"allow on timeout" switch. Only an operator can weaken the guard:

- `guard=advisory` at boot
- `guard advisory|off` or `policy set lab` from an admin line (the Lab
  profile sets the guard to Advisory)
- the Control Center guard toggle, with a local admin session (it switches
  between Enforce and Advisory)

The firewall is different. It ships with default **allow** in both
directions and drops only what a Deny rule matches, until an operator sets
`firewall default <in|out> deny`.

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
advisory|enforce|off` needs an admin line (`RequireAdmin`), and the Control Center guard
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

- **Source.** `guard-exploit=<image>:<profile>` (a name rule) or
  `guard-exploit=sha256=<64 hex>:<profile>` (a digest rule; get the digest
  with `sha256sum GAME.EXE`) on the kernel command line, one rule per
  token. Profiles:
  - `permissive`: nothing enforced.
  - `signed-dlls`: the unsigned-DLL block alone. Only kernel-embedded
    DLLs may join the process; the host image itself is not judged.
  - `hardened`: strict W^X plus the Baseline static flags (NX, ASLR,
    no W+X section), CFG enforcement (the image must carry a
    GuardCFFunctionTable, see below) and the syscall-entry stack-pivot
    check.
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
- **Rename defeats a NAME rule, not a digest rule.** A digest rule
  outranks a name rule and matches the same bytes under any name; a name
  rule is escaped by copying or renaming the .exe by design
  (`// GAP:` at `GuardAdmitHostImage`). `PeLoad` hashes the whole host
  image file (SHA-256) for every load, streamed images included: the same
  digest keys the Gate allowlist, the hash deny list and "always"
  exceptions, so a header prefix never stands in for the image.
  `Process::exploit_guard_host_sha256` carries it to runtime
  `LoadLibrary`. With any digest rule installed, a load whose host digest
  is unknown is refused (`kEgViolationHostHashUnavailable`); a digest
  rule that exists only after a process spawned therefore cannot be
  matched for that process and fails its later loads closed. A streamed
  image is hashed by a read separate from the section copy, so a
  concurrent writer on the volume could present different bytes to the
  two (`// GAP:` in `HashWholeImage`).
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
  it maps, transitive imports included; the built-in branch
  (`StageBuiltinDll`, which maps a row of the kernel's own DLL table)
  passes the bytes to `GuardAdmitDllImage` and fails with last error 577
  (`ERROR_INVALID_IMAGE_HASH`) on refusal. Each built-in DLL mapped for
  the imports of a loaded DLL goes through the same check, and one
  refusal fails the whole load. Spawn time and run time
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

### CFG and stack-pivot enforcement (L08, 2026-12-20)

`hardened` and `strict` rules enforce two more checks, opt-in per image (the default rule is `permissive`). One default applies to system images: a host that lives in the kernel's read-only image and that no rule names gets the stack-pivot check (a rule for it, even `permissive`, overrides this). CFG is not defaulted: missing GuardCF metadata fails closed.

| Check | Where | What it does |
|---|---|---|
| CFG metadata | PE load | A host whose rule enforces CFG must carry a `GuardCFFunctionTable` (load-config directory, GuardFlags). With none the load is refused (`CfgInvalidTarget | MissingMetadata`). A malformed or unsorted table fails the load. |
| CFG entry address | `SYS_THREAD_CREATE`, `SYS_FIBER_CREATE`, `SYS_QUEUE_USER_APC`, `SYS_THREAD_SET_CONTEXT` | An entry address inside the main image must be a table target; otherwise the call fails under Enforce, a warning under Advisory. For `CreateThread` the checked address is the caller's real start routine (kernel32 sends it in r10 with a magic in r8; the thread itself enters through a kernel32 trampoline). |
| Stack pivot | every native syscall | The user RSP must lie in the main-thread stack reservation (guard region included) or the Win32 thread-stack arena; otherwise the whole process is terminated (exit 0xC0000409) under Enforce. The shadow-stack / CET leg is skipped here (no CET source), so `strict` does not deny every syscall. |

The policy is snapshotted at spawn (`Process::eg_cfg_enforce`, `eg_stack_pivot_enforce`): a rule edited after spawn does not apply to live processes. The target table is the sorted RVA array `PeLoad` extracts (`CfgTargetTable`, binary search; up to 1 Mi targets). Known limits (`// GAP:` markers in `syscall.cpp`): only entry addresses in the main image are validated (not DLL addresses, not every indirect call); the CreateThread start comes from a kernel32 user-mode slot, so an attacker who can write that slot or call the syscall directly with an rdi outside the image is not seen; the pivot check compares RSP with the process's stack set (the whole thread arena), not the calling task's own stack, and skips fiber tasks for good once a thread has called ConvertThreadToFiber. ELF/Linux processes are not covered.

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
| `guard except add <sha256>` | an admin line (`RequireAdmin`) | any time |
| `guard-allow=<sha256>[,...]` boot token | whoever sets the cmdline | boot, unattended |

For a program over 16 MiB the exception is stored only once its imports are
bound: the guard may ask a second time then, about the names the program really
got, and only the last answer counts (`GateBoundPeImports`,
[Driver Domains](Driver-Domains.md)).

The prompt reads raw COM1, the PS/2 ring and a kernel-owned USB / Bluetooth HID capture queue, so who may answer it is checked first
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
moment of decision. A USB (boot report or NKRO), Bluetooth or virtio keyboard
answers like the PS/2 one: while the prompt is up the shared delivery step
(`HidKeyboardDeliverEvent`) offers each newly pressed ASCII key to `HidConsoleOfferChar` first, and a captured key never reaches the
shell (`kernel/drivers/input/hid_console.h`).
PS/2 scan codes are captured the
same way (`Ps2KeyboardCaptureBegin`): the keyboard reader task sees none until
the prompt ends, and what is still queued then is dropped. A key that was down before and goes up at
the prompt is released for the programs too; nothing else of what is typed there
reaches them from a PS/2 keyboard. The pointer does not
answer the prompt and does not work the desktop behind it either: from the
prompt's start until the desktop is painted again, the queue that all pointer
devices share (PS/2, USB, touch, tablet, virtio, Bluetooth, remote desktop)
takes no packet (`PointerCaptureBegin` in `kernel/drivers/input/ps2mouse.h`).
No click, drag or wheel turn is lost to the wrong window later: a button let go
meanwhile is reported when the prompt ends, one pressed meanwhile counts only
when it is pressed again. Only one prompt runs at a time; a
second concurrent gate default-denies, so a key typed for the modal on screen
cannot answer another image. Input buffered before the prompt (PS/2, COM1 and
HID) is flushed.

An answer counts only while the prompt can be read. The modal is a composed
frame, painted under the compositor lock by the prompt's task or by whoever
composes next, and from then on it holds the screen: no window, direct
framebuffer write, scanout present or pointer move reaches the display until
it closes (`kernel/security/guard_prompt_screen.h`). A panic screen and the
login gate outrank it; the gate ends the prompt with a deny. When the display
changes its mode or the adapter lost the pixels (SVGA II after DPMS), the modal
is painted again, and keys typed in between do not count. Neither do keys typed
while DPMS keeps the display dark or in the second after it wakes up: an answer
belongs to one uninterrupted showing (`GuardPromptScreenEpoch` counts the DPMS
changes, the lost pixels, the mode changes and the times the prompt lost the
screen), and each new one starts the quiet second over, also when the prompt
was painted again before its task looked. If the modal cannot be painted within the 10 s, or a local session has
no framebuffer, the image is refused. The task only tries for the compositor
lock and never blocks on it, because a gate can run on the boot task.

A program's spawn or DLL load reaches the gate from a system call, which runs
with interrupts off. The prompt turns them on for its wait: on the CPU that
counts the ticks its 10 s would otherwise never pass. Where it must not (a
spinlock is held, an interrupt frame) the image is refused at once with a log
line. The broker's password prompt and the Ctrl+Alt+Del screen read the same
keyboard, so while either is up an image that would need a prompt is refused
(`GuardPromptHoldOffBegin`), and neither opens while the modal is up. A
password prompt that falls due then is next: it waits for the one modal that is
up, and no other opens before it (`GuardPromptHoldOffRaise`). A
password prompt left open therefore refuses every image that is not clean.

The time a program spends in the prompt is the user's, not the program's.
Programs from Files, the browser and `peexec` have 10 s of CPU time in all
(`kTickBudgetSandbox`), as long as the prompt's window, so the wait is charged
neither to the budget nor to the CPU time that the process reads
(`sched::ScopedPromptWait`).

A program cannot keep the console with prompt after prompt. When one that a
program raised ends without an allow (`n`, the timeout, a locked session), no
program gets another for 30 s (`kProgramPromptQuietTicks`): its images are
refused unseen, with a line in the serial log. That holds for all programs
together, because a new process or a changed file would get around a limit per
process or per digest. Images that the user starts from Files, the Start menu or
the kernel shell are gated on a kernel task and always get their prompt. An
allow starts no such period. Limits: a refused program also holds off the
prompt of another program for those 30 s, and while a modal is up Ctrl+Alt+Del
is still ignored; it works again when the modal ends, after 10 s at most.
Pinned by
`tests/host/test_desktop_compose_screen.cpp`,
`tests/host/test_guard_prompt_gp.cpp` and, under ThreadSanitizer,
`tests/host/test_guard_prompt_race.cpp`.

Allow needs a sequence ordinary typing cannot produce: at least 1 s with
no key at all (from the prompt appearing, and from every key since),
then a lone `y` or `a`, then Enter with no key in between. Any other key
disarms and restarts the quiet second. `n` denies at once. Authority is
checked again at the moment of decision. All of this is pinned by
`tests/host/test_w2g_guard_policy.cpp`, including typed streams such as
`ls -la`, `today`, `say` and `a` early and late.

COM1 is read through `arch::SerialReadByteNonblocking`, the same read the
sealing console uses. It takes from the receive ring the UART interrupt fills.
While the prompt is up it holds a COM1 capture (`arch::SerialRxCaptureBegin` /
`End`, the serial twin of the HID capture): the shell's input pump gets nothing,
whether it runs beside the prompt or is itself the prompting task (an image
started from a COM1 line), and bytes typed before or at the prompt are
discarded, so an answer never becomes a shell command.
`tools/test/guard-prompt-serial-smoke.py` answers prompts over COM1.
A line status of 0xFF means no UART decodes 0x3F8 (the floating bus;
`SerialLsrRxReady` in
`kernel/arch/x86_64/serial.h`), so it reports no byte and the receive
register is never read. A machine without COM1 therefore never feeds the
prompt a phantom serial byte, and the pump is not started there. Every pass takes one byte from COM1 and one from the PS/2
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
guard except add <sha256>     add one            (admin line)
guard except del <index>      revoke one         (admin line)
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
on the system volume chosen from the install record (`SYSVOL.DAT`; see
[FAT32](../filesystem/FAT32.md#system-volume-selection-install-record)).
When no unique recorded volume exists, disk exceptions are neither loaded
nor saved.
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
unblocks it — exactly the host that was blocked, exactly that port,
exactly that protocol. A logged packet that was neither ICMP, TCP nor UDP
(its line shows protocol `any`) cannot be promoted: the only rule that would
cover it is `any`, which also covers TCP and UDP from that host, so
`firewall except <seq>` refuses and the operator has to write
`firewall except add in:any:...` knowingly. IPv6 denials are not promoted
either. Widening is a separate, deliberate act.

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
either a kernel-side console command behind a gate
(an admin line for the guard, `kCapNetAdmin` for the firewall), a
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
