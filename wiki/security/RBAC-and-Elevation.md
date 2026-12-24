# RBAC and Elevation

> **Audience:** Kernel hackers, shell-command authors, Win32 thunk authors
>
> **Execution context:** Kernel — broker runs in the calling task's context,
> prompts under the compositor lock
>
> **Maturity:** v1 — broker, CLI and GUI prompts, grace leases, Argon2id and
> the sealed RBAC store are in use

## What problem this solves

Before this slice: every privileged action is either "your `AuthRole` is
Admin (allow)" or "it isn't (DENY)." There is no path between those — a
non-admin who needs to install a package must log out, log in as admin,
run the command, log out, log back in. That friction is the same
friction that makes desktop Linux feel hostile, and it produces the
exact UX pressure that gets users to disable security entirely.

This page documents the elevation broker (the in-session "prompt me for
my password to do this one thing") and the RBAC roles model (named
bundles of `kCap*` bits — what each role gets by default, what each
role can elevate to).

## Two orthogonal axes

Pre-existing — DO NOT confuse:

- **`AuthRole`** (`kernel/security/auth.h`) is a fixed 3-level enum:
  `Guest` / `User` / `Admin`. Decided at login. The account row carries
  it. Determines who can *log in* and what their *baseline* shell
  command set is.
- **Process capability authority** (`kernel/proc/process.{h,cpp}`)
  combines durable `CapSet` bits, temporary broker leases, and a
  monotonic ceiling. The cap gate reads an effective snapshot on every
  privileged syscall.

This slice adds:

- **`Role`** (`kernel/security/rbac.h`) — a named bundle of `kCap*`
  bits with an optional per-cap grace duration override. A row in
  the role table, not a field on the account. An `AuthRole::User`
  can be a member of multiple `Role`s; the broker decides which one
  to elevate to based on the cap requested.

| Concept     | Owned by               | Set when?            | Used for?                          |
|-------------|------------------------|----------------------|------------------------------------|
| `AuthRole`  | account row            | account create       | who can log in, baseline shell auth|
| capability authority | `Process` struct | spawn + broker/voluntary drop | every privileged syscall |
| `Role`      | global role table      | role registration    | broker: "which caps does X grant?" |

## Decisions (from the design discussion)

1. **Identity model:** multi-user-with-named-roles **data model** ships
   now; UX defaults to single-user (one account, no login prompt past
   first boot). Multi-user is a config flip. *Avoids the cost of
   retrofitting uid/role fields later.*
2. **Grace leases:** per-process, 5 min default, **per-cap override**
   in role policy. The Process deadline is authoritative; the fixed
   grace table stores prompt-suppression metadata bound to the session
   generation, the account and the Process that was approved. A zero duration
   cannot back ambient authority and fails closed with `NoLease`;
   `kCapFsWrite = 30 min` is the canonical long-grace example.
3. **CLI trusted path:** the broker prompt (`DefaultPromptCli`) reads
   `Ps2KeyboardReadEvent` itself on the keyboard-reader task and drops keys
   not marked Local. In text mode the console is composed before each key is
   read (`TextConsolePaint`), so the requester line and the question are on
   the screen before a key can answer them. The text goes past a pipe and past
   another Terminal tab (`ConsoleWriteScreen`), and a screen that showed the
   kernel log (Ctrl+Alt+F2) goes back to the shell console.
4. **GUI trusted path:** small modal drawn under the compositor lock.
   Same discipline as `LoginStart` (compositor lock + framebuffer
   primitives). Ctrl+Alt+Del is the Secure Attention Key: it moves the
   prompt onto the kernel's full-screen secure screen (see
   *Secure Attention Key* below).
5. **Win32 UAC mapping:** `NtAdjustPrivilegesToken` translates mapped
   privileges into kernel operations. Disable clears live authority
   (SeBackup / SeRestore: only a flag, file access stays),
   `SE_PRIVILEGE_REMOVED` permanently lowers the Process ceiling, and
   enable-on-miss requests a positive-duration broker lease. ACL and
   integrity-level probes remain cosmetic facades.
6. **Password hashing:** Argon2id (memory-hard; 64 MiB / t=3 / p=1 default,
   16 MiB / t=2 floor under a boot-self-test hypervisor build or low RAM per
   Owner Decision #7, never lower; hard cap `kArgon2idMaxMemKib = 65536`).
   New password sets use Argon2id; PBKDF2 records and Argon2id records
   dominated by the current profile migrate lazily on next successful verify.
7. **Per-binary always-allow ("never ask for `git push` again"):
   NO.** Only per-cap grace duration is overridable. Forever-allow
   is what a role grants by default, not a one-off knob.

## Flow: explicit elevation request → broker → lease

```
shell `elevate FsWrite` or mapped Win32 token enable
  → BrokerRequestElevation(proc, kCapFsWrite)
     ├─ ceiling missing bit → CeilingDenied
     ├─ no session → NoSession (one session + user snapshot for the request)
     ├─ role policy denies → Denied (always first: no lease or row stands in)
     ├─ effective Process snapshot already has bit → Granted
     ├─ live cache row for this Process, session generation and user
     │    → re-publish its original Process lease
     ├─ zero grace / no monotonic clock → NoLease
     ├─ trusted password prompt fails → Cancelled / BadPassword
     └─ prompt succeeds
          ├─ install generation-tagged Process lease with absolute deadline
          ├─ publish prompt-suppression cache metadata
          └─ Granted
  → next privileged syscall consumes ProcessCapsSnapshot
```

Requests snapshot one session (generation + user). A grace row re-publishes a
lease only for the same Process, session generation and user. Every session
write (login, logout, role change of the session user, user delete, serial
mark, self-test window close) fires `AuthSetSessionChangeHook` ->
`GraceCacheRevokeSession`, which revokes every lease granted under an earlier
generation and raises a floor below which no lease installs. Removing a role
membership revokes that user's leases (`GraceCacheRevokeUser`) and replacing
the role table revokes all (`GraceCacheRevokeAll`). Rows that leave the cache
for any reason except a passed deadline (eviction, init, expiry) revoke their
lease, so no broker lease outlives its row; cache capacity (64) therefore
bounds the number of concurrently live broker leases, and evicting the
earliest-deadline row revokes its lease. Process teardown calls
`GraceCacheForgetProcess`. Boot self-test `[broker-bind-selftest]` proves it.
The role gate is re-checked after the password prompt, immediately before the lease is published, so a role removed while the prompt was open cannot gain a lease; the re-check also re-resolves the grace (a swap to a zero grace yields NoLease), and a revoke epoch (`GraceCacheRevokeEpoch`, bumped by every user/all revoke, snapshotted before the first gate) makes `GraceCacheGrantLease` refuse a grant that raced a revoke which found no row yet. `[broker-bind-selftest]` (and a second `[grace]` pass) run after the scheduler starts, not in the early security block: lease grants need a non-zero `MonotonicNs()`, and HPET/timekeeper come up after that block. A same-generation re-publish of a cached row (`GraceCacheTryGrant` after a disable) is refused by the strict lease replay watermark, by design.

An ordinary syscall denial does not open an ambient prompt. The caller
must use an explicit trusted elevation surface first.

## What's wired up today (v0.1)

| Surface                    | State                                                          |
|----------------------------|----------------------------------------------------------------|
| Broker prompt loop (TTY)   | REAL — reads from `Ps2KeyboardReadEvent` directly              |
| Broker prompt loop (GUI)   | REAL — kernel-drawn modal under the compositor lock            |
| Grace leases              | REAL — Process deadline authority + metadata-only fixed cache   |
| Role table + memberships   | REAL — in-memory; `admin`→`root`, `guest`→`sandbox` seeded     |
| `elevate <cap>`            | REAL — single-cap prompt + grant                               |
| `elevate role <name>`      | REAL — asks for the password once per cap that is not already held, and stops at the first cancel or wrong password |
| `elevate off`              | REAL — drops every active grant on the shell pseudo-process    |
| `roles` / `roles me`       | REAL — list all roles / list the active user's memberships     |
| `roleadd` / `roledel`      | REAL — admin-gated membership management                       |
| `elevations`               | REAL — dump live grace-cache rows                              |
| `RequireAdmin` integration | REAL — explicit admin-role gate, line-bound; never `kCapFsWrite` |
| `RequireCap(cap, cmd)` per-cap gating | REAL — fine-grained gate at shell sites               |
| Win32 `NtAdjustPrivilegesToken` routing | REAL — enable-but-not-held routes to broker via deferred prompt |
| Blake2b primitive                       | REAL — RFC 7693, KAT-verified at boot in self-test builds (foundation for Argon2id) |
| Argon2id KDF                            | REAL — RFC 9106 §5.3 KAT-verified at boot in self-test builds + hosted CTest; V2 default for new pw |
| Lazy V1→V2 (PBKDF2→Argon2id) migration  | REAL — fires on AuthVerify success; pinned by boot self-test + `test_auth_argon2_v2` |
| ChaCha20-Poly1305 AEAD                  | REAL — `security/chacha20_poly1305.{h,cpp}` is a `[[nodiscard]] bool` adapter over `crypto/chacha20_poly1305` (one AEAD core, RFC 8439 §2.8.2 KAT); Encrypt zeroes the tag on invalid arguments and every sealing caller checks it |
| `DuetSecretsFile` envelope              | REAL — `security/persistence.{h,cpp}`, round-trip + tamper KATs |
| Auth snapshot (export / import)         | REAL — `security/auth.{h,cpp}::Auth{Export,Import}Snapshot`     |
| RBAC snapshot (export / import)         | REAL — `security/rbac.{h,cpp}::Rbac{Export,Import}Snapshot`     |
| RBAC persistence (`RBAC.DUE` / RAM-only) | REAL — `/RBAC.DUE` next to `/AUTH.DUE` on the install-recorded system FAT32 volume under `K_rbac = HKDF(IRK, "duetos/seal/v1/rbac")` with TPM NV rollback counter `kNvIndexRbacRollbackCounter` (`0x018D0E03`); RAM-only under a per-boot CSPRNG random key when no system volume is attached |

## Per-cap admin gating (v0.3)

`RequireCap(cap, cmd_name)` is the fine-grained admin gate. It passes
when:

1. The running line is an admin line (`ShellLineIsAdmin`: an
   `AuthRole::Admin` session whose console is the one the line was typed
   on, see [Auth-and-Login](Auth-and-Login.md); admin holds every cap
   implicitly there), OR
2. The shell pseudo-process holds the specific `cap` in its effective
   Process snapshot — i.e. the user ran `elevate <cap>` and its
   positive-duration lease has not expired — AND that `elevate` ran on
   this line under the current session state. The shell pseudo-process
   is shared by every console, so `elevate` stamps its leases with the
   line's channel and the session generation (`ShellElevationOwnedByLine`):
   a lease taken on the keyboard does not cover a COM1 or drsh line, and a
   logout, new login, COM1 re-mark or role change retires it.

`elevate` itself serves only the line that owns the session
(`AuthSnapshotOwnedByLine`: an active session opened on this line's
console, read in one snapshot). Any other line is refused before it can
drop a lease or raise a prompt, whatever it asked for; a drsh line is
refused even for its own session, because the broker prompt reads only the
local keyboard. On the owning line the cap or role is validated first;
then, holding the one-at-a-time slot, `elevate` drops leases stamped for
another line or an older session state (the broker's live-lease fast path
would otherwise re-grant them without a password), stamps its own, asks the
broker, and re-checks the session generation when the broker returns
(a session change during the prompt drops the elevation). The prompt shows
which console asked (`FROM: ...`).

A non-admin `netop` who runs `elevate NetAdmin` can now run
`firewall` and `fwpolicy` (gated on `kCapNetAdmin`) without being
root. The same netop running `elevate FsWrite` does NOT unlock
firewall — the cap they elevated for is different from the cap the
command requires. Each command picks the most appropriate cap; sites
without a more specific mapping use `RequireAdmin`, an explicit
admin-role gate that never delegates to `kCapFsWrite` (a `developer`
who elevated `FsWrite` for builds gains no hardware, kernel, exec or
account authority).

On denial, `RequireCap` consults the role table for the active
user and, if their roles WOULD grant the missing cap, prints a
hint telling them which `elevate <cap>` to run. Without this hint
non-discoverable UX trapped users in "denied" loops.

Migrated sites:
  - `firewall` / `fwpolicy` → `kCapNetAdmin`
  - `fault-inject` → `kCapDiag`
  - `cpufreq set` / `cpufreq epb` → `kCapPowerTune`
  - file-read commands → `kCapFsRead`
  - Everything else still goes through `RequireAdmin` (admin role only).
  Sites can migrate one at a time as their natural cap becomes
  clear.

## Deferred-prompt mechanism (v0.2)

`Ps2KeyboardReadEvent` is single-consumer by contract — concurrent
readers race for bytes. A shell-driven `elevate` works because the
shell IS the kbd-reader thread, so the inline prompt loop in
`BrokerRequestElevation` is safe. A Win32 PE syscall runs in a
different task and would race the shell.

The broker resolves this by picking the path at call time:

1. `BrokerSetKbdReaderTid(tid)` records the kbd-reader's TaskId at
   bring-up (`kernel/core/main.cpp` after `SchedCreate`).
2. `RunPrompt` checks `CurrentTaskId() == g_kbd_reader_tid`. Match
   → inline TTY/GUI prompt (same as v0). Mismatch → deferred path.
3. The deferred path posts a request to a single-slot global
   `DeferredSlot`, injects a synthetic `kKeyNone` event to wake the
   kbd reader, and blocks on a `WaitQueue`.
4. The kbd-reader loop calls `BrokerKbdReaderPumpDeferred()` at the
   top of every iteration. On a pending slot it runs the prompt UI
   (safe — the kbd reader IS the legal `Ps2KeyboardReadEvent`
   consumer), stores the password in the slot, sets `completed`,
   and wakes the waiter.

State is guarded by `g_deferred_lock`. Single-flight: a second concurrent
deferred request returns `BrokerOutcome::Busy` at once (`NOT_ALL_ASSIGNED`
for Win32 callers, "another request is waiting" from `elevate`) and arms no
cooldown. A caller that loses the slot between two tries has raised a prompt
already, so its cooldown does start.

A request always ends, so no program can hold the only slot:

- The wait is cancellable. Killing the program that asked withdraws the
  request.
- After two minutes without an answer the request is withdrawn
  (`Cancelled`).
- Every request has an id. A prompt whose request was withdrawn closes by
  itself, and its answer can never reach a later request.
- If the user was typing when the request was withdrawn, the prompt says so
  and keeps the keyboard until Enter or Esc, and uses nothing. Closing at once
  would send the rest of the password to the focused window, which can be the
  asking program's. After ten seconds without a key it closes by itself, on a
  timed wake of the keyboard reader (`KeyboardWakeReaderAfter`) or on a key
  injected by a remote client, which the prompt ignores; a local key press
  never closes it. The prompt's opening counts as a key: a prompt that has just
  appeared stays for ten seconds as well, or the program could end its request
  just before the first key and get the whole password. What remains: after ten
  seconds without a key the prompt closes at once when the request ends, and
  keys typed from that instant on go to the focused window. The program cannot
  see when the user starts to type.

### The login gate owns the keyboard

While `LoginIsActive()` (signed out or locked) every key is input to the
gate, so no password prompt may read one. Otherwise a program that asks for
a right on a locked screen would be answered by the unlock password:

- `RunPrompt` refuses a new request (`GateUp`, for the caller `Cancelled`);
  nothing is posted.
- `BrokerKbdReaderPumpDeferred` cancels a request that was posted just
  before the gate came up and returns `false`, so the event the reader
  holds still reaches the gate. It does the same when the gate comes up
  between that check and the one in `RunPrompt` (`PromptResult::GateUp`).
- An open prompt ends as cancelled at its next key event and hands that
  event back (`PromptYieldsToGate`, `KeyboardUnreadEvent`). The gate reads it
  first, ahead of the keys typed after it.
- Text entered before the gate came up is wiped before `AuthVerify`: it
  is neither counted as a failed login nor used.

`BrokerConfirmLocalAdminPassword` follows the same rules. Test:
`tests/host/test_broker_prompt_gate.cpp`.

## File layout

| File                              | Owns                                              |
|-----------------------------------|---------------------------------------------------|
| `kernel/security/rbac.h`          | `Role`, `RolePolicy`, `RoleId`, registry API      |
| `kernel/security/rbac.cpp`        | Built-in role definitions, lookup                 |
| `kernel/security/broker.h`        | `BrokerRequest`, `BrokerOutcome`, prompt hooks    |
| `kernel/security/broker.cpp`      | Cache + role check + prompt orchestration         |
| `kernel/security/grace.h`         | Metadata lookup / lease publish / metadata expiry |
| `kernel/security/grace.cpp`       | Fixed-size prompt-suppression metadata table      |
| `kernel/proc/process.{h,cpp}`      | Locked durable caps, leases, deadlines, ceiling   |
| `kernel/security/login.{h,cpp}`   | Boot login gate (`LoginMode::Tty` / `Gui`); not used by the broker |
| `kernel/syscall/cap_gate.cpp`     | Effective-snapshot syscall enforcement            |
| `kernel/security/password_hash.*` | **extended** with Argon2id variant                |
| `kernel/shell/shell_security.cpp` | **extended** with `elevate` / `roles` commands    |

## Built-in roles (v0)

| Role          | Cap bundle                                                       | Grace override            |
|---------------|------------------------------------------------------------------|---------------------------|
| `root`        | every `kCap*` bit                                                | `kCapNetAdmin = 30 sec`, `kCapPowerTune = 30 sec` |
| `developer`   | FsRead, FsWrite, SpawnThread, Debug, SerialConsole, Input        | `kCapFsWrite = 30 min`    |
| `netop`       | Net, NetAdmin, FsRead                                            | `kCapNetAdmin = 30 sec`   |
| `auditor`     | FsRead, SerialConsole, Input                                     | default 5 min             |
| `sandbox`     | none — explicit deny role for untrusted PEs                      | n/a                       |

`AudioCapture` (`kCapAudioCapture = 14`, microphone capture) is held only by `root` (and `CapSetTrusted()`); `developer`, `auditor`, `netop`, `sandbox`, and `ServiceManifest v1` do not receive it. Existing v2 `RBAC.DUE` snapshots (14 grace slots) still import under snapshot format v3 with slot 14 defaulted to `RolePolicy::kUseDefault` and no `cap_mask` widening.

The role table is saved in `RBAC.DUE` on an installed system (see
*Persistence* below). Kernel code adds a role with
`RbacRegisterRole(name, policy)`. No shell command creates a role:
`roleadd <user> <role>` only gives an existing role to a user.

`kCapNetAdmin` uses a deliberately short positive lease for the
built-in `root` and `netop` roles, and `kCapPowerTune` does for `root`.
A zero-duration override is reserved for policies that intentionally
deny ambient elevation; it cannot authorize even a momentary capability
because the broker fails closed rather than publishing an immediately
expired lease.

## Anti-spoofing — CLI v0

The prompt runs on the keyboard-reader task and ignores keys not marked
Local. Only kernel code reads the key ring (this task, the image-guard
prompt and the boot seal prompt); no user process can.

A malicious PE *could* draw a fake prompt in its own window. Keys typed
there go to that window like any other key, so check a doubtful prompt with
Ctrl+Alt+Del (see *Secure Attention Key* below).

## Anti-spoofing — GUI v1 (this slice)

The GUI elevation modal is drawn by the broker under the compositor
lock, same discipline as the boot login screen, and the keyboard reader
task reads its keys straight from `Ps2KeyboardReadEvent`, so no window
receives them. The modal is a panel over the desktop. While it is up
`DesktopCompose` paints it again instead of the desktop, so no window or
full-screen surface covers it, but a window can imitate it. Its last line
says `CTRL+ALT+DEL: VERIFY THIS PROMPT`.

## Secure Attention Key (Ctrl+Alt+Del)

Ctrl+Alt+Del is reserved by the kernel so a user can always get a screen
that only the kernel can draw.

**Reservation.** `Ps2KeyboardReadEvent` is the one function every key
consumer reads from (PS/2 scan codes and the events USB HID, Bluetooth
HID, virtio-input and the drsh desktop channel inject). Its last step is
`SakFilter` (`kernel/drivers/input/secure_attention_key.h`): a Delete
press with Ctrl and Alt held, from a local device, leaves as
`kKeySecureAttention` and never as a Delete key; the key's repeats and
its release are swallowed. The keypad Del key forms the chord too, and
is no key otherwise. On a USB or Bluetooth keyboard the Delete key is HID
usage `0x4C` (mapped to `kKeyDelete`) and the keypad Del is usage `0x63`
(injected as `kKeyKeypadDelete`, which the filter turns into the chord's
Delete or into `kKeyNone`); both report kinds (boot and NKRO) use the one
usage table in `kernel/drivers/input/hid_keyboard.cpp`. Only
a `kKeySourceLocal` event can form it: a remote-tagged event
(`kKeySourceRemote`: drsh, virtio-console) stays a Delete key, and so
does a key typed on the on-screen keyboard. The on-screen keyboard is
driven by the pointer: a key a Remote pointer line pressed (drsh) is queued
`kKeySourceRemote` and dispatched on the Remote line, and every other
on-screen key is queued `kKeySourceOnScreen` (`OskToKeyEvent`,
`kernel/drivers/video/osk_key_event.h`), dispatched on the Local line but
never a local keyboard key. So its Ctrl+Alt+Del (and its Ctrl+Alt+K) is not
proof of a person at a keyboard. An injected
`kKeySecureAttention` is turned into `kKeyNone`. So no key injector can
raise or fake the key. The broker's deferred-prompt wake-up event is
tagged `kKeySourceInternal`: it is not a key, and the filter does not read
its empty modifier mask as "Ctrl and Alt are up" (any process can cause
that event by filing an elevation request). No syscall delivers `kKeySecureAttention` to user
mode: the keyboard reader consumes it before any overlay, hotkey or
window dispatch.

If the chord's Delete release is lost (the 32-entry inject ring drops its
oldest event when full, a PS/2 byte is dropped, a keyboard is unplugged
with Delete held), the filter would take the next chord for auto-repeat.
Any local event that shows Ctrl or Alt up ends that window, so the next
Ctrl+Alt+Del is a new SAK.

**What it does** (`kernel/security/secure_attention.{h,cpp}`,
`SecureAttentionRun`, called by the keyboard reader):

| Console state | Result |
|---|---|
| Desktop | Full-screen secure screen: says whether an elevation request is waiting (with its reason and origin), `ENTER` answers it there, `L` locks when a session is open, `ESC` returns. |
| Inside a broker GUI prompt | The prompt moves onto the secure screen and the entry starts again: what was typed before the check is wiped and not used. |
| Inside a broker TTY prompt | A notice that the console is kernel-drawn; the entry starts again. |
| TTY console, no prompt | A notice, and a waiting request's prompt runs. |
| Login gate up | The gate is repainted from kernel state. |
| Security-guard modal up | Ignored (that modal is kernel-drawn and owns the screen). |

While the secure screen is up, `DesktopCompose` repaints it instead of
composing windows (`SecureAttentionScreenActive` / `SecureAttentionRepaint`),
so a focused full-screen surface cannot cover it, and mouse clicks do not
reach the hidden windows (a button release still reaches the on-screen
keyboard, so a key held there is let go). Both owners of the screen act
on local keyboard keys only (`kernel/security/secure_attention_policy.h`):
the menu (`SakMenuKey`) and a broker GUI prompt that is on the screen
(`SecurePromptActsOnKey`, checked in `DefaultPromptGui` before any key is
handled). Remote keys and on-screen keyboard keys do nothing there: they
cannot dismiss the menu or choose from it, and they cannot cancel, submit
or edit the prompt, so a remote Esc cannot take the screen down right
after the user raised it. A remote key read by the prompt still marks it
as remote for the owner-presence check. If another task raises the login gate
while the menu is up (idle lock, a logout from COM1 or drsh), the menu
leaves at the next key event and hands that event to the gate
(`SakMenuAction::YieldToGate`); it never acts on a key typed at the
visible gate.

**Painting.** Every secure-screen paint (the menu, a broker prompt on the
screen, and the broker's v0 panel) is a composed frame:
`SecureScreenPaintComposed` runs the painter between
`FramebufferBeginCompose` and `FramebufferEndCompose`, then calls
`FramebufferPresent`. The compositor only blits pixels where the new frame
differs from its snapshot of the display, so a paint written straight to
the live framebuffer is invisible to it and would stay on screen wherever
the desktop did not change. When the owner hands the framebuffer back (to
the desktop, the login gate or the menu) it calls
`SecureScreenForceFullRepaint` first, so the next compose repaints every
pixel it draws. An image guard prompt that closed while another task had the
compositor still holds the framebuffer, and every write would be dropped while
the screen reads keys: `SecureScreenPaintComposed` takes that hold off first
(`GuardPromptComposeGate`), and the elevation prompt has the desktop composed
over the old panel before it draws its own. After the user leaves the secure screen none of it,
including the `DUETOS SECURE SCREEN` title bar, is on the display.

Serial markers: `[sak] secure screen up pending=0|1`,
`[sak] secure screen dismissed`, `[sak] lock requested`,
`[sak] elevation prompt on the secure screen`,
`[sak] login gate repainted`,
`[sak] login gate took over the secure screen`,
`[sak] selftest pass` (boot self-test).

Limits:

- GAP: code that draws without going through `DesktopCompose` (the cursor
  sprite, toasts, a direct framebuffer blit) can still put pixels on the
  secure screen until the next compose repaints it. That includes callers
  with the scanout privilege (`HasScanoutPrivilege`,
  `kernel/syscall/syscall_vk.cpp`), which write the live framebuffer
  directly. The on-screen text therefore claims only that no window can
  cover the screen and no application can read what is typed.
- The on-screen keyboard cannot raise the key or act on the secure
  screen, so a machine with no physical keyboard has no Secure Attention
  Key. Pointer provenance is tracked (a Remote pointer's on-screen key is
  Remote), but a Local-line on-screen key is still `kKeySourceOnScreen`,
  not Local: accepting it would need a decision that a local pointer is
  proof of presence.
- The chord is evaluated per device. A PS/2 Delete uses the PS/2
  keyboard's modifier state and a USB or Bluetooth Delete uses that
  report's modifier byte, so Ctrl+Alt held on one keyboard and Del pressed
  on another (a laptop's internal keyboard plus a USB keyboard) is not the
  SAK and reaches the focused window as Delete. For the same reason, with
  the chord held on one keyboard, a key event from a second keyboard that
  shows Ctrl or Alt up re-arms the filter and the held key's next repeat
  is a second SAK (the secure screen repaints).
- No elevation prompt runs under the login gate: a request made while the
  gate is up ends as cancelled. A gate raised by another task while a prompt
  is open covers it, and the prompt ends as cancelled at the next key event.
  That key and all later ones go to the gate, and what was typed into the
  prompt is wiped (see
  [The login gate owns the keyboard](#the-login-gate-owns-the-keyboard)).
- "No injector can swallow the key" holds in full for the PS/2 keyboard
  only. `Ps2KeyboardReadEvent` serves the PS/2 scan-code ring in turn with
  the inject ring (after an injected event, a waiting scan-code byte goes
  first), so a flood of injected keys delays a PS/2 Ctrl+Alt+Del by at
  most one injected event per scan-code byte and cannot hold it off. USB,
  Bluetooth and virtio-input keys reach the reader through the 32-entry
  inject ring that remote injectors also use, and it drops its oldest
  entry when full. A drsh desktop client that floods key events can push
  such a keyboard's Ctrl+Alt+Del press out before it is read. The press
  is lost, not forged; pressing the chord again raises the key.
- The security-guard modal (`kernel/security/guard.cpp`, `PromptUser`) is
  not a secure screen and is not raised by the key. It holds the screen
  while it is up (`kernel/security/guard_prompt_screen.h`); a broker
  prompt that falls due meanwhile waits for it to end, and no other modal
  opens before the broker's. The other way
  round, while the broker's prompt or the secure screen is up the guard
  opens no modal and refuses an image that would need one.
- With the Delete release lost and Ctrl+Alt never released, the next one
  Ctrl+Alt+Del is still swallowed as auto-repeat; its own release re-arms
  the filter.
- virtio-input is tagged local, so the hypervisor can raise the key. It
  cannot type a password the user did not type any more than before.
- The secure screen shows only requests that use the deferred prompt slot
  (a request raised off the keyboard reader task). A prompt already
  running on the keyboard reader handles the key itself (table above).
- The v0 modal GUI prompt (before Ctrl+Alt+Del) and the TTY prompt also
  take local keyboard keys only: the broker's key loop records a
  `kKeySourceRemote` key (the prompt is then marked remote) and drops every
  non-Local key before it acts, so a remote or on-screen key can neither
  type into nor cancel them. The secure-screen rule
  (`SecurePromptActsOnKey`) is kept as its own check on top.
- So a password cannot be typed on the on-screen keyboard into an
  elevation prompt; the owner-presence check also refuses while a drsh
  desktop channel is open (`kernel/security/local_presence.h`).
- GAP: the GUI fuzzer and the GUI pentest (`kernel/security/gui_fuzz.cpp`,
  `pentest_gui.cpp`) inject key events with no source tag, so they count
  as local and can form the key or act on the secure screen. They are
  armed from the kernel command line only, never from user mode.

Host tests: `tests/host/test_lg_secure_attention.cpp` (filter and screen
key policy), `test_lg_ps2_modifiers.cpp` (reservation in the real
`Ps2KeyboardReadEvent`), `test_lg_osk_sak.cpp` (the real on-screen
keyboard into its kernel sink, then the filter),
`test_lg_broker_sak_prompt.cpp` (the real broker prompts),
`test_lg_hid_sak.cpp` (USB boot and NKRO reports and the Bluetooth entry
through the real HID decoder, then the filter),
`test_lg_ps2_inject_fairness.cpp` (a full, refilled inject ring cannot
hold off a PS/2 chord; the real rings and reader). Contract:
`tools/test/test-sak-osk-provenance-contract.py`. Live: `tools/test/sak-smoke.sh [BUILD_DIR]` boots QEMU twice
(desktop, TTY) and types Ctrl+Alt+Del on the emulated PS/2 keyboard. It
also takes a QEMU screendump at each step and counts pixels: the secure
screen's background and title bar must fill the display while it is up,
and none of either may remain after each dismissal or on the login gate.
`DUETOS_SAK_QEMU_DISPLAY` picks the display device (for example
`-vga virtio`, which only shows a frame that was presented).

## Win32 facade routing

`userland/libs/ntdll/`:

- `NtAdjustPrivilegesToken` — maps supported LUIDs to `kCap*`. Disable
  clears live durable/leased bits, `SE_PRIVILEGE_REMOVED` lowers the
  monotonic ceiling, and enable-on-miss calls the broker. SeBackup and
  SeRestore are different: disable and enable switch a flag, never a file
  capability, and an enable without the capability is "not all assigned"
  without a prompt; only `SE_PRIVILEGE_REMOVED` drops the capability. PreviousState
  reports the pre-request effective snapshot.
  The length of NewState is taken from its own `PrivilegeCount`;
  `BufferLength` only sizes PreviousState and is ignored without that
  pointer (it used to be sent as the NewState length too, which refused
  the normal call with `BufferLength` 0). A call that fails changes
  nothing: `SYS_TOKEN_ADJUST` checks the request, sizes PreviousState
  (4 + 12 per privilege, 52 for disable-all) and writes it before the
  first change and before any elevation prompt. Too small a buffer is
  `STATUS_BUFFER_TOO_SMALL` here and `ERROR_INSUFFICIENT_BUFFER` from
  `AdjustTokenPrivileges` (both bitnesses), with the needed size in
  ReturnLength. PreviousState lists every privilege of the request, also
  unchanged and removed ones; Windows lists only those it modified, so
  the size needed here can be larger than there. Host tests:
  `token_adjust`, `dp_win32_ntdll`, `win32_token_prev_small`,
  `win32_token_prev_small_32`.
- `RtlAdjustPrivilege` — MISSING (no export).
- `OpenProcessToken` / `LookupPrivilegeValue` — cosmetic facade, no
  broker call. They return believable handles; the actual gate fires
  at the next privileged NT syscall.

A mapped token-enable request triggers a real broker prompt drawn by
the broker (not the PE's UI), with the calling account's password. If
granted, the calling Process receives a temporary lease. Eviction from the
grace cache, logout, role removal and expiry end it. Child processes inherit
durable caps and the ceiling, never lease bits.

## Persistence

On an installed system with a TPM or a boot passphrase, roles and
memberships are saved in `RBAC.DUE`, encrypted under a subkey of the
install root key. Otherwise they are kept in RAM and lost at reboot. See
[Sealed Auth Store](Sealing.md) and [Persistence](Persistence.md).

## Argon2id rollout

`password_hash.h` carries both the legacy 56-byte `PasswordHashRecord`
(V1) and the 72-byte `PasswordHashRecordV2` (V2, `version = 2`):

```
struct PasswordHashRecordV2 {
    u32 version;                    // = 2
    PasswordAlgorithm algorithm;    // 1 = Pbkdf2HmacSha256, 2 = Argon2id
    u8 salt[16];
    u8 hash[32];
    union {
        Pbkdf2Params pbkdf2;        // iterations + 3 zeroed reserved words
        Argon2idParams argon2id;    // memory_kib, time_cost, parallelism, reserved
    } params;
};
```

- `AuthAddUser`, `AuthChangePassword`, and `PasswordHashCreateV2` write
  Argon2id (`64 MiB / t=3 / p=1` default, `16 MiB / t=2 / p=1` floor under
  boot-self-test hypervisors or `< 128 MiB` free RAM per OD #7, bounded by
  `kArgon2idMaxMemKib = 65536`, `kArgon2idMaxTimeCost = 64`,
  `kArgon2idMaxParallelism = 16`).
- `AuthVerify` / `PasswordHashVerifyV2` reads `algorithm`, validates
  non-zero reserved words and parameter bounds before deriving, and runs
  constant-time verification. `PasswordHashWrapV1AsV2` +
  `PasswordHashVerifyAndMigrateV2` re-hash verified legacy PBKDF2 records
  under Argon2id in place (lazy migration; wrong passwords never mutate
  the record). Verified on host by `tests/host/test_auth_argon2_v2.cpp`.
- Wall-clock uniformity is preserved: both code paths run a full
  derivation; the verify wall-clock no longer reveals which KDF a
  given account holds because both timings are within the
  password-derivation envelope the existing decoy path already
  smooths.

## Win32 token prompts: attribution and cooldown (opus-sec-authz:6)

The Win32 `SYS_TOKEN_ADJUST` enable path builds its `BrokerRequest` with
`BuildElevationRequest` (`kernel/subsystems/win32/token_syscall.cpp`): the
prompt's FROM line reads `pid <N>: <image name>` (`security/broker_origin.h`,
control bytes shown as `?`), and the request sets `rate_limit`. After a
Cancelled or BadPassword outcome the same pid gets `RateLimited` (no prompt)
for 10 s (`security/broker_cooldown.h`, 8 slots, own spinlock). The shell's
`elevate` is exempt. A fixed cooldown still lets one pid prompt once per 10 s
indefinitely; that residual rate is accepted. Refusing requests from processes
without a foreground window was rejected: background services elevate
legitimately and "foreground" would couple `security/` to the compositor.

## Session-bound requests

A broker request is bound to the session it resolved. The user name is copied
with the session generation in one `g_auth_lock` hold (`AuthCurrentSessionUser`);
the role gate, the grace row, the password check and the lease all act for that
session. A login, logout or COM1 re-mark while the prompt is up
returns `NoSession` before `AuthVerify` runs (a role change does not move the generation: it is caught after the verify, as `Denied`), so the typed text (possibly
another user's password) is neither verified for nor counted as a failed
attempt against the original account; the generation is checked again after the
KDF and before the lease is published. `AuthCurrentUserName` is display-only
(the pointer aliases the live session slot); authority paths copy the name with
`AuthCurrentSessionUser` and re-check the generation.
`BrokerSessionBindingSelfTest` leg F covers the session swap. The desktop
prompts ignore keys the drsh desktop channel injected (Remote source).

## Known Limits / GAPs

- **RBAC persistence backend & SMP locking:** on an installed system volume,
  `SealBootAttach` attaches `/RBAC.DUE` next to `/AUTH.DUE`
  (`RbacAttachSealedStore` in `kernel/security/rbac_persist.cpp`), sealed
  (ChaCha20-Poly1305, magic `DUETRBAC`, system-reserved in
  `fs/system_reserved.h`) under
  `K_rbac = HKDF-SHA256(install_id, IRK, "duetos/seal/v1/rbac")` from
  `SEALKEY.DAT` (TPM PolicyPCR seal, or Argon2id boot passphrase on TPM-less
  machines), with its own TPM NV rollback counter
  `kNvIndexRbacRollbackCounter` (`0x018D0E03`) whose base is persisted in
  authenticated `SEALKEY.DAT` metadata (`kFlagRbacCounterBound`). If unsealing
  or rollback verification fails, RBAC stays strictly RAM-only
  (`RbacSealedStoreUnavailable` / `RbacPersistenceBlocked`), keeping `/RBAC.DUE`
  untouched and never falling back to a constant key. Machines without an
  installed system volume keep a RAM-only store under a per-boot CSPRNG random
  key (wiped once a durable store attaches or is marked unavailable). Because
  the old constant-key store only ever lived on RamVol
  (`/system/secrets/rbac.duet`), there was never a durable constant-key store
  to migrate: on `NoStore`, `RbacAttachSealedStore` seals the live table only,
  and `/RBAC.DUET` remains system-reserved and is never read. All table
  operations are serialized under `g_rbac_lock` (and persistence I/O under
  `g_rbac_persist_mutex` outside `g_rbac_lock`). See [Sealing](Sealing.md) and
  `tests/host/test_rbac_sealed_w4.cpp`.

## Memberships follow accounts

Memberships are keyed by account name, but the account table owns the name.
`RbacAddMembership` grants to an account, not a name: it reads the account's
identity (`AuthAccountIdentity`: an in-RAM id, unique for the boot, assigned
whenever a slot becomes an account by seed, create or snapshot import, never
sealed; `password_gen` is not one, since every password change moves it),
refuses a name with no account, and adds the role as a *pending* bit. It then
reads the identity again (outside `g_rbac_lock`: lock order) and keeps the bit
only if the name is still the same account; a `userdel` plus `useradd` of the
name that finished in between makes it undo the add and fail. A pending bit is
invisible: `ExportPlainPayload` leaves it out (so no save, by any caller, writes
it), and `RbacResolveElevation`, `RbacIsMember` and `RbacAccountRoleMask` skip
it. The undo is therefore a RAM-only change: a store exported while the bit was
pending does not hold it, and no cleanup save can fail and leave it there for the
recreated account. A purge, role removal or table import cancels the pending
entries it overrides, and their owner then fails without touching the table. At
most eight grants can be pending at once (more fail).
A call whose re-check passes marks every other pending entry for the same name
and role `keep_bit`: the bit is now the current account's grant. A `keep_bit`
entry no longer hides the bit (the confirming call's save writes it, and a later
grant of that role sees it as held), and its owner never clears it, even when its
own re-check fails. Without that, a stale grant (captured the old account, added
first) and a fresh one (captured the recreated account, added while the stale
bit hid the role) could end with the fresh call reporting success and saving a
store without the bit, then the stale call's undo clearing it.
`tests/host/test_auth_persist_wave22.cpp` `TestGrantBoundToAccountIdentity`
races both orderings through `RbacSetGrantRaceHookForTest`;
`TestConfirmedGrantSurvivesStaleGrant` races a stale and a confirmed grant in
both resolve orders.
`AuthDeleteUser` and `AuthAddUser` both drop every membership row for the name
after releasing `g_auth_lock` (lock order: never auth -> rbac), so a new account
always starts with no roles whatever an older sealed `RBAC.DUE`, a crash or the
attach order left behind. `AuthAddUser` purges *before* the account exists: it
first claims the name in a reservation table under `g_auth_lock` (refusing an
existing name, a second create of the same name and a full table; a claim holds
a table slot), then purges, hashes the password, and turns the claim into the
account in one hold. A claimed name is not an account: no lookup, login, export
or auth save sees it and `RbacAddMembership` refuses it, so no save made by
another admin's `userdel` / `passwd` or a hash-upgrade login can persist the
account before its stale rows are gone, and there is nothing to roll back. The
purge fails closed: `RbacRemoveAllMemberships`
reports `PersistFailed` when the sealed store could not be rewritten, the name
is then marked purge-pending (retried on the next call for it and on any later
successful save that exported the live table after the mark), `AuthAddUser`
releases its claim and refuses the account while the old row may still be in
the store, and `AuthDeleteUser` logs a warning (the
account is deleted either way). Each purge-pending mark carries a sequence
number; `SaveTracked` reads the sequence before `RbacSavePersisted` exports the
table and, on success, retires only marks no newer than that, so a purge whose
own save failed while another save was finishing keeps its mark (the store just
written still holds its row). `RbacPruneOrphanMemberships` drops every row
whose name has no account and persists the result; it runs in `RbacInit` after a
restore, and after `SealBootAttach` restores `RBAC.DUE` only when the account
table itself came from the durable auth store (a prune against auth's seeded
defaults would delete real rows; `tests/host/test_seal_boot_s4.cpp`
`TestOrphanPruneOnlyAfterDurableRestores` pins all 16 auth x RBAC attach
outcomes).

While the sealed `AUTH.DUE` exists but is attached unusable for the boot (it
does not authenticate, is rolled back, or the counter / volume errors;
`AuthAccountTableBlocked()`), the account table
is the RAM-only seeded one while `RBAC.DUE` may have been restored and stays
writable. Because rows are keyed by name, a RAM-only account named like a
durable one would purge that account's stored rows, and roles granted to it
would be saved and apply to the durable account at the next boot. `AuthAddUser`
therefore refuses every new account in that state (the auth-side twin of the
`RBAC.DUE` rule below), checked at the claim and again at the insert. An admin
who replaces the blocked store (`unlock --auth-store`,
`AuthReplaceUnreadableStore`) makes the table durable and creates work again.
The locked mode (`AuthSealedStoreUnavailable`) is not refused: RBAC is locked
with it. Neither is `MigrationFailed` (no `AUTH.DUE` yet, so no durable account
shares a name with a RAM one). Boot self-tests that create accounts skip those
legs in this state instead of panicking. Attaching `RBAC.DUE` read-only instead was ruled out (see
Design-Decisions): it drops the durable role policies for the boot and could not
purge stale rows after the auth store is replaced.

RBAC writes are held in RAM in the same state. `RbacSavePersisted` (the one
write path: `SaveTracked`, `RbacSyncPersisted`, the prune and the `NoStore`
migration in `RbacAttachSealedStore` all go through it) refuses while
`AuthAccountTableBlocked()`, so `roleadd`, `roledel`, `userdel`, a new role or
any explicit sync on the seeded `admin` / `guest` change the live table for the
boot only, and `RBAC.DUE` keeps the durable accounts' rows. Without that, an
offline byte flip in `AUTH.DUE` plus the seeded admin's one-time password (shown
on the local login) let `roleadd guest root` be saved and hand root to the
durable `guest` at the next good boot. The shell says so (`ROLEADD: NOT SAVED`,
`ROLEDEL: NOT SAVED`, `USERDEL: NOT SAVED`; `[seal] auth store present but
unusable: accounts and RBAC changes RAM-only`), and `SaveTracked` logs a warning.
Purge-pending marks are still set in this mode: a refused purge or role removal
leaves `RBAC.DUE` holding rows the live table dropped (`userdel guest` drops the
durable guest's rows only from RAM). Creates are refused for the boot anyway,
but after an admin replaces the auth store a `useradd guest` would otherwise
find no live row, skip the save and get the stored rows back at the next boot;
the mark makes that create rewrite the store first. `AuthReplaceUnreadableStore`
then writes the live RBAC table (`RbacSyncPersisted`, which retires the marks the
write covers), so a `roledel` held in RAM is not undone by the next boot. If that
write fails (`RBAC.DUE` blocked or unavailable this boot, or a write error) the
replace still resumes account persistence but returns
`AuthReplaceResult::ReplacedRbacUnsaved`, not `Replaced`: the marks stay, and
`UNLOCK --AUTH-STORE` prints `RBAC NOT SAVED` with what to do (a write error is
retried by the next `roleadd` / `roledel`; with an unusable `RBAC.DUE`, check
`roles` after the next boot and redo the changes) instead of `CHANGES ARE SAVED
AGAIN`. The RBAC snapshot boot self-test skips its sync and simulated-reboot leg
in this state: the sync is refused, and the wipe would drop the changes held in
RAM.

While `RBAC.DUE` is attached but blocked for the boot (it does not
authenticate, is rolled back, or the counter / volume errors), the live table
holds only the seeded rows and the store's rows were never loaded. An empty live
row then proves nothing, so `RbacRemoveAllMemberships` returns `PersistFailed`
for every name and `AuthAddUser` refuses every new account until a boot can use
the store; `AuthDeleteUser` still deletes (with a warning) and leaves the name
purge-pending. The unavailable mode (`RbacSealedStoreUnavailable`: the key file
could not be unlocked, so auth is RAM-only too) does not block creation, since
nothing durable is written that boot.

`roledel` (`RbacRemoveMembership`) returns `RbacRemoveResult`: `NotMember`,
`Removed`, or `PersistFailed` when the store could not be rewritten. The role is
gone from the live table either way; on `PersistFailed` the name is marked
purge-pending (so the next change rewrites the store) and the shell prints
`ROLEDEL: FAILED TO SAVE ...` instead of reporting success, because the store
would hand the role back at the next boot. `RbacPurgePending(name)` reports the
mark.

The boot self-test's account leg (`RbacSelfTest`) needs the purge of a planted
stale row to be saved. With no hardware entropy yet (no RDRAND/RDSEED, TPM and
virtio-rng credit come later in boot) the RAM-only store has no seal key, so the
self-test then expects `AuthAddUser` to fail closed (no account, purge pending)
and skips the remaining account legs instead of panicking.

The old `user` -> `developer` seed is gone; only `admin` -> `root` and
`guest` -> `sandbox` are seeded. Existing installs where an admin created an
account literally named `user` keep the row (it cannot be told from an
intentional grant): review with `roles` and `roledel`.

`guard on|advisory|enforce|off` and `guard except add|del` need an admin line
(`RequireAdmin`), not `kCapDebug`, because the `developer` role holds
`kCapDebug`. Tests: `tests/host/test_auth_persist_wave22.cpp`
(`TestRbacMembershipsFollowAccounts`, `TestRbacBlockedStoreRefusesNewAccounts`,
`TestRbacRoleRemovalThatCannotPersistIsReported`,
`TestAuthAddUserPurgeWindowHidesAccount`, `TestBlockedAuthStoreRefusesNewAccounts`,
`TestConcurrentFailedPurgeMarkSurvivesSave`, `TestBlockedAuthStoreHoldsRbacWritesInRam`,
`TestReplaceReportsUnsavedRbacStore`, `TestGrantBoundToAccountIdentity`,
`TestConfirmedGrantSurvivesStaleGrant`), `tests/host/test_auth_sealed_s4.cpp`,
`tools/test/check-shell-authz-lines.sh`.

## Related pages

- [Capabilities](Capabilities.md)
- [Subsystem Isolation](../kernel/Subsystem-Isolation.md)
- [Process Model](../kernel/Process-Model.md)
- [Sandboxing](Sandboxing.md)
