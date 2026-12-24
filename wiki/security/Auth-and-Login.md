# Authentication and Login

> **Audience:** Security reviewers, operators, anyone running DuetOS on
> hardware where multiple humans share the same console
>
> **Execution context:** Kernel — auth code runs in process context; the
> login surface runs as a kernel UI app
>
> **Maturity:** v0 — TTY + GUI login; PBKDF2/Argon2id-hashed accounts; idle
> lock; in-memory account table with persistence-envelope sidecar

## Overview

DuetOS gates the desktop on a **login**. The model is single-tier (no
guest / multi-user-switching yet) but multi-account: every account is a
named entry in the kernel account table with its own password hash and
role bundle. From the first boot's "create initial account" prompt
through every subsequent unlock, the auth path goes through one set of
APIs.

The pieces:

- [`kernel/security/auth.h`](../../kernel/security/auth.h) — account
  table, login state, session ownership.
- [`kernel/security/login.h`](../../kernel/security/login.h) — TTY + GUI
  login surface, idle lock.
- [`kernel/security/password_hash.h`](../../kernel/security/password_hash.h) —
  V1 PBKDF2 + V2 Argon2id password hashing.
- [`kernel/security/rbac.h`](../../kernel/security/rbac.h) — role → cap
  mask resolution.
- [`kernel/security/broker.h`](../../kernel/security/broker.h) +
  [`grace.h`](../../kernel/security/grace.h) — elevation flow + grace
  cache.
- [`kernel/security/event_ring.h`](../../kernel/security/event_ring.h) —
  AuthLoginSuccess / Failure / AccountLocked events.
- [`kernel/security/persistence.h`](../../kernel/security/persistence.h) —
  ChaCha20-Poly1305-sealed account table at rest. See
  [Persistence](Persistence.md).

## Login Flow

```
   power on
       |
   boot self-tests + auth init
       |
   LoginStart()                    (kernel/security/login.cpp)
       |
   prompt for username + password
       |
   AuthLogin(name, password)       (kernel/security/auth.cpp)
       |
       ├-- lookup account
       ├-- PasswordVerify(stored_hash, candidate)  (kernel/security/password_hash.cpp)
       │                                            ├-- detects V1 vs V2 by tag
       │                                            ├-- V1: PBKDF2-HMAC-SHA256
       │                                            └-- V2: Argon2id
       ├-- on success: install session, log AuthLoginSuccess
       └-- on failure: bump fail counter, log AuthLoginFailure
              after N consecutive failures: account locked
       |
   session active → desktop / shell available
       |
   idle for `idlelock=<seconds>` (default 600)
       |
   LoginLock() → blank screen, re-prompt
```

Logging out (`logout`) tears the session down and re-prompts. Only the
line that owns the session may do it (a COM1 or drsh line under a keyboard
session gets `LOGOUT: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)`), and
the logout ends only the session that check saw: `AuthLogoutIfGeneration`
ends it in one `g_auth_lock` hold only while the session generation still
equals the snapshot's. A login on another console that lands between the
check and the logout survives; the line gets `LOGOUT: SESSION CHANGED SINCE
THE CHECK; NOTHING ENDED` and the gate stays down. Deleting the logged-in
user ends its session inside the deletion's own lock hold for the same
reason.

Desktop logouts follow the same rule with the desktop as a Local line
(`LoginDesktopLogout`, `kernel/security/login.cpp`): Settings "Log out",
the menu LOG OUT (action 43), the Aero Start lock entry and the locked
gate's switch-user chord (Ctrl+Alt+S) take one `AuthCurrentSession`
snapshot and end the session only if it was opened at the local console,
through `AuthLogoutIfGeneration` on that snapshot's generation, then raise
the gate in the mode the caller names. The desktop callers name the GUI
gate: the stored gate mode is zero-initialised to TTY and stays TTY after
an `autologin=1` boot, and a TTY gate on the desktop does not hold back
mouse input. Switch-user re-opens in the mode of the locked gate it was
pressed on. A COM1 or drsh session is refused: the desktop shows `log out
refused: session was opened on COM1 or the network` (the locked gate shows
its own status line), the refusal logs at DEBUG and nothing changes. A
login landing after the snapshot survives the same way (`log out refused:
session changed; nothing ended`). With no session open the gate goes up
(GUI) and nothing is ended. `LoginLock` (quick-launch lock, menu LOCK,
idle auto-lock, [lid close](../drivers/Power-Management.md#laptop-power-events)) and shell `logout` (`LoginReopenGate`) raise the GUI gate
too, on the desktop for the same reason and in text mode because the
console there holds what the session typed and read: the TTY form is only
appended to that console, so the locked session stayed readable
(`GateModeForDisplay`). The TTY form is the gate of a `boot=tty` boot,
before anyone has signed in, and of a machine without a framebuffer. It
is painted when it comes up and after every key.

**Desktop state follows the session (E-S7).** The per-user desktop state
(the browser cookie jar and what the desktop apps hold in memory)
belongs to one auth session: the session-slot generation it was bound
to. Each gate admission (`SubmitAndHandOver` -> `HandDesktopTo`, GUI and
TTY) clears it (`CookieJarClear` + `CookieJarSave`, then one hook per app)
and binds it to the new session. `kDesktopScrubHooks` (`login.cpp`) lists the
hooks: Notes, Files with Quick Look, HexView, ImageView, Calendar, the browser
with its tabs and history, Terminal, Calculator, the notification centre, the
clipboard, the start menus, the Quick Launcher, an open dialog and the text
console. Programs that the account before started, while they still have time
to close, lose their data folder already when the new account's Local session opens ([Sandboxing](Sandboxing.md)). The one
exception is the screen lock: when the gate was raised by `LoginLock` on
the very session that owns the state and the same account unlocks, the
state is kept. A logout followed by a login, even by the same account,
starts empty. Shell `su` / `login` in the desktop Terminal replace the
Local session without the gate, so desktop use (Notes input, save and
load; a browser navigation) calls `LoginDesktopFollowSession`, which
clears and rebinds when the slot was written since binding. A Notes save
after such a change is refused. A Set-Cookie from a fetch that started
under the previous session is dropped (`OnSetCookie` compares the
session generation). The first use after an autologin=1 boot binds
without clearing. The programs of the account before are ended (see
[Programs at a user switch](#programs-at-a-user-switch)). The one shared cookie file
means cookies last one session (they do not survive reboot or logout),
and existing legacy `NOTES.TXT` files are orphaned without automatic
migration (per-user Notes documents live under `NOTES/<fnv32>.TXT`). A
failed `CookieJarSave` returns `false` and logs a warning from
`ScrubDesktopState`.

Input provenance: every key event and mouse packet carries a source (Local
for the machine's PS/2, USB, Bluetooth and virtio devices; Remote for the
drsh desktop channel's injection), and the reader tasks dispatch a Remote
event on the Remote line. The login gate drops every Remote key (and a Remote sign-in click): it never mints a Remote session and a Remote key leaves no mark a later local login could inherit; a Remote client cannot lock the screen either (`LoginLock` refuses). Contract:
`tools/test/test-l07-desktop-input-wiring-contract.py`.

Two paths keep a plain `AuthLogout` on purpose. The lock chord
**Ctrl+Alt+K** (and the `L` choice on the Ctrl+Alt+Del secure screen, see
[RBAC and Elevation](RBAC-and-Elevation.md#secure-attention-key-ctrlaltdel);
both run `LockScreenFromKeyboard`) ends any session, COM1 and drsh
included, so a person at the keyboard can reclaim an unlocked desktop. Only a
Local-sourced chord counts: a drsh desktop client supplies its own modifier
bits, so a Remote chord (`KeyEvent::source`, and the reader's
`DesktopInputLine` channel) is refused with a "lock refused: remote input"
notice and the session survives (`SecureAttentionChordAllowed`; COM1 text
and virtio-console cannot form the chord). An on-screen-keyboard chord is
tagged `InputSource::OnScreen` and is refused the same way: it is not a local
keyboard. The secure-screen `L` choice acts on local keyboard keys only. It is
not reached while the gate is up: keys go to the gate first. With a
COM1 or drsh session open and the gate locked to that user, a person at
the keyboard cannot reclaim the console (Ctrl+Alt+S is refused for a
non-local session) without that user's password or a reboot. The broker
boot self-test ends the synthetic admin session it opened itself inside
the boot self-test window, before any login surface exists. Host test:
`tests/host/test_auth_gui_logout_gl.cpp`; contract:
`tools/test/test-auth-channel-binding-contract.py`.

### Skipping the gate: `autologin=1`

`autologin=1` on the kernel cmdline skips `LoginStart`
(`BootBringupDesktop`, `kernel/core/boot_bringup.cpp`): the desktop or
shell comes up with no session open, so `AuthIsAdmin()`-gated actions
stay refused, but nothing holds back input. It exists for unattended
harness boots (smoke profiles, screenshot and fuzz runs). The ISO's
default GRUB entry (`boot/grub/grub.cfg`, entry 9, the Duet desktop) has
no `autologin=1`, so a timed-out menu lands on the login gate; until
2026-12 the default was entry 11, the autologin Duet desktop. Harnesses
select an autologin boot explicitly: run.sh sidecars
(`DUETOS_SMOKE_PROFILE`, `DUETOS_EXTRA_CMDLINE`, `DUETOS_AUTOLOGIN=1`),
screenshot-theme.sh's own `set default=`, and screenshot.sh's
`DUETOS_GRUB_ENTRY`. Contract:
`tools/test/test-grub-default-entry-contract.py`.

Only lab kernels honour `autologin=1` (`duetos::core::kLabBuild`, CMake
option `DUETOS_LAB_BUILD`: ON for Debug presets, OFF for every other build
including the shipped `x86_64-release`; the `x86_64-release-lab` preset is
the release-flavour lab tree for smoke / fuzz rigs). A shipped kernel logs
`autologin=1 refused: kernel built without DUETOS_LAB_BUILD; login gate stays
up`, prints the `[boot] login gate up` sentinel and shows the gate; the menu
still lists the autologin entries, but they are inert there. Removable media
is login-gated by default (`build-removable-media.sh --autologin` opts in for
lab media). `tools/qemu/run.sh` exits 2 when `DUETOS_AUTOLOGIN=1` is asked of
a build dir configured with `DUETOS_LAB_BUILD=OFF`. Proofs:
`tools/test/test-autologin-lab-gate-contract.py` (source shape) and
`tools/test/autologin-release-gate-smoke.sh` (boots the shipped tree; the
`autologin-release-gate` CI job).

Switching users (`su <name>`) requires the target account's password
and replaces the current session. The grace cache (below) is dropped
on `su` — elevations belong to the previous session.

## First-boot credentials

There is **no well-known default credential** (deep-pass A-S3,
2026-12-12). The old `admin / admin` seed and the passwordless `guest`
are gone:

- **admin** — on a fresh store `AuthInit` installs a random 16-character
  one-time password (32-symbol alphabet, about 80 bits), seals it into
  the store, and prints this line to COM1 only (never klog); the
  login screen also shows the password (below):

  ```
  [auth] first-boot admin one-time password: <16 chars>
  ```

  The TTY banner and the GUI login caption show `FIRST BOOT: admin /
  <password>` until it is changed. **It cannot open a session:**
  `AuthLogin` refuses it while `AuthPasswordChangeRequired("admin")` is
  true. The login gate (TTY and GUI) verifies it, then asks for a new
  password (8+ characters, different from the one-time one), calls
  `AuthChangePassword`, and only then logs in. The shell form is
  `login admin <one-time> <new>`. The change retires and wipes the
  one-time password, and the TTY gate clears the console grid and its
  scrollback once the session opens.
  On a CPU without RDRAND/RDSEED, boot runs the health-tested TSC-jitter
  collector (`RandomCollectJitter`) just before `AuthInit`. If that run is
  refused too, the password is drawn anyway (TPM and virtio-rng come up
  later), a `[W]` line says so, and the login screen marks it
  `WEAK RNG`. The forced change replaces it at first login.
- **guest** — still exists (RBAC binds it to the `guest` role), but is
  seeded disabled: its record has a random salt and a random tag, so no
  password matches it (`guest` with an empty password is refused). A
  refusal costs a full derivation like any other; seeding it costs none
  (`tests/host/test_auth_guest_record.cpp`).
- **Boot self-test window** — debug builds (`DUETOS_BOOT_SELFTESTS`) seed
  admin with `kAuthBootSelfTestPassword` so the boot self-tests
  (`AuthSelfTest`, `BrokerSelfTest`, `AuthBruteForceProbe`) can log in.
  Boot bringup calls `AuthEndBootSelfTestWindow()` right after
  `BrokerSelfTest`, before the autologin branch, kbd-reader, network,
  pentest/fuzz harnesses or any login surface start. It replaces admin's
  password unconditionally, marks the window closed in the same critical
  section that installs the new record, and ends any session opened
  inside the window. While the KDF runs, `AuthLogin` refuses everything,
  and a login that verified against the window credential is refused
  once the window has closed. `LoginStart` and `IdleLockTaskStart` call
  it again as no-op backstops. A restored store that still verifies
  against the self-test credential is rotated outside the window. Inside
  the window, a restored store holding an operator password closes the
  window, and the self-tests print `SKIP` instead of failing. Release
  builds never install the credential. Pinned by
  `tests/host/test_w2g_auth_window.cpp`.
- **Restored stores** — a passwordless `guest` from an older build is
  disabled the same way on adoption, with a `[W]` line.
- **Tooling** — host harnesses (`tools/security/attack_from_gui.py`,
  `tools/test/live-os-ux-and-security-suite.py --run-purple`) read the
  `[auth] first-boot admin one-time password:` line from the serial log.
  Both complete the forced change with a fresh random password. In-kernel
  probes never use a literal password: `pentest=gui` uses
  `AuthFirstBootAdminPassword` and completes the forced change,
  `guifuzz` re-logs in as its own random-password non-admin account, and
  the brute-force probe and broker self-test use
  `AuthSelfTestAdminPassword` (they skip when it is unknown). The GUI
  pentest asserts that `guest` with an empty password is refused and that
  its non-admin probes run in a real non-admin session.

## Input-path gate invariant

The login gate is enforced at the **input-routing layer, not the
shell layer**. `ShellSubmit()` / `Dispatch()` have no authentication
check of their own — they assume the caller already passed the gate.
Therefore **every interactive input source that can reach the shell
must, while `LoginIsActive()`, cook its input into a key code and
route it to `LoginFeedKey()` instead of the `Shell*` API.**

Three sources reach the shell. The first two enforce the gate:

- **Keyboard reader** (`KbdReaderTask`, `kernel/core/boot_tasks.cpp`),
  fed by PS/2, USB HID and the on-screen keyboard:
  `if (LoginIsActive()) { … LoginFeedKey(ev.code); continue; }`.
- **Serial-input pump** (`kernel/core/serial_input.cpp`) — mirrors the
  same gate in `HandleByte`. Before this was added, a host on COM1
  (`-serial stdio`, a real UART, or a BMC serial-over-LAN console)
  got a fully interactive kernel shell with the login screen still
  up — a complete pre-authentication bypass that defeated the entire
  login model on the serial path.
- **drsh remote shell** (`kernel/net/drsh/drsh_shell.cpp`) is the
  exception. It authenticates the client with its own key, binds each
  line as `AuthChannel::Remote` and calls `Dispatch()`. It does not look
  at the login gate, so a holder of the drsh key can run commands while
  the login screen is up. Its lines have no session until `login`, so
  only commands with no admin or cap check work before that.

Any future local input feeder (a new console transport) **must**
replicate the gate. The in-kernel terminal app
(`kernel/apps/terminal.cpp`) is exempt only because it is launched
from the post-login desktop and is unreachable before authentication
by construction.

## Password Hashing — V1 and V2

Two on-disk schemes coexist:

| Version | Algorithm | Iterations / Cost | Use when |
|---------|-----------|-------------------|----------|
| V1 | PBKDF2-HMAC-SHA256 | 1,000 (boot-self-test build under a hypervisor) / 600,000 (every other image) | Legacy accounts, accounts created before V2 landed |
| V2 | Argon2id (RFC 9106) | per-record params: 64 MiB, t=3, p=1 by default; 16 MiB, t=2 in the cheap or low-RAM case | New accounts |

Format on disk (per account record, ASCII for V1, tagged for V2):

```
v1$<salt_hex>$<digest_hex>
v2$argon2id$m=<KiB>,t=<iters>,p=<lanes>$<salt_b64>$<digest_b64>
```

On a successful login against a record that is below the current KDF
defaults (`PasswordHashBelowDefaults`: a V1 / PBKDF2 record, or Argon2id
with memory or time cost below `PasswordArgon2idDefaults()`), the kernel
**lazily re-hashes** it with the current defaults — the user supplied the
plaintext, the new hash is installed before the session is handed off. A
re-hash that fell back to PBKDF2 under heap pressure is never installed
over an Argon2id record. An account is upgraded the first time the user
logs in after the defaults rise; no operator action required.

The cheap profile (16 MiB / t=2 Argon2id, 1000 PBKDF2 iterations) exists
because 600 k PBKDF2 iterations at the HPET cadence are slow enough to
annoy the boot smoke profile on QEMU. It is chosen only when
`PasswordKdfCheapProfile()` is true: a boot-self-test build
(`kBootSelfTests`) that is also running under a hypervisor
(`IsEmulator()`). Every other image, bare metal or VM, creates production
records; the hypervisor flag alone never lowers the cost. Argon2id also
drops to 16 MiB / t=2, never lower, when less than 128 MiB of RAM is free.
Its parameters are stored in the record itself, so older records still
verify.

## Account Table

The account table lives in kernel memory while running and is sealed
to disk under ChaCha20-Poly1305 (see [Persistence](Persistence.md)).
Per-entry fields:

- Account name (≤ 32 UTF-8 chars)
- Password hash record
- Role bundle name (resolved through `rbac.h`)
- Fail counter + lockout timestamp
- Last-success timestamp
- Per-account flags (record byte +34): `MustChange` (the account holds a
  one-time password) and `WeakSecret` (that password was drawn without
  hardware entropy). Unknown flag bits fail the import closed.

A `MustChange` password never opens a session and never passes
`AuthVerify` (broker prompts, login). It verifies only through
`AuthVerifyOneTimePassword`, which the forced-change paths use (the TTY
and GUI gates, shell `login <user> <old> <new>`); any password change
clears the flag. When `AuthInit` restores a store whose admin is still
flagged, the sealed one-time password (shown only on an earlier boot) is
retired and a fresh one is issued, announced on COM1 and shown at the
local gate, so a COM1 capture from that earlier boot is worthless.

The account snapshot is format v2 (the flags byte). A v1 store has no
"changed since install" marker, so loading one flags every admin with a
password `MustChange`: `admin` gets a fresh one-time password, other
admins change theirs once at the next login. A store that exists but
cannot be read (empty, a directory, oversized, a short read, wrong key,
tampered, unknown flag bits, a newer format) is kept byte for byte,
never reset; only a store that is definitely absent gets fresh defaults: that boot runs on RAM-only default
accounts with a fresh one-time password, logs `auth store unreadable;
changes will not be saved`, shows it at the login gate and in `users`,
and saves nothing until an admin runs `unlock --auth-store <password>`,
which overwrites the bad store with the current accounts (persistence
resumes only once that write succeeded; it publishes a
`PersistenceModeChanged` event). Because that destroys the kept store,
`AuthReplaceUnreadableStore` checks the request in the same auth-lock block
as the admin-session check:

- A session opened from or for a remote shell (drsh) is refused.
- So is any request that comes from one.
- The request's console must match the session's console exactly
  (`AuthChannel` Local / Serial / Remote). This is the
  `GuardPromptAcceptsChannel` rule: a COM1 line can never act for a local
  admin, nor the reverse.

The session's admin must then re-enter the password, and a wrong one counts
toward lockout. Under the persist mutex, the same locked step that commits
to the write re-checks that the session is unchanged, and that one
`g_auth_lock` hold also takes the account-table snapshot that is written,
so no account change slips in between the authority check and the export.

Each session records the console it was opened on, set at the point of
login:

- The COM1 login gate marks the session Serial.
- Shell `login` / `su` pass the channel of the line they were typed on to
  `AuthLoginOn`.
- The `serial-input` pump binds its task as Serial around every line it
  submits, and drsh binds its session task as Remote
  (`AuthTaskChannelBind`). A feeder that cannot bind refuses the line.
- The keyboard and COM1 share one line buffer. Every COM1 edit (character,
  backspace, tab, history recall) is bracketed by `ShellSerialEditScope`.
  The line is marked before the edit and again after it, and the edit is
  counted while it runs. `ShellSubmit` snapshots and resets the buffer
  before it reads the origin, so the mark cannot be missed. Both happen
  in one `g_history_lock` hold: a history wipe (logout, `Ctrl+Alt+K`)
  clears the mark under the same lock, so it cannot land between the line
  and its origin and turn a COM1 line into a Local one. A line whose
  session was wiped after the snapshot is dropped, not dispatched: the
  wipe generation is re-checked under the lock right before `Dispatch`.
  It runs a
  marked line bound as Serial even when a local Enter submits it: a mixed
  line takes the lower trust. The mark is parked with its console session
  on a session switch. Every clear of the mark (submit, Ctrl+C discard,
  history wipe, session switch) happens in the same `g_history_lock` hold
  that takes, drops or swaps the line it marks. COM1 edits never take
  that lock, so one can land, or end, at any point inside the hold, and an
  edit can span it (begun before, ended inside). The order inside each
  hold is what keeps COM1 text marked:
  - Ctrl+C (`ShellInterruptLine`) and the history wipe clear the mark
    first and drop the line after it, so an edit landing after the clear
    either loses its text (its End over-marks an empty line) or lands
    after the drop and its End marks it.
  - `ShellSubmit` copies and zeroes the line, reads the open-edit count,
    and only then takes the mark. End stores the mark before it
    decrements the count, so a count of 0 means End's mark precedes the
    take; this covers an edit begun before a Ctrl+C or wipe cleared the
    mark and ended inside the submit. Taking the mark first let End mark
    and decrement between the two, and the line ran as Local. After the
    take, `ShellSubmit` re-marks the next line when text or an open edit
    is left, so an edit whose End mark the take consumed still leaves its
    text marked.
  - A session switch takes the mark before the ring swap (that mark goes
    with the parked outgoing line only), then, after the swap, reads the
    open count and takes it again. A mark raised during the swap, or an
    edit still open, cannot be attributed to either side, so it marks both
    the parked outgoing line and the incoming live line.

  These are the interleavings the host tests drive through hold points in
  every one of those holds; each leaves COM1 text marked, over-marking a
  local line at worst. The argument relies on x86-64 TSO for the feeder's
  plain `g_len` / `g_input` stores (a GAP marker at `ShellFeedChar`); the
  ARM64 tier needs real atomics or barriers there. Ctrl+C used to clear
  the mark after the buffer's hold, and later last inside it; in both
  orders a complete COM1 edit landing between the drop and the clear lost
  its mark and a local Enter ran it as Local.
- History entries keep their origin (`g_history_serial`, one bit per
  slot, parked per session). Recalling a COM1-typed entry with the arrows,
  `!!` or `!N` runs it as Serial again. That holds in `ShellSubmit` and for
  a recall nested in `Dispatch`.
- An unbound, unmarked line (keyboard, desktop) is Local. The shell reads
  only the binding (`tools/test/test-auth-channel-binding-contract.py`).
- A binding sits on the bound task's abandonable-ownership ledger
  (`sched.h` `AbandonableOwnershipNode`), so a task killed mid-line has
  its slot of the 16 released by the reaper. Only a task can bind itself.
  Claim plus ledger registration, and untrack plus free, each run under a
  `ScopedTaskCancellationDeferral`, so a slot is never claimed while off
  the ledger.

### Desktop input is attributed to its line

Desktop input is Local (the machine's own PS/2, USB/BT-HID and virtio
devices) except what the drsh desktop channel injects. `KeyEvent::source` and
`MousePacket::source` (`drivers/input/input_source.h`) carry the provenance:
zero is Local, and only `drsh_desktop.cpp` writes Remote (a USB keyboard also
travels `KeyboardInjectEvent`, so "injected" does not mean remote). The kbd and
mouse reader tasks wrap each event's dispatch in `DesktopInputLine`, which for
a Remote event binds the task to the Remote line in the per-task channel ledger
(before any lock is taken; a failed bind drops the event, fail closed) and
unbinds on scope exit. Everything that asks which line the desktop input came
from then sees it: `DesktopInputChannel()`, `AuthLocalConsoleIsAdmin`, the GUI
login gate (Remote keys are dropped there, so a gate login is always Local and no Remote session is minted; Notes,
Calendar and bookmark save/load stay with the Local session, and every Local-only desktop
gate refuses it), and the desktop logout, which a drsh client cannot use to end
the console's session (nor a Remote one a drsh shell opened). The elevation
prompts ignore Remote keys. Coalescing of mouse packets never folds a Remote
packet into a Local one.

The gate refuses every Remote entry, not only keys: `LoginFeedKey` (keys and
the sign-in click), `LoginFocusUsername` / `LoginFocusPassword` (a click that
moved the focus to the clear-text username field would expose the rest of a
password the local user is typing), `LoginSwitchUser` and `LoginLock` all
return early unless `DesktopInputChannel()` is Local.

**Button state is per line** (`drivers/input/pointer_line_guard.h`). The
release half of a click runs the action (`AppButton` fires on MouseUp), and
the pointer is shared, so one shared "button was down" bit let a Remote press
be completed by the next Local packet with no buttons, on the Local line. The
mouse reader now takes every packet through `AcquireArbitratedPacket`:

- a press is released only on the line that made it. When the other line's
  packet arrives while a press is held, a zero-button packet is dispatched on
  the Remote line first (the lower authority), then the new packet;
- the local console has priority: while it really holds a button, Remote
  packets are dropped. After a Local packet ended a Remote press, the client's
  still-held button is ignored until it reports no buttons;
- the widget table and the per-app pointer handlers keep their own pressed
  state and miss packets while a drag, an overlay or the gate has the pointer.
  They are fed only through one guarded path with its own record
  (`PointerLineArbiter::apps`), and the cancel packet reaches them even then
  (not at the gate: the cancel then waits until the gate is down);
- a button that went down while a dialog, a menu, a drag or the gate had the
  pointer stays up for them until it is pressed again
  (`PointerLineArbiter::AppsButtons`): moving with that button still held does
  not press what is behind;
- if the Remote bind for the cancel packet fails, the Local packet behind it
  is dropped, never delivered against the press.

Tests: `tests/host/test_pointer_line_guard.cpp` (a model of the reader loop
over the real arbiter and coalescer), `tests/host/test_pointer_withheld_press.cpp`
(the reader's own steps) and the reader wiring contract.

**Deferred callbacks keep their line.** Dialog results and drops are run
after the compositor lock is released, by whichever reader drains them. A
dialog a Remote line opened or fed (key, character, click), and a drag a
Remote line began or dropped, is marked; the drivers refuse to drain a marked
item on the Local line, and the readers bind the Remote line around the drain
(`DrainResolvedDialogOnItsLine` / `DrainResolvedDropOnItsLine`).

Only Local input stamps the idle auto-lock clock (`InputActivityStamp`).

The kernel shell line has a Remote mark next to its serial mark
(`g_line_from_remote`, `ShellRemoteEditScope` in `kernel/shell/shell.h`).
`ShellFeedChar`, `ShellBackspace`, `ShellHistoryPrev` / `Next` and
`ShellTabComplete` raise it themselves when the calling task is bound to a
non-Local, non-Serial line, so every feed site is covered (keyboard reader
fallback, Terminal, Quake shell, on-screen keyboard, paste, Quick Launcher
run-command). `ShellSubmit` takes the mark in the same `g_history_lock` hold
that snapshots the line and binds the Remote line around `Dispatch` when a
Local Enter submits it. Such a line is never stored in history. A line with
both a Serial and a Remote origin (either mark, the submitting task's own
line, or a recalled Serial history entry) is refused, and so is a line whose
bind fails. Ctrl+C and the history wipe drop the mark with the line; a console
session switch parks it with the outgoing line.

The on-screen keyboard does not feed the shell itself: its sink injects into
the kernel keyboard queue, so the key is dispatched later by the keyboard
reader, not inside the mouse reader's line binding. Each emitted key
therefore carries its line in `KeyEvent::source`
(`drivers/video/osk_key_event.h`): `OskHandleMouse` records the line of the
pointer packet being dispatched, and a key is Remote when a Remote pointer
pressed it or when any active sticky modifier / CapsLock was changed from a
Remote line (`OskState::EmitSource`, `modifier_remote`; the mark clears once
no modifier is active). A drsh client's OSK clicks therefore reach the shell,
the owner password prompts and the secure attention chord as Remote keys.
Host test `tests/host/test_osk_input_line.cpp`; contract K12 in
`tools/test/test-l07-desktop-input-wiring-contract.py`.

The Quick Launcher and the Aero start menu record every line that opened or
fed them since they last opened (`OverlayLineTaint`,
`drivers/input/input_source.h`). The readers run the activated action through
`ExecuteQuickLaunchActionOnItsLine` / `ExecuteAeroStartActionOnItsLine`, which
bind the Remote line when any of that input was not Local and drop the action
when the bind fails.

The classic popup menu (the classic Start menu, the desktop, window, taskbar
and Files context menus, `drivers/video/menu.cpp`) keeps the same mark
(`g_popup_line`). `MenuOpen` records the opening line, and every call that
changes the panel stack or the highlighted row from a non-Local line raises
it: keys (`MenuFeedKey`), a click on a submenu row (`MenuItemAt`), and a
pointer move that changes the highlight (`MenuTrackHoverAt`). Both readers
dispatch a fired row through `DispatchBootMenuActionOnItsLine`
(`core/boot_tasks.cpp`), which binds the Remote line for a marked menu and
drops the action when the bind fails. A drsh client can therefore open the
Start menu and park the highlight on SHUT DOWN, LOG OUT or DEBUGGER, but the
local user's next Enter fires it on the Remote line, where the admin and
session checks refuse it. Side effect: if a drsh client moves the highlight
of a menu the local user has open, the local user's pick also runs on the
Remote line; close the menu and open it again. A `TrackPopupMenu` menu
returns its pick to the ring-3 caller and carries no line authority; it is
always completed (with cancel when the bind fails).

The text clipboard records which line wrote it (`g_clipboard_remote` and one
bit per history slot, `drivers/video/widget.cpp`). It is Local only when the
writer was dispatching the local console's input. A drsh client's copy (Notes,
Terminal, Character Map, the launcher's calculator result), the Win32
clipboard syscall (`WindowClipboardSetTextUntrusted`: any ring-3 process) and
a Ctrl+Shift+V history rotate done from a non-Local line all leave it marked.
So does every copy made in the Browser (Ctrl+C / Ctrl+X in the address bar,
Ctrl+C on a page), whoever pressed the keys (OD-25): a link, a redirect, a
drsh client's typing or a marked clipboard pasted into the bar can all choose
that text, and a local copy must not wash the mark off.
The Terminal PASTE menu item (`TerminalPasteClipboard`,
`core/menu_dispatch.cpp`) feeds marked text on the Remote line, so the shell
line gets the Remote mark above and a Local Enter runs it bound Remote; when
the bind fails nothing is pasted. A paste never submits: only printable ASCII
is fed, so a newline in the clipboard cannot run a command. The ring-3
terminal keeps the same rule by itself (`filter_paste`,
`userland/native-apps/duet-term/duet-term.c`), because the read syscall hands
out the bytes as the writer stored them: every paste drops control bytes, and
line breaks and tabs become blanks unless the program in the terminal turned
bracketed paste on. Any new clipboard reader that feeds a shell has to do
this too. Side effect: text
copied in a Win32 program and pasted into the kernel Terminal runs without the
console's admin authority; type the command instead. The same holds for an
address copied in the Browser.

Known limits (GAP):

- The clipboard mark is used only by the Terminal PASTE item. Notes pastes
  the text as plain text, the Browser pastes it into its address bar or the
  Assistant's question line (printable ASCII only; a paste never submits,
  Enter does), and the Win32 read syscall returns it, whoever wrote it and
  text copied in a kernel app included, to any process with the input
  capability and to the program that owns the active window.
- The Files copy / cut choice (which file a later PASTE moves) is not tracked
  per line; it is a selection, covered by the next item.

- Text fields and selections inside desktop apps other than the shell line,
  the Quick Launcher, the Aero start menu and the popup menus (above) are
  not tracked per line: what a drsh client typed or selected there is
  committed on the line of whoever confirms it. This covers the staged
  selection in Files, Settings, Task Manager and Device Manager.
- Copying is not tracked back to its source: text a drsh client typed into
  the Terminal or Notes and the local user then copies is stored as a Local
  clipboard. The Browser is the exception: its copies are always marked
  (above).
- The top strip's dropdown menus fire only on a click at the clicked row, on
  the clicker's line; who opened the dropdown is not recorded.
- A dialog opened by a worker task (not by an input event) carries no line,
  even when a Remote click started the work; the local user's confirmation
  then counts as Local.
- Keyboard modifier state for mouse gestures (`WindowSetModifierState`) and
  the desktop icon double-click counter are shared between the lines.
- The pointer position is shared: a drsh client can move it under a local
  user's click.

### Admin authority is per line

There is one session slot, but admin authority belongs to the line a
command was typed on, not to "whoever is logged in somewhere". Every
admin-only shell gate (`RequireAdmin`, the admin bypass of `RequireCap`,
`useradd` / `userdel` / `unlock` / `passwd --force`, `checkpoint` /
`livepatch`, mutating `pkg` / `rdp`) asks `ShellLineIsAdmin`:

- `AuthCurrentSession()` returns role, console and a session generation
  from one `g_auth_lock` hold, so a logout / login racing the gate cannot
  pair one session's role with another session's console.
- `AuthSnapshotAdminOnLine(snapshot, line)` passes only for an active
  Admin session whose console equals the line's channel (its task
  binding, above).
- So a COM1 line never acts for a keyboard admin and a keyboard line never
  acts for a COM1 admin. A drsh line passes only for a session opened by
  `login` on drsh itself: the password was re-entered over the
  authenticated drsh channel, so that session is Remote and its own drsh
  lines are admin. A keyboard or COM1 admin session never makes a drsh
  line admin.
- The disk installer's grant check (`CallerMaySpendInstallGrant`) uses the
  same snapshot and also refuses every Remote session, as does destroying
  the kept auth store. The install runs on its own task: that task binds its
  input channel to the channel of the line that confirmed the erase (an
  unbound task would count as the keyboard), and passes that line's session
  generation, so a logout or a new login before the write grant is taken
  ends the install with `NotAuthorized`.

The same rule covers the other places that act on admin authority:

- **Shell elevation leases.** `elevate` acts on the session's own
  authority (it may prompt for the session user's password), so it serves
  only the line that owns the session: one snapshot, then
  `AuthSnapshotOwnedByLine(snapshot, line)` (an active session opened on
  this line's console). A COM1 or drsh line typed while a keyboard session
  is open gets `ELEVATE: DENIED (THIS CONSOLE DOES NOT OWN THE SESSION)`
  for every argument, `off` included, and touches nothing: no prompt on
  the owner's keyboard, no lease dropped. A drsh session's own line is
  refused too, because the broker's prompt reads only the local keyboard;
  `elevate off` still works there. On the owning line the cap or role is
  parsed first, then the one-at-a-time slot is taken, then the lease is
  claimed: `elevate` grants to one shell pseudo-process shared by every
  console, so the lease is stamped with the line's channel and the
  generation captured in that snapshot, and held leases stamped for another
  line or an older session state are dropped first (the broker cannot hand
  them over without a password). `RequireCap` honours a lease only for that
  line in that session state (`ShellElevationOwnedByLine`). The generation
  is checked again when the broker returns; if the session changed during
  the prompt the elevation is dropped. A logout, a new login, the COM1
  re-mark or a role change retires the lease even where no shell-side clear
  runs (GUI logout, `AuthSetRole`). The broker prompt names the console
  that asked (`FROM: COM1 SERIAL CONSOLE` or `LOCAL KEYBOARD`), so whoever
  answers at the keyboard knows which console the lease is for. The
  `RequireCap` denial hint ("run `elevate ...`") is shown only on a line
  `elevate` would serve.
- **Desktop gates.** The debugger app and its launchers, Task Manager's
  End task, Device Manager eject and rescan, and the Control Center guard
  toggle are driven by the local keyboard and mouse, so they require a
  Local admin session (`AuthLocalConsoleIsAdmin`). A COM1 or drsh admin
  session gives nobody admin rights at the local desktop.
  `tools/test/test-auth-channel-binding-contract.py` ties each Device
  Manager gate to its toolbar entry point (RSCN, EJECT).
- **Guard prompt.** It reads one snapshot. It answers only on the session's
  own console (PS/2 for Local, COM1 for Serial), shows no prompt for a drsh
  session (default-deny: the prompt cannot read the network), and at
  decision time requires an unchanged session generation.

`AuthIsAdmin()` (the role on whichever console) remains only for display
and the GUI pentest's precondition banners; there is no separate session
channel getter to pair with it.

The generation changes on every write to the session slot (login,
logout, a forced end, the COM1 gate re-marking the console, a live role
change), so two snapshots with equal generations describe the same
session in the same state. Pinned by `tests/host/test_auth_snapshot_as.cpp`
(the real `auth.cpp`, the real gate and lease-owner bodies, and the real
`CmdElevate` + `RequireCap` against a recording broker stand-in) and
`tools/test/test-auth-channel-binding-contract.py`.

Known limit: text a COM1 line leaves behind for a keyboard admin to run
later (an alias body, a script file) has no origin, so it runs with the
keyboard line's authority when the keyboard admin runs it. Recalled
history is different: a COM1-typed entry recalled with the arrows, `!!` or
`!N` runs as Serial again (above). For aliases and scripts, the local
admin choosing to run the text is the authorisation.

`AuthChangePassword` enforces its own rules for every caller: the new
password must differ from the old one, and a wrong old password counts
toward the lockout (a locked account refuses even the right one).

Shell commands that take a password or key echo it as `*`
(`kernel/shell/shell_secret_line.h`, table `kShellSecretVerbs`, checked
against the dispatcher's command list by the shell self-test):
`login <user> <pw> [<new>]`, `su <user> <pw>`, `passwd <old> <new>` and
`passwd <user> <new> --force` (everything after `passwd` is masked, since
the form is not known while typing), `useradd <name> <pw> [role]`,
`drshd passwd <key>`, `wifi connect <ssid> [psk]`,
`bt passkey <handle> <n>`. The verb is matched
as any word of the line, so pipe stages, `time` / `repeat` / `watch` /
`script` wrappers and aliases that expand to a secret verb are masked
too, and such lines never enter history. The check runs on the line as it
will expand: a `$NAME` word counts as its env value and an alias
expansion is searched again for the aliases and `$NAME`s it names, a few
levels deep within a lookup budget (an exhausted budget masks), so
`set X login` + `time $X alice pw` or `alias t=time a` + `alias a=login`
are masked and kept out of history like the literal line
(`ShellSecretLookup`, `kernel/shell/shell_state.cpp`). Every redraw of the
line being edited (log-line redraw, tab completion, history Up / Down)
and every whole-line echo (`!` recall, the `assert` verdict, script
header errors) goes through the same mask (`ShellWriteMaskedLine`). The
crash-trace ring records a command as the hash of its name (0 for a word
that is no command, such as a password typed at the prompt) plus argc,
never any argument. The local line editor's buffer (`g_input`) is wiped
after every command, and the drsh remote shell wipes its line, frame and
captured-output buffers after each line and on every exit from the
session (`drsh_shell.cpp`).

The durable store `AUTH.DUE` is encrypted with a key derived by HKDF from
a random install root key. That root key is sealed to the TPM or, without
a TPM, wrapped under a boot passphrase (Argon2id). See
[Sealing](Sealing.md). Without either, accounts stay in RAM under a random
per-boot key.

## Role-Based Access Control

[`rbac.h`](../../kernel/security/rbac.h) resolves a role bundle name
to a `kCap*` mask. The built-in bundles:

| Role | Caps |
|------|------|
| **root** | all caps; short 30-second sensitive lease on `kCapNetAdmin` and `kCapPowerTune` |
| **developer** | `kCapFsRead`, `kCapFsWrite`, `kCapSpawnThread`, `kCapDebug`, `kCapSerialConsole`, `kCapInput`; 30-minute grace on `kCapFsWrite` |
| **netop** | `kCapNet`, `kCapNetAdmin`, `kCapFsRead`; short 30-second sensitive lease on `kCapNetAdmin` |
| **auditor** | `kCapFsRead`, `kCapSerialConsole`, `kCapInput` |
| **sandbox** | none; explicit deny — for processes spawned into a hard sandbox |

`RbacResolveElevation(account, requested_cap)` is the entry point the
broker calls when an elevation prompt fires.

See [RBAC and Elevation](RBAC-and-Elevation.md) for the policy
discussion and how to add a new role.

## Elevation and Grace Cache

The broker ([`broker.h`](../../kernel/security/broker.h)) handles
"this process explicitly requests cap X but doesn't currently hold it":

1. A trusted shell command or mapped Win32 token-enable request invokes
   the broker with `(Process*, cap)`. Ordinary syscall denials never
   open an ambient prompt or retry themselves.
2. The broker first checks the Process ceiling and effective snapshot.
   Live grace-cache metadata can re-publish only the original
   generation-tagged Process lease and deadline.
3. On a miss, the broker prompts the user for the account
   password (up to 3 attempts).
4. On success, a bounded lease is installed in the Process authority
   state and prompt-suppression metadata is added for the role's grace
   window (default 5 minutes; per-cap override available).
5. On failure, the explicit elevation request reports the broker
   outcome and later privileged syscalls remain denied.

The grace cache is in-memory metadata only — 64 slots, linear scan,
evict earliest-deadline on full. A row that is evicted, or whose session or
role ends, takes its Process lease with it; the lease deadline ends it in
any case. Process IDs are monotonic, so stale metadata cannot attach to a
later process.

Shell command: `elevate <cap>` prompts for elevation up-front (used
when an operator wants to acquire the cap before running a sequence
of commands). `elevations` lists currently-active grants.

## Shell Surface

"Admin line" means the line belongs to an open admin session on the same
console (`ShellLineIsAdmin` / `RequireAdmin`).

| Command | Purpose | Gate |
|---------|---------|------|
| `users` | list accounts | admin line |
| `useradd <name> <password> [role]` | create an account | admin line |
| `userdel <name>` | delete an account | admin line |
| `unlock <name>` | clear a lockout | admin line |
| `passwd <old> <new>` | change your own password | own session |
| `passwd <name> <new> --force` | set another account's password | admin line |
| `logout` | end current session | session owner |
| `su <user> <pw>` | switch to another account | open (checks the target's password) |
| `login <user> <pw> [<new>]` | open a session for this line | open (checks the password) |
| `elevate <cap>` | acquire cap for the grace window | session owner; broker prompt |
| `elevations` | list current grants | open |
| `roles` | list role bundles | open |
| `roleadd <user> <role>`, `roledel <user> <role>` | assign or remove a role | admin line |
| `secevents [COUNT] [kind=NAME]` | print the newest security events, all or one kind | admin line |
| `caplog [count]` | print recent cap denials of every process | admin line |
| `idlelock [show]` | show the idle-lock threshold | open |
| `idlelock set <seconds>`, `idlelock off` | change the threshold | admin line |

None of these commands prompts for a password; passwords are arguments,
and the line editor masks them (above). Only `elevate` prompts.

## Event Ring

Every login, failure, lockout, unlock, account creation or deletion and
password change publishes an event into the security event ring
([`event_ring.h`](../../kernel/security/event_ring.h)):
`AuthLoginSuccess`, `AuthLoginFailure`, `AuthAccountLocked`,
`AuthAccountUnlocked`, `AuthAccountCreated`, `AuthAccountDeleted` and
`AuthPasswordChanged`. The event tag carries the account name.

For `AuthLoginFailure` `aux1` is 1 for a locked account and 2 for a name that
is no account. The tag is then `<unknown>`, never the submitted text: the
sign-in form starts in the user-name field, so that text can be a password.

Elevations are not recorded in the ring. A granted elevation leaves only a
`KLOG_WARN` line "elevation granted", without the pid or the cap; a wrong
password at the prompt shows up as `AuthLoginFailure`.

`secevents kind=AuthLoginFailure` shows one kind. It copies a few events at a
time under the ring lock and prints them without it, so a slow serial port
does not hold up a CPU that publishes an event; events overwritten meanwhile
are reported as `overwritten while printing`. With `kind=` that number is an
upper limit: it counts lost events of every kind, because the kind of an
overwritten event is not known any more.

## Idle Lock

The login surface watches the input router. When no event has occurred
in `idlelock=<seconds>` (kernel cmdline; default 600 = 10 minutes), the
desktop is hidden behind the lock prompt. Unlock follows the same path
as initial login — only the current account is allowed.

## Threading and Locking

- The account table is guarded by a single spinlock. Reads (lookups by
  name during login attempt) are fast enough that no read-side
  optimisation is warranted.
- Password verification is **slow on purpose** (Argon2id memory-hard).
  It runs outside the lock so a parallel login attempt isn't blocked.
- The event ring is guarded by one spinlock, taken on publish and on every
  read.
- The grace cache is guarded by a spinlock; lookup is linear over 64
  slots so the lock is held for sub-microsecond windows.

## Boot Self-Test

The auth subsystem's boot self-test:

- Creates a temporary account, hashes a password (both V1 and V2),
  verifies, fails-on-wrong-password, asserts the failure counter
  increments.
- Asserts the lockout triggers after the configured fail count.
- Asserts the persistence envelope round-trips the table cleanly, and
  (Wave 22) `AuthPersistSelfTest` (`[auth-persist-selftest] PASS`,
  `tests/host/test_auth_persist_wave22.cpp`) verifies live sealed
  `/system/secrets/auth.duet` boot reload plus wrong-key and tampered
  ciphertext fail-closed rejection.

A failure fires `kBootSelftestFail`.

## Desktop handover scrub

When the gate (or a shell `su` / `login` in the desktop Terminal) hands the
desktop to another session, `ScrubDesktopState` drops the previous user's
state: the cookie jar and browser HTTP state, then one row per desktop app in
`kDesktopScrubHooks` (login.cpp): Notes, Files, Calendar, Terminal (cell grids
and scrollback rings, byte-wise), Calculator (display, expression, memory),
the notification history and toast, the clipboard and its history ring, and the
Browser (all tabs but one start page, history, in-RAM bookmarks, links,
image-cache URLs, assistant text, in-flight navigation), and the three shell
overlays that take typed text: the Duet start menu, the Quick Launcher and the
Aero start menu (closed; query, pending action, recent apps, window titles and
signed-in name gone). The app scrubs use volatile stores. The `console` row
(`ConsoleResetForLogout`) clears the kernel console's grid and output ring,
which text mode and Ctrl+Alt+Shift+C show, whichever console session is
active. The kernel log console (Ctrl+Alt+F2) belongs to no user and stays.
`LoginDesktopScrubSelfTest` pins the row names so a dropped hook fails the
boot self-test.

The gate itself closes every shell overlay when it comes up: `LoginStart`
calls `ShellOverlaysCloseForGate` (boot_tasks.cpp), so a query or a highlighted
menu row does not wait behind the sign-in screen for the next person's Enter.
A same-user unlock finds the overlays closed and nothing else changed. See
[Start-Menu](../kernel/Start-Menu.md), "A user switch".

A modal dialog (input box, confirm box) belongs to the session that opened
it. Files opens RENAME, NEW TEXT FILE and NEW FOLDER without an admin check
and checks only in the callback, against the session current at that time, so
a box one user filled in could be committed by the next user's Enter with
that user's rights. `DialogCancelForSessionChange` (dialog.cpp) ends it at
both points where the session changes: the gate calls it through
`ShellOverlaysCloseForGate`, and the desktop handover has a `dialog` row in
`kDesktopScrubHooks` for a change that raises no gate (`su`). The dialog
closes as Cancel, an answer that was already given but whose callback has not
run yet becomes Cancel (the readers do not run callbacks while the gate is
up), and the typed text is wiped from the dialog's buffers. The opener's
callback still runs, with Cancel, as soon as the gate comes down (the reader
that admitted the user runs it after it dropped the compositor lock), so its
own "a dialog of mine is open" state is cleared. A same-user unlock therefore
finds the dialog gone and has to reopen it; in place of the opener's own
"cancelled" toast they read one notice, `<Title> was closed when the
screen locked`, and no error cue plays. The same holds for the account that locked
from the keyboard (Ctrl+Alt+Del, L logs out, so it returns in a new session):
`HandDesktopTo` sees the desktop's owner sign in again and tells the dialog
(`DialogOpenerCameBack`). Another user is shown no notice. Files'
two-step delete prompt (Del, then `y`) is the same kind of leftover:
`FilesResetForLogout` disarms it at the handover. For a session change that reaches
neither point before the answer (a sign-in on the serial console while the
box is up; the desktop is handed over only at its next use), the dialog
remembers the session generation it was opened in, and
`DialogDrainResolved` turns the answer into Cancel when another session has
the slot. Behaviour test: `tests/host/test_overlay_input_order.cpp`.

Calendar events and browser bookmarks are per user on the FAT volume:
`CALENDAR/<64 hex>.TXT` and `BOOKMARK/<64 hex>.TXT` (SHA-256 of the account
name; `kernel/apps/user_scope.h`). They are loaded when the
desktop is handed to a session and refuse to save without a Local session or
after the session changed. The pre-per-user root `CALENDAR.TXT` and
`BOOKMARK.TXT` are never read again (their owner is unknown) and stay on disk;
an admin can rename one into the owner's hashed name by hand. The shell
history, the edit line and the session-owned env / aliases are wiped at every
handover (`ShellHistorySecureWipe`). GAP (`terminal.cpp`): the desktop
Terminal's shell task keeps its cwd across a user switch, and a Terminal tab
bound to a PTY or a usershell keeps that program attached, so its later output
is drawn for the next user.

## Programs at a user switch

A program belongs to the *turn at the desktop* that started it
(`kernel/proc/desktop_turn.h`, `Process::desktop_turn`), and so do its
children. When the turn is over, the `desktop-turn` worker posts WM_CLOSE to
the program's top-level windows, as the close button does, and kills it when it
is still there 5 seconds later (`kDesktopCloseGraceNs`). Nobody waits for that:
the gate comes up and the next user signs in meanwhile.

| Event | Programs |
|-------|----------|
| LOG OUT (menus, Settings), shell `logout` on the console's own line | ended |
| Another account signs in at the local console: gate, `su`, `login` | ended |
| The account is deleted, or the account store is replaced | ended |
| Screen lock, idle lock, Ctrl+Alt+K, "lock" on the secure screen, the Aero menu's Lock, Ctrl+Alt+S (switch user) on the locked gate | kept until another account signs in |
| The same account signs in again without a logout in between | kept |
| Login or logout by a command on COM1 or drsh | kept |

- **What counts.** Programs started from Files, the start menus, the browser's
  package launch and shell lines on the console itself (`peexec`, `linuxexec`,
  `exec`, pipelines, `live-update`). Turn 0 is nobody's and is never ended:
  everything started before the boot reached the login step, services, and
  programs started on a COM1 or drsh line.
- **Unsaved work.** LOG OUT asks first when programs are open
  (`kernel/core/desktop_logout.cpp`). The switch-user chord works for anybody
  in front of a locked screen, so it ends nothing by itself.
- **A program that starts during the switch.** A launcher reads the turn before
  the account's name and before it loads the file. The scheduler refuses the
  first task of a program whose turn is over
  (`ProcessRunPublicationGateAtSchedulerPublication`), under the lock with which
  the worker reads the process list. So the worker misses none.
- **A program stuck in the kernel.** The kill stays pending and takes effect
  when the call returns; the program can start no further thread.
- **Until the last one is gone** the write grants' epoch keeps the old programs
  out of their account's data folder when another account signed in
  ([Sandboxing](Sandboxing.md)). After a LOG OUT they can still save there.
- `auth.cpp` moves the turn under its lock and calls the worker's hook
  (`AuthSetDesktopEndHook`) after dropping it.

GAP: the shell's `spawn` command (built-in test programs, trusted) carries no
turn, so what it starts runs on.

Tests: `tests/host/test_desktop_turn.cpp` (the worker),
`tests/host/auth_desktop_turn_cases.h` (which events count),
`tools/test/test-desktop-turn-launch-contract.py` (every launcher),
`tools/test/user-switch-live-smoke.sh` (a booted kernel).

## Known Limits / GAPs

- **Single-tier model.** No `sudo`-without-su; broker is the elevation
  primitive.
- **Guest is disabled / no fast-user-switching.** The `guest` row exists
  with an unknown random password; there is no anonymous login. v0.
- **No PAM-style plugin chain.** Auth is hard-coded to local password.
- **No 2FA.** TOTP / WebAuthn / FIDO2 — Roadmap.
- **No Kerberos / domain login.** Local accounts only.
- **Grace cache is global per pid.** Per-thread or per-syscall-class
  granularity not modelled.
- **A lockout ends at most 60 s after a boot.** The stored deadline is a time
  on the since-boot clock of the boot that wrote it. It is bounded to 60 s from
  the load, and a lockout that was over when the store was written is stored as
  none. The rest of a lockout after a restart is therefore not exact: up to 60 s,
  less when it was set early in the previous boot.
- **Lockout duration is fixed.** Adaptive (exponential) backoff is a
  Roadmap entry.
- **`autologin=1` is a lab-build property.** Release kernels refuse it
  (see "Skipping the gate" above); the `DUETOS_LAB_BUILD=ON` kernels that
  honour it must never be shipped.

## Related Pages

- [Capabilities](Capabilities.md) — `kCap*` table the roles map to
- [RBAC and Elevation](RBAC-and-Elevation.md) — role policy
- [Persistence](Persistence.md) — sealed account table on disk
- [Crypto Primitives](../kernel/Crypto.md) — Argon2id, PBKDF2,
  ChaCha20-Poly1305
- [Sandboxing](Sandboxing.md) — `sandbox` role
- [Driver Domains](Driver-Domains.md) — driver isolation runs
  independently of auth
- [Shell Commands](../reference/Shell-Commands.md) — full command grid
