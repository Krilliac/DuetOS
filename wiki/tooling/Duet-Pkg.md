# duet-pkg — DuetOS Federated Package Manager

> **Audience:** package authors, repo maintainers, daily-driver
> operators who want to install third-party software
>
> **Maturity:** Host CLI Phases 1–7 complete; kernel-side `duet-pkg`
> manager (`kernel/fs/{pkg_index,pkg_manager,pkg_vfs_store}.{h,cpp}`) and
> interactive `pkg` / `rdp` shell commands (`kernel/shell/shell_pkg_rdp.{h,cpp}`,
> `[pkg-rdp-ops-selftest] PASS`, Wave 22) live over RamVol `/var/pkg/*`
> with CRC-32 `installed.db` persistence and rollback.

`duet-pkg` is DuetOS's federated package manager. The host CLI
landed in seven phases against the design recorded in the archived spec
[`docs/archive/duet-pkg-spec.md`](../../docs/archive/duet-pkg-spec.md)
(formerly the root-level DUETOS_PKG_IMPLEMENTATION.md). **This page is authoritative**
for the current state. The owner-operated publishing steps (official
duetos-packages repo, GitHub Pages, offline signing key) are a checklist
in that spec's "Publishing checklist".

## What ships today (Phases 1–7 — complete)

| Subcommand | Status | Notes |
|------------|--------|-------|
| `list --installed` | Implemented | Reads `/var/lib/duet-pkg/installed/*.toml` (override with `DUET_PKG_REGISTRY`). |
| `info <repo.toml> <name>` | Implemented | Parses a local repo manifest and prints one package's fields. Phase 4 swaps the path argument out for a synced-repo lookup. |
| `--help` / `-h` | Implemented | Lists every documented subcommand + which phase implements each. |
| `install` / `remove` / `update` / `search` / `repo *` / `key *` / `install-local` / `build` | Implemented | Dispatched in `tools/pkg/src/cli/cli.cpp` (installer in `src/install/`, repo/key/search/build in their own modules). Unknown verbs still produce `unknown subcommand`. |

Phase 2 added the crypto core (`src/crypto/`):
SHA-256 (`Sha256HexOfFile`, `VerifySha256`), Ed25519 detached
signatures (`VerifySignature` + `VerifySignatureOfFile`), PEM
key loader (`LoadPublicKeyFromFile`), `ed25519:<base64>` parse +
round-trip (`ParsePublicKeyFromTomlString` /
`PublicKeyToTomlString`), and a canonical key fingerprint
(SHA-256 of raw 32 bytes, lowercase hex). All via libsodium —
no roll-your-own crypto.

Phase 3 added the network core (`src/net/`): `Download` over
HTTP/HTTPS via libcurl with progress callback + resume via
`Range:` headers (with automatic fallback to a full download
when the server returns 200 instead of 206). TLS verification
on by default; `FetchOptions::allow_insecure` is the only knob
that turns it off.

Phase 4 added the repo manager (`src/repo/repo_manager.{hpp,cpp}`):
`repo add/remove/list/sync` end-to-end, with `repo add` fetching
the remote `repo.toml` + `repo.toml.sig`, parsing the embedded
`signing_key`, checking its SHA-256 fingerprint matches the
caller's `--trust-key`, verifying the detached signature, then
caching everything to `$DUET_PKG_CONFIG_DIR` (default
`/etc/duet-pkg`). Trust DB primitives (`SaveTrustedKey`,
`LoadTrustedKey`, `RemoveTrustedKey`, `ListTrustedFingerprints`)
back the `key list/trust/revoke` subcommands.

Phase 5 added the resolver + installer + uninstaller. The
resolver (`src/resolve/resolver.{hpp,cpp}`) is Kahn's-algorithm
topo sort over the package dep graph, with stable name-sort
tie-breaking, repo-priority "first-write-wins" lookup, and hard
detection of cycles / missing deps / missing target. The
installer (`src/install/installer.{hpp,cpp}`) does the full
download → SHA-256-verify → Ed25519-verify-against-repo-key →
`tar xzf` → atomic `current` symlink → `/usr/local/bin/<leaf>`
shim → registry entry write pipeline, with rollback on any step
failure. The uninstaller (`src/install/uninstaller.{hpp,cpp}`)
runs the inverse, gated on a reverse-dep check that refuses
removal of a package any other installed package depends on
unless `--force`. The CLI's `install` / `remove` / `update`
subcommands all dispatch through these.

Phase 6 added the power-user paths.
`Installer::InstallLocal(tar)` accepts a local tarball,
extracts it, reads the in-tarball `manifest.toml`, hashes the
tarball for the registry record, and runs the same place +
symlink + register pipeline as the remote install — minus the
signature step (the operator passing a path is the trust gate;
a loud stderr warning surfaces the choice). The recipe
`Builder` in `src/build/builder.{hpp,cpp}` parses
`recipe.toml`, downloads the source tarball and checks it
against the recipe's `source_sha256`, runs
the build system (`cmake | make | script`) into a staging
prefix, packages staging into a `.tar.gz`, and hands the
result to `InstallLocal`. The CLI's `install-local` and
`build` subcommands wire both. A recipe without `source_sha256`
is refused before anything is downloaded;
`--allow-unverified-source` builds it anyway and prints a
warning. `--insecure` (no TLS checks) does not waive the hash.
An unknown key in a recipe is an error that names the key, so
a misspelled `source_sha256` is not read as "no hash".

Phase 7 added the search surface + the maintainer-side
packaging tool + the validating CI workflow. The
`duet-pkg search <query>` subcommand does case-insensitive
substring match against name + description across all synced
repos, ranks by match-offset (name hit at byte 0 beats
description hit at byte 12), and tags each hit with its
installed-state. The `duet-pkg-pack` binary (separate target,
same lib) accepts `--name / --version / --bin / --dep` flags +
the *path* of an Ed25519 PKCS#8 private-key PEM (`--key <path>`, or
`DUETOS_SIGNING_KEY=<path>` in the environment), stages
the package, tars it, signs the tarball, and prints the exact
`[[packages]]` block + key fingerprint for the repo maintainer
to paste into `repo.toml`. The repo template at
`tools/pkg/repo-template/` ships a fully-working
`.github/workflows/validate.yml` (calls `validate.py`) that
re-parses every manifest, re-hashes every tarball, and
re-verifies every signature on every PR.

### Kernel-side remove ordering

`GlobalPkgRemove` (`kernel/fs/pkg_vfs_store.cpp`) never lets `installed.db`
name an erased payload: it plans the removal (pins and dependents checked)
on a copy of the database, saves that copy as `installed.db`, publishes it,
and only then erases the payload files. A failed save returns
`StoreCommitFailed` with nothing erased. A payload whose erase fails after
the save stays on disk unnamed (an orphan; a later install of that package
overwrites it), and `pkg remove` prints a warning with the count. Host test:
`TestRemoveNeverLeavesDbNamingErasedPayload` in
`tests/host/test_pkg_rdp_ops_wave22.cpp`.

## Layout

```
tools/pkg/
├── CMakeLists.txt           # Standalone — toml++ via FetchContent; libsodium + libcurl
├── src/
│   ├── main.cpp             # duet-pkg CLI entry point
│   ├── error.hpp / .cpp     # DuetPkgError + ErrorCode + Expected<T> alias
│   ├── cli/                 # Argument parser + subcommand dispatcher
│   ├── repo/                # repo.toml + manifest.toml parsers, repo_manager (add/remove/list/sync)
│   ├── registry/            # Local installed-package DB
│   ├── crypto/              # verifier (SHA-256, Ed25519) + keying (trust DB, fingerprints)
│   ├── net/                 # libcurl download with progress + Range resume
│   ├── resolve/             # Kahn topo-sort dependency resolver
│   ├── install/             # installer + uninstaller (rollback, current symlink, shims)
│   ├── build/               # recipe.toml source builder
│   └── pack/pack_main.cpp   # duet-pkg-pack (maintainer packaging + signing)
├── repo-template/           # duetos-packages scaffold: validate.yml + validate.py
└── tests/                   # Frameworkless unit tests + fixtures/
```

`tests/host/` and `tools/pkg/` share the same "standalone hosted
binary, separate from the freestanding kernel build" pattern.
Neither is pulled into the default root build because the kernel
toolchain (`cmake/toolchains/x86_64-kernel.cmake`) targets
`x86_64-unknown-none-elf` with no stdlib — hostile to anything
that wants `<filesystem>` or `<expected>`.

## Building

Two paths. The first is the recommended way for active iteration
on duet-pkg; the second matches the spec's
`option(DUETOS_BUILD_TOOLS ...)` knob.

### Standalone (fast, what most contributors use)

```bash
cmake -S tools/pkg -B build/duet-pkg -DCMAKE_BUILD_TYPE=Debug
cmake --build build/duet-pkg --parallel $(nproc)
ctest --test-dir build/duet-pkg --output-on-failure
./build/duet-pkg/duet-pkg --help
```

The first configure clones `toml++` (header-only) via
FetchContent. Subsequent configures are instant.

### Driven by the root build (`DUETOS_BUILD_TOOLS=ON`)

```bash
cmake -DDUETOS_BUILD_TOOLS=ON --preset x86_64-debug
cmake --build build/x86_64-debug --target duet-pkg-ext
```

This wires the standalone tree as an `ExternalProject_Add` so
the root build can fan it out without forcing the kernel
toolchain onto a hosted binary. Default is OFF — the kernel
ISO build doesn't depend on duet-pkg.

## Schemas

The full TOML schemas live in
[`docs/archive/duet-pkg-spec.md`](../../docs/archive/duet-pkg-spec.md).
The Phase-1 parser accepts all three:

- **`repo.toml`** — index of a repo's packages
  (`[repo]` table + `[[packages]]` array of tables)
- **per-package `manifest.toml`** — flat top-level fields
  (name, version, arch, …) plus an `[install]` table
- **registry entry** — one TOML file per installed package
  at `/var/lib/duet-pkg/installed/<name>.toml`

Fixtures: `tools/pkg/tests/fixtures/repo_basic.toml` and
`package_basic.toml` are the canonical happy-path examples;
look there for the exact field shapes.

## Error model

Every fallible function returns `std::expected<T,
DuetPkgError>`. Mirrors the kernel's `Result<T, E>` discipline,
adapted for a hosted binary that can pay for `std::string`. The
flat `ErrorCode` enum covers every phase up to 7 — codes for
later phases are inert today but stable so the surface doesn't
churn.

```cpp
auto repo_or = duet::repo::LoadRepoManifestFromFile(path);
if (!repo_or) {
    return std::unexpected(repo_or.error());
}
```

`main()` catches every error from `cli::Run`, prints the
`message`, and prints `detail` only when `--verbose` (`-v`) is
set. Exit codes: 0 on success, 2 for argument / shape errors,
1 for everything else.

## On-target binary (`/bin/duet-pkg`)

A ring-3 native ELF named `duet-pkg` (v0.3.0-pinned) ships in the DuetOS
ramfs at `/bin/duet-pkg` (built from
`userland/native-apps/duet-pkg/duet-pkg.c` + header-only
`duet_pkg_core.h` via `duetos_native_app()`). An embedded fixture at
`/bin/duet-pkg-fixture.toml` (from
`tools/pkg/tests/fixtures/package_basic.toml`) with a configure-time
SHA-256 pin lets the boot selftest verify real file I/O, tamper
rejection, and atomic local installation on every boot.

How to start it, and what it may do then:

| Where | Command | Authority of the tool |
|-------|---------|-----------------------|
| Ring-3 shell (`svc start duet-term`) | `duet-pkg hash TEXT`, `duet-pkg version`, ... | The shell's least-privilege set and the sandbox root: no file write, no mounted volumes. `install` fails, and `verify` sees only the sandbox's own files. |
| Kernel shell, admin | `pkg verify-file PATH SHA256` | Console and file read, trusted root. |
| Kernel shell, admin | `pkg install SRC SHA256 DEST` | Console, file read and file write, trusted root. |
| Service manager, at boot | (row `duet-pkg` in `kernel/core/service.cpp`) | The full trusted set and the trusted root; no arguments, so it runs `selftest` only. |
| Kernel shell, admin | `live-update reload /bin/duet-pkg` | As for every `/bin` program: the full trusted set and the trusted root; no arguments, so `selftest` only. |

The two kernel-shell verbs pass the same gate as `pkg remove` (an admin on the
calling line and an unlocked session with `kCapPkgInstall`); anyone else gets
`DENIED` and nothing is started. `kernel/shell/shell_pkg_tool.cpp` runs the copy
embedded in the kernel image, never a file from a disk, copies its output to the
console and returns its exit code. `SRC` and `DEST` are full paths as programs
see them (`/disk/0/...`, `/bin/...`); the shell's `/fat/...` alias works too. A
file installed this way is not a package: it does not appear in `pkg list`.
GAP: `/tmp` paths are refused. Programs see the RAM volume there, the kernel
shell its own small tmpfs, so the shell's `ls`, `cat` and `rm` would not find
what the tool wrote. This can go once the shell's `/tmp` goes through the VFS.

**Stopping it.** The shell polls its interrupt flag every 10 ms while the tool
runs, also while the tool prints nothing. An interrupt kills the tool, the exit
code is 130 and `DEST` is untouched, but the temp file stays. Only an interrupt
in the tool's last moments, after the rename, gives 130 for an install that is
complete: `pkg verify-file DEST SHA256` tells. The tool names the temp file
before it copies the first byte (`[duet-pkg] writing /disk/0/big.out.49.part`),
and `fatrm` removes it when it is on the first FAT32 volume (`/disk/0`, `/fat`).
GAP: the kernel shell has no command that removes a file from another volume.
A Ctrl+C from before the command does not count.
A leftover can be the `SRC` of a later install. If it has the very name that
run's temp file would get, the tool refuses and touches nothing; the next run has
another number.
GAP: Ctrl+C typed at the machine does not stop a command that was typed there.
`ShellSubmit` runs the command on the task that reads the keyboard, so the key is
read after the command has ended, and the desktop takes no keys until then. The
same holds for COM1. A command typed on one of the two can be stopped from the
other, as long as that one is at its prompt.
GAP: the interrupt does not say where it came from. Once the desktop is past the
sign-in screen, a Ctrl+C on COM1 stops an install that an admin runs at the
machine, also when nobody is signed in on COM1. It can only stop it: `DEST` stays
as it was, unless the install had already finished.

**Large files.** The tool has no size limit, the file system has. FAT32
(`AppendAtLoc`, `kernel/fs/fat32_write.cpp`) refuses to append to a file of more
than 65536 clusters (256 MiB with 4 KiB clusters, 32 MiB with 512-byte ones):
`cannot write the temporary file`. Every append also walks the file's cluster
chain from the start, so a copy gets slower as it grows. Two runs in QEMU
with 4 KiB clusters took about 360 s and 465 s for 60 MiB; in the faster one the
first 14 MiB took 40 s and the last 14 MiB 105 s. While a copy runs the tool
prints a line every 5 s: `[duet-pkg] 12 MiB written to /disk/0/big.out.49.part`.

Subcommands today:

| Subcommand | Behaviour |
|------------|-----------|
| `selftest` | Runs FIPS 180-4 SHA-256 NIST KATs, streaming-update parity, 64-hex pin verify/tamper rejection, live `/bin/duet-pkg-fixture.toml` verification, and atomic local install to `/tmp/duet-pkg-selftest.toml`. Emits `[duet-pkg-selftest] PASS (sha256 vectors + streaming parity + pin verify + tamper reject + file verify + local install)` on success. Run automatically when spawned with no argv. |
| `hash <string>` | Prints SHA-256 of an argv string. |
| `verify <path> <sha256-hex>` | Streams a local file through a 64 KiB buffer and compares its SHA-256 in constant time with an exact 64-hex pin. |
| `install <src> <sha256-hex> <dest>` | Copies `<src>` to `<dest>.<task id>.part`, hashing the bytes it writes, and renames that over `<dest>` only when the digest matches. Refused, with nothing deleted, when `<src>` has that temp name (compared without ASCII case). On a mismatch or any error the temp is unlinked and `<dest>` is untouched. A killed install leaves its temp behind; it does not block later installs. |
| `version` / `--version` / `-V` | Prints version + tagline. |
| `help` / `--help` / `-h` | Lists subcommands. |

What's still deferred on-target (and why):

- **HTTP/HTTPS remote fetch** — native sockets exist via `<duet/socket.h>`,
  but userland TLS/HTTP client + mirror trust policy are not yet ported to
  the freestanding C native-app runtime.
- **Ed25519 signature verification** — host `tools/pkg/src/crypto/verifier`
  uses Ed25519 (not RSA); porting requires a freestanding Ed25519 verifier
  in userland or a dedicated crypto syscall surface.
- **Manifest parser / resolver / registry DB** — the host-side TUs
  in `tools/pkg/src/` are C++23 (`std::filesystem`,
  `std::expected`, `std::span`) against a host STL. The DuetOS
  userland libc is C-only; porting requires either a C rewrite
  or landing libc++ on-target.

The host-side `duet-pkg` in `tools/pkg/` remains the authoritative
implementation until the on-target port reaches feature parity.

## What lands next

All seven planned host-side phases are complete. Future work:

- HTTP/1.1 client in `userland/native-apps/duet-pkg/` on top of
  `<duet/socket.h>`, so the on-target binary can fetch packages
  without TLS.
- Expose `kernel/crypto/ed25519.cpp` (`Ed25519Verify`) to userland
  through a syscall so on-target signature verification can land.
- A native HLSL-aware build system for DirectX-bearing packages
  (depends on the Win32 graphics track).
- Mirror lists + per-package signature counts.
- `duet-pkg-pack create` from a recipe (currently it only
  packages already-built bins).

## Related Pages

- [`docs/archive/duet-pkg-spec.md`](../../docs/archive/duet-pkg-spec.md) — historical design spec for all seven phases (this page is authoritative)
- [`Daily-Driver-Readiness`](../reference/Daily-Driver-Readiness.md) — where duet-pkg fits in the daily-driver gap audit
- [`Build-System`](Build-System.md) — wider build-system reference
