---
name: duetos-ci-and-release
description: >-
  DuetOS GitHub Actions CI and release-channel machinery — every workflow, every job, what gates vs
  what is advisory, how to poll runs and map a red job to its local repro, and how builds get
  published. TRIGGER when: "CI is red", "fix the pipeline", "qemu smoke failed in CI", "poll checks
  on my PR", "workflow failed", "the clang-format job failed", "release channel / publish build",
  "download the CI artifact". DO NOT TRIGGER for: running tests locally with no CI involvement (use
  duetos-testing-and-validation), reproducing a boot-smoke failure in a local QEMU (use
  duetos-boot-smoke-and-qemu), or branch/merge discipline (use duetos-change-control).
---

# DuetOS CI and release channels

Runbook for the three GitHub Actions workflows in `.github/workflows/`, the polling ritual after
every push, and the rolling release channels. Facts verified against the workflow YAML at commit
`f2cd14315` (committed 2026-12-15; verified 2026-12-19).

**Definitions.** "Gates" = the job fails the workflow run when it fails (no `continue-on-error`).
"Advisory" = the job has `continue-on-error: true`; it can be red without blocking, but per
CLAUDE.md "Fix Anything You Surface" a red advisory signal is still a fix target.
"Rolling channel" = a GitHub Release under a fixed tag (`latest-debug`, `latest-release`,
`latest-flavors`) whose assets are overwritten on every green publish.

## The three workflows

| File | `name:` | Triggers |
|---|---|---|
| `build.yml` | `build` | push: `main`, `claude/**`, `codex/**` (`paths-ignore` `**/*.md`, `docs/**`, `wiki/**`); pull_request: `main` (no `paths-ignore`) |
| `release.yml` | `release-channels` | push to `main`, tags `v*`, `workflow_dispatch` |
| `lifetime-downloads.yml` | `lifetime-downloads` | cron `*/30 * * * *`, `workflow_dispatch`, `workflow_call` |

Three trip-wires baked into the triggers:

1. **Docs-only pushes run NO CI.** `build.yml` has `paths-ignore: ['**/*.md', 'LICENSE',
   'docs/**', 'wiki/**']`. If you push only wiki/docs changes and see zero checks, that is by
   design — do not wait for a run that will never start.
2. **Concurrency cancels superseded runs.** `build.yml` groups by workflow+ref with
   `cancel-in-progress: true`. Push twice quickly and the first run shows "cancelled" — that is
   not a failure.
3. **Every push to `main` triggers BOTH `build` and `release-channels`.** They are independent;
   check both when auditing what a `main` push did.

## build.yml — jobs table

All jobs run on `ubuntu-24.04`. Artifacts retained 7 days. Every "Local
repro" command is a Linux command: run kernel-build/smoke/fuzz repros on a Linux
build host (Ubuntu 24.04 baseline, `tools/dev/doctor.sh --live`) - setup in
`duetos-build-and-env`.

| Job id | Display name | Gates? | Artifact | Local repro |
|---|---|---|---|---|
| `check-format` | `clang-format` | yes | — | `find kernel userland \( -name '*.h' -o -name '*.hpp' -o -name '*.c' -o -name '*.cpp' \) \| xargs clang-format-18 --dry-run --Werror` |
| `check-rust` | `cargo fmt + clippy` | yes | — | `cargo fmt --check --all` then `cargo clippy --workspace --release --locked -- -D warnings` (toolchain auto-pinned by `/rust-toolchain.toml`) |
| `build-debug` | `build debug` | yes | `duetos-kernel-debug` (ISO + ELF) | `cmake --preset x86_64-debug && cmake --build build/x86_64-debug --parallel $(nproc)` |
| `build-debug-publish` | `build debug (publish, runners off)` | main-push only | `duetos-kernel-debug-publish` (the ISO + ELF `publish-rolling` ships as `latest-debug`) | `cmake --preset x86_64-debug -DDUETOS_BOOT_RUNNERS=OFF && cmake --build build/x86_64-debug --parallel $(nproc)` |
| `build-release` | `build release` | yes | `duetos-kernel-release` | same, preset `x86_64-release` |
| `fuzz` | `fuzz-all` | yes | `fuzz-crashes` (on failure) | `FUZZ_SECONDS=90 tools/test/fuzz-all.sh` (45-min job budget) |
| `build-aarch64` | `aarch64 build + QEMU virt smoke` | yes | `aarch64-smoke-logs` (always) | `DUETOS_PRESET=aarch64-debug tools/test/qemu-aarch64-smoke.sh` |
| `build-flavor-matrix` | `build+smoke flavor (<preset>)` | yes | `duetos-kernel-<preset>`; `flavor-smoke-log-<preset>` on failure | `cmake --preset <preset>` + build, then `DUETOS_PRESET=<preset> DUETOS_TIMEOUT=480 tools/test/profile-boot-smoke.sh bringup build/<preset>` |
| `qemu-smoke` | `qemu smoke (<profile>, <cpus> vCPU)` | yes | `qemu-serial-log-<profile>` on failure | `DUETOS_TIMEOUT=480 tools/test/profile-boot-smoke.sh <profile> build/x86_64-debug` |
| `qemu-smoke-domain-fault` | `qemu smoke (domain-fault, 4 vCPU)` | yes | — | `cmake --preset x86_64-debug -B build/x86_64-debug-inject -DDUETOS_INJECT_DOMAIN_FAULT=ON` + build, then `DUETOS_BUILD_DIR=$PWD/build/x86_64-debug-inject DUETOS_EXPECTED_CPUS=4 DUETOS_TIMEOUT=480 tools/test/profile-boot-smoke.sh domain-fault build/x86_64-debug-inject` (the inject flag is OFF in every preset) |
| `autologin-release-gate` | `autologin refused on release kernel` | yes (not in `publish-rolling`) | — | `DUETOS_TIMEOUT=120 bash tools/test/autologin-release-gate-smoke.sh build/x86_64-release` (`needs: build-release`; boots the SHIPPED non-lab kernel with `autologin=1` and requires `autologin=1 refused` plus the login gate up) |
| `gfx-clean-smoke` | `gfx clean-frame smoke` | yes (not in `publish-rolling`) | `gfx-clean-serial-log` (on failure) | `DUETOS_PRESET=x86_64-debug DUETOS_BOOT_TIMEOUT=480 tools/test/gfx-frames-clean-smoke.sh` (`needs: build-debug`; debug kernel because the smoke needs autologin=1) |
| `diff-boot-smoke` | `diff-boot-smoke (bringup)` | yes (rows A-C; Bochs row D is advisory) | `diff-boot-smoke-logs` (always) | `DUETOS_TIMEOUT=480 tools/test/diff-boot-smoke.sh bringup build/x86_64-debug` |
| `clang-tidy` | `clang-tidy (advisory)` | ADVISORY | — | `clang-tidy -p build/x86_64-debug <file.cpp>` (needs `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON` at configure) |
| `host-tests` | `host tests` | yes | — | `cmake -S tests/host -B build/host-tests -G Ninja -DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18` then build + `ctest --test-dir build/host-tests --output-on-failure --parallel $(nproc)` |
| `ci-guards` | `ci guards` | yes | — | `python3 tools/test/test-ci-guard-wiring-contract.py`, `test-cargo-host-test-failclosed.py`, `check-smoke-line-atomicity.py --self-test` and `--gate --max-verdict <pin>`, `check-native-syscall-idl.py` (needs `python3-yaml`) |
| `rust-host-tests` | `rust host tests` | yes | — | `tools/dev/cargo-host-test.sh --check-list` then `tools/dev/cargo-host-test.sh` (toolchain from `rust-toolchain.toml`) |
| `pkg-host-tests` | `duet-pkg host tests` | yes | — | `cmake -S tools/pkg -B build/duet-pkg -G Ninja -DCMAKE_CXX_COMPILER=g++ && cmake --build build/duet-pkg && ctest --test-dir build/duet-pkg` (no skips allowed) |
| `msvc-configure` | `msvc configure (tests/host)` | yes | — | `pwsh tools/build/ci-msvc-configure.ps1` on Windows with Visual Studio 2022 (configure only: cl + Ninja; fails on a configure error, any CMake warning, a non-cl compiler or fewer than `-MinTests` registered tests) |
| `tool-smokes` | `tool smoke (<smoke>)` | no (not in `publish-rolling`) | `tool-smoke-logs-<n>` | `DUETOS_SMOKE_STRICT=1 tools/test/<smoke>-smoke.sh` against `build/x86_64-debug` (`needs: build-debug`; QEMU/OVMF/GRUB-EFI/parted/mtools/musl) |
| `installer-uefi-smoke` | `installer UEFI boot smoke` | no (not in `publish-rolling`) | `installer-uefi-smoke-logs` | configure with `-DDUETOS_INSTALLER_KERNEL_EMBED=ON`, build `duetos-kernel`, then `tools/test/installer-uefi-boot-smoke.sh` |
| `pre-publish-lifetime-snapshot` | `snapshot lifetime downloads` | main-push only | — | (calls `lifetime-downloads.yml`) |
| `publish-rolling` | `publish rolling channels` | main-push only | GitHub Releases `latest-debug` / `latest-release` | — |

Flavor-matrix presets: `x86_64-release-asserts`, `x86_64-release-audit`, `x86_64-release-lto`,
`x86_64-debug-fast` (`fail-fast: false` — one red flavor does not cancel the others).

qemu-smoke profiles (`fail-fast: false`, `needs: build-debug`): `bringup`, `ring3`, `pe-hello`,
`pe-winapi`, `pe-threads`, `pe-winkill`, `linux`, `browser`, `cancellation-smp` at 4 vCPU; plus
`bringup` and `cancellation-smp` at 2 vCPU. The smoke script's exit contract is
`0 = pass, 1 = regression (incl. crash), 2 = env skip` — CI converts skip to a warning-pass.
Smokes are **single-attempt by design**: the retry-on-flake tier was deliberately removed so a
"passes on retry" run cannot hide a real boot-path crash. On PRs, each profile maintains a
sticky PR comment with the last 40 serial-log lines on failure.

Local repro mechanics for the smoke profiles (QEMU setup, serial-log reading)
live in the sibling skill `duetos-boot-smoke-and-qemu`; hosted-test and fuzz mechanics live in
`duetos-testing-and-validation`. This skill only maps CI job → repro entrypoint.

### Load-bearing compiler pin (host-tests)

`host-tests` pins `-DCMAKE_C_COMPILER=clang-18 -DCMAKE_CXX_COMPILER=clang++-18` explicitly —
**keep the pin when copying the configure command** (an unpinned configure resolves to GCC,
whose green run is non-authoritative; full rationale in `duetos-build-and-env`). The job
prints the resolved compiler from `CMakeCache.txt` — check that line first when host-tests
behaves differently from your local run.

### What actually gates the rolling publish

`publish-rolling` runs only on push to `main` and `needs: [check-format, check-rust,
build-debug, build-debug-publish, build-release, build-aarch64, build-flavor-matrix, fuzz, qemu-smoke, host-tests,
ci-guards, rust-host-tests, msvc-configure, pkg-host-tests,
pre-publish-lifetime-snapshot]`.
Note what is NOT in that list: `gfx-clean-smoke` (not gated until it has green main runs), and
the advisory jobs never block anything.

## The polling ritual (after every PR / push)

Per CLAUDE.md and `wiki/tooling/Git-Workflow.md` ("Post-PR Checks"): after creating or pushing
to a PR, **always poll CI and fix failures before moving on**. Use the GitHub MCP tools — do
NOT shell out to `gh`.

1. List recent runs for the commit (`mcp__github__list_*` tools for the `build` workflow).
2. Wait for completion — no tight sleep loops.
3. On failure: read the failed step's log via MCP, then reproduce locally with the same
   command the workflow runs (table above).
4. For smoke failures, download the `qemu-serial-log-<profile>` artifact and run
   `tools/test/boot-log-analyze.sh <log>` on it before touching code.

Fallback when MCP is unavailable: `tools/test/duetos-ciwatch.sh <commit-sha|run-id>
[job-name-substr ...]` polls the Actions REST API, prints per-job status, and saves failed-job
logs to `/tmp/ciwatch_job_<id>.log`. It exits 3 if any named job is not `success`. Env:
`DUETOS_GH_REPO` (default `Krilliac/DuetOS`), `DUETOS_CIWATCH_POLL` (seconds between polls,
0 = once), `DUETOS_GH_PAT_FILE`. It discovers a token from `$GH_TOKEN`/`$GITHUB_TOKEN`, git
credentials, or a PAT file — the job-log endpoint needs auth even on public repos.

## CI red — first moves

1. **Identify the job, not just the workflow.** Job display names above map 1:1 to check names
   in the PR UI. `qemu smoke (pe-threads, 4 vCPU)` red and `qemu smoke (bringup, 4 vCPU)` green localises the
   failure to the pe-threads scenario, not the boot path.
2. **A symptom cluster gets ONE investigation.** Several smoke profiles red at once usually
   share a root (a boot-path change, a hung subsystem upstream of all of them). Trace one to
   root cause before touching the others.
3. **Timeout is not a verdict — it is a mask.** A `qemu-smoke` job that hit its 480 s budget
   means "something upstream hung", not "the runner was slow". Two real bugs shipped behind
   `qemu_timeout` before being caught (both on `origin/main`): `83717fd0` — the filesystem
   could block the watchdog; `05121fe8` — a fix-journal ABBA deadlock hung the whole smoke
   matrix. Pull the `qemu-serial-log-<profile>` artifact and run
   `tools/test/boot-log-analyze.sh` on it; the last serial line before silence names the
   hung subsystem.
4. **SKIP is not PASS.** The hosted ctest suite uses `SKIP_RETURN_CODE` (see the root
   `CMakeLists.txt` and `tools/pkg/CMakeLists.txt`), so environment-limited tests report SKIP
   visibly. A green job whose log shows skips did not prove what a full pass proves — read
   the ctest summary line, not just the job color.
5. **Cancelled ≠ failed.** `cancel-in-progress: true` kills superseded runs; only investigate
   runs for the head commit.
6. **diff-boot-smoke red?** It blocks (QEMU rows A-C; the Bochs row D is advisory and never
   changes the exit code). Exit meanings: 0 converged, 1 a QEMU row failed, 2 rows passed but
   sentinel streams diverged (config-dependent behaviour — also a regression; a new
   config-dependent VALUE belongs in `filter_canonical`, a new/missing sentinel is a bug),
   3 env skip (a failure in CI). Per-row logs are always uploaded as `diff-boot-smoke-logs`.
   `clang-tidy` stays advisory.
7. **Reproduce locally before pushing a guess.** Every gate has a one-command repro (table
   above). Pushing "maybe this fixes it" burns a full CI cycle (~30 min for the smoke matrix)
   per guess.
8. **Format failures:** run the `clang-format-18` dry-run locally, then `clang-format -i` the
   listed files. Never pass `.S` files to clang-format — it mangles them as C++.
   `tools/build/wsl-clang-format-check.sh` does the same sweep from any checkout.

## release.yml — release-channels

Triggers: push to `main`, tags `v*`, and `workflow_dispatch` with inputs `source_ref`
(default `main`) and `smoke_gate` (boolean, default `false`). `permissions: contents: write`.
Concurrency group `release-channels-${{ github.ref }}` with `cancel-in-progress: false` —
publishes queue rather than cancel.

| Job id | Display name | Role |
|---|---|---|
| `build-release-assets` | `build release assets` | Builds debug + release ISOs/ELFs from the resolved `source_ref`, packages `dist/**` with SHA256SUMS |
| `build-flavor-assets` | `build flavor (<preset>)` | Builds the 4 non-default flavor presets in parallel |
| `release-smoke-gate` | `qemu smoke gate (optional)` | OPT-IN: runs only on dispatch with `smoke_gate=true`, or when repo variable `RELEASE_SMOKE_GATE == 'true'`; runs `tools/test/ctest-boot-smoke.sh` on the debug ISO |
| `flavor-smoke-gate` | `flavor smoke gate (<preset>)` | Same opt-in condition; bringup profile per flavor |
| `pre-publish-lifetime-snapshot` | `snapshot lifetime downloads` | Folds current asset download counts into the tally BEFORE assets are overwritten |
| `publish-debug-release` | `publish debug channel` | Overwrites release at tag `latest-debug` (prerelease) |
| `publish-release-release` | `publish release channel` | Overwrites release at tag `latest-release` (`make_latest: true`) |
| `publish-flavor-channels` | `publish flavor channel` | Bundles all 4 flavor ISOs into tag `latest-flavors` |

Gate semantics worth knowing before you rely on them:

- **By default (push to `main` without the repo variable set), the smoke gates are SKIPPED
  and the publish proceeds** — skipped smoke is explicitly allowed by every publish job's
  `if:`. A failed smoke gate (when it did run) blocks publish.
- A failed `pre-publish-lifetime-snapshot` does NOT block publish (`success || failure`
  accepted); it only risks losing a few download-count deltas.
- To cut a publish from an arbitrary ref with a real smoke gate:
  `workflow_dispatch` on `release-channels` with `source_ref=<ref>` and `smoke_gate=true`.

### Do not trust tags for "latest"

The rolling channels re-point `latest-debug` / `latest-release` / `latest-flavors` on every
publish, but a local clone's tags go stale (in this worktree they read 2026-04-25 /
2026-06-06). The GitHub Releases page is the source of truth for what is currently published;
`git describe`/local tag dates are not. `v*` tags are the separate, manual versioned-release
path — none currently drive the day-to-day flow.

## lifetime-downloads.yml — the stats branch

Job `update` ("update tally") runs every 30 min by cron, on dispatch, and via `workflow_call`
from both other workflows before their publish steps. It runs
`tools/release/update-lifetime-downloads.py` and pushes two files to the **`stats` branch**:
`lifetime-downloads.json` (shields.io badge envelope the README points at) and
`lifetime-downloads-state.json` (persistence). Why it exists: `overwrite_files: true` deletes
the live asset object on every publish, resetting GitHub's per-asset download counter to 0 —
so the "lifetime" badge would otherwise show a near-zero snapshot.

**`origin/stats` is a bot-owned orphan branch.** Never rebase onto it, merge it, or push to it
from a dev session; concurrent pushes are serialized by the workflow's own concurrency group.

## Provenance and maintenance

Re-synced 2026-12-19 against origin/main, HEAD
`f2cd14315`. All job ids, display names, triggers, artifacts, and gate conditions were read
directly from the three workflow files. Re-verify with:

```bash
# Workflow inventory + names/triggers
ls .github/workflows/ && grep -n '^name:\|^on:' .github/workflows/*.yml
# Job ids, display names, advisory flags, gate chains
grep -nE '^  [a-z-]+:|name:|continue-on-error|needs:' .github/workflows/build.yml
grep -nE '^  [a-z-]+:|name:|if: \|' .github/workflows/release.yml
# Smoke profile list and flavor presets
grep -nA9 'matrix:' .github/workflows/build.yml
# Local watcher + repro entrypoints still exist
ls tools/test/duetos-ciwatch.sh tools/test/profile-boot-smoke.sh tools/test/fuzz-all.sh \
   tools/test/boot-log-analyze.sh tools/test/diff-boot-smoke.sh tools/test/ctest-boot-smoke.sh \
   tools/release/update-lifetime-downloads.py
# Archaeology SHAs (on origin/main)
git log --oneline -1 83717fd0; git log --oneline -1 05121fe8
# Polling doctrine
sed -n '86,98p' wiki/tooling/Git-Workflow.md
```

Volatile facts (re-check if stale): the advisory status of `clang-tidy`
(marked "until stabilised" in its workflow comment — may be promoted to a gate), the
`RELEASE_SMOKE_GATE` repo variable's value (not readable from the tree), fuzz's 90 s budget,
and the 7-profile smoke matrix (grows as smoke profiles land in `kernel/test/smoke_profile.h`).
