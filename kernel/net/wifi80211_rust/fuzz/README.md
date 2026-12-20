# `duetos_wifi80211` — cargo-fuzz harness

Fuzzes the memory-safe Rust 802.11 management-frame walker
(`kernel/net/wifi80211_rust/`, crate `duetos_wifi80211`) directly,
through its 4 public FFI entry points — the same functions
`kernel/net/wireless/beacon.cpp::BeaconParse` calls into. See
[`tests/fuzz/README.md`](../../../../tests/fuzz/README.md) for why
these are the DuetOS parsers worth fuzzing (on-air, attacker-controlled
bytes) and what this style of harness will/won't catch; that file also
indexes every other fuzzer in the tree. This crate is the one exception
to that directory's C++/libFuzzer harnesses: `beacon.cpp` has no raw-byte
parsing left in it to fuzz (it's a thin FFI caller), so this crate is
fuzzed with idiomatic `cargo fuzz` instead of a `tests/fuzz/fuzz_*.cpp`
driver.

## What's covered

| Target | FFI entry point | Parses |
|--------|------------------|--------|
| `fuzz_frame_header` | `duetos_wifi80211_parse_frame_header` | 24-byte MAC header (frame control, addresses, sequence control); rejects extension frames |
| `fuzz_beacon_body` | `duetos_wifi80211_parse_beacon_body` | Beacon / Probe Response fixed 12-byte prefix (timestamp, interval, capability info) |
| `fuzz_ie` | `duetos_wifi80211_parse_ie` | One Information-Element tag/length/payload step of the IE-list walker (first native-pointer-width input bytes select the start offset; see the target's source comment) |
| `fuzz_country_ie` | `duetos_wifi80211_parse_country_ie` | 802.11d Country IE payload: alpha2 + environment + up to 16 sub-band triplets |

EAPOL-Key frames are parsed in C++ (`kernel/net/wireless/eapol.cpp::EapolKeyParse`) and fuzzed by
`tests/fuzz/fuzz_eapol.cpp`, not by this crate.

Each target links the real `duetos_wifi80211` crate, so a Rust panic
(index/overflow) surfaces as a libFuzzer crash, same as every other
Rust-backed harness in `tests/fuzz/`.

## Build and run

```bash
# One-time host tool install (not part of the repo or workspace; run it
# from outside the repo tree):
cargo install cargo-fuzz --locked --version 0.12.0

# Build, replay the checked-in corpus, fuzz every target 30 s each:
tools/test/fuzz-rust-wifi80211.sh          # from the repo root
CARGO_FUZZ_SECONDS=60 tools/test/fuzz-rust-wifi80211.sh

# Regenerate the checked-in synthetic corpus seeds:
python3 kernel/net/wifi80211_rust/fuzz/seeds/gen_seeds.py
```

The pinned `nightly-2026-01-15` toolchain (repo-root
`rust-toolchain.toml`) satisfies `cargo fuzz`'s nightly requirement
(ASan/libFuzzer instrumentation needs unstable `-Z sanitizer=address`)
without any extra `+nightly` selector.

## Run it: `tools/test/fuzz-rust-wifi80211.sh`

Do not run `cargo fuzz` directly inside the repo tree. The repo-root
`.cargo/config.toml` pins `unstable.build-std = ["core", "alloc"]`
for the kernel target, and cargo merges list-valued config across
every ancestor directory, so no nested config can clear it. An in-tree
`cargo fuzz build` rebuilds `core`/`alloc`/`std` for the sanitizer
target and fails in `compiler_builtins`. The driver script copies the
crate and this directory into a scratch directory with a standalone
manifest (where no repo-root config applies), builds all four targets,
replays the checked-in corpus (`-runs=0`) and fuzzes each target for
`CARGO_FUZZ_SECONDS` (default 30). It needs `cargo-fuzz` on `PATH`
(`cargo install cargo-fuzz --locked --version 0.12.0`, run from outside
the repo tree).

## CI

The `fuzz` job in `.github/workflows/build.yml` installs cargo-fuzz and
runs that script: build, corpus replay and 30 s per target. A failing
target's artifacts are uploaded in the `fuzz-crashes` artifact
(`wifi80211-fuzz-artifacts/`).

## Reproducing a crash

Set `CARGO_FUZZ_ARTIFACTS=<dir>` when running the script to keep the
crash inputs (CI uploads them as `wifi80211-fuzz-artifacts/`). The script
deletes its own scratch copy on exit, so make one by hand to replay a
crash: copy `kernel/net/wifi80211_rust/src` and
`kernel/net/wifi80211_rust/fuzz` into a new directory outside the repo
(drop `fuzz/.cargo`, `fuzz/target` and `fuzz/artifacts`), write next to
them the standalone `Cargo.toml` that `tools/test/fuzz-rust-wifi80211.sh`
writes (its `[package]` and `[lib]` block), set `RUSTUP_TOOLCHAIN` to the
`channel` in `rust-toolchain.toml`, then from that copy's `fuzz/`
directory run:

```bash
cargo fuzz run fuzz_ie artifacts/fuzz_ie/crash-<sha1>
```
