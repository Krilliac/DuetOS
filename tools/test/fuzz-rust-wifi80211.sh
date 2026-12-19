#!/usr/bin/env bash
# tools/test/fuzz-rust-wifi80211.sh -- build and run the duetos_wifi80211
# cargo-fuzz targets (kernel/net/wifi80211_rust/fuzz).
#
# Why a scratch copy: the repo-root /.cargo/config.toml pins
# build.target = x86_64-unknown-none and unstable.build-std = [core, alloc].
# Cargo merges list-valued config across every ancestor directory, so no
# nested config can clear it, and an in-tree `cargo fuzz build` tries to
# rebuild core/alloc/std for the sanitizer target and dies in
# compiler_builtins. The crate is therefore copied out of the tree with a
# standalone manifest (workspace-inherited keys removed), where no
# repo-root config applies.
#
# Steps: build every target, replay the checked-in corpus (-runs=0, fails
# on a crash), then fuzz each target for CARGO_FUZZ_SECONDS (default 30).
# Needs cargo-fuzz on PATH. The pinned toolchain from rust-toolchain.toml
# is exported as RUSTUP_TOOLCHAIN (the scratch dir has no toolchain file).
#
# Env: CARGO_FUZZ_SECONDS (30), CARGO_FUZZ_ARTIFACTS (dir to copy crash
# artifacts into on exit, default none), EXPECTED_TARGETS (4).
#
# Exit: 0 all targets pass, 1 failure (build, replay, crash, wrong target
# count), 2 prerequisite missing.
set -uo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
SRC="${REPO_ROOT}/kernel/net/wifi80211_rust"
EXPECTED_TARGETS="${EXPECTED_TARGETS:-4}"
SECONDS_PER_TARGET="${CARGO_FUZZ_SECONDS:-30}"

if [[ -z "${RUSTUP_TOOLCHAIN:-}" && -f "${REPO_ROOT}/rust-toolchain.toml" ]]; then
    RUSTUP_TOOLCHAIN="$(awk -F'"' '/^channel = /{print $2}' "${REPO_ROOT}/rust-toolchain.toml")"
    export RUSTUP_TOOLCHAIN
fi
if ! cargo fuzz --version >/dev/null 2>&1; then
    echo "fuzz-rust-wifi80211.sh: cargo-fuzz is not installed (cargo install cargo-fuzz --locked --version 0.12.0)" >&2
    exit 2
fi

WORK="$(mktemp -d)"
cleanup() {
    if [[ -n "${CARGO_FUZZ_ARTIFACTS:-}" && -d "${WORK}/wifi80211_rust/fuzz/artifacts" ]]; then
        mkdir -p "${CARGO_FUZZ_ARTIFACTS}"
        cp -R "${WORK}/wifi80211_rust/fuzz/artifacts/." "${CARGO_FUZZ_ARTIFACTS}/" 2>/dev/null || true
    fi
    rm -rf "${WORK}"
}
trap cleanup EXIT
# A signal-killed run (CI cancel, timeout) still runs cleanup, so crash
# artifacts are copied out.
trap 'exit 143' TERM INT HUP

CRATE="${WORK}/wifi80211_rust"
mkdir -p "${CRATE}"
cp -R "${SRC}/src" "${CRATE}/src"
cp -R "${SRC}/fuzz" "${CRATE}/fuzz"
rm -rf "${CRATE}/fuzz/.cargo" "${CRATE}/fuzz/target" "${CRATE}/fuzz/artifacts"

# Standalone manifest: drop workspace-inherited keys and the [lints] table.
# The version comes from the real Cargo.toml so a bump stays in sync. The
# crate's [dependencies] are not copied (it has none); adding one needs the
# same entry here, and the build fails loudly until it is added.
PKG_VERSION="$(awk -F'"' '/^version = /{print $2; exit}' "${SRC}/Cargo.toml")"
if [[ -z "${PKG_VERSION}" ]]; then
    echo "fuzz-rust-wifi80211.sh: no literal version in ${SRC}/Cargo.toml" >&2
    exit 1
fi
if grep -q '^\[dependencies\]' "${SRC}/Cargo.toml"; then
    echo "fuzz-rust-wifi80211.sh: ${SRC}/Cargo.toml has [dependencies]; copy them into the scratch manifest" >&2
    exit 1
fi
{
    printf '[package]\nname = "duetos_wifi80211"\nversion = "%s"\nedition = "2021"\npublish = false\n\n' "${PKG_VERSION}"
    printf '[lib]\nname = "duetos_wifi80211"\ncrate-type = ["rlib"]\n'
} >"${CRATE}/Cargo.toml"

cd "${CRATE}/fuzz" || exit 1
rc=0

# cargo-fuzz has no --locked flag; fail instead of letting cargo rewrite
# the checked-in fuzz/Cargo.lock.
cargo metadata --locked --format-version 1 >/dev/null || {
    echo "fuzz-rust-wifi80211.sh: fuzz/Cargo.lock is out of date (cargo metadata --locked failed)" >&2
    exit 1
}

cargo fuzz build || { echo "fuzz-rust-wifi80211.sh: cargo fuzz build failed" >&2; exit 1; }

mapfile -t targets < <(cargo fuzz list)
if [[ "${#targets[@]}" -ne "${EXPECTED_TARGETS}" ]]; then
    echo "fuzz-rust-wifi80211.sh: expected ${EXPECTED_TARGETS} cargo-fuzz targets, got ${#targets[@]}" >&2
    exit 1
fi

for t in "${targets[@]}"; do
    mkdir -p "corpus/${t}"
    echo "==> ${t}: replay"
    if ! cargo fuzz run "${t}" "corpus/${t}" -- -runs=0; then
        echo "fuzz-rust-wifi80211.sh: ${t} replay failed" >&2
        rc=1
        continue
    fi
    echo "==> ${t}: fuzz ${SECONDS_PER_TARGET}s"
    if ! cargo fuzz run "${t}" "corpus/${t}" -- -max_total_time="${SECONDS_PER_TARGET}" -timeout=20; then
        echo "fuzz-rust-wifi80211.sh: ${t} found a failure" >&2
        rc=1
    fi
done

printf '\nfuzz-rust-wifi80211.sh: %d target(s), rc=%d\n' "${#targets[@]}" "${rc}"
exit "${rc}"
