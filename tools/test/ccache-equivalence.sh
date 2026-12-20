#!/usr/bin/env bash
#
# ccache-equivalence.sh - prove ccache-wrapped DuetOS builds (cold and warm)
# are byte-identical to an uncached build. Proof rig for the CI build cache
# (.github/actions/build-cache).
#
#   A1, A2  ccache disabled           (reproducibility control)
#   B       ccache on, empty cache    (wrapper must not change output)
#   C       ccache on, warm cache     (hits must not change output)
#
# USAGE: tools/test/ccache-equivalence.sh [preset]   (default x86_64-release)
# ENV:   DUETOS_CCEQ_DIR scratch binary dir (default build/ccache-eq-<preset>)
# EXIT:  0 B == C == A1
#        1 B or C differs from A1 (ccache changes the kernel), or a build failed
#        2 inconclusive: A1 != A2 (build not reproducible) or zero warm hits
#        3 prerequisite missing

set -euo pipefail
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
PRESET="${1:-x86_64-release}"
BIN_DIR="${DUETOS_CCEQ_DIR:-${REPO_ROOT}/build/ccache-eq-${PRESET}}"
LOG="${BIN_DIR}.log"
mkdir -p "$(dirname "${LOG}")"

for tool in ccache cmake sha256sum; do
    command -v "${tool}" >/dev/null 2>&1 || { echo "SKIP: ${tool} not installed" >&2; exit 3; }
done

CC_DIR="$(mktemp -d)"
trap 'rm -rf "${CC_DIR}"' EXIT
export CCACHE_DIR="${CC_DIR}"
unset CCACHE_BASEDIR   # base_dir rewrites compiler-visible paths; never use it here
# The top-level CMakeLists embeds string(TIMESTAMP ...) in the kernel build-info
# header; CMake honours SOURCE_DATE_EPOCH there, so pin it or no two builds of the
# same tree are ever byte-identical and the rig is always inconclusive (exit 2).
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1700000000}"
export CMAKE_C_COMPILER_LAUNCHER=ccache
export CMAKE_CXX_COMPILER_LAUNCHER=ccache

build_hash() {
    rm -rf "${BIN_DIR}"
    if ! (cd "${REPO_ROOT}" && cmake --preset "${PRESET}" -B "${BIN_DIR}" && \
          cmake --build "${BIN_DIR}" --parallel "$(nproc)") >"${LOG}" 2>&1; then
        tail -40 "${LOG}" >&2
        echo "[cceq] build failed (log: ${LOG})" >&2
        exit 1
    fi
    sha256sum "${BIN_DIR}/kernel/duetos-kernel.elf" | cut -d' ' -f1
}

echo "[cceq] A1: uncached (${PRESET})"
A1="$(CCACHE_DISABLE=1 build_hash)"
echo "[cceq] A2: uncached again (reproducibility control)"
A2="$(CCACHE_DISABLE=1 build_hash)"
ccache --zero-stats >/dev/null
echo "[cceq] B: ccache cold"
B="$(build_hash)"
ccache --zero-stats >/dev/null
echo "[cceq] C: ccache warm"
C="$(build_hash)"
hits="$(ccache --print-stats | awk -F'\t' '$1=="direct_cache_hit"||$1=="preprocessed_cache_hit"{s+=$2} END{print s+0}')"

printf '[cceq] A1=%s\n[cceq] A2=%s\n[cceq] B=%s\n[cceq] C=%s\n[cceq] warm hits=%s\n' "${A1}" "${A2}" "${B}" "${C}" "${hits}"
if [[ "${A1}" != "${A2}" ]]; then
    echo "[cceq] INCONCLUSIVE: two uncached builds differ; the build is not reproducible"
    exit 2
fi
if [[ "${B}" != "${A1}" ]]; then
    echo "[cceq] FAIL: compiling through ccache (cold) changes the kernel"
    exit 1
fi
if [[ "${hits}" -eq 0 ]]; then
    echo "[cceq] INCONCLUSIVE: warm build recorded zero cache hits"
    exit 2
fi
if [[ "${C}" != "${A1}" ]]; then
    echo "[cceq] FAIL: ccache-warm kernel differs from the uncached kernel"
    exit 1
fi
echo "[cceq] PASS: cold and warm ccache kernels are byte-identical to the uncached kernel"
