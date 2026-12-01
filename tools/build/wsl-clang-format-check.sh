#!/usr/bin/env bash
# Run clang-format --dry-run over the whole kernel + userland and
# emit a list of files with violations. Helper for the
# result-checks-and-guards session's pre-push signal sweep.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

CLANG_FORMAT_BIN="${CLANG_FORMAT:-}"
if [[ -z "${CLANG_FORMAT_BIN}" ]]; then
    if command -v clang-format-18 >/dev/null 2>&1; then
        CLANG_FORMAT_BIN="clang-format-18"
    else
        CLANG_FORMAT_BIN="clang-format"
    fi
fi

find kernel userland \( -name '*.h' -o -name '*.hpp' -o -name '*.c' -o -name '*.cpp' \) -print0 \
  | xargs -0 "${CLANG_FORMAT_BIN}" --dry-run --Werror 2>&1 \
  | { grep 'error: code should be clang-formatted' || true; } \
  | awk -F: '{print $1}' \
  | sort -u
