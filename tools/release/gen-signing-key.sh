#!/usr/bin/env bash
# gen-signing-key.sh - generate an Ed25519 release signing seed OUTSIDE the repo.
#
# Usage: tools/release/gen-signing-key.sh <seed-file-outside-repo> <update|package> [key-id-16hex]
# Writes the 32-byte seed (64 hex chars, mode 600) to <seed-file>, refuses a path
# inside the repo or an existing file, and prints the public-key line to give the
# build: put it in the file named by -DDUETOS_RELEASE_KEYS_FILE=<file>.
# CI gets only that public line, never the seed. Keep release seeds offline.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
seed_file="${1:-}"
domain="${2:-}"
key_id="${3:-}"
if [[ -z "${seed_file}" || ( "${domain}" != update && "${domain}" != package ) ]]; then
    echo "usage: $0 <seed-file-outside-repo> <update|package> [key-id-16hex]" >&2
    exit 2
fi
seed_dir="$(cd "$(dirname "${seed_file}")" 2>/dev/null && pwd -P)" || { echo "error: directory of ${seed_file} does not exist" >&2; exit 2; }
case "${seed_dir}/" in
    "${ROOT}/"*) echo "error: the seed must live outside the repository (${ROOT})" >&2; exit 2 ;;
esac
[[ ! -e "${seed_file}" ]] || { echo "error: ${seed_file} already exists; refusing to overwrite a key" >&2; exit 2; }
umask 077
head -c 32 /dev/urandom | od -An -vtx1 | tr -d ' \n' >"${seed_file}"
if [[ -z "${key_id}" ]]; then
    key_id="$(head -c 8 /dev/urandom | od -An -vtx1 | tr -d ' \n')"
fi
python3 "${HERE}/make-dupk.py" pubkey "${seed_file}" "${key_id}" "${domain}"
echo "seed written to ${seed_file}; publish only the line above" >&2
