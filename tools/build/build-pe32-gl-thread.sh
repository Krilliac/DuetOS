#!/usr/bin/env bash
# tools/build/build-pe32-gl-thread.sh
#
# Builds userland/apps/pe32_gl_thread (OpenGL contexts and threads from
# an i386 PE32 program) and embeds it as a C header. Same toolchain as
# pe32_wait, so the same script does the work.
#
# Usage:
#     build-pe32-gl-thread.sh <repo_root> <out_header>
#
# Invoked from kernel/CMakeLists.txt via duetos_embed_blob.

set -euo pipefail

if [[ $# -ne 2 ]]; then
    echo "usage: $0 <repo_root> <out_header>" >&2
    exit 2
fi

exec "$1/tools/build/build-pe32-wait.sh" "$1" "$2" pe32_gl_thread kBinPe32GlThreadBytes
