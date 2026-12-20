#!/usr/bin/env bash
#
# build-seh-try-ucrt-pe.sh — seh_try_ucrt_pe.exe: the seh_try_pe source
# with __C_specific_handler bound from ucrtbase.dll (its PE forwarder to
# ntdll's walker). See build-seh-try-pe.sh (SEH_TRY_VARIANT=ucrt).
#
# Usage: build-seh-try-ucrt-pe.sh <repo_root> <out_header>
set -euo pipefail
SEH_TRY_VARIANT=ucrt exec bash "$(dirname "${BASH_SOURCE[0]}")/build-seh-try-pe.sh" "$@"
