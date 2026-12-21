#!/usr/bin/env bash
# Early-boot hot-unplug leg for USB mass storage (wraps usb-msc-smoke.sh with
# MSC_EARLY_UNPLUG=1 so CI exercises the in-flight early removal path).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec env MSC_EARLY_UNPLUG=1 "${SCRIPT_DIR}/usb-msc-smoke.sh" "$@"
