#!/usr/bin/env bash
# tools/test/iommu-fault-probe-smoke.sh -- CI leg for the DMA isolation proof
# under intel-iommu `iommu=strict` (DP-20 fault probe).
#
# Runs iommu-smoke.sh with IOMMU_STRICT=1 IOMMU_FAULT_PROBE=1 (intel-iommu):
# the AHCI driver issues one IDENTIFY into a frame its domain does not map and
# the smoke requires `[dma-fault-probe] PASS` (write blocked, frame unchanged)
# plus an `[iommu] DMA fault` line in the probe's frame, and no other fault.
# The plain iommu-smoke.sh CI leg runs the non-strict decode path only, so
# without this leg the enforcement proof would stay manual.
#
# GAP: the AMD strict and AMD fault-probe legs are not CI legs. QEMU's
# amd-iommu translates emulated-device DMA only with `dma-remap=on` (QEMU
# 10.2+) and encodes the fault address correctly only from 11.2; run them by
# hand (IOMMU_VENDOR=amd IOMMU_STRICT=1 IOMMU_FAULT_PROBE=1) until the CI
# runner's QEMU is that new.
#
# Environment: everything iommu-smoke.sh accepts (DUETOS_PRESET, DUETOS_TIMEOUT,
# ...); IOMMU_STRICT and IOMMU_FAULT_PROBE are forced.
# Exit codes: those of iommu-smoke.sh (0 pass, 1 fail, 2 environment skip).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export IOMMU_STRICT=1
export IOMMU_FAULT_PROBE=1
exec bash "${here}/iommu-smoke.sh" "$@"
