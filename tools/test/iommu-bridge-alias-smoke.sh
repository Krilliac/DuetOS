#!/usr/bin/env bash
# tools/test/iommu-bridge-alias-smoke.sh -- CI leg for the iommu=strict
# requester-id alias path (drivers-misc:iommu-bridge-alias).
#
# Runs iommu-smoke.sh with IOMMU_STRICT=1 IOMMU_BRIDGE_ALIAS=1 (intel-iommu):
# virtio-rng sits on the conventional bus of a pcie-pci-bridge, so its DMA
# reaches the IOMMU with the bridge's alias id (secondary bus, 00.0). The
# strict checks then require the per-device domain lines, the
# `[iommu] alias bdf=.. for bdf=.. driver=virtio-rng` line, no alias or
# topology refusal, no DMA fault, and an MSI-X re-map self-test that checked
# at least one table. The plain iommu-smoke.sh CI leg runs the non-strict
# decode path only, so without this leg the alias proof would stay manual.
#
# Environment: everything iommu-smoke.sh accepts (DUETOS_PRESET, DUETOS_TIMEOUT,
# IOMMU_FAULT_PROBE, ...); IOMMU_STRICT and IOMMU_BRIDGE_ALIAS are forced.
# Exit codes: those of iommu-smoke.sh (0 pass, 1 fail, 2 environment skip).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export IOMMU_STRICT=1
export IOMMU_BRIDGE_ALIAS=1
exec bash "${here}/iommu-smoke.sh" "$@"
