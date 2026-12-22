#!/usr/bin/env bash
# tools/test/iommu-root-bus-smoke.sh -- CI leg for requester-id aliases on a
# machine with two PCI root buses under iommu=strict (LG-14).
#
# Runs iommu-smoke.sh with IOMMU_STRICT=1 IOMMU_BRIDGE_ALIAS=1 IOMMU_ROOT_BUS=1
# (intel-iommu): a pxb-pcie host bridge starts at bus 0x20 and carries
# virtio-balloon (root port) and virtio-rng (pcie-pci-bridge). The kernel must
# read both root buses from the ACPI namespace, and the check that stops a
# bridge from claiming another root bus must refuse none of the real bridges.
# The forged claim itself needs a hostile device, which QEMU has not got:
# tests/host/test_pci_dma_alias.cpp covers it.
#
# Environment and exit codes: those of iommu-smoke.sh (0 pass, 1 fail, 2
# environment skip); the three variables above are forced.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export IOMMU_STRICT=1
export IOMMU_BRIDGE_ALIAS=1
export IOMMU_ROOT_BUS=1
exec bash "${here}/iommu-smoke.sh" "$@"
