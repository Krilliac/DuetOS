#!/usr/bin/env python3
"""Static contract test for FIX-dp-iommu-dma (db:s13:00..03, gm:s13:00..02,
gm:s27:00..01, FL-mm-copytouser-cow).

Verifies source-level invariants across:
  - kernel/drivers/iommu/amdvi.cpp
  - kernel/drivers/iommu/vtd.cpp
  - kernel/drivers/iommu/iommu.cpp
  - kernel/mm/dma.cpp
  - kernel/mm/frame_allocator.cpp
  - kernel/mm/paging.cpp & kernel/mm/user_pte_walk.h
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read_text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def strip_comments(code: str) -> str:
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    code = re.sub(r"//[^\n]*", "", code)
    return code


def extract_function(src: str, signature_substr: str) -> str:
    idx = src.find(signature_substr)
    if idx < 0:
        raise AssertionError(f"missing function {signature_substr!r}")
    brace = src.find("{", idx)
    if brace < 0:
        raise AssertionError(f"missing body for {signature_substr!r}")
    depth = 0
    for pos in range(brace, len(src)):
        ch = src[pos]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return strip_comments(src[idx : pos + 1])
    raise AssertionError(f"unterminated body for {signature_substr!r}")


def check_amdvi() -> None:
    src = read_text("kernel/drivers/iommu/amdvi.cpp")
    # db:s13:00 / gm:s13:00: per-unit command lock, atomic batch submission,
    # monotonic completion cookie, memory fence before CmdTail.
    for token in (
        "g_cmd_unit_locks[kMaxAmdViIommus]",
        "SubmitCommandBatchLocked",
        "NextCompletionCookie()",
        'asm volatile("mfence" ::: "memory")',
        "AmdViFlushAllInterruptTablesChecked",
    ):
        assert token in src, f"amdvi.cpp missing {token!r}"

    batch_fn = extract_function(src, "SubmitCommandBatchLocked(")
    # gm:s13:01: W1C clear Status.ComWaitInt BEFORE ringing kRegCmdTail, and
    # never OR store_done with Status.ComWaitInt.
    clear_pos = batch_fn.find("WriteReg64(mmio, kRegStatus, kStatusComWaitInt)")
    tail_pos = batch_fn.find("WriteReg64(mmio, kRegCmdTail")
    assert 0 <= clear_pos < tail_pos, "amdvi.cpp must clear kStatusComWaitInt before kRegCmdTail"
    assert "store_done || int_done" not in src, "amdvi.cpp must not OR store_done with Status.ComWaitInt"

    # gm:s13:02: !info.ia_sup must invalidate every DTE and every domain, not
    # fall back to AmdViCompletePaging(info, 0u, kAmdViDefaultDomainId, ...).
    inv_fn = extract_function(src, "AmdViInvalidateAfterEnable(")
    assert "AmdViCompletePaging(info, 0u" not in inv_fn, "amdvi.cpp !ia_sup must not only flush devid 0 / dom 1"
    assert "dte_entries" in inv_fn and "0xFFFFu" in inv_fn, "amdvi.cpp !ia_sup must cover all dte_entries and 65536 domains"

    # db:s13:02: skipped unit accounting and rollback in AmdViProgramAndEnable.
    assert "AmdViSkippedUnitCount()" in src, "amdvi.cpp missing AmdViSkippedUnitCount()"
    prog_fn = extract_function(src, "AmdViProgramAndEnable()")
    assert "AmdViDisableOnMmio(g_iommus[j]" in prog_fn, "AmdViProgramAndEnable must roll back units 0..i-1 on error"


def check_vtd() -> None:
    src = read_text("kernel/drivers/iommu/vtd.cpp")
    assert "VtdSkippedUnitCount()" in src, "vtd.cpp missing VtdSkippedUnitCount()"
    init_fn = extract_function(src, "VtdInit()")
    assert "++g_skipped_units" in init_fn, "VtdInit must count skipped DRHD units"
    prog_fn = extract_function(src, "VtdProgramAndEnable()")
    assert "VtdDisableTranslationOnMmio(g_iommus[j]" in prog_fn, "VtdProgramAndEnable must roll back units 0..i-1"


def check_iommu() -> None:
    src = read_text("kernel/drivers/iommu/iommu.cpp")
    # db:s13:02: IommuEnableAtBoot enforces IommuApplyUnitCoverageVerdict before enabling.
    en_fn = extract_function(src, "IommuEnableAtBoot()")
    cov_pos = en_fn.find("IommuApplyUnitCoverageVerdict(")
    vtd_pos = en_fn.find("VtdProgramAndEnable()")
    assert 0 <= cov_pos < vtd_pos, "IommuEnableAtBoot must check IommuApplyUnitCoverageVerdict before enabling"

    # db:s13:01: boot-time IommuAssignLegacyIdentityDevices no longer auto-grants.
    leg_fn = extract_function(src, "IommuAssignLegacyIdentityDevices()")
    assert "VtdAssignLegacyIdentity" not in leg_fn and "AmdViAssignLegacyIdentity" not in leg_fn, (
        "IommuAssignLegacyIdentityDevices must not auto-grant legacy identity at boot"
    )
    req_fn = extract_function(src, "IommuRequestLegacyIdentity(")
    assert "IommuLegacyIdentityDriverAllowed(" in req_fn, "IommuRequestLegacyIdentity must check driver allow-list"

    # db:s13:03: DmaOpsAttach fences alias siblings BEFORE creating alias_domain.
    att_fn = extract_function(src, "DmaOpsAttach(")
    fence_pos = att_fn.find("FenceAliasSiblings(")
    alias_create_pos = att_fn.find("IommuCreateDeviceDomain(segment, static_cast<u8>(alias_bdf >> 8u)")
    assert 0 <= fence_pos < alias_create_pos, "DmaOpsAttach must call FenceAliasSiblings before creating alias_domain"

    # db:s13:00: AMD IRT alloc/free check flush errors.
    alloc_fn = extract_function(src, "IommuAllocIntrRemapEntry(")
    assert "AmdViFlushAllInterruptTablesChecked(" in alloc_fn, "IommuAllocIntrRemapEntry must check AMD IRT flush"
    free_fn = extract_function(src, "IommuFreeIntrRemapEntry(")
    assert "AmdViFlushAllInterruptTablesChecked(" in free_fn, "IommuFreeIntrRemapEntry must check AMD IRT flush"


def check_dma() -> None:
    src = read_text("kernel/mm/dma.cpp")
    assert "g_dma_slot_in_flight[kDmaMaxDevices]" in src, "dma.cpp missing per-slot in-flight counter"
    assert "g_dma_slot_gen[kDmaMaxDevices]" in src, "dma.cpp missing per-slot generation counter"
    det_fn = extract_function(src, "void DmaDeviceDetach(")
    wait_pos = det_fn.find("g_dma_slot_in_flight[dev_idx] == 0u")
    ops_det_pos = det_fn.find("ops->detach(domain)")
    assert 0 <= wait_pos < ops_det_pos, "DmaDeviceDetach must drain in-flight ops before ops->detach"
    map_fn = extract_function(src, "DmaMapRange(DmaDevice& dev,")
    assert "g_dma_slot_gen[dev_idx] != gen" in map_fn, "DmaMapRange must check slot generation on lock re-entry"


def check_frame_allocator() -> None:
    src = read_text("kernel/mm/frame_allocator.cpp")
    assert "FrameCountCeil(" in src, "frame_allocator.cpp missing overflow-free FrameCountCeil"
    res_fn = extract_function(src, "ReserveRange(")
    assert "(end_phys + kPageSize - 1)" not in res_fn, "ReserveRange still has unchecked + kPageSize - 1"
    numa_fn = extract_function(src, "FrameAllocatorBuildNumaRanges()")
    assert "(r.base + r.length + kPageSize - 1)" not in numa_fn, "FrameAllocatorBuildNumaRanges still has unchecked wrap"
    avail_fn = extract_function(src, "FreeAvailableMmapEntry(")
    assert "(entry.base_addr + kPageSize - 1)" not in avail_fn, "FreeAvailableMmapEntry still has unchecked wrap"


def check_copytouser_cow() -> None:
    walk_src = read_text("kernel/mm/user_pte_walk.h")
    assert "kPteUserCow = 1ULL << 11" in walk_src, "user_pte_walk.h missing kPteUserCow"
    assert "UserRangePrepareWrite(" in walk_src, "user_pte_walk.h missing UserRangePrepareWrite"
    paging_src = read_text("kernel/mm/paging.cpp")
    ctu_fn = extract_function(paging_src, "CopyToUser(")
    assert "UserRangePrepareWrite(" in ctu_fn, "CopyToUser must use UserRangePrepareWrite"
    assert "UserPageFaultTryResolve(" in ctu_fn, "CopyToUser must resolve CoW via UserPageFaultTryResolve"
    # Verify no unguarded IsUserRangeAccessible(dst_addr, len, true) left in CopyToUser.
    assert not re.search(r"IsUserRangeAccessible\s*\(", ctu_fn), "CopyToUser must not bypass CoW pre-resolution"


def main() -> int:
    check_amdvi()
    check_vtd()
    check_iommu()
    check_dma()
    check_frame_allocator()
    check_copytouser_cow()
    print("[dp-iommu-dma-contract] PASS (all 10 findings pinned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
