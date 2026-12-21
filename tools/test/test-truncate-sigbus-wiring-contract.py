#!/usr/bin/env python3
"""Contract test for L11 Commit 7 (B22: truncate -> SIGBUS past-EOF page
revocation, callback decoupling, lock-order safety, and truncate_seq TOCTOU)."""

import pathlib
import sys

ROOT = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[2]


def read_text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def main() -> int:
    pc_h = read_text("kernel/mm/page_cache.h")
    pc_cpp = read_text("kernel/mm/page_cache.cpp")
    as_h = read_text("kernel/mm/address_space.h")
    as_cpp = read_text("kernel/mm/address_space.cpp")
    cow_h = read_text("kernel/mm/cow.h")

    failures: list[str] = []

    def require(text: str, needle: str, label: str) -> None:
        if needle not in text:
            failures.append(f"MISSING {label}: {needle!r}")

    def forbid(text: str, needle: str, label: str) -> None:
        if needle in text:
            failures.append(f"FORBIDDEN {label}: {needle!r}")

    def body_of(src: str, signature: str):
        start = src.find(signature)
        if start < 0:
            return None
        brace = src.find("{", start)
        if brace < 0:
            return None
        depth = 0
        for i in range(brace, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    return src[brace : i + 1]
        return None

    # 1. Decoupled callback & subscription API in page_cache.{h,cpp} (no address_space/proc include!)
    require(pc_h, "struct PageCacheMappingCallbacks", "page_cache.h mapping callbacks struct")
    require(pc_h, "void PageCacheSetMappingCallbacks(", "page_cache.h set mapping callbacks")
    require(pc_h, "bool PageCacheSubscribeMapping(", "page_cache.h subscribe API")
    require(pc_h, "void PageCacheUnsubscribeMapping(", "page_cache.h unsubscribe API")
    require(pc_h, "u64 PageCacheFileTruncateSeq(", "page_cache.h truncate_seq reader")
    require(pc_h, "PageCacheGetStatus PageCacheGetPageWithSeq(", "page_cache.h GetPageWithSeq")
    require(pc_h, "void PageCacheDropIdlePastEof(", "page_cache.h PageCacheDropIdlePastEof")
    forbid(pc_cpp, "address_space.h", "page_cache.cpp must stay decoupled from address_space.h")
    forbid(pc_cpp, "proc/process.h", "page_cache.cpp must stay decoupled from proc/process.h")
    forbid(pc_cpp, "GAP: pages wholly past the new end that a mapping still holds", "stale B22 GAP removed")

    # 2. Truncate revocation (B2 allocation-free stack batching + last_revoked_seq + I11b open guard)
    trunc_fn = body_of(pc_cpp, "void PageCacheNoteFileTruncate(")
    if trunc_fn is None:
        failures.append("MISSING page_cache.cpp PageCacheNoteFileTruncate body")
    else:
        require(trunc_fn, "__atomic_add_fetch(&file->truncate_seq, 1u, __ATOMIC_ACQ_REL)", "shrink bumps truncate_seq")
        require(trunc_fn, "sub.last_revoked_seq", "allocation-free per-subscriber revocation cursor (B2)")
        require(trunc_fn, "cb.try_retain(sub.owner)", "truncate retains live owners via TryRetain")
        require(trunc_fn, "cb.revoke_past_eof(batch[i], pinned_file, revoke_first_past_eof);", "truncate revokes past-EOF outside CacheLock")
        require(trunc_fn, "DropIdlePastEofSlotsPinned(pinned_file);", "truncate drops newly-idle past-EOF slots in batches")
        require(trunc_fn, "DropTeardownPin(pinned_file);", "truncate drops teardown pin")
        forbid(trunc_fn, "KMalloc(", "PageCacheNoteFileTruncate must be allocation-free / OOM-immune (B2)")
    require(pc_cpp, "KFree(file->subscribers);", "TeardownPinned frees subscribers array")
    require(
        pc_cpp,
        "__atomic_load_n(&existing->truncate_seq, __ATOMIC_ACQUIRE) == 0u",
        "PageCacheFileOpen must not raise cached EOF from stale snapshot after truncate (I11b)",
    )

    # 3. Explicit file-cache PTE provenance (B1), fork-vs-truncate sweep (B3), deferred lease revoke (I11a)
    require(cow_h, "inline constexpr u64 kPageUserFileBacked = 1ULL << 55;", "cow.h kPageUserFileBacked PTE provenance bit (B1)")
    require(as_h, "bool AddressSpaceTryRetain(AddressSpace* as);", "address_space.h TryRetain")
    require(as_h, "void AddressSpaceRevokeTruncatedFilePages(", "address_space.h RevokeTruncatedFilePages")
    require(as_cpp, "EnsurePageCacheMappingCallbacksRegistered();", "address_space.cpp registers callbacks")
    require(as_cpp, "flags |= kPageUserFileBacked;", "fault sets kPageUserFileBacked provenance (B1)")
    require(as_cpp, "PageCacheGetPageWithSeq(snap.file, index, shared, &frame, &cached, &trunc_seq);", "fault captures truncate_seq")
    require(as_cpp, "PageCacheFileTruncateSeq(snap.file) != trunc_seq", "fault rejects stale frame on racing truncate")
    require(as_cpp, "PageCacheSubscribeMapping(file, as)", "AddressSpaceMapFileRange subscribes")
    require(as_cpp, "PageCacheSubscribeMapping(vmas[n].file, child)", "CopyFileVmasForFork subscribes child")
    require(as_cpp, "PageCacheSubscribeMapping(upper.file, as)", "SplitFileVmasAtMutationLocked subscribes split")
    require(as_cpp, "PageCacheUnsubscribeMapping(to_drop[i], as);", "AddressSpaceUnmapFileRange unsubscribes")
    require(as_cpp, "PageCacheUnsubscribeMapping(vmas[i].file, owner);", "ReleaseDetachedFileVmas unsubscribes before KFree")
    require(as_cpp, "if ((pte & kPageUserFileBacked) == 0)", "RevokeTruncatedFilePages uses kPageUserFileBacked provenance (B1)")
    forbid(as_cpp, "is_private_cow_copy", "old broken EverWritable && !Cow heuristic must stay removed (B1)")
    require(as_cpp, "RangeOverlapsWriteLeaseMarkDeferred(as, cand_va, cand_va + kPageSize)", "write-leased skip latches deferred_truncate_revoke (I11a)")
    require(as_cpp, "RevokeDeferredTruncatedFilePages(as);", "AddressSpaceReleaseWriteLease completes deferred revocation (I11a)")

    copy_vmas_fn = body_of(as_cpp, "bool CopyFileVmasForFork(")
    if copy_vmas_fn is None:
        failures.append("MISSING address_space.cpp CopyFileVmasForFork body")
    else:
        pos_guard = copy_vmas_fn.find("AddressSpaceMutationGuard child_mutation(*child);")
        pos_sub = copy_vmas_fn.find("PageCacheSubscribeMapping(vmas[n].file, child)")
        if pos_guard < 0 or pos_sub < 0 or pos_guard >= pos_sub:
            failures.append(
                "MISSING CopyFileVmasForFork must hold AddressSpaceMutationGuard(*child) before PageCacheSubscribeMapping (B3 r3)"
            )

    fork_fn = body_of(as_cpp, "core::Result<AddressSpace*> AddressSpaceForkMutationLocked(")
    if fork_fn is None:
        failures.append("MISSING address_space.cpp AddressSpaceForkMutationLocked body")
    else:
        require(fork_fn, "RevokeTruncatedFilePagesMutationLocked(child, file, first_past_eof)", "fork reconciles child against live EOF (B3)")

    if failures:
        for item in failures:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1

    print("PASS: truncate -> SIGBUS past-EOF page revocation wiring contract")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
