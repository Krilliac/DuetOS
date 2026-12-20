#!/usr/bin/env python3
"""Pin the SYS_VK_CALL VkOp_WaitForFences ABI across kernel and vulkan-1.dll.

The ring-3 thunk cannot include kernel headers, so the wait-any flag, the
per-syscall slice and the 0/1/2/3 return codes exist twice: in
kernel/subsystems/graphics/vk_fence_wait.h and in
userland/libs/vulkan_1/vulkan_1.c. This check fails when the two copies
disagree, when OpWaitForFences stops using the shared decode / return-code
helpers, or when vkWaitForFences stops forwarding waitAll, stops re-issuing
on a slice expiry, or maps a timeout to anything but VK_TIMEOUT.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", text)


def c_int(expr: str) -> int:
    """Evaluate a small C integer constant expression (literals, <<, *, ~, -)."""
    cleaned = re.sub(r"(?<=[0-9a-fA-F])(?:[uU]?[lL]{0,2}|[lL]{1,2}[uU]?)\b", "", expr)
    require(re.fullmatch(r"[0-9a-fA-Fx\s()<>*~+\-]+", cleaned) is not None, f"unsupported constant: {expr!r}")
    return int(eval(cleaned, {"__builtins__": {}})) & 0xFFFFFFFFFFFFFFFF  # noqa: S307 - vetted charset


def kernel_const(header: str, name: str) -> int:
    m = re.search(rf"inline\s+constexpr\s+u(?:32|64)\s+{name}\s*=\s*([^;]+);", header)
    require(m is not None, f"vk_fence_wait.h: missing constant {name}")
    return c_int(m.group(1))


def user_define(source: str, name: str) -> int:
    m = re.search(rf"^#define\s+{name}\s+(.+)$", source, flags=re.MULTILINE)
    require(m is not None, f"vulkan_1.c: missing #define {name}")
    return c_int(m.group(1))


def function_body(text: str, signature_re: str, what: str) -> str:
    m = re.search(signature_re, text)
    require(m is not None, f"missing {what}")
    start = text.find("{", m.end())
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    raise AssertionError(f"unterminated body for {what}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    root = parser.parse_args().root.resolve()

    header = strip_comments((root / "kernel/subsystems/graphics/vk_fence_wait.h").read_text(encoding="utf-8"))
    syscall_hdr = strip_comments((root / "kernel/syscall/syscall.h").read_text(encoding="utf-8"))
    handler_src = strip_comments((root / "kernel/syscall/syscall_vk.cpp").read_text(encoding="utf-8"))
    thunk_src = strip_comments((root / "userland/libs/vulkan_1/vulkan_1.c").read_text(encoding="utf-8"))

    # 0. Opcode parity: kernel syscall.h kVkOpWaitForFences == userland VkOp_WaitForFences.
    km = re.search(r"\bkVkOpWaitForFences\s*=\s*([^,\s}]+)", syscall_hdr)
    um = re.search(r"\bVkOp_WaitForFences\s*=\s*([^,\s}]+)", thunk_src)
    require(km is not None, "syscall.h: missing kVkOpWaitForFences")
    require(um is not None, "vulkan_1.c: missing VkOp_WaitForFences")
    kop = c_int(km.group(1))
    uop = c_int(um.group(1))
    require(kop == 62, f"syscall.h kVkOpWaitForFences = {kop}, ABI pins 62")
    require(uop == kop, f"vulkan_1.c VkOp_WaitForFences = {uop} disagrees with kernel kVkOpWaitForFences = {kop}")

    # 1. The two copies of the ABI constants agree, and have the pinned values.
    pairs = {
        "kVkWaitAnyFlag": ("DUET_VK_WAIT_ANY_FLAG", 1 << 32),
        "kVkFenceWaitSliceNs": ("DUET_VK_WAIT_SLICE_NS", 10_000_000),
        "kVkWaitRetSuccess": ("DUET_VK_WAIT_RET_SUCCESS", 1),
        "kVkWaitRetTimeout": ("DUET_VK_WAIT_RET_TIMEOUT", 2),
        "kVkWaitRetSliceExpired": ("DUET_VK_WAIT_RET_SLICE", 3),
        "kVkWaitRetCodeMask": ("DUET_VK_WAIT_RET_CODE_MASK", 3),
        "kVkWaitRetElapsedShift": ("DUET_VK_WAIT_RET_ELAPSED_SHIFT", 2),
    }
    for kname, (uname, pinned) in pairs.items():
        kval = kernel_const(header, kname)
        uval = user_define(thunk_src, uname)
        require(kval == pinned, f"{kname} = {kval}, ABI pins {pinned}")
        require(uval == kval, f"vulkan_1.c {uname} = {uval} disagrees with kernel {kname} = {kval}")
    require(kernel_const(header, "kVkWaitRetError") == 0, "kVkWaitRetError must stay 0")
    require(
        kernel_const(header, "kVkWaitReservedMask") == 0xFFFFFFFE00000000,
        "kVkWaitReservedMask must reserve r10 bits 63..33",
    )
    require(user_define(thunk_src, "VK_TIMEOUT") == 2, "vulkan_1.c VK_TIMEOUT must be 2 (Vulkan spec)")

    # 2. The kernel handler decodes r10 and picks the return code through the
    #    host-tested helpers, and bounds one syscall to a single slice.
    handler = function_body(
        handler_src, r"\bu64\s+OpWaitForFences\s*\(\s*arch::TrapFrame\*\s*frame\s*\)", "OpWaitForFences"
    )
    for token in ("VkDecodeWaitArgs(frame->r10", "VkFenceWaitSliceBudget(", "VkWaitSyscallCode(", "MonotonicNs()"):
        require(token in handler, f"OpWaitForFences no longer uses {token}")
    require(
        re.search(r"VkWaitForFencesMeasured\s*\(\s*frame->rdx\s*,[^;]*budget_ns\s*,[^;]*wait_all\s*,\s*&loop_elapsed\s*\)", handler) is not None,
        "OpWaitForFences must pass the slice budget, wait_all, and &loop_elapsed to VkWaitForFencesMeasured",
    )
    require(
        re.search(r"VkWaitForFences(?:Measured)?\s*\([^;]*frame->r9", handler) is None,
        "OpWaitForFences must not hand the raw user timeout to VkWaitForFences (unbounded in-kernel wait)",
    )

    # 3. The ring-3 thunk forwards waitAll, passes count_arg and remaining to
    #    vk_syscall5(VkOp_WaitForFences, ...), re-issues on a slice expiry,
    #    deducts actual elapsed time, rejects negative returns, and maps final
    #    codes to Vulkan results.
    thunk = function_body(thunk_src, r"\bVkResult\s+vkWaitForFences\s*\(", "vkWaitForFences")
    require("(void)waitAll" not in thunk, "vkWaitForFences still discards waitAll")
    require(
        re.search(r"waitAll\s*\?\s*0ULL\s*:\s*DUET_VK_WAIT_ANY_FLAG", thunk) is not None,
        "vkWaitForFences must set DUET_VK_WAIT_ANY_FLAG exactly when waitAll is false",
    )
    call_m = re.search(
        r"vk_syscall5\s*\(\s*VkOp_WaitForFences\s*,\s*0\s*,\s*\(\s*long\s+long\s*\)\s*device\s*,"
        r"\s*\(\s*long\s+long\s*\)\s*count_arg\s*,\s*\(\s*long\s+long\s*\)\s*\(\s*SIZE_T\s*\)\s*pFences\s*,"
        r"\s*\(\s*long\s+long\s*\)\s*remaining\s*\)",
        thunk,
    )
    require(
        call_m is not None,
        "vkWaitForFences must call vk_syscall5(VkOp_WaitForFences, 0, device, count_arg, pFences, remaining)",
    )
    require(
        re.search(r"==\s*DUET_VK_WAIT_RET_SUCCESS\s*\)\s*return\s+VK_SUCCESS\s*;", thunk) is not None,
        "vkWaitForFences must map DUET_VK_WAIT_RET_SUCCESS to VK_SUCCESS",
    )
    require(
        re.search(r"==\s*DUET_VK_WAIT_RET_TIMEOUT\s*\)\s*return\s+VK_TIMEOUT\s*;", thunk) is not None,
        "vkWaitForFences must map DUET_VK_WAIT_RET_TIMEOUT to VK_TIMEOUT",
    )
    require(
        re.search(
            r"r\s*<\s*0\s*\|\|\s*\(\(\(UINT64\)r\)\s*&\s*DUET_VK_WAIT_RET_CODE_MASK\)\s*!=\s*DUET_VK_WAIT_RET_SLICE\s*\)\s*return\s+VK_ERROR_INITIALIZATION_FAILED\s*;",
            thunk,
        )
        is not None,
        "vkWaitForFences must reject negative returns and non-slice codes as VK_ERROR_INITIALIZATION_FAILED",
    )
    require(re.search(r"for\s*\(\s*;\s*;\s*\)", thunk) is not None, "vkWaitForFences must re-issue on a slice expiry")
    require(
        re.search(r">>\s*DUET_VK_WAIT_RET_ELAPSED_SHIFT", thunk) is not None
        and re.search(r"remaining\s*-=\s*spent\s*;", thunk) is not None,
        "vkWaitForFences must unpack actual elapsed ns and subtract it from remaining",
    )
    require(
        re.search(r"remaining\s*!=\s*~0ULL", thunk) is not None,
        "vkWaitForFences must leave an infinite timeout (UINT64_MAX) untouched",
    )

    # 3b. vkCreateFence rejects negative syscall returns (e.g. kVkBadOp = -1),
    #     and vkAcquireNextImageKHR validates + signals any non-null acquire
    #     fence instead of discarding it before a caller waits forever.
    create_fence = function_body(thunk_src, r"\bVkResult\s+vkCreateFence\s*\(", "vkCreateFence")
    require(
        re.search(r"if\s*\(\s*h\s*<=\s*0\s*\)", create_fence) is not None,
        "vkCreateFence must reject negative syscall returns (h <= 0), not only h == 0",
    )
    acquire_img = function_body(thunk_src, r"\bVkResult\s+vkAcquireNextImageKHR\s*\(", "vkAcquireNextImageKHR")
    require("(void)fence" not in acquire_img, "vkAcquireNextImageKHR must not silently discard fence")
    require(
        re.search(r"sc->device\s*!=\s*device", acquire_img) is not None,
        "vkAcquireNextImageKHR must reject a swapchain owned by a different device",
    )
    require(
        re.search(r"st\s*!=\s*VK_NOT_READY", acquire_img) is not None,
        "vkAcquireNextImageKHR must require an unsignalled fence (VK_NOT_READY), rejecting already-signalled VK_SUCCESS",
    )
    require(
        re.search(r"VkOp_GetFenceStatus", acquire_img) is not None
        and re.search(r"VkOp_QueueSubmitWithFence", acquire_img) is not None,
        "vkAcquireNextImageKHR must validate and signal a non-null fence through the kernel",
    )

    # 4. No other raw ring-3 caller of the op exists that would misread 2/3.
    callers = []
    for path in sorted((root / "userland").rglob("*")):
        if path.suffix not in (".c", ".h", ".cpp") or not path.is_file():
            continue
        text = strip_comments(path.read_text(encoding="utf-8", errors="replace"))
        if re.search(r"\b(?:Dx)?VkOp_WaitForFences\s*,", text):
            callers.append(path.relative_to(root).as_posix())
    require(
        callers == ["userland/libs/vulkan_1/vulkan_1.c"],
        f"unexpected raw VkOp_WaitForFences callers (teach them the 2/3 codes, then list them here): {callers}",
    )

    print(
        "[vk-wait-fences-abi] PASS (opcode parity, 7 mirrored constants, handler helpers, thunk mapping, 1 raw caller)"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (AssertionError, OSError) as exc:
        print(f"[vk-wait-fences-abi] FAIL: {exc}", file=sys.stderr)
        raise SystemExit(1)
