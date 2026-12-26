#!/usr/bin/env python3
"""Hostile structural contract for cancellation-safe kernel pipe and Linux eventfd waits."""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PIPE_SOURCE = (ROOT / "kernel/ipc/pipe_pool.cpp").read_text(encoding="utf-8")
EVENTFD_SOURCE = (ROOT / "kernel/subsystems/linux/syscall_pipe.cpp").read_text(encoding="utf-8")
LINUX_IO_SOURCE = (ROOT / "kernel/subsystems/linux/syscall_io.cpp").read_text(encoding="utf-8")
SPLICE_SOURCE = (ROOT / "kernel/subsystems/linux/pidfd_splice.cpp").read_text(encoding="utf-8")
SOCKET_SOURCE = (ROOT / "kernel/net/socket.cpp").read_text(encoding="utf-8")


def code_only(source: str) -> str:
    masked = list(source)

    def blank(begin: int, end: int) -> None:
        for offset in range(begin, end):
            if masked[offset] not in "\r\n":
                masked[offset] = " "

    index = 0
    while index < len(source):
        if source.startswith("//", index):
            end = source.find("\n", index + 2)
            end = len(source) if end < 0 else end
            blank(index, end)
            index = end
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            if end < 0:
                raise AssertionError("unterminated block comment")
            end += 2
            blank(index, end)
            index = end
            continue
        if source[index] in "\"'":
            quote = source[index]
            end = index + 1
            while end < len(source):
                if source[end] == "\\":
                    end += 2
                    continue
                if source[end] == quote:
                    end += 1
                    break
                end += 1
            else:
                raise AssertionError("unterminated quoted literal")
            blank(index, end)
            index = end
            continue
        index += 1
    return "".join(masked)


def matching(source: str, opening: int, left: str, right: str) -> int:
    if opening < 0 or source[opening] != left:
        raise AssertionError(f"missing opening {left!r}")
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == left:
            depth += 1
        elif source[index] == right:
            depth -= 1
            if depth == 0:
                return index
    raise AssertionError(f"unterminated {left}{right} region")


def function_body(source_text: str, signature: str) -> str:
    source = code_only(source_text)
    for match in re.finditer(signature + r"\s*\(", source):
        opening_paren = source.find("(", match.start())
        closing_paren = matching(source, opening_paren, "(", ")")
        opening_brace = source.find("{", closing_paren + 1)
        declaration_end = source.find(";", closing_paren + 1)
        if declaration_end >= 0 and (opening_brace < 0 or declaration_end < opening_brace):
            continue
        if opening_brace >= 0:
            return source[opening_brace + 1 : matching(source, opening_brace, "{", "}")]
    raise AssertionError(f"missing function definition: {signature}")


def require_order(body: str, *needles: str) -> None:
    positions = [body.find(needle) for needle in needles]
    if any(position < 0 for position in positions) or positions != sorted(positions):
        raise AssertionError(f"required order absent: {needles!r}; positions={positions!r}")


class LinuxPipeWaitCancellationContract(unittest.TestCase):
    def test_pipe_and_eventfd_own_stable_predicate_epochs(self) -> None:
        pipe_code = code_only(PIPE_SOURCE)
        eventfd_code = code_only(EVENTFD_SOURCE)
        pipe = re.search(r"struct\s+Pipe\s*\{(?P<body>.*?)\};", pipe_code, re.S)
        eventfd = re.search(r"struct\s+Eventfd\s*\{(?P<body>.*?)\};", eventfd_code, re.S)
        self.assertIsNotNone(pipe)
        self.assertIsNotNone(eventfd)
        self.assertIn("u64 read_sequence", pipe.group("body"))
        self.assertIn("u64 write_sequence", pipe.group("body"))
        self.assertIn("u64 read_sequence", eventfd.group("body"))
        self.assertIn("p.read_sequence = 1", function_body(PIPE_SOURCE, r"i32\s+PipeAlloc"))
        self.assertIn("p.write_sequence = 1", function_body(PIPE_SOURCE, r"i32\s+PipeAlloc"))
        self.assertIn("e.read_sequence = 1", function_body(EVENTFD_SOURCE, r"i32\s+EventfdAlloc"))

    def test_epoch_publication_is_release_ordered_and_nonwrapping(self) -> None:
        for label, src in (("pipe_pool.cpp", PIPE_SOURCE), ("syscall_pipe.cpp", EVENTFD_SOURCE)):
            publish = function_body(src, r"void\s+WaitSequencePublishLocked")
            self.assertIn("__atomic_load_n(sequence, __ATOMIC_RELAXED)", publish, label)
            self.assertIn("observed != ~u64{0}", publish, label)
            self.assertIn("__atomic_store_n(sequence, observed + 1, __ATOMIC_RELEASE)", publish, label)

    def test_wait_bridge_is_sequence_linearized_and_cancellable(self) -> None:
        cases = (
            ("pipe_pool.cpp", PIPE_SOURCE, r"bool\s+PipeWaitCancellable"),
            ("syscall_pipe.cpp", EVENTFD_SOURCE, r"bool\s+EventfdWaitCancellable"),
        )
        for label, src, sig in cases:
            body = function_body(src, sig)
            self.assertIn("WaitQueueBlockIfSequenceUnchangedCancellable", body, label)
            self.assertIn("WaitQueueBlockTimeoutCancellable", body, label)
            self.assertGreaterEqual(body.count("WaitQueueBlockResult::Cancelled"), 2, label)
            self.assertNotRegex(body, r"\bWaitQueueBlock(?:Timeout)?\s*\(", label)
            self.assertNotIn("SchedExit", body, label)

    def test_every_blocking_production_path_unwinds_its_pin_on_cancel(self) -> None:
        cases = (
            (PIPE_SOURCE, r"i64\s+PipeMoveImpl", "PipePin src_pin", "src.read_sequence", "PipeWaitCancellable"),
            (EVENTFD_SOURCE, r"i64\s+EventfdRead", "EventfdPin pin", "e.read_sequence", "EventfdWaitCancellable"),
            (EVENTFD_SOURCE, r"i64\s+EventfdWrite", "EventfdPin pin", "e.write_sequence", "EventfdWaitCancellable"),
        )
        for src, signature, pin, sequence, wait_helper in cases:
            body = function_body(src, signature)
            require_order(body, pin, "while (true)", "WaitSequenceSnapshotLocked", wait_helper)
            self.assertIn(sequence, body, signature)
            self.assertIn("return kEINTR", body, signature)
            self.assertNotRegex(body, r"\bWaitQueueBlock(?:Timeout)?\s*\(", signature)
            self.assertNotIn("SchedExit", body, signature)
        # Reads park in PipeReadTake (shared by the kernel and the reserving
        # user read, S14); both entry points pin the slot before calling it.
        take = function_body(PIPE_SOURCE, r"i64\s+PipeReadTake")
        require_order(take, "while (true)", "WaitSequenceSnapshotLocked", "PipeWaitCancellable")
        self.assertIn("p.read_sequence", take)
        self.assertIn("return kEINTR", take)
        self.assertNotRegex(take, r"\bWaitQueueBlock(?:Timeout)?\s*\(")
        self.assertNotIn("SchedExit", take)
        for signature in (r"i64\s+PipeReadKernelImpl", r"i64\s+PipeReadUserImpl"):
            require_order(function_body(PIPE_SOURCE, signature), "PipePin pin", "PipeReadTake(pin")
        # Writes park in PipeWritePut in the same way. The user write pins before
        # its copy-in, which can sleep.
        put = function_body(PIPE_SOURCE, r"i64\s+PipeWritePut")
        require_order(put, "while (true)", "WaitSequenceSnapshotLocked", "PipeWaitCancellable")
        self.assertIn("p.write_sequence", put)
        self.assertIn("return kEINTR", put)
        self.assertNotRegex(put, r"\bWaitQueueBlock(?:Timeout)?\s*\(")
        self.assertNotIn("SchedExit", put)
        require_order(function_body(PIPE_SOURCE, r"i64\s+PipeWriteKernelImpl"), "PipePin pin", "PipeWritePut(pin")
        require_order(function_body(PIPE_SOURCE, r"i64\s+PipeWriteUserImpl"), "PipePin pin", "CopyPipeFromUser(",
                      "PipeWritePut(pin")
        # splice/tee also park on a full dst; that wait unwinds the same way.
        move = function_body(PIPE_SOURCE, r"i64\s+PipeMoveImpl")
        self.assertIn("PipePin dst_pin", move)
        require_order(move, "src.read_sequence", "dst.write_sequence")
        # Three parks: empty src, src reserved by a user read (S14, consume
        # only), full dst.
        self.assertEqual(move.count("return kEINTR"), 3)
        require_order(move, "if (consume && src.read_busy)", "dst.count == kPipeBufBytes")
        # Every public entry point funnels into one of the bodies above.
        delegation = (
            (r"i64\s+PipeRead", "PipeReadUserImpl("),
            (r"i64\s+PipeTryRead", "PipeReadUserImpl("),
            (r"i64\s+PipeWrite", "PipeWriteUserImpl("),
            (r"i64\s+PipeTryWrite", "PipeWriteUserImpl("),
            (r"i64\s+PipeReadUserImpl", "PipeReadTake("),
            (r"i64\s+PipeReadKernelImpl", "PipeReadTake("),
            (r"i64\s+PipeWriteUserImpl", "PipeWritePut("),
            (r"i64\s+PipeWriteKernelImpl", "PipeWritePut("),
            (r"i64\s+PipeReadKernel", "PipeReadKernelImpl("),
            (r"i64\s+PipeTryReadKernel", "PipeReadKernelImpl("),
            (r"i64\s+PipeWriteKernel", "PipeWriteKernelImpl("),
            (r"i64\s+PipeTryWriteKernel", "PipeWriteKernelImpl("),
            (r"i64\s+PipeSpliceFromPipe", "PipeMoveImpl("),
            (r"i64\s+PipeTrySpliceFromPipe", "PipeMoveImpl("),
            (r"i64\s+PipeTeeFromPipe", "PipeMoveImpl("),
            (r"i64\s+PipeTryTeeFromPipe", "PipeMoveImpl("),
        )
        for signature, impl in delegation:
            self.assertIn(impl, function_body(PIPE_SOURCE, signature), signature)

    def test_predicate_producers_publish_before_wake(self) -> None:
        cases = (
            (PIPE_SOURCE, r"void\s+PipeReleaseRead", "WaitSequencePublishLocked(&p.write_sequence)",
             "WaitQueueWakeAll(&p.write_wq)"),
            (PIPE_SOURCE, r"void\s+PipeReleaseWrite", "WaitSequencePublishLocked(&p.read_sequence)",
             "WaitQueueWakeAll(&p.read_wq)"),
            (EVENTFD_SOURCE, r"void\s+EventfdRelease", "WaitSequencePublishLocked(&e.read_sequence)",
             "WaitQueueWakeAll(&e.read_wq)"),
            (EVENTFD_SOURCE, r"i64\s+EventfdWrite", "WaitSequencePublishLocked(&e.read_sequence)",
             "WaitQueueWakeAll(&e.read_wq)"),
            (EVENTFD_SOURCE, r"i64\s+EventfdRead", "WaitSequencePublishLocked(&e.write_sequence)",
             "WaitQueueWakeAll(&e.write_wq)"),
        )
        for src, signature, publish, wake in cases:
            require_order(function_body(src, signature), publish, wake)
        # A reservation that ends on an empty, writerless pipe wakes every
        # reader parked behind it (EOF), publishing first.
        require_order(function_body(PIPE_SOURCE, r"void\s+PipeReadFinish"), "p.read_busy = false",
                      "PipeSignalLocked(p)", "WaitSequencePublishLocked(&p.read_sequence)",
                      "WaitQueueWakeAll(&p.read_wq)")

        # Transfers wake through PipeSignalLocked: publish, then wake, in each
        # direction whose predicate the ring now satisfies (the B6 cascade:
        # bytes left -> next reader, space left -> next writer).
        signal = function_body(PIPE_SOURCE, r"void\s+PipeSignalLocked")
        require_order(signal, "p.count > 0", "WaitSequencePublishLocked(&p.read_sequence)",
                      "WaitQueueWakeOne(&p.read_wq)", "p.count < kPipeBufBytes",
                      "WaitSequencePublishLocked(&p.write_sequence)", "WaitQueueWakeOne(&p.write_wq)")
        for signature, calls in (
            (r"i64\s+PipeReadTake", ("PipeSignalLocked(p)",)),
            (r"void\s+PipeReadFinish", ("PipeSignalLocked(p)",)),
            (r"i64\s+PipeWritePut", ("PipeSignalLocked(p)",)),
            (r"i64\s+PipeMoveImpl", ("PipeSignalLocked(dst)", "PipeSignalLocked(src)")),
        ):
            body = function_body(PIPE_SOURCE, signature)
            for call in calls:
                self.assertIn(call, body, signature)
            self.assertNotIn("WaitQueueWakeOne(", body, signature)
        # Peek and tee leave the bytes where they are: the next reader is woken,
        # but the epochs, which are also the EPOLLET tokens, stay.
        look = function_body(PIPE_SOURCE, r"void\s+PipePassReadWakeLocked")
        self.assertIn("WaitQueueWakeOne(&p.read_wq)", look)
        self.assertNotIn("WaitSequencePublishLocked", look)
        self.assertNotIn("write_wq", look)
        self.assertIn("PipePassReadWakeLocked(p)", function_body(PIPE_SOURCE, r"i64\s+PipeReadTake"))
        self.assertIn("PipePassReadWakeLocked(src)", function_body(PIPE_SOURCE, r"i64\s+PipeMoveImpl"))

    def test_nonblocking_pipe_io_decides_under_the_pool_lock(self) -> None:
        # B26: O_NONBLOCK must be decided where the blocking twin would park,
        # under g_pipe_lock, never by a readiness probe before a blocking call.
        for signature in (r"i64\s+PipeReadTake", r"i64\s+PipeWritePut", r"i64\s+PipeMoveImpl"):
            body = function_body(PIPE_SOURCE, signature)
            require_order(body, "LockAcquire(g_pipe_lock)", "if (nonblocking)", "return kEAGAIN",
                          "WaitSequenceSnapshotLocked")
        self.assertEqual(function_body(PIPE_SOURCE, r"i64\s+PipeMoveImpl").count("return kEAGAIN"), 3)
        for signature in (r"i64\s+PipeTryRead", r"i64\s+PipeTryWrite", r"i64\s+PipeTryReadKernel",
                          r"i64\s+PipeTryWriteKernel", r"i64\s+PipeTrySpliceFromPipe", r"i64\s+PipeTryTeeFromPipe"):
            self.assertRegex(function_body(PIPE_SOURCE, signature), r",\s*true\s*\)", signature)
        # (source, function, required PipeTry* call, readiness probe allowed).
        # splice/tee keep the validator's probe as an -EAGAIN fast path only;
        # their transfer is still the lock-held PipeTry* call.
        callers = (
            (LINUX_IO_SOURCE, r"i64\s+DoWrite", "PipeTryWrite(", False),
            (LINUX_IO_SOURCE, r"i64\s+DoRead", "PipeTryRead(", False),
            (LINUX_IO_SOURCE, r"i64\s+SendfileWriteChunk", "PipeTryWriteKernel(", False),
            (SPLICE_SOURCE, r"i64\s+DoSplice", "PipeTrySpliceFromPipe(", True),
            (SPLICE_SOURCE, r"i64\s+DoTee", "PipeTryTeeFromPipe(", True),
            (SPLICE_SOURCE, r"i64\s+DoVmsplice", "PipeTryWrite(", False),
            (SPLICE_SOURCE, r"i64\s+DoVmsplice", "PipeTryRead(", False),
            (SOCKET_SOURCE, r"i64\s+SocketSendStreamNonblocking", "PipeTryWriteKernel(", False),
            (SOCKET_SOURCE, r"i64\s+SocketRecvStreamNonblocking", "PipeTryReadKernel(", False),
        )
        for src, signature, call, probe_allowed in callers:
            body = function_body(src, signature)
            self.assertIn(call, body, signature)
            if not probe_allowed:
                self.assertNotRegex(body, r"\bPipe(?:Read|Write)Ready\s*\(", signature)

    def test_files_contain_no_direct_terminal_exit(self) -> None:
        self.assertNotIn("SchedExit", code_only(PIPE_SOURCE))
        self.assertNotIn("SchedExit", code_only(EVENTFD_SOURCE))


if __name__ == "__main__":
    unittest.main()
