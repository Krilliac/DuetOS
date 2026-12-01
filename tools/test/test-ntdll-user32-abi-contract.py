#!/usr/bin/env python3
"""Pin ntdll and user32 extended-register syscall wrappers to the kernel ABI.

Covers the 12 ntdll inline-asm sites that previously suffered from positional
`%4`/`%3` off-by-one operand indexing (aliasing `rdx`/`rsi` into `r10` and
silently dropping the final extended `"r"` operand) and the 2 user32 dialog
control paint sites that passed `SYS_GDI_TEXT_OUT`'s colour in `rcx` instead
of `r9`.
"""

from __future__ import annotations

import argparse
import re
import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def read_text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def extract_function(text: str, name: str) -> str:
    match = re.search(
        rf"(?:__declspec\(dllexport\)|static)\s+[^\n;]*?\b{re.escape(name)}\s*\([^;]*?\)\s*\{{(?P<body>.*?)^\}}",
        text,
        re.DOTALL | re.MULTILINE,
    )
    if match is None:
        raise AssertionError(f"missing function {name}")
    return match.group("body")


class NtdllUser32AbiContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.facades = read_text("userland/libs/ntdll/ntdll_facades.c")
        cls.info = read_text("userland/libs/ntdll/ntdll_info.c")
        cls.token = read_text("userland/libs/ntdll/ntdll_token.c")
        cls.user32 = read_text("userland/libs/user32/user32.c")
        cls.syscall_cpp = read_text("kernel/syscall/syscall.cpp")
        cls.registry_cpp = read_text("kernel/subsystems/win32/registry.cpp")
        cls.window_cpp = read_text("kernel/subsystems/win32/window_syscall.cpp")

    def test_iocp_wrappers_use_named_extended_operands(self) -> None:
        set_body = extract_function(self.facades, "NtSetIoCompletion")
        for tok in (
            '"a"((long long)160)',
            '"D"((long long)IoCompletionHandle)',
            '"S"((long long)CompletionKey)',
            '"d"((long long)CompletionValue)',
            'mov %[status], %%r10',
            'mov %[bytes], %%r8',
            '[status] "r"((long long)CompletionStatus)',
            '[bytes] "r"((long long)NumberOfBytesTransferred)',
        ):
            self.assertIn(tok, set_body)
        self.assertNotRegex(set_body, r"mov %[0-9]+, %%r(?:10|8|9)")

        rem_body = extract_function(self.facades, "NtRemoveIoCompletion")
        for tok in (
            '"a"((long long)161)',
            '"D"((long long)IoCompletionHandle)',
            '"S"((long long)CompletionKey)',
            '"d"((long long)CompletionValue)',
            'mov %[iosb], %%r10',
            'mov %[timeout], %%r8',
            '[iosb] "r"((long long)IoStatusBlock)',
            '[timeout] "r"(timeout_ms)',
        ):
            self.assertIn(tok, rem_body)
        self.assertNotRegex(rem_body, r"mov %[0-9]+, %%r(?:10|8|9)")

        rem_ex_body = extract_function(self.facades, "NtRemoveIoCompletionEx")
        for tok in (
            '"a"((long long)161)',
            '"D"((long long)IoCompletionHandle)',
            '"S"((long long)&key)',
            '"d"((long long)&apc)',
            'mov %[iosb], %%r10',
            'mov %[timeout], %%r8',
            '[iosb] "r"((long long)iosb)',
            '[timeout] "r"(timeout_ms)',
        ):
            self.assertIn(tok, rem_ex_body)
        self.assertNotRegex(rem_ex_body, r"mov %[0-9]+, %%r(?:10|8|9)")

        post_body = extract_function(self.facades, "PostQueuedCompletionStatus")
        for tok in (
            '"a"((long long)213)',
            '"D"((long long)IoCompletionHandle)',
            '"S"((long long)NumberOfBytesTransferred)',
            '"d"((long long)CompletionKey)',
            'mov %[overlapped], %%r10',
            '[overlapped] "r"((long long)Overlapped)',
        ):
            self.assertIn(tok, post_body)
        self.assertNotRegex(post_body, r"mov %[0-9]+, %%r(?:10|8|9)")

        self.assertIn("SysIocpSet(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8)", self.syscall_cpp)
        self.assertIn("SysIocpRemove(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8)", self.syscall_cpp)
        self.assertIn("SysIocpPost(frame->rdi, frame->rsi, frame->rdx, frame->r10)", self.syscall_cpp)

    def test_dir_notify_wrapper_uses_named_extended_operands(self) -> None:
        body = extract_function(self.info, "NtNotifyChangeDirectoryFile")
        for tok in (
            '"a"((long long)157)',
            '"D"((long long)FileHandle)',
            '"S"((long long)CompletionFilter)',
            '"d"((long long)WatchTree)',
            'mov %[buf], %%r10',
            'mov %[len], %%r8',
            '[buf] "r"((long long)Buffer)',
            '[len] "r"((long long)Length)',
        ):
            self.assertIn(tok, body)
        self.assertNotRegex(body, r"mov %[0-9]+, %%r(?:10|8|9)")
        self.assertIn("SysDirNotify(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8)", self.syscall_cpp)

    def test_registry_and_file_wrappers_use_named_extended_operands(self) -> None:
        for fn, op in (("NtEnumerateValueKey", "7"), ("NtEnumerateKey", "9")):
            body = extract_function(self.token, fn)
            for tok in (
                '"a"((long long)130)',
                f'"D"((long long){op})',
                '"S"((long long)KeyHandle)',
                '"d"((long long)Index)',
                'mov %[stage_buf], %%r10',
                'mov %[stage_len], %%r8',
                '[stage_buf] "r"((long long)stage)',
                '[stage_len] "r"((long long)sizeof(stage))',
            ):
                self.assertIn(tok, body)
            self.assertNotRegex(body, r"mov %[0-9]+, %%r(?:10|8|9)")

        qkey = extract_function(self.token, "NtQueryKey")
        for tok in (
            '"a"((long long)130)',
            '"D"((long long)8)',
            '"S"((long long)KeyHandle)',
            '"d"((long long)fields)',
            'mov %[buf_cap], %%r10',
            '[buf_cap] "r"((long long)sizeof(fields))',
        ):
            self.assertIn(tok, qkey)
        self.assertNotRegex(qkey, r"mov %[0-9]+, %%r(?:10|8|9)")

        create = extract_function(self.token, "NtCreateFile")
        self.assertEqual(create.count('mov %[init_len], %%r10'), 2)
        self.assertNotRegex(create, r"mov %[0-9]+, %%r(?:10|8|9)")

        qattr = extract_function(self.token, "NtQueryAttributesFile")
        for tok in ('"a"((long long)151)', '"d"((long long)stage)', 'mov %[stage_len], %%r10',
                    '[stage_len] "r"((long long)sizeof(stage))'):
            self.assertIn(tok, qattr)
        self.assertNotRegex(qattr, r"mov %[0-9]+, %%r(?:10|8|9)")

        qfull = extract_function(self.token, "NtQueryFullAttributesFile")
        for tok in ('"a"((long long)151)', '"d"((long long)FileInformation)', 'mov %[info_len], %%r10',
                    '[info_len] "r"((long long)56)'):
            self.assertIn(tok, qfull)
        self.assertNotRegex(qfull, r"mov %[0-9]+, %%r(?:10|8|9)")

        self.assertIn("const u64 buf_cap = frame->r10;", self.registry_cpp)
        self.assertIn("const u64 buf_cap = frame->r10;", self.syscall_cpp)

    def test_user32_dialog_controls_pass_text_colour_in_r9_not_rcx(self) -> None:
        for fn in ("ButtonWndProc", "StaticWndProc"):
            body = extract_function(self.user32, fn)
            self.assertIn('"a"((long long)SYS_GDI_TEXT_OUT)', body)
            self.assertIn('mov %[text], %%r10', body)
            self.assertIn('mov %[len], %%r8', body)
            self.assertIn('mov %[col], %%r9', body)
            self.assertIn('[col] "r"((long long)0x00FFFFFF)', body)
            self.assertNotIn('"c"((long long)0x00FFFFFF)', body)
        self.assertIn("const u32 rgb = ColorRefToRgb(frame->r9);", self.window_cpp)


def main() -> int:
    global ROOT
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--root", type=Path, default=ROOT)
    known, remaining = parser.parse_known_args()
    ROOT = known.root.resolve()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(NtdllUser32AbiContract)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
