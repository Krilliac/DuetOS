#!/usr/bin/env python3
"""Hostile structural contract for Win32 thread/TLS VM lifetime safety."""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "kernel/subsystems/win32/thread_syscall.cpp").read_text(
    encoding="utf-8"
)
PROCESS_H = (ROOT / "kernel/proc/process.h").read_text(encoding="utf-8")
SYSCALL_CPP = (ROOT / "kernel/syscall/syscall.cpp").read_text(encoding="utf-8")


def code_only(source: str) -> str:
    """Blank C/C++ comments and literals so prose cannot satisfy a check."""
    masked = list(source)

    def blank(begin: int, end: int) -> None:
        for index in range(begin, end):
            if masked[index] not in "\r\n":
                masked[index] = " "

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


def matching_delimiter(source: str, opening: int, left: str, right: str) -> int:
    if opening < 0 or source[opening] != left:
        raise AssertionError(f"missing opening delimiter {left!r}")
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == left:
            depth += 1
        elif source[index] == right:
            depth -= 1
            if depth == 0:
                return index
    raise AssertionError(f"unterminated {left}{right} region")


def function_body(source: str, name: str) -> str:
    code = code_only(source)
    for match in re.finditer(rf"\b{re.escape(name)}\s*\(", code):
        opening_paren = code.find("(", match.start())
        closing_paren = matching_delimiter(code, opening_paren, "(", ")")
        opening_brace = code.find("{", closing_paren)
        semicolon = code.find(";", closing_paren)
        if opening_brace < 0 or (semicolon >= 0 and semicolon < opening_brace):
            continue
        closing_brace = matching_delimiter(code, opening_brace, "{", "}")
        return code[opening_brace + 1 : closing_brace]
    raise AssertionError(f"missing function definition: {name}")


def ordered(test: unittest.TestCase, source: str, *tokens: str) -> None:
    cursor = -1
    for token in tokens:
        found = source.find(token, cursor + 1)
        test.assertGreater(found, cursor, f"missing or out-of-order token: {token}")
        cursor = found


class Win32ThreadTlsVmSafetyContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.code = code_only(SOURCE)
        cls.range_valid = function_body(SOURCE, "UserRangeIsValid")
        cls.range_read = function_body(SOURCE, "ReadUserRange")
        cls.frame_init = function_body(SOURCE, "AllocateInitializedFrame")
        cls.page_replace = function_body(SOURCE, "ReplaceOwnedUserPageFromKernel")
        cls.teb_setup = function_body(SOURCE, "SetupPerThreadTebPage")
        cls.teb32_setup = function_body(SOURCE, "SetupPerThreadTeb32Page")
        cls.exit_stub32_setup = function_body(SOURCE, "SetupPerThreadExitStub32")
        cls.tls_load_present = function_body(SOURCE, "LoadTlsPresent")
        cls.tls_snapshot = function_body(SOURCE, "SnapshotTlsModules")
        cls.tls_blocks = function_body(SOURCE, "SetupPerThreadTlsBlocks")
        cls.tls_setup = function_body(SOURCE, "SetupPerThreadTls")
        cls.tls_committed = function_body(SOURCE, "SetupPerThreadTlsCommitted")
        cls.tls32_setup = function_body(SOURCE, "SetupPerThreadTls32")
        cls.prepare_task = function_body(SOURCE, "PrepareWin32ThreadTask")
        cls.thread_entry = function_body(SOURCE, "Ring3ThreadEntry")
        cls.thread_create = function_body(SOURCE, "DoThreadCreate")

    def test_parser_rejects_comments_literals_and_declarations(self) -> None:
        hostile = r'''
        // Target() { AddressSpaceReadUserMemory(fake); }
        const char* text = "Target() { PhysToVirt(fake); }";
        void Target();
        void Target() { int visible = 7; }
        '''
        body = function_body(hostile, "Target")
        self.assertIn("visible", body)
        self.assertNotIn("AddressSpaceReadUserMemory", body)
        self.assertNotIn("PhysToVirt", body)

    def test_no_unpinned_address_space_frame_lookup_remains(self) -> None:
        self.assertNotIn("AddressSpaceLookupUserFrame", self.code)
        self.assertNotIn("MapOrReuse", self.code)
        self.assertNotIn("AsReadInto", self.code)
        self.assertEqual(
            self.code.count("PhysToVirt"),
            1,
            "direct-map access is allowed only for a freshly allocated private frame",
        )
        self.assertIn("PhysToVirt", self.frame_init)
        self.assertNotIn("AddressSpace", self.frame_init)

    def test_user_read_is_overflow_checked_and_page_transaction_bounded(self) -> None:
        self.assertIn("len <= kUserMaxExclusive - user_va", self.range_valid)
        self.assertIn("UserRangeIsValid(user_va, len)", self.range_read)
        ordered(
            self,
            self.range_read,
            "mm::kPageSize - (user_va & (mm::kPageSize - 1))",
            "AddressSpaceReadUserMemory(as, user_va, destination, chunk)",
            "user_va += chunk",
            "destination += chunk",
            "len -= chunk",
        )

    def test_fresh_frame_is_initialized_before_atomic_ownership_transfer(self) -> None:
        ordered(
            self,
            self.frame_init,
            "mm::AllocateUserFrame()",
            "mm::PhysToVirt(frame)",
            "return frame",
        )
        ordered(
            self,
            self.page_replace,
            "AllocateInitializedFrame(initial, initial_len)",
            "AddressSpaceUnmapUserPage(as, user_va)",
            "AddressSpaceMapUserPage(as, user_va, frame, flags)",
            "mm::FreeFrame(frame)",
        )
        self.assertIsNotNone(
            re.search(
                r"if\s*\(\s*!mm::AddressSpaceMapUserPage.*?\)\s*\{.*?mm::FreeFrame\(frame\).*?return false",
                self.page_replace,
                re.S,
            )
        )

    def test_tls_template_and_trampoline_are_bounded_and_transactional(self) -> None:
        self.assertIn("__ATOMIC_ACQUIRE", self.tls_load_present)
        ordered(
            self,
            self.tls_snapshot,
            "sync::SpinLockGuard",
            "proc->static_tls_lock",
            "proc->tls_module_count",
            "proc->tls_modules[m]",
        )
        self.assertIn("if (mod.active == 0)", self.tls_blocks)
        self.assertIn("mod.tmpl_raw > kTlsTemplateMaxBytes", self.tls_blocks)
        self.assertIn(
            "mod.tmpl_zerofill > kTlsTemplateMaxBytes - mod.tmpl_raw",
            self.tls_blocks,
        )
        self.assertIn(
            "UserRangeIsValid(mod.tmpl_src_va, mod.tmpl_raw)",
            self.tls_blocks,
        )
        self.assertIn(
            "ReadUserRange(proc->as, mod.tmpl_src_va + page_offset, page_image, raw_on_page)",
            self.tls_blocks,
        )
        self.assertIn("!ReplaceOwnedUserPageFromKernel(proc->as, mod_blk_va + page_offset,", self.tls_blocks)
        for forbidden in ("proc->tls_tmpl_", "proc->tls_callbacks", "proc->tls_cb_count", "proc->tls_present"):
            self.assertNotIn(forbidden, self.tls_setup)
            self.assertNotIn(forbidden, self.tls32_setup)
        ordered(
            self, self.teb_setup,
            "if (!ReadUserRange(proc->as, proc->user_gs_base, page_image, mm::kPageSize))",
            "return false", "write_u64(kTebOffStackBase, user_stack.top)",
            "write_u64(kTebOffStackLimit, user_stack.commit_lo)", "write_u64(kTebOffSelf, teb_va)",
            "write_u64(kTebOffTlsPtr, optional_arr_va)",
            "if (!ReplaceOwnedUserPageFromKernel(proc->as, teb_va, rw, page_image, sizeof(page_image), pages))",
            "return false", "*out_teb_va = teb_va", "return true",
        )
        # TEB+0x58 / TEB32+0x2C must be written unconditionally (including 0) so
        # cloning the main TEB never aliases the main thread's TLS array.
        self.assertNotIn("optional_arr_va != 0", self.teb_setup)
        self.assertNotIn("if (optional_arr_va", self.teb_setup)
        self.assertRegex(self.teb_setup, r";\s*write_u64\(\s*kTebOffTlsPtr\s*,\s*optional_arr_va\s*\)\s*;")
        self.assertNotIn("optional_arr_va != 0", self.teb32_setup)
        self.assertNotIn("if (optional_arr_va", self.teb32_setup)
        self.assertRegex(
            self.teb32_setup,
            r";\s*write_u32\(\s*kTeb32OffTlsPtr\s*,\s*static_cast<u32>\(\s*optional_arr_va\s*\)\s*\)\s*;",
        )
        ordered(
            self, self.tls_setup, "u8 page_image[mm::kPageSize]", "SnapshotTlsModules(proc, tls_modules)",
            "if (!HasActiveTlsModule(tls_modules, mod_count))",
            "return SetupPerThreadTebPage(proc, slot, user_stack, 0, page_image, pages, out_teb_va)",
            "if (!SetupPerThreadTebPage(proc, slot, user_stack, arr_va, page_image, pages, &teb_va))",
            "return false",
            "FillTlsSlotPointers(page_image, blk_va, tls_modules, mod_count)",
            "!ReplaceOwnedUserPageFromKernel(proc->as, arr_va,",
            "!SetupPerThreadTlsBlocks(proc, blk_va, tls_modules, mod_count, page_image, pages)",
        )
        self.assertIn("!ReplaceOwnedUserPageFromKernel(proc->as, tr_va,", self.tls_setup)
        self.assertIn("if (n >= sizeof(page_image))", self.tls_setup)
        self.assertIn("!emit_ok", self.tls_setup)
        self.assertNotIn("PhysToVirt", self.tls_setup)
        self.assertNotIn("PhysToVirt", self.tls_blocks)

    def test_private_teb_failure_unwinds_before_task_publication(self) -> None:
        create = self.thread_create
        self.assertNotIn("= proc->user_gs_base", create)
        ordered(
            self, create, "desc->user_gs_base = 0", "(proc->user_gs_base != 0 || LoadTlsPresent(proc)) &&",
            "!SetupPerThreadTlsCommitted(proc, slot, claim_generation, user_stack, start_va, pages, &desc->user_gs_base,",
            "&desc->start_va)",
            "pages.Unmap(proc->as)", "mm::KFree(desc)", "unwind_stack()", "release_claimed_slot()",
            "frame->rax = static_cast<u64>(-1)", "return;", "core::ProcessRetain(proc)",
            "stack_reservation, desc->user_gs_base", "sched::SchedCreateUserPrepared", "if (!result.created)",
            "pages.Unmap(proc->as)", "unwind_stack()", "mm::KFree(desc)", "release_claimed_slot()",
        )
        ordered(
            self, self.tls_committed,
            "core::TlsLayoutSnapshotAllowed(proc->tls_layout)",
            "SetupPerThreadTls(proc, slot, user_stack, real_start_va, pages, out_teb_va, out_entry_va)",
            "core::TlsLayoutCanCommit(proc->tls_layout, snapshot_gen)",
            "pages.UnmapTo(proc->as, mark)",
        )
        ordered(self, self.page_replace, "if (!mm::AddressSpaceMapUserPage", "mm::FreeFrame(frame)",
                "return false", "pages.vas[pages.count++] = user_va", "return true")

    def test_stack_return_address_uses_vm_write_after_reserved_map(self) -> None:
        self.assertNotIn("PhysToVirt", self.thread_create)
        ordered(
            self,
            self.thread_create,
            "AddressSpaceMapReservedUserPage",
            "AddressSpaceWriteUserMemory(proc->as, user_rsp, &thread_exit_va, sizeof(thread_exit_va))",
            "mm::KMalloc(sizeof(ThreadDesc))",
        )
        write_failure = self.thread_create[
            self.thread_create.index("if (!mm::AddressSpaceWriteUserMemory") :
        ]
        ordered(
            self,
            write_failure,
            "unwind_stack()",
            "release_claimed_slot()",
            "frame->rax = static_cast<u64>(-1)",
            "return",
        )

    def test_win32_thread_cap_is_24_and_syscall_forwards_stack_size(self) -> None:
        proc_code = code_only(PROCESS_H)
        self.assertRegex(proc_code, r"kWin32ThreadCap\s*=\s*24\s*;")
        self.assertRegex(proc_code, r"kPerThreadExitStub32Off\s*=\s*0x0?3000ULL\s*;")
        dispatch_code = code_only(SYSCALL_CPP)
        self.assertRegex(
            dispatch_code,
            # The Exploit Guard CFG start check (L08) may refuse the create first; the
            # dispatch still forwards the caller's dwStackSize (rdx) to DoThreadCreate.
            r"case\s+SYS_THREAD_CREATE\s*:"
            r"(?:\s*if\s*\(\s*ThreadCreateCfgDenied\s*\(\s*CurrentProcess\s*\(\s*\)\s*,\s*frame\s*\)\s*\)"
            r"\s*\{\s*frame->rax\s*=\s*static_cast<u64>\(\s*-1\s*\)\s*;\s*return\s*;\s*\})?"
            r"\s*subsystems::win32::DoThreadCreate\s*\(\s*frame\s*,\s*frame->rdx\s*\)\s*;\s*return\s*;",
        )

    def test_pe32_thread_create_uses_rx_stub_teb32_and_enter_user_mode32(self) -> None:
        self.assertNotIn("pe32 compat unsupported", SOURCE)
        self.assertIn("arch::EnterUserMode32(d.start_va, d.user_rsp, d.user_gs_base)", self.thread_entry)
        self.assertNotIn("kPageWritable", self.exit_stub32_setup)
        self.assertNotIn("kPageNoExecute", self.exit_stub32_setup)
        self.assertIn("ReplaceOwnedUserPageFromKernel", self.exit_stub32_setup)
        for byte_tok in ("0x89", "0xC3", "0x31", "0xC0", "0xCD", "0x80", "0x0F", "0x0B"):
            self.assertIn(byte_tok, self.exit_stub32_setup)
        ordered(
            self,
            self.teb32_setup,
            "write_u32(kTeb32OffExceptionList, kTeb32SehSentinel)",
            "write_u32(kTeb32OffStackBase, static_cast<u32>(user_stack.top))",
            "write_u32(kTeb32OffStackLimit, static_cast<u32>(user_stack.commit_lo))",
            "write_u32(kTeb32OffSelf, static_cast<u32>(teb_va))",
            "write_u32(kTeb32OffPid, static_cast<u32>(proc->pid))",
            "write_u32(kTeb32OffTid, 0u)",
            "write_u32(kTeb32OffTlsPtr, static_cast<u32>(optional_arr_va))",
            "write_u32(kTeb32OffPeb, peb32_va)",
            "ReplaceOwnedUserPageFromKernel(proc->as, teb_va, rw, page_image, sizeof(page_image), pages)",
        )
        self.assertIn("AddressSpaceWriteUserMemory(process->as, context->user_gs_base + kTeb32OffTid", self.prepare_task)
        self.assertIn("SetupPerThreadExitStub32(proc, slot, pages, &exit_stub_va)", self.thread_create)
        self.assertIn("SetupPerThreadTls32(proc, slot, user_stack, start_va, pages, &desc->user_gs_base, &desc->start_va)", self.thread_create)
        self.assertNotIn("PhysToVirt", self.teb32_setup)
        self.assertNotIn("PhysToVirt", self.tls32_setup)
        self.assertNotIn("PhysToVirt", self.exit_stub32_setup)


if __name__ == "__main__":
    unittest.main(verbosity=2)
