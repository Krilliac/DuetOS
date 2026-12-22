#!/usr/bin/env python3
"""Contract: the sealed auth store (sealing slice 4) stays wired and fail-closed.

WHY
    Slice 4 moves the account table into AUTH.DUE on the installed system
    volume, keyed by an install root key (SEALKEY.DAT) that is sealed to the
    TPM or wrapped under a boot passphrase. The behaviour is proven by host
    tests (tests/host/test_seal_key_s4.cpp, tests/host/test_auth_sealed_s4.cpp);
    this contract pins the source-level wiring those tests cannot see:
      - boot calls SealBootAttach in BootBringupDevices, after the system
        volume is selected and after the reserved-path exceptions load
        (GuardLoadDiskExceptions), and the boot-time auth self-tests (which
        drive the RamVol store) run in BootBringupDesktop, which main.cpp
        calls first;
      - once auth is Attached the sealed store is its only save / load
        target, and a locked store (Unavailable) refuses both before the
        public-key backend is reached;
      - the epoch rule accepts only epoch == counter (never counter - 1);
      - every passphrase buffer is wiped, and no SerialWrite / KLOG in the
        seal glue prints anything but a literal or a fixed result name;
      - the seal core uses the in-tree crypto only (HKDF, HMAC, Argon2id,
        ChaCha20-Poly1305, wipe) and never reaches kernel services directly;
      - no syscall handler or subsystem thunk can reach the seal API;
      - every seal file read keeps "absent" apart from a failed directory
        read (fs::SystemVolumeLookupRootFile), never Fat32LookupPath, whose
        false covers both;
      - that lookup never walks the root through WalkDirChain (one bool for a
        miss and a failed walk) or ReadFatEntry (a failed FAT read reads as
        end-of-chain), a chain past its cap is Error, and the header and
        wiki/security/Sealing.md state the cap the code applies
        (kRootChainMaxClusters), not WalkDirChain's 2 MiB bound;
      - the TPM anchor runs before any unseal, prompt or counter define, and
        a missing (or Downgraded) key file over a live counter locks the
        store instead of re-provisioning, unless the operator asks and
        confirms; a re-provision removes the old store before provisioning
        and never falls back to the public-key store;
      - the account table fits the sealed payload (static_assert);
      - the host tests are registered.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL = ROOT / "kernel"
BOOT = (KERNEL / "core/boot_bringup.cpp").read_text(encoding="utf-8")
MAIN = (KERNEL / "core/main.cpp").read_text(encoding="utf-8")
AUTH = (KERNEL / "security/auth.cpp").read_text(encoding="utf-8")
# The glue and its console prompts (split into seal_console.cpp) are one unit
# for the secret-handling checks below.
SEAL_BOOT = (KERNEL / "security/seal_boot.cpp").read_text(encoding="utf-8") + (
    KERNEL / "security/seal_console.cpp"
).read_text(encoding="utf-8")
CONSOLE = (KERNEL / "security/seal_console.cpp").read_text(encoding="utf-8")
SERIAL_CPP = (KERNEL / "arch/x86_64/serial.cpp").read_text(encoding="utf-8")
SERIAL_H = (KERNEL / "arch/x86_64/serial.h").read_text(encoding="utf-8")
SYSVOL = (KERNEL / "fs/system_volume.cpp").read_text(encoding="utf-8")
SYSVOL_H = (KERNEL / "fs/system_volume.h").read_text(encoding="utf-8")
SEALING_MD = (ROOT / "wiki/security/Sealing.md").read_text(encoding="utf-8")
SEAL_KEY = (KERNEL / "security/seal_key.cpp").read_text(encoding="utf-8")
SEAL_STORE = (KERNEL / "security/seal_store.cpp").read_text(encoding="utf-8")
HOST_CMAKE = (ROOT / "tests/host/CMakeLists.txt").read_text(encoding="utf-8")


def body(src: str, signature: str) -> str:
    """Body of the definition (not a forward declaration) starting at `signature`."""
    start = src.index(signature)
    while src.find(";", start, src.find("{", start)) != -1:
        start = src.index(signature, start + 1)
    return src[start : src.index("\n}", start) + 2]


def call_args(src: str, callee: str) -> list[str]:
    """Return the argument text of every `callee(` call (balanced parens)."""
    out = []
    for m in re.finditer(re.escape(callee) + r"\s*\(", src):
        depth, i = 1, m.end()
        while depth:
            depth += {"(": 1, ")": -1}.get(src[i], 0)
            i += 1
        out.append(src[m.end() : i - 1])
    return out


class SealBootContract(unittest.TestCase):
    def test_attach_runs_after_volume_selection_and_disk_exceptions(self) -> None:
        devices = body(BOOT, "void BootBringupDevices(")
        guard = devices.index("GuardLoadDiskExceptions();")
        attach = devices.index("duetos::security::SealBootAttach();")
        self.assertLess(guard, attach)
        self.assertEqual(BOOT.count("SealBootAttach();"), 1, "attach exactly once")
        self.assertIn('#include "security/seal_boot.h"', BOOT)

    def test_auth_selftests_run_before_attach(self) -> None:
        desktop = body(BOOT, "void BootBringupDesktop(")
        self.assertIn("AuthPersistSelfTest()", desktop)
        self.assertLess(MAIN.index("BootBringupDesktop("), MAIN.index("BootBringupDevices("))

    def test_locked_store_never_falls_back(self) -> None:
        save = body(AUTH, "bool SavePersistedHeld(bool replace_unreadable")
        refuse = save.index("if (g_sealed_mode == SealedMode::Unavailable)")
        self.assertIn("return false;", save[refuse : refuse + 160])
        attached = save.index("if (sealed_mode == SealedMode::Attached)")
        legacy_write = save.index("backend.write(")
        self.assertLess(refuse, attached)
        self.assertLess(attached, legacy_write)
        attached_block = save[attached : save.index("\n    }\n", attached) + 6]
        self.assertIn("return sealed_ok;", attached_block)
        self.assertNotIn("backend.", attached_block)

        load = body(AUTH, "PersistLoad LoadPersistedImpl()")
        unavailable = load.index("if (sealed_mode == SealedMode::Unavailable)")
        self.assertIn("return PersistLoad::Unreadable;", load[unavailable : unavailable + 120])
        self.assertLess(unavailable, load.index("if (sealed_mode == SealedMode::Attached)"))

    def test_epoch_rule_is_exact(self) -> None:
        decide = body(SEAL_STORE, "SealEpochVerdict SealEpochDecide(")
        self.assertIn("main.valid && main.epoch == counter", decide)
        self.assertIn("staged.valid && staged.epoch == counter", decide)
        self.assertNotRegex(decide, r"counter\s*-\s*1|epoch\s*\+\s*1\s*==|epoch\s*<|epoch\s*>")
        self.assertIn("return SealEpochVerdict::CounterError;", decide)

    def test_secret_buffers_wiped(self) -> None:
        for name in re.findall(r"\bchar (\w+)\[", SEAL_BOOT):
            self.assertRegex(SEAL_BOOT, rf"VolatileZero\({name}, sizeof\({name}\)\)", f"char {name}[] not wiped")
        read_line = body(SEAL_BOOT, "bool ReadSecretLine(")
        self.assertIn("crypto::VolatileZero(out, cap);", read_line)
        unlock = body(SEAL_KEY, "SealUnlockResult SealKeyUnlock(")
        self.assertIn("VolatileZero(pass", unlock)

    def test_no_secret_reaches_serial_or_klog(self) -> None:
        allowed_names = {"why", "UnlockResultName(ur)", "ProvisionResultName(r)"}
        for callee in ("SerialWrite", "KLOG_WARN", "KLOG_INFO", "KLOG_WARN_S", "KLOG_WARN_V", "KLOG_DEBUG_S"):
            for args in call_args(SEAL_BOOT, callee):
                parts = [p.strip() for p in re.split(r",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", args)]
                for p in parts:
                    if p.startswith('"') or p in allowed_names or p == "attempt":
                        continue
                    # Adjacent string literals (concatenation) are literals.
                    if re.fullmatch(r'("([^"\\]|\\.)*"\s*)+', p):
                        continue
                    self.fail(f"{callee}({args}) prints a non-literal: {p}")
        for src in (SEAL_KEY, SEAL_STORE):
            self.assertNotRegex(src, r"\bKLOG_|SerialWrite|\bLog\(")

    def test_seal_core_uses_in_tree_crypto_only(self) -> None:
        allowed = {
            '"security/seal_key.h"',
            '"security/seal_internal.h"',
            '"crypto/hkdf.h"',
            '"crypto/hmac.h"',
            '"crypto/wipe.h"',
            '"security/argon2id.h"',
            '"security/chacha20_poly1305.h"',
        }
        for src in (SEAL_KEY, SEAL_STORE):
            for inc in re.findall(r"#include (\S+)", src):
                self.assertIn(inc, allowed, f"seal core includes {inc}")
            self.assertNotRegex(src, r"\brotl|\brotr|quarter_round|QuarterRound|<<\s*7\s*\|")

    def test_untrusted_tus_never_reach_seal(self) -> None:
        scanned = 0
        for sub in ("subsystems", "syscall"):
            for path in (KERNEL / sub).rglob("*"):
                if path.suffix not in (".cpp", ".h", ".inc") or not path.is_file():
                    continue
                scanned += 1
                text = path.read_text(encoding="utf-8", errors="replace")
                for token in ("seal_key.h", "seal_boot.h", "SealBootAttach", "AuthAttachSealedStore",
                              "AuthSealedStoreUnavailable", "SealStoreSave", "SealKeyUnlock"):
                    self.assertNotIn(token, text, f"{path} reaches {token}")
        self.assertGreater(scanned, 100, "scan found nothing: would pass vacuously")

    def test_seal_file_reads_are_tri_state(self) -> None:
        self.assertNotIn("Fat32LookupPath", SEAL_BOOT, "a failed directory read must never read as absent")
        read = body(SEAL_BOOT, "SealFileRead ReadFile(")
        self.assertIn("fs::SystemVolumeLookupRootFile(v, path, &e)", read)
        absent = read.index("return SealFileRead::Absent;")
        self.assertIn("if (found == fs::SystemFileLookup::Absent)", read[absent - 80 : absent])
        self.assertEqual(read.count("return SealFileRead::Absent;"), 1)
        write = body(SEAL_BOOT, "bool WriteFile(")
        self.assertIn("if (found == fs::SystemFileLookup::Error)", write)

    def test_tpm_anchor_precedes_unseal_prompt_and_define(self) -> None:
        unlock = body(SEAL_KEY, "SealUnlockResult SealKeyUnlock(")
        self.assertLess(unlock.index("CheckAnchor(p, file)"), unlock.index("UnlockChecked("))
        self.assertLess(unlock.index("CheckAnchor(p, file)"), unlock.index("prompt(prompt_ctx"))
        unlock_bytes = body(SEAL_KEY, "SealUnlockResult SealKeyUnlockBytes(")
        self.assertLess(unlock_bytes.index("CheckAnchor(p, file)"), unlock_bytes.index("UnlockChecked("))
        provision = body(SEAL_KEY, "SealProvisionResult SealKeyProvision(")
        self.assertLess(provision.index("ReadCounterAnchor(p)"), provision.index("p.counter_ensure("))
        self.assertIn("return SealProvisionResult::CounterExists;", provision)
        gate = body(SEAL_BOOT, "bool OperatorReprovision(")
        self.assertRegex(gate, r'if \(!core::CmdlineMatches\([^;]*"sealkey", "reprovision"\)\)\s*return false;')
        self.assertIn("if (!SealConfirmReprovision(&channel))", gate)
        # Owner decision 2026-12-12: only the machine's own keyboard confirms.
        self.assertIn("if (channel != core::AuthChannel::Local)", gate)
        self.assertEqual(gate.count("return true;"), 1)
        confirm = body(SEAL_BOOT, "bool SealConfirmReprovision(")
        self.assertLess(confirm.index("*channel = core::AuthChannel::Serial;"), confirm.index("ReadSecretLine("))
        self.assertIn("if (got && !from_serial)", confirm)
        boot = body(SEAL_BOOT, "bool Provision(")
        self.assertIn("r == SealProvisionResult::CounterExists && OperatorReprovision()", boot)
        self.assertIn("r == SealProvisionResult::CounterExists", boot[boot.index("AuthSealedStoreUnavailable") - 300 :])
        self.assertIn("if (anchored ||", boot, "a failed re-provision must never fall back")
        attach = body(SEAL_BOOT, "void SealBootAttach(")
        self.assertIn("(ur == SealUnlockResult::Downgraded) && OperatorReprovision()", attach)
        # Only these two places may reach the destructive path.
        self.assertEqual(SEAL_BOOT.count("Reprovision(p)"), 2)
        self.assertEqual(SEAL_BOOT.count("Provision(discard_downgraded)"), 1)
        reprov = body(SEAL_BOOT, "SealProvisionResult Reprovision(")
        self.assertLess(reprov.index("RemoveIfPresent(kStorePath)"), reprov.index("SealKeyProvision("))
        for src in (SEAL_KEY, SEAL_BOOT, AUTH):
            self.assertNotIn("SealKeyRewriteAllowed", src)

    def test_seal_randomness_fails_closed_unseeded(self) -> None:
        # The root key, passphrase salt / wrap nonce and every AUTH.DUE nonce
        # come from a hardware-seeded pool or not at all (the TSC-seeded DRBG
        # is modelable); behaviour: test_seal_key_s4 / test_seal_boot_s4.
        rnd = body(SEAL_BOOT, "bool Random(")
        first_check = rnd.index("if (!core::RandomIsSeeded())")
        arm = rnd.index("security::PersistenceArmDeferredSeal();")
        second_check = rnd.index("if (!core::RandomIsSeeded())", arm)
        self.assertLess(first_check, arm)
        self.assertLess(arm, second_check)
        self.assertLess(second_check, rnd.index("core::RandomFillBytes("))
        self.assertIn("return false;", rnd)
        for src in (SEAL_KEY, SEAL_STORE):
            self.assertNotRegex(src, r"(?m)^\s*p\.random\(", "a seal draw must check the platform's refusal")
        provision = body(SEAL_KEY, "SealProvisionResult SealKeyProvision(")
        self.assertLess(provision.index("return SealProvisionResult::NoEntropy;"), provision.index("p.counter_ensure("))
        save = body(SEAL_STORE, "SealStoreSaveResult SealStoreSave(")
        self.assertIn("if (!p.random(p.ctx, nonce, kNonceBytes))", save)
        self.assertLess(save.index("p.random("), save.index("p.write_file("))
        reprov = body(SEAL_BOOT, "SealProvisionResult Reprovision(")
        self.assertLess(reprov.index("if (!core::RandomIsSeeded())"), reprov.index("RemoveIfPresent("))

    def test_root_lookup_never_truncates_silently(self) -> None:
        lookup = body(SYSVOL, "SystemFileLookup SystemVolumeLookupRootFile(")
        self.assertNotIn("WalkDirChain", lookup, "WalkDirChain's false covers both a miss and a failed walk")
        self.assertIn("return SystemFileLookup::Error; // longer than the cap", lookup)
        link = body(SYSVOL, "RootLink ReadRootLink(")
        for code in (lookup, link, body(SYSVOL, "RootScan ScanRootCluster(")):
            self.assertNotIn("ReadFatEntry", code, "ReadFatEntry folds a read failure into end-of-chain")
        self.assertIn("return RootLink::Error;", link)
        self.assertIn("link >= 0x0FFFFFF8u", link)

    def test_root_lookup_cap_documented_as_coded(self) -> None:
        # The lookup's Error threshold keeps "no key file" apart from "could not
        # tell", so its documentation must name the cap the walk applies, not
        # WalkDirChain's 2 MiB directory bound (which a 2026-12 rewrite of the
        # header wrongly claimed).
        m = re.search(r"constexpr u32 kRootChainMaxClusters = (\d+)u?;", SYSVOL)
        self.assertIsNotNone(m, "kRootChainMaxClusters not found in system_volume.cpp")
        cap = m.group(1)
        lookup = body(SYSVOL, "SystemFileLookup SystemVolumeLookupRootFile(")
        self.assertIn("step < kRootChainMaxClusters", lookup)
        decl = SYSVOL_H.index("SystemFileLookup SystemVolumeLookupRootFile(")
        doc_lines = []
        for line in reversed(SYSVOL_H[:decl].rstrip("\n").split("\n")):
            if not line.lstrip().startswith("///"):
                break
            doc_lines.insert(0, line.lstrip()[3:])
        doc = " ".join(" ".join(doc_lines).split())
        self.assertIn(f"a chain past kRootChainMaxClusters ({cap} clusters", doc)
        self.assertNotIn("2 MiB", doc, "the seal lookup's cap is kRootChainMaxClusters, not the 2 MiB walk bound")
        wiki = " ".join(SEALING_MD.split())
        self.assertIn(f"root chain longer than {cap} clusters (`kRootChainMaxClusters`", wiki)
        self.assertNotIn("stops silently at its 64-cluster", wiki, "WalkDirChain now fails past 2 MiB")

    def test_account_table_fits_sealed_payload(self) -> None:
        self.assertIn("static_assert(kAuthMaxPayloadBytes <= duetos::security::seal::kStoreMaxPayloadBytes", AUTH)

    def test_console_polls_both_sources_and_ignores_absent_uart(self) -> None:
        # Mythos (sealing slice 4): a missing UART reads LSR 0xFF, which looked
        # like data forever and starved the PS/2 keyboard.
        # The console reads COM1 only through the serial driver's read, whose
        # line-status test treats 0xFF as no UART.
        self.assertNotIn("arch::Inb(", CONSOLE, "a COM1 port read bypasses SerialReadByteNonblocking's no-UART check")
        self.assertIn("RxNext()", body(SERIAL_CPP, "i32 SerialReadByteNonblocking("))
        self.assertIn("RxFill()", body(SERIAL_CPP, "i32 RxNext("))
        self.assertIn("SerialLsrRxReady(Inb(kCom1Port + kRegLineStatus))", body(SERIAL_CPP, "void RxFill("))
        self.assertEqual(SERIAL_CPP.count("Inb(kCom1Port + kRegData)"), 1, "a second COM1 receive path")
        self.assertIn("return lsr != 0xFF && (lsr & 0x01) != 0;", SERIAL_H)
        # COM2 (the GDB stub's port) uses the same readiness test: with no
        # COM2 a bare data-ready bit fed the stub 0xFF junk.
        for com2_read in ("u8 SerialCom2ReadByteBlocking(", "duetos::i32 SerialCom2ReadByteNonblocking("):
            self.assertIn("SerialLsrRxReady(Inb(kCom2Port + kRegLineStatus))", body(SERIAL_CPP, com2_read))
        self.assertNotIn("kLsrDataReady", SERIAL_CPP, "a receive-ready test bypasses SerialLsrRxReady")
        read_line = body(CONSOLE, "bool ReadSecretLine(")
        self.assertIn("arch::SerialReadByteNonblocking()", read_line)
        # The flush drains until the PS/2 ring is empty: TryReadChar's 0 also
        # means "consumed a release", so stopping there leaves keys queued.
        flush = body(CONSOLE, "void FlushInput(")
        self.assertIn("Ps2KeyboardRawPending()", flush)
        self.assertNotIn("Ps2KeyboardTryReadChar() != 0", flush)
        self.assertIn("line.serial_byte = true;", read_line)
        self.assertIn("Ps2KeyboardTryReadChar()", read_line)
        self.assertNotRegex(read_line, r"else\s*\{[^}]*Ps2KeyboardTryReadChar", "PS/2 only polled when COM1 is idle")
        confirm = body(CONSOLE, "bool SealConfirmReprovision(")
        self.assertIn("*channel = core::AuthChannel::Serial;", confirm)
        self.assertIn("if (got && !from_serial)", confirm)

    def test_host_tests_registered(self) -> None:
        self.assertIn("add_host_test(seal_key_s4)", HOST_CMAKE)
        self.assertIn("add_host_test(auth_sealed_s4)", HOST_CMAKE)
        self.assertIn("add_host_test(seal_lookup_s4)", HOST_CMAKE)
        self.assertIn("add_host_test(seal_boot_s4)", HOST_CMAKE)
        self.assertIn("add_host_test(seal_console_sc)", HOST_CMAKE)


if __name__ == "__main__":
    unittest.main(verbosity=1)
