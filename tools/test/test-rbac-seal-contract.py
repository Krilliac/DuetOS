#!/usr/bin/env python3
"""Contract: RBAC sealed store (W4-2 / W4-2b) stays off the constant key and fail-closed.

WHY
    W4-2 / W4-2b moves RBAC persistence off the in-kernel constant key
    `kRbacDefaultBootSealKey` to `/RBAC.DUE` next to `/AUTH.DUE` on the
    install-recorded system FAT32 volume, sealed under a dedicated HKDF subkey
    (`duetos/seal/v1/rbac`) with its own TPM NV rollback counter whose base is
    persisted in authenticated `SEALKEY.DAT` metadata. Because the old constant-key
    store only ever lived on RamVol (`/system/secrets/rbac.duet`), there is no
    durable constant-key store to migrate and the old key bytes must appear
    nowhere in `kernel/` in ANY form (string literal, split literal, char array,
    or hex/decimal byte list).

    This contract pins the source-level wiring:
      - `kRbacDefaultBootSealKey`, `MigrateLegacyConstantKeyOnce`,
        `kLegacyKeyBytes`, `kRbacLegacyPath`, and the old key bytes (in any
        spelling: string, char array, hex/decimal byte list) appear NOWHERE
        under `kernel/`;
      - `RBAC.DUE` and `RBAC.DUET` are system-reserved root files;
      - `SealKeyPurpose::RbacStore` uses its own HKDF label distinct from Auth;
      - `kNvIndexRbacRollbackCounter` is distinct from `kNvIndexRollbackCounter`
        and `kNvIndexBaselineCounter`;
      - `SEALKEY.DAT` persists authenticated `rbac_counter_base`
        (`kFlagRbacCounterBound`) and `seal_store.cpp` parameterises one shared
        `StoreLoadImpl` / `StoreSaveImpl` for both AUTH.DUE and RBAC.DUE;
      - `SealBootAttach` attaches `RBAC.DUE` (`RbacAttachSealedStore`) and calls
        `RbacSealedStoreUnavailable` on every locked/failure path;
      - `rbac_persist.cpp` refuses saves/loads when Unavailable, wipes the
        per-boot RAM key on attach/unavailable, and never falls back to RamVol
        once Attached;
      - untrusted subsystem/syscall TUs never reach the RBAC sealed attach API;
      - `test_rbac_sealed_w4` is registered in `tests/host/CMakeLists.txt`.
"""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

ROOT = Path(os.environ.get("DUETOS_CONTRACT_ROOT") or Path(__file__).resolve().parents[2])
KERNEL = ROOT / "kernel"
RBAC_H = (KERNEL / "security/rbac.h").read_text(encoding="utf-8")
RBAC_CPP = (KERNEL / "security/rbac.cpp").read_text(encoding="utf-8")
RBAC_PERSIST_CPP = (KERNEL / "security/rbac_persist.cpp").read_text(encoding="utf-8")
SEAL_KEY_H = (KERNEL / "security/seal_key.h").read_text(encoding="utf-8")
SEAL_KEY_CPP = (KERNEL / "security/seal_key.cpp").read_text(encoding="utf-8")
SEAL_STORE_CPP = (KERNEL / "security/seal_store.cpp").read_text(encoding="utf-8")
SEAL_BOOT_CPP = (KERNEL / "security/seal_boot.cpp").read_text(encoding="utf-8")
SYS_RESERVED_H = (KERNEL / "fs/system_reserved.h").read_text(encoding="utf-8")
TPM_NV_H = (KERNEL / "drivers/tpm/tpm_nv.h").read_text(encoding="utf-8")
HOST_CMAKE = (ROOT / "tests/host/CMakeLists.txt").read_text(encoding="utf-8")

OLD_KEY_BYTES = b"duetos-rbac-boot-seal-v2"
OLD_KEY_ASCII = OLD_KEY_BYTES.decode("ascii")
OLD_KEY_HEX = OLD_KEY_BYTES.hex()


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    while src.find(";", start, src.find("{", start)) != -1:
        start = src.index(signature, start + 1)
    return src[start : src.index("\n}", start) + 2]


def contains_old_key_in_any_spelling(text: str) -> str | None:
    """Detect the old constant key as a literal, split literal, char array, or byte list."""
    if OLD_KEY_ASCII in text:
        return "plain ASCII literal"
    if OLD_KEY_HEX in text.lower():
        return "contiguous hex literal"

    # Strip C/C++ comments to avoid false positives while inspecting code tokens.
    no_comments = re.sub(r"//[^\n]*", " ", text)
    no_comments = re.sub(r"/\*.*?\*/", " ", no_comments, flags=re.S)

    # Concatenate adjacent string/char literals and punctuation-separated char tokens:
    # catches {"d","u",...}, {'d','u','e',...}, "duetos-" "rbac-...", etc.
    chars = re.findall(r"'([^'\\])'|\"([^\"]*)\"", no_comments)
    joined_literals = "".join(c or s for c, s in chars)
    if OLD_KEY_ASCII in joined_literals:
        return "char-array or split string literal"

    # Parse integer byte lists (hex 0x64 or decimal 100) into raw bytes and search.
    nums: list[int] = []
    for tok in re.findall(r"\b(?:0[xX][0-9a-fA-F]+|\d+)[uUlL]*\b", no_comments):
        clean = tok.rstrip("uUlL")
        try:
            val = int(clean, 16) if clean.lower().startswith("0x") else int(clean, 10)
        except ValueError:
            continue
        if 0 <= val <= 255:
            nums.append(val)
    if OLD_KEY_BYTES in bytes(nums):
        return "numeric byte list (hex/decimal)"
    return None


class RbacSealContract(unittest.TestCase):
    def test_constant_key_and_legacy_migration_gone_from_kernel(self) -> None:
        forbidden_tokens = (
            "kRbacDefaultBootSealKey",
            "MigrateLegacyConstantKeyOnce",
            "kLegacyKeyBytes",
            "kRbacLegacyPath",
            "RbacReadLegacy",
            "RbacRemoveLegacy",
            "RbacLegacyMigrationRan",
            "read_legacy",
            "remove_legacy",
        )
        for path in KERNEL.rglob("*"):
            if path.suffix not in (".cpp", ".h", ".c", ".inc") or not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            for tok in forbidden_tokens:
                self.assertNotIn(tok, text, f"{path} still references forbidden token {tok}")
            hit = contains_old_key_in_any_spelling(text)
            self.assertIsNone(hit, f"{path} still contains old constant key ({hit})")

    def test_rbac_files_are_system_reserved(self) -> None:
        self.assertIn('"RBAC.DUE"', SYS_RESERVED_H)
        self.assertIn('"RBAC.DUET"', SYS_RESERVED_H)

    def test_rbac_has_distinct_hkdf_label_nv_counter_and_shared_store_impl(self) -> None:
        self.assertIn("RbacStore", SEAL_KEY_H)
        self.assertIn('"duetos/seal/v1/rbac"', SEAL_KEY_CPP)
        self.assertIn("kFlagRbacCounterBound", SEAL_KEY_CPP)
        self.assertIn("rbac_counter_base", SEAL_KEY_H)
        # AUTH and RBAC share one parameterised load/save implementation.
        self.assertIn("detail::SealStoreLoad(", body(SEAL_STORE_CPP, "SealStoreLoadResult SealRbacStoreLoad("))
        self.assertIn("detail::SealStoreSave(", body(SEAL_STORE_CPP, "SealStoreSaveResult SealRbacStoreSave("))
        m_auth = re.search(r"kNvIndexRollbackCounter\s*=\s*(0x[0-9A-Fa-f]+)", TPM_NV_H)
        m_base = re.search(r"kNvIndexBaselineCounter\s*=\s*(0x[0-9A-Fa-f]+)", TPM_NV_H)
        m_rbac = re.search(r"kNvIndexRbacRollbackCounter\s*=\s*(0x[0-9A-Fa-f]+)", TPM_NV_H)
        self.assertIsNotNone(m_auth)
        self.assertIsNotNone(m_base)
        self.assertIsNotNone(m_rbac)
        assert m_auth and m_base and m_rbac
        self.assertNotEqual(int(m_rbac.group(1), 16), int(m_auth.group(1), 16))
        self.assertNotEqual(int(m_rbac.group(1), 16), int(m_base.group(1), 16))

    def test_seal_boot_attaches_and_locks_rbac(self) -> None:
        attach = body(SEAL_BOOT_CPP, "void SealBootAttach(")
        self.assertIn("RbacAttachSealedStore(", attach)
        self.assertEqual(
            SEAL_BOOT_CPP.count("RbacSealedStoreUnavailable()"),
            SEAL_BOOT_CPP.count("AuthSealedStoreUnavailable()"),
            "every AuthSealedStoreUnavailable path must also lock RBAC",
        )
        self.assertGreaterEqual(SEAL_BOOT_CPP.count("RbacSealedStoreUnavailable()"), 4)
        reprov = body(SEAL_BOOT_CPP, "SealProvisionResult Reprovision(")
        self.assertIn("RemoveIfPresent(kRbacStoreStaging)", reprov)
        self.assertIn("RemoveIfPresent(kRbacStorePath)", reprov)
        make_p = body(SEAL_BOOT_CPP, "SealPlatform MakePlatform(")
        self.assertIn("p.rbac_counter_ensure = RbacCounterEnsure;", make_p)
        self.assertIn("p.rbac_counter_read = RbacCounterRead;", make_p)

    def test_rbac_locked_and_attached_never_fall_back_and_wipe_ram_key(self) -> None:
        save = body(RBAC_PERSIST_CPP, "bool SavePersistedHeld(")
        unavail = save.index("if (sealed_mode == SealedMode::Unavailable)")
        attached = save.index("if (sealed_mode == SealedMode::Attached)")
        legacy_write = save.index("DefaultBackendWrite(")
        self.assertLess(unavail, attached)
        self.assertLess(attached, legacy_write)
        wipe = body(RBAC_PERSIST_CPP, "void WipeFallbackAndRamVol(")
        self.assertIn("VolatileZero(g_boot_ram_seal_key", wipe)
        self.assertIn("g_boot_ram_seal_key_ready = false;", wipe)

    def test_untrusted_tus_never_reach_rbac_seal_attach(self) -> None:
        for sub in ("subsystems", "syscall"):
            for path in (KERNEL / sub).rglob("*"):
                if path.suffix not in (".cpp", ".h", ".inc") or not path.is_file():
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
                for token in ("RbacAttachSealedStore", "RbacSealedStoreUnavailable"):
                    self.assertNotIn(token, text, f"{path} reaches {token}")

    def test_host_test_registered(self) -> None:
        self.assertIn("add_host_test(rbac_sealed_w4)", HOST_CMAKE)


if __name__ == "__main__":
    unittest.main(verbosity=1)
