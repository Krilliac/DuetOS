#!/usr/bin/env python3
"""Contract: RBAC sealed store (W4-2) stays off the constant key and fail-closed.

WHY
    W4-2 moves RBAC persistence off the in-kernel constant key
    `kRbacDefaultBootSealKey` to `/RBAC.DUE` next to `/AUTH.DUE` on the
    install-recorded system FAT32 volume, sealed under a dedicated HKDF subkey
    (`duetos/seal/v1/rbac`) with its own TPM NV rollback counter and fail-closed
    RAM-only handling. This contract pins the source-level wiring:
      - `kRbacDefaultBootSealKey` is gone from `kernel/security/rbac.{h,cpp}`;
      - `RBAC.DUE` and `RBAC.DUET` are system-reserved root files;
      - `SealKeyPurpose::RbacStore` uses its own HKDF label distinct from Auth;
      - `kNvIndexRbacRollbackCounter` is distinct from `kNvIndexRollbackCounter`
        and `kNvIndexBaselineCounter`;
      - `SealBootAttach` attaches `RBAC.DUE` (`RbacAttachSealedStore`) and calls
        `RbacSealedStoreUnavailable` on every locked/failure path;
      - `rbac.cpp` refuses saves/loads when Unavailable and never falls back
        to RamVol once Attached;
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
SEAL_KEY_H = (KERNEL / "security/seal_key.h").read_text(encoding="utf-8")
SEAL_KEY_CPP = (KERNEL / "security/seal_key.cpp").read_text(encoding="utf-8")
SEAL_BOOT_CPP = (KERNEL / "security/seal_boot.cpp").read_text(encoding="utf-8")
SYS_RESERVED_H = (KERNEL / "fs/system_reserved.h").read_text(encoding="utf-8")
TPM_NV_H = (KERNEL / "drivers/tpm/tpm_nv.h").read_text(encoding="utf-8")
HOST_CMAKE = (ROOT / "tests/host/CMakeLists.txt").read_text(encoding="utf-8")


def body(src: str, signature: str) -> str:
    start = src.index(signature)
    while src.find(";", start, src.find("{", start)) != -1:
        start = src.index(signature, start + 1)
    return src[start : src.index("\n}", start) + 2]


class RbacSealContract(unittest.TestCase):
    def test_constant_key_gone_from_rbac(self) -> None:
        self.assertNotIn("kRbacDefaultBootSealKey", RBAC_CPP)
        self.assertNotIn("kRbacDefaultBootSealKey", RBAC_H)
        self.assertNotIn('"duetos-rbac-boot-seal-v2"', RBAC_CPP)
        # Normal save/load/init/key-resolution paths must never touch legacy migration.
        for fn in (
            "bool EnsureBootRamSealKey(",
            "bool ResolveRamSealKey(",
            "bool SavePersistedHeld(",
            "bool LoadPersistedHeld(",
            "void RbacInit(",
        ):
            fn_body = body(RBAC_CPP, fn)
            self.assertNotIn("MigrateLegacyConstantKeyOnce", fn_body, f"{fn} must not call legacy migration")
            self.assertNotIn("kLegacyKeyBytes", fn_body, f"{fn} must not reference legacy key")
        # Legacy decoder is called only once, inside RbacAttachSealedStore.
        self.assertEqual(RBAC_CPP.count("MigrateLegacyConstantKeyOnce("), 2)  # def + 1 call
        attach = body(RBAC_CPP, "RbacSealedAttach RbacAttachSealedStore(")
        self.assertIn("MigrateLegacyConstantKeyOnce(", attach)

    def test_rbac_files_are_system_reserved(self) -> None:
        self.assertIn('"RBAC.DUE"', SYS_RESERVED_H)
        self.assertIn('"RBAC.DUET"', SYS_RESERVED_H)

    def test_rbac_has_distinct_hkdf_label_and_nv_counter(self) -> None:
        self.assertIn("RbacStore", SEAL_KEY_H)
        self.assertIn('"duetos/seal/v1/rbac"', SEAL_KEY_CPP)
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

    def test_rbac_locked_and_attached_never_fall_back(self) -> None:
        save = body(RBAC_CPP, "bool SavePersistedHeld(")
        unavail = save.index("if (sealed_mode == SealedMode::Unavailable)")
        attached = save.index("if (sealed_mode == SealedMode::Attached)")
        legacy_write = save.index("DefaultBackendWrite(")
        self.assertLess(unavail, attached)
        self.assertLess(attached, legacy_write)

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
