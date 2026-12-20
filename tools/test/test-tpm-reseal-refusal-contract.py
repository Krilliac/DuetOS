#!/usr/bin/env python3
"""Contract: cmdline tpm.baseline=seal never re-seals a provisioned TPM; only the
owner-authorised `tpm baseline reseal` (admin session + local console) may.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
fails = []


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8", errors="replace")


store = read("kernel/drivers/tpm/tpm_baseline_store.cpp")
boot = read("kernel/drivers/tpm/tpm_baseline_boot.cpp")
hdr = read("kernel/drivers/tpm/tpm_measure.h")
sh = read("kernel/shell/shell_security.cpp")
disp = read("kernel/shell/shell_dispatch.cpp")

gate = store.find("if (!epoch_absent && !reprovision_authorised)")
if gate < 0 or gate > store.find("Provision(ops, scratch, rep)"):
    fails.append("store.cpp: seal refusal must precede Provision()")
if "rep.reprovision_refused = true;" not in store:
    fails.append("store.cpp: refusal must set reprovision_refused")
if "report.reprovision_refused" not in boot or "reseal=REFUSED" not in boot:
    fails.append("boot.cpp: REFUSED WARN arm / serial sentinel missing")
if "!report.reprovision_refused" not in boot:
    fails.append("boot.cpp: generic 'seal ignored' WARN must be suppressed on refusal")
# The authorised flag may be passed true only by TpmReprovisionSealedBaseline.
passes = [m.start() for m in re.finditer(r"/\*reprovision_authorised=\*/true", boot)]
fn = boot.find("TpmReprovisionSealedBaseline()")
if len(passes) != 1 or fn < 0 or passes[0] < fn:
    fails.append("boot.cpp: reprovision_authorised=true must appear exactly once, in TpmReprovisionSealedBaseline")
if "Re-provisioning (owner decision 2026-12-19" not in hdr:
    fails.append("tpm_measure.h: re-provisioning rule / GAP not rewritten")
if not re.search(r'RequireAdmin\("TPM"\).*?ShellLineChannel\(\) != ::duetos::core::AuthChannel::Local.*?TpmReprovisionSealedBaseline',
                 sh, re.S):
    fails.append("shell_security.cpp: CmdTpm must gate on RequireAdmin and a Local line before reseal")
if 'StrEq(cmd, "tpm")' not in disp:
    fails.append("shell_dispatch.cpp: tpm command not dispatched")
for f in fails:
    print("FAIL:", f)
print("PASS" if not fails else f"{len(fails)} failure(s)")
sys.exit(1 if fails else 0)
