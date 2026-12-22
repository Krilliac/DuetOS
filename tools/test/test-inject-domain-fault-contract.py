#!/usr/bin/env python3
"""Contract: the synthetic fault-domain injector is built, bound in ONE asm
statement, called from a smoke profile and gated in CI.

core-diag-util:inject-domain-fault-unwired. kernel/test/inject_domain_fault.cpp
used to compile to nothing (no CMake option), had no caller, and bound its
region with two separate asm statements plus a C++ fixup function, which the
trap dispatcher (RIP rewrite only) would `ret` through the wrong frame. The
behavioural gate is `profile-boot-smoke.sh domain-fault` (CI job
qemu-smoke-domain-fault); this script pins the wiring that makes it run.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def main() -> int:
    errors = []

    def need(cond, msg: str) -> None:
        if not cond:
            errors.append(msg)

    cm = read("kernel/CMakeLists.txt")
    need(re.search(r"^option\(DUETOS_INJECT_DOMAIN_FAULT\b.*\bOFF\)\s*$", cm, flags=re.M),
         "kernel/CMakeLists.txt: no option(DUETOS_INJECT_DOMAIN_FAULT ... OFF)")
    # duetos-kernel-config carries the flags of every kernel source, both link stages included.
    need(re.search(r"target_compile_definitions\(duetos-kernel-config\s+INTERFACE\s+DUETOS_INJECT_DOMAIN_FAULT=1\)", cm),
         "kernel/CMakeLists.txt: duetos-kernel-config lacks DUETOS_INJECT_DOMAIN_FAULT=1")
    presets = read("CMakePresets.json")
    need("DUETOS_INJECT_DOMAIN_FAULT" not in presets,
         "CMakePresets.json: no preset may turn the deliberate-fault fixture on")

    hdr = read("kernel/debug/extable_bind.h")
    need("define EXTABLE_BIND_REGISTER_LABEL(" in hdr, "extable_bind.h: EXTABLE_BIND_REGISTER_LABEL missing")
    for gone in ("EXTABLE_BIND_BEGIN", "EXTABLE_BIND_END"):
        need(gone not in hdr, f"extable_bind.h: split-statement macro {gone} is back")
    need(re.search(r"-> bool", hdr) and "return ::duetos::debug::ExtableBindRegion(" in hdr,
         "extable_bind.h: EXTABLE_BIND_REGISTER_LABEL must evaluate to the bind result")

    tu = read("kernel/test/inject_domain_fault.cpp")
    asm_blocks = re.findall(r"asm volatile\((?P<body>(?:\s*\"[^\"]*\")+)", tu)
    one = [b for b in asm_blocks if "_extbind_inject_region_begin:" in b]
    need(len(one) == 1, "inject TU: the begin label must be emitted by exactly one asm statement")
    if one:
        body = one[0]
        marks = ("_extbind_inject_region_begin:", "movq (%1), %0", "_extbind_inject_region_end:",
                 "_extbind_inject_region_fixup:")
        pos = [body.find(m) for m in marks]
        need(all(p >= 0 for p in pos) and pos == sorted(pos),
             "inject TU: begin label / faulting movq / end label / fixup label not in ONE ordered asm statement")
    need(re.search(r'asm volatile\((?:\s*"[^"]*")+\s*:[^;]*:[^;]*:\s*"memory"\)', tu),
         "inject TU: the bound asm statement lost its memory clobber")
    need(re.search(r"if \(!EXTABLE_BIND_REGISTER_LABEL\(inject_region,", tu),
         "inject TU: extable bind result not checked before faulting")
    need("InjectFixup" not in tu, "inject TU: a C++ fixup function is back")
    need(tu.count("bool InjectDomainFaultSmoke()") == 2,
         "inject TU: InjectDomainFaultSmoke must be defined for both flag states")
    # The init hook runs inside d.init(), before FaultDomainRestart stores
    # Running and bumps restart_count, so "both hooks ran" is not "restart
    # done" on SMP (run rv-l21b-domfault). The PASS/FAIL verdict may only be
    # taken once restart_count advanced AND the state reads Running.
    smoke = tu.split("bool InjectDomainFaultSmoke()", 1)[-1].split("#else", 1)[0]
    done = smoke.find("LoadRestartCount(d) > restart_base && LoadState(d) == ::duetos::core::ModuleState::Running")
    verdict = smoke.find("const bool one_restart")
    need(done >= 0 and verdict > done,
         "inject TU: verdict taken before restart_count advanced and the domain read Running (hook-counter race)")
    need("d->state ==" not in smoke, "inject TU: plain cross-CPU read of d->state is back")

    sp = read("kernel/test/smoke_profile.cpp")
    need('TokenMatches(value, end, "domain-fault")' in sp, "smoke_profile.cpp: domain-fault not parsed")
    need('return "domain-fault";' in sp, "smoke_profile.cpp: domain-fault not named")
    need("case SmokeProfile::DomainFault:" in sp.split("u64 ProfileSleepTicks", 1)[-1].split("} // namespace", 1)[0],
         "smoke_profile.cpp: ProfileSleepTicks has no DomainFault row")
    need(re.search(r"if \(g_profile == SmokeProfile::DomainFault\)\s*\n\s*\(void\)InjectDomainFaultSmoke\(\);", sp),
         "smoke_profile.cpp: InjectDomainFaultSmoke not called for the DomainFault profile")
    need("DomainFault," in read("kernel/test/smoke_profile.h"), "smoke_profile.h: no SmokeProfile::DomainFault")

    sh = read("tools/test/profile-boot-smoke.sh")
    need("    domain-fault)" in sh, "profile-boot-smoke.sh: no domain-fault case")
    need('"[inject-domain] PASS (fixup + dump + heartbeat restart)"' in sh,
         "profile-boot-smoke.sh: domain-fault does not assert the PASS line")
    need('"=== DUETOS DOMAIN DUMP BEGIN ==="' in sh, "profile-boot-smoke.sh: domain-fault does not assert the dump")
    need("cancellation-smp | domain-fault" in sh and "cancellation-smp domain-fault" in sh,
         "profile-boot-smoke.sh: usage / valid lists omit domain-fault")

    wf = read(".github/workflows/build.yml")
    job = wf.split("  qemu-smoke-domain-fault:", 1)
    need(len(job) == 2, ".github/workflows/build.yml: no qemu-smoke-domain-fault job")
    if len(job) == 2:
        body = job[1].split("\n  qemu-smoke:", 1)[0]
        need("-DDUETOS_INJECT_DOMAIN_FAULT=ON" in body, "CI domain-fault job does not configure the flag ON")
        need(re.search(r"profile-boot-smoke\.sh domain-fault build/x86_64-debug-inject", body),
             "CI domain-fault job does not run the domain-fault profile on its build")
        need('DUETOS_BUILD_DIR="$PWD/build/x86_64-debug-inject"' in body,
             "CI domain-fault job does not point run.sh at the flagged build")

    for err in errors:
        print("FAIL: " + err)
    if errors:
        return 1
    print("OK: inject-domain-fault wiring contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())
