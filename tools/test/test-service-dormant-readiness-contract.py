#!/usr/bin/env python3
"""DP-23 contract: dormant services are never reported ready.

A service that is registered and healthy but intentionally not serving (no
device, on demand, unmet optional dependency, or its ingress does not exist
yet) declares DORMANT. READY means accepting and serving requests. This test
freezes the pieces that keep those apart: which boot services declare what,
exhaustive switches over the readiness enums, the boot report, and the `svc`
listing.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def read(relative: str) -> str:
    return (ROOT / relative).read_text(encoding="utf-8")


def strip_comments(source: str) -> str:
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.S)
    return re.sub(r"//[^\n]*", "", source)


READINESS_H = read("kernel/core/service_readiness.h")
REPORT_H = read("kernel/core/service_boot_report.h")
LIVE_CPP = read("kernel/core/service_bootstrap_live.cpp")
INGRESS_CPP = read("kernel/syscall/service_control_ingress.cpp")
SHELL_SVC = read("kernel/shell/shell_service.cpp")
PUBLIC_H = read("userland/libc/include/duet/service_control.h")
LIBC = read("userland/libc/src/syscall.c")
COMPAT_MANAGER = strip_comments(read("kernel/core/service.cpp"))
COMPAT_CAPS_H = read("kernel/core/service_compat_caps.h")


class DormantServiceContract(unittest.TestCase):
    maxDiff = 400
    longMessage = False

    def test_parked_services_declare_dormant_never_ready(self) -> None:
        for service in ("serviced", "execd", "displayd"):
            source = strip_comments(read(f"userland/native-apps/{service}/{service}.c"))
            self.assertNotIn("duet_service_mark_ready", source, service)
            self.assertRegex(
                source,
                r"duet_service_mark_dormant\(DUET_SERVICE_READINESS_REASON_DORMANT_[A-Z_]+\)",
                service,
            )
            # Declared after the engine self-check, before parking.
            self.assertLess(source.index("duet_service_mark_dormant("), source.index("ParkWithoutEndpoint();"))

    def test_parked_services_neither_tick_nor_hold_their_engine(self) -> None:
        # A service that serves nothing waits in the kernel for good (no
        # one-second timer wake-ups) and returns its engine storage first.
        for service in ("serviced", "execd", "displayd"):
            source = strip_comments(read(f"userland/native-apps/{service}/{service}.c"))
            self.assertNotIn("duet_sleep_ms", source, service)
            self.assertIn("duet_park_forever();", source, service)
            allocations = source.count("duet_vm_alloc_rw(")
            self.assertGreaterEqual(allocations, 1, service)
            self.assertEqual(source.count("duet_vm_free("), allocations, service)
            self.assertLess(source.rindex("duet_vm_free("), source.rindex("ParkWithoutEndpoint();"), service)

    def test_serving_service_marks_ready_only_after_it_can_serve(self) -> None:
        netd = strip_comments(read("userland/native-apps/netd/netd.c"))
        self.assertNotIn("duet_service_mark_dormant", netd)
        self.assertLess(netd.index("duet_listen("), netd.index("duet_service_mark_ready()"))
        registryd = strip_comments(read("userland/native-apps/registryd/registryd.c"))
        self.assertNotIn("duet_service_mark", registryd)

    def test_readiness_switches_are_exhaustive(self) -> None:
        # No `default:` anywhere a readiness enum is switched on: a new state
        # or reason must be a compile error (-Wswitch -Werror), not a silent
        # fall-through.
        for name, source in (("service_readiness.h", READINESS_H), ("service_boot_report.h", REPORT_H)):
            self.assertNotIn("default:", strip_comments(source), name)
        for name, source in (("service_bootstrap_live.cpp", LIVE_CPP), ("service_control_ingress.cpp", INGRESS_CPP)):
            for match in re.finditer(r"switch \(([^)]*readiness[^)]*)\)", source):
                body_start = source.index("{", match.end())
                depth = 0
                for index in range(body_start, len(source)):
                    if source[index] == "{":
                        depth += 1
                    elif source[index] == "}":
                        depth -= 1
                        if depth == 0:
                            self.assertNotIn("default:", source[body_start:index], f"{name}: {match.group(0)}")
                            break
        for state in ("NotReady", "Dormant", "Ready"):
            self.assertIn(f"case ServiceReadiness::{state}:", READINESS_H)

    def test_readiness_reason_codes_are_mirrored_one_to_one(self) -> None:
        kernel = re.findall(r"^\s+(\w+) = (\d+),", READINESS_H[READINESS_H.index("enum class ServiceReadinessReason") :]
                            .split("};")[0], re.M)
        public = re.findall(r"DUET_SERVICE_READINESS_REASON_(\w+) = (\d+),", PUBLIC_H)
        self.assertEqual([value for _, value in kernel], [value for _, value in public])
        self.assertGreaterEqual(len(kernel), 8)
        for name, _ in kernel:
            # The ingress static_assert block pins every enumerator.
            self.assertTrue(f"static_cast<u8>(ServiceReadinessReason::{name})" in INGRESS_CPP, name)

    def test_live_consumers_never_treat_dormant_as_ready(self) -> None:
        self.assertNotIn("snapshot.ready", LIVE_CPP)
        self.assertNotIn("snapshot.ready", INGRESS_CPP)
        self.assertIn("ServiceReadinessAdmitsClients", INGRESS_CPP)
        self.assertIn("++dormant_count", LIVE_CPP)
        # Start order (Dormant or Ready) and client admission (Ready) are
        # distinct predicates; a dormant dependency no longer blocks.
        self.assertIn("ServiceReadinessSatisfiesStartOrder", LIVE_CPP)
        self.assertNotIn("DependencyDormant", LIVE_CPP)

    def test_report_waits_for_started_services_to_settle(self) -> None:
        settle = LIVE_CPP.index("WaitForStartedServicesToSettle(authority.lifecycle")
        self.assertLess(settle, LIVE_CPP.index("EmitBootReport(authority, blocked);"))
        body = LIVE_CPP[LIVE_CPP.index("bool WaitForStartedServicesToSettle(") :]
        body = body[: body.index("\n}\n")]
        self.assertIn("kSettleTimeoutNs", body)
        self.assertNotIn("default:", body)

    def test_boot_report_line_format_is_stable(self) -> None:
        self.assertIn("service=<name> state=<outcome> reason=<reason>", REPORT_H)
        self.assertIn('writer.PutText("service=")', REPORT_H)
        self.assertIn('writer.PutText(" state=")', REPORT_H)
        self.assertIn('writer.PutText(" reason=")', REPORT_H)
        self.assertIn('writer.PutText("report services=")', REPORT_H)
        for outcome in ("ready", "dormant", "pending", "blocked", "stopped", "exited", "failed"):
            self.assertIn(f'return "{outcome}";', REPORT_H)

    def test_svc_listing_shows_boot_service_readiness(self) -> None:
        listing = SHELL_SVC[SHELL_SVC.index("void CmdSvc") :]
        self.assertLess(listing.index("PrintList();"), listing.index("PrintBootServices();"))
        self.assertIn("ServiceBootstrapLiveReportRowAtV1", SHELL_SVC)
        self.assertIn("ServiceBootReasonText(row)", SHELL_SVC)

    def test_libc_dormant_wrapper_uses_the_self_handshake(self) -> None:
        self.assertIn("int duet_service_mark_dormant(uint32_t reason)", LIBC)
        self.assertIn("duet_service_declare(DUET_SERVICE_CONTROL_OP_MARK_DORMANT, reason)", LIBC)
        self.assertIn("duet_service_declare(DUET_SERVICE_CONTROL_OP_MARK_READY, 0U)", LIBC)

    def test_compat_launch_never_widens_past_the_manifest_row(self) -> None:
        resolve_fn = COMPAT_MANAGER[COMPAT_MANAGER.index("ServiceCompatLaunchPolicy ResolveCompatLaunch(") :]
        resolve_fn = resolve_fn[: resolve_fn.index("\n}\n")]
        self.assertIn("ServiceBootstrapLiveCompatibilityRowV1(d.name)", resolve_fn)
        self.assertIn("Sha256Hash(bytes", resolve_fn)
        self.assertIn("kAuthenticatedServiceSectionObjectLimit", resolve_fn)
        self.assertIn("KLOG_WARN_S", resolve_fn[resolve_fn.index("case ServiceCompatLaunchDecision::Refused:") :])
        self.assertIn("KLOG_WARN_S", resolve_fn[resolve_fn.index("LegacyProfileRuntimeUnbound:") :])
        spawn = COMPAT_MANAGER[COMPAT_MANAGER.index("ServiceSpawnResult SpawnService(") :]
        spawn = spawn[: spawn.index("\nbool ExecuteStart(")]
        # The trusted profile is only ever the input to the policy, never a
        # direct Spawn*File argument; every budget comes from the policy.
        self.assertNotIn("CapSetTrusted()", spawn)
        self.assertNotIn("kFrameBudgetTrusted", spawn)
        self.assertNotIn("kTickBudgetTrusted", spawn)
        resolve = spawn.index("ResolveCompatLaunch(d, bytes, size)")
        refused = spawn.index("launch.decision == ServiceCompatLaunchDecision::Refused")
        self.assertIn("return ServiceSpawnResult{", spawn[refused : refused + 200])
        self.assertIn("ResourceDomainCreateBoundedAuthenticatedService(", spawn)
        self.assertIn("launch.section_objects, launch.section_pages, &service_domain", spawn)
        for spawner in ("SpawnPeFile(", "SpawnElfFile("):
            call = spawn.index(spawner)
            self.assertLess(resolve, call)
            args = spawn[call : spawn.index(";", call)]
            self.assertEqual(args.count("launch_caps"), 2, spawner)
            self.assertIn("launch.frame_budget_pages", args)
            self.assertIn("launch.tick_budget", args)
        self.assertEqual(COMPAT_MANAGER.count("CapSetTrusted()"), 1)
        clamp = COMPAT_CAPS_H[COMPAT_CAPS_H.index("inline ServiceCompatLaunchPolicy ServiceCompatResolveLaunch(") :]
        for token in ("legacy.capability_bits & row->requested_capability_ceiling",
                      "Min(legacy.frame_budget_pages, row->requested_frame_budget_pages)",
                      "Min(legacy.tick_budget, row->requested_tick_budget)",
                      "ServiceCompatRefusal::ImageHashMismatch",
                      "ServiceManifestResourceProfile::AuthenticatedService"):
            self.assertIn(token, clamp)
        self.assertNotIn("default:", clamp)

    def test_stalled_dependency_fails_siblings_fast_and_warn_names_service(self) -> None:
        wait = LIVE_CPP[LIVE_CPP.index("ServiceBootBlockReason WaitForDependencies(") :]
        wait = wait[: wait.index("\n}\n")]
        self.assertIn("bool* stalled", wait)
        self.assertGreaterEqual(wait.count("if (stalled[dep])"), 2)
        self.assertIn("stalled[dep] = true;", wait)
        self.assertIn('KLOG_WARN_S("svcboot", ServiceBootNotStartedWarning(reason), "name", service_name)', LIVE_CPP)

    def test_wiki_documents_the_dormant_state(self) -> None:
        page = read("wiki/kernel/Service-Bootstrap.md")
        self.assertIn("DORMANT", page)
        self.assertIn("MARK_DORMANT", page)
        self.assertIn("start-order", page)
        self.assertIn("requires-serving", page)
        decisions = read("wiki/reference/Design-Decisions.md")
        self.assertIn("DP-23", decisions)
        self.assertIn("start-order", decisions)


if __name__ == "__main__":
    unittest.main()
