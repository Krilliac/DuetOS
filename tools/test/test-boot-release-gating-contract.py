#!/usr/bin/env python3
"""Release-boot gates in TUs a hosted test cannot compile.

The service-bootstrap activation pass launches the authenticated manifest's
services itself, so it has to apply the same test-build gate as
ServiceManagerStartAll: a release boot must not start the netd listener. The
NMI watchdog and power probes pick their log level like the probes that
tests/host/test_boot_expected_state_levels.cpp runs: a warning on real
hardware, Info under a hypervisor.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def code(path: str) -> str:
    """Source with comments removed and whitespace collapsed."""
    text = (ROOT / path).read_text(encoding="utf-8")
    text = re.sub(r"//[^\n]*", "", text)
    return re.sub(r"\s+", " ", text)


class ReleaseBootGates(unittest.TestCase):
    def test_bootstrap_activation_skips_test_services(self):
        live = code("kernel/core/service_bootstrap_live.cpp")
        body = live[live.index("void ServiceBootstrapLiveActivateAllV1()") :]
        gate = body.find("BootServiceAutostartEnabled(")
        activate = body.index("ServiceBootstrapActivateV1(request)")
        self.assertGreaterEqual(gate, 0, "the activation pass never asks whether this build autostarts the service")
        self.assertLess(gate, activate)
        self.assertIn("kBootSelfTests", body[gate : gate + 80])

    def test_absent_hardware_stays_a_warning_on_real_hardware(self):
        for path, message in (
            ("kernel/arch/x86_64/nmi_watchdog.cpp", "perfmon unavailable"),
            ("kernel/drivers/power/power.cpp", "no live ACPI power backend"),
        ):
            with self.subTest(path=path):
                source = code(path)
                at = source.index(message)
                context = source[max(0, at - 300) : at]
                self.assertRegex(
                    context,
                    r"arch::IsEmulator\(\) \? (?:duetos::)?core::LogLevel::Info : (?:duetos::)?core::LogLevel::Warn",
                )


if __name__ == "__main__":
    unittest.main()
