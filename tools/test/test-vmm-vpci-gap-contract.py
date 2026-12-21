#!/usr/bin/env python3
"""Contract: duetos-vmm Route B (WHP vPCI device assignment) is probed and its GAP recorded."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VPCI_EXPORTS = (
    "WHvCreateVpciDevice",
    "WHvDeleteVpciDevice",
    "WHvAllocateVpciResource",
    "WHvMapVpciDeviceMmioRanges",
    "WHvGetVpciDeviceInterruptTarget",
    "WHvMapVpciDeviceInterrupt",
    "WHvSetVpciDevicePowerState",
)


def read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


class VmmVpciGapContract(unittest.TestCase):
    def test_probe_is_declared(self) -> None:
        whp_h = read("tools/vmm/src/whp.h")
        self.assertIn("struct VpciSupport", whp_h)
        self.assertIn("VpciSupport ProbeVpciSupport();", whp_h)

    def test_probe_resolves_every_export_by_name_only_without_duplicate_gap(self) -> None:
        whp_cpp = read("tools/vmm/src/whp.cpp")
        self.assertIn("GetProcAddress", whp_cpp)
        self.assertIn("LOAD_LIBRARY_SEARCH_SYSTEM32", whp_cpp)
        for name in VPCI_EXPORTS:
            self.assertIn(f'"{name}"', whp_cpp, name)
            # Never call vPCI entry points directly: keeps duetos-vmm building
            # against SDKs that predate the vPCI declarations.
            self.assertIsNone(re.search(rf"\b{name}\s*\(", whp_cpp), name)
        # Single GAP lives in Vmm::HandleIoPort; ProbeVpciSupport does its job.
        self.assertNotIn("// GAP:", whp_cpp)

    def test_single_gap_recorded_in_handle_io_port(self) -> None:
        vmm = read("tools/vmm/src/vmm.cpp")
        self.assertIn("// GAP: no PCI bus model or vPCI device assignment", vmm)
        self.assertIn("0xCF8", vmm)
        self.assertIn("WHvCreateVpciDevice", vmm)
        self.assertIn("probe-vpci.ps1", vmm)

    def test_vmm_self_reports_the_probe(self) -> None:
        vmm = read("tools/vmm/src/vmm.cpp")
        self.assertIn("ProbeVpciSupport()", vmm)
        self.assertIn("[vmm] vpci:", vmm)

    def test_host_probe_script_covers_sdk_api_dda_and_safe_remount(self) -> None:
        script = read("tools/vmm/probe-vpci.ps1")
        for name in VPCI_EXPORTS:
            self.assertIn(f"'{name}'", script, name)
        self.assertIn("WinHvPlatform.h", script)
        self.assertIn("Dismount-VMHostAssignableDevice", script)
        self.assertIn("Mount-VMHostAssignableDevice", script)
        self.assertIn("Disable-PnpDevice", script)
        self.assertIn("Enable-PnpDevice", script)
        self.assertIn("finally", script)
        self.assertIn("verdict:", script)
        self.assertIn("WHvAllocateVpciResource+WHvCreateVpciDevice", script)
        # Must not over-claim feasibility from export presence + dismount alone.
        self.assertNotIn("Route B step 2 feasible", script)

    def test_host_probe_script_guards_pnp_property_under_strictmode_and_safe_reenable(self) -> None:
        script = read("tools/vmm/probe-vpci.ps1")
        # Under Set-StrictMode -Version Latest, dereferencing (Get-PnpDeviceProperty ...).Data
        # directly throws PropertyNotFoundException on devices without LocationPaths.
        self.assertNotRegex(script, r"\(\s*Get-PnpDeviceProperty\b[^)]*\)\.Data")
        self.assertIn("function Find-VpciPnpDevice", script)
        self.assertIn("Get-PnpDevice -PresentOnly", script)
        self.assertIn("PCI\\*", script)
        self.assertIn("PSObject.Properties['Data']", script)
        # Only re-enable if Disable-PnpDevice actually succeeded, and catch errors in finally.
        self.assertIn("$disabledByScript = $false", script)
        self.assertIn("$disabledByScript = $true", script)
        self.assertIn("if ($disabledByScript)", script)
        self.assertIn("dda: re-enable FAILED:", script)

    def test_host_probe_script_parses_with_powershell_if_available(self) -> None:
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if shell is None:
            self.skipTest("PowerShell not installed on this host")
        script_path = ROOT / "tools/vmm/probe-vpci.ps1"
        self.assertTrue(script_path.is_file(), f"missing {script_path}")
        ps_cmd = (
            "$errs = $null; $toks = $null; "
            f"[void][System.Management.Automation.Language.Parser]::ParseFile('{script_path.as_posix()}', "
            "[ref]$toks, [ref]$errs); "
            "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 }"
        )
        proc = subprocess.run([shell, "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_host_probe_pnp_lookup_survives_strictmode_on_windows(self) -> None:
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if shell is None or os.name != "nt":
            self.skipTest("live PnP lookup check requires Windows PowerShell")
        script_path = ROOT / "tools/vmm/probe-vpci.ps1"
        ps_cmd = (
            "Set-StrictMode -Version Latest; $ErrorActionPreference = 'Stop'; "
            "$errs = $null; $toks = $null; "
            f"$ast = [System.Management.Automation.Language.Parser]::ParseFile('{script_path.as_posix()}', "
            "[ref]$toks, [ref]$errs); "
            "if ($errs.Count -gt 0) { throw 'parse error' }; "
            "$fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] "
            "-and $n.Name -eq 'Find-VpciPnpDevice' }, $true); "
            "if ($null -eq $fn) { throw 'Find-VpciPnpDevice missing' }; "
            "Invoke-Expression $fn.Extent.Text; "
            "$hit = Find-VpciPnpDevice -LocationPath 'PCIROOT(99)#PCI(9999)#PCI(9999)'; "
            "if ($null -ne $hit) { throw 'unexpected match for bogus LocationPath' }; "
            "$sample = Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'PCI\\*' } | ForEach-Object { "
            "  $p = Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_LocationPaths -ErrorAction SilentlyContinue; "
            "  if ($null -ne $p -and $null -ne $p.PSObject.Properties['Data'] -and $null -ne $p.Data) { @($p.Data)[0] } "
            "} | Select-Object -First 1; "
            "if ($null -ne $sample) { "
            "  $found = Find-VpciPnpDevice -LocationPath $sample; "
            "  if ($null -eq $found) { throw \"Find-VpciPnpDevice failed to match real PCI LocationPath $sample\" } "
            "}; "
            "Write-Output 'PNP_STRICTMODE_LOOKUP=OK'"
        )
        proc = subprocess.run([shell, "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PNP_STRICTMODE_LOOKUP=OK", proc.stdout)

    def test_wiki_records_route_b_status(self) -> None:
        vmm_page = read("wiki/tooling/Windows-VMM.md")
        self.assertIn("## PCI and device assignment (Route B)", vmm_page)
        self.assertIn("probe-vpci.ps1", vmm_page)
        self.assertIn("WHvCreateVpciDevice", vmm_page)
        hw_page = read("wiki/tooling/Hardware-Passthrough.md")
        self.assertIn("## Route B", hw_page)
        self.assertIn("No PCI bus", read("wiki/tooling/VMM-Debugging.md"))


if __name__ == "__main__":
    unittest.main()
