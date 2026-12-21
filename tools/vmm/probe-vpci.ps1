<#
.SYNOPSIS
  Route B feasibility probe for duetos-vmm: can WHP virtual-PCI device
  assignment work on this Windows host?
.DESCRIPTION
  Read-only by default. Reports:
    sdk : which installed Windows SDK WinHvPlatform.h headers declare the vPCI API
    api : which vPCI entry points this host's WinHvPlatform.dll exports
    dda : OS edition/build and whether Hyper-V DDA cmdlets exist
  With -DismountLocationPath (elevated, SPARE device only) it disables the PnP
  device, tries Dismount-VMHostAssignableDevice, and guarantees remount plus
  re-enable in a finally block. Never point it at the primary GPU or boot disk
  controller.
  Paste the sanitized output into the results table in
  wiki/tooling/Windows-VMM.md and wiki/tooling/Hardware-Passthrough.md.
.EXAMPLE
  powershell -NoProfile -File tools\vmm\probe-vpci.ps1
.EXAMPLE
  powershell -NoProfile -File tools\vmm\probe-vpci.ps1 -DismountLocationPath 'PCIROOT(0)#PCI(1C00)#PCI(0000)'
#>
[CmdletBinding()]
param(
    [string]$DismountLocationPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Find-VpciPnpDevice {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LocationPath
    )
    return Get-PnpDevice -PresentOnly | Where-Object {
        $_.InstanceId -like 'PCI\*'
    } | Where-Object {
        $prop = Get-PnpDeviceProperty -InstanceId $_.InstanceId -KeyName DEVPKEY_Device_LocationPaths -ErrorAction SilentlyContinue
        ($null -ne $prop) -and ($null -ne $prop.PSObject.Properties['Data']) -and ($null -ne $prop.Data) -and ($prop.Data -contains $LocationPath)
    } | Select-Object -First 1
}

$exports = @(
    'WHvCreateVpciDevice',
    'WHvDeleteVpciDevice',
    'WHvAllocateVpciResource',
    'WHvMapVpciDeviceMmioRanges',
    'WHvGetVpciDeviceInterruptTarget',
    'WHvMapVpciDeviceInterrupt',
    'WHvSetVpciDevicePowerState'
)

# 1. SDK headers (what the build machine could compile against).
$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\Include'
$headers = @()
if (Test-Path $kits) {
    $headers = @(Get-ChildItem -Path $kits -Recurse -Filter 'WinHvPlatform.h' -ErrorAction SilentlyContinue | Sort-Object FullName)
}
if ($headers.Count -eq 0) {
    Write-Output "sdk: WinHvPlatform.h not found under $kits"
}
foreach ($h in $headers) {
    $ver = $h.Directory.Parent.Name
    $found = @($exports | Where-Object { Select-String -Path $h.FullName -Pattern "\b$_\b" -Quiet })
    Write-Output ("sdk: {0} declares {1}/{2}: {3}" -f $ver, $found.Count, $exports.Count, ($found -join ','))
}

# 2. Host DLL exports (what duetos-vmm's ProbeVpciSupport() sees at runtime).
if (-not ('DuetOS.VpciNative' -as [type])) {
    Add-Type -Namespace DuetOS -Name VpciNative -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr LoadLibraryExW(string name, IntPtr file, uint flags);
[DllImport("kernel32.dll", CharSet = CharSet.Ansi, ExactSpelling = true)]
public static extern IntPtr GetProcAddress(IntPtr module, string proc);
[DllImport("kernel32.dll")]
public static extern bool FreeLibrary(IntPtr module);
'@
}

$apiComplete = $false
$mod = [DuetOS.VpciNative]::LoadLibraryExW('WinHvPlatform.dll', [IntPtr]::Zero, 0x800) # LOAD_LIBRARY_SEARCH_SYSTEM32
if ($mod -eq [IntPtr]::Zero) {
    Write-Output 'api: WinHvPlatform.dll not loadable (enable the "Windows Hypervisor Platform" feature)'
} else {
    $missing = @($exports | Where-Object { [DuetOS.VpciNative]::GetProcAddress($mod, $_) -eq [IntPtr]::Zero })
    [void][DuetOS.VpciNative]::FreeLibrary($mod)
    $apiComplete = ($missing.Count -eq 0)
    if ($apiComplete) {
        Write-Output ("api: complete ({0}/{0} vPCI exports present)" -f $exports.Count)
    } else {
        Write-Output ("api: missing {0}/{1}: {2}" -f $missing.Count, $exports.Count, ($missing -join ','))
    }
}

# 3. Discrete Device Assignment (officially Windows Server-only).
$os = Get-CimInstance Win32_OperatingSystem
Write-Output ("dda: os='{0}' build={1} producttype={2} (1=client, 3=server)" -f $os.Caption, $os.BuildNumber, $os.ProductType)
$dismountCmd = Get-Command Dismount-VMHostAssignableDevice -ErrorAction SilentlyContinue
$mountCmd = Get-Command Mount-VMHostAssignableDevice -ErrorAction SilentlyContinue
$getCmd = Get-Command Get-VMHostAssignableDevice -ErrorAction SilentlyContinue
if ($null -eq $dismountCmd -or $null -eq $mountCmd) {
    Write-Output 'dda: Hyper-V DDA cmdlets absent (Hyper-V PowerShell module not installed)'
} else {
    Write-Output ("dda: Hyper-V DDA cmdlets present (Get-VMHostAssignableDevice={0})" -f ($null -ne $getCmd))
}

$ddaResult = 'not-attempted'
if ($DismountLocationPath -ne '') {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'probe-vpci: -DismountLocationPath requires an elevated shell'
    }
    if ($null -eq $dismountCmd -or $null -eq $mountCmd) {
        $ddaResult = 'cmdlets-absent'
    } else {
        $dev = Find-VpciPnpDevice -LocationPath $DismountLocationPath
        if ($null -eq $dev) {
            throw "probe-vpci: no PnP device has LocationPath $DismountLocationPath"
        }
        $wasEnabled = ($dev.Status -eq 'OK')
        $disabledByScript = $false
        $dismounted = $false
        try {
            if ($wasEnabled) {
                Disable-PnpDevice -InstanceId $dev.InstanceId -Confirm:$false
                $disabledByScript = $true
            }
            try {
                Dismount-VMHostAssignableDevice -LocationPath $DismountLocationPath -Force
                $dismounted = $true
                $ddaResult = 'dismount-ok'
                Write-Output "dda: dismount OK ($DismountLocationPath)"
            } catch {
                $ddaResult = 'dismount-failed'
                Write-Output ("dda: dismount FAILED: {0}" -f $_.Exception.Message)
            }
        } finally {
            if ($dismounted) {
                try {
                    Mount-VMHostAssignableDevice -LocationPath $DismountLocationPath
                    Write-Output 'dda: remount OK (device returned to the host)'
                } catch {
                    Write-Output ("dda: remount FAILED: {0}" -f $_.Exception.Message)
                }
            }
            if ($disabledByScript) {
                try {
                    Enable-PnpDevice -InstanceId $dev.InstanceId -Confirm:$false
                } catch {
                    Write-Output ("dda: re-enable FAILED: {0}" -f $_.Exception.Message)
                }
            }
        }
    }
}

$verdict = if ($apiComplete -and $ddaResult -eq 'dismount-ok') {
    'necessary conditions met; step 2 opens with a WHvAllocateVpciResource+WHvCreateVpciDevice trial (record its HRESULT)'
} else {
    'Route B blocked; keep the GAP, use Route A (QEMU+VFIO)'
}
Write-Output ("verdict: api={0} dda={1} -> {2}" -f $(if ($apiComplete) { 'complete' } else { 'incomplete' }), $ddaResult, $verdict)
