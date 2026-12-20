<#
.SYNOPSIS
  Configure tests/host with the MSVC toolchain and fail closed.

.DESCRIPTION
  The hosted unit tests are built by clang-18 on Linux in CI, but the tree
  also supports an MSVC configure (cl, /W4 /WX). Nothing exercised it, so an
  unguarded reference to a Rust-parser target (CMP0046 generate error under
  MSVC) broke it unnoticed (fu-cmake-msvc, dp-ledger 2026-12-10).

  This script configures tests/host with cl + Ninja and fails when:
    - cmake exits non-zero (any configure or generate error),
    - cmake prints a "CMake Warning" or "CMake Error" line,
    - the resolved compiler is not cl,
    - ctest -N lists fewer than -MinTests tests (a configure that silently
      registered nothing is not a pass).

  Configure only: it does not build or run the tests.

.PARAMETER SourceDir
  Directory holding the host-test CMakeLists.txt. Default: tests/host of
  the repository that contains this script.

.PARAMETER BuildDir
  Build directory. Default: build/host-tests-msvc under the repository.
  Removed first so a stale cache cannot mask a configure failure.

.PARAMETER MinTests
  Lower bound on the registered test count. Default 400 (about 574 today).
#>
[CmdletBinding()]
param(
    [string]$SourceDir = '',
    [string]$BuildDir = '',
    [int]$MinTests = 400
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if ($SourceDir -eq '') { $SourceDir = Join-Path $repo 'tests\host' }
if ($BuildDir -eq '') { $BuildDir = Join-Path $repo 'build\host-tests-msvc' }

function Import-VsDevEnv {
    if (Get-Command cl.exe -ErrorAction SilentlyContinue) { return }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $vswhere)) { throw "cl.exe is not on PATH and vswhere.exe was not found" }
    $vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if (-not $vs) { throw 'no Visual Studio with the x64 C++ tools found' }
    $vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
    if (-not (Test-Path $vcvars)) { throw "missing $vcvars" }
    $lines = & cmd.exe /d /c "`"$vcvars`" >nul && set"
    if ($LASTEXITCODE -ne 0) { throw 'vcvars64.bat failed' }
    foreach ($l in $lines) {
        $i = $l.IndexOf('=')
        if ($i -gt 0) { Set-Item -Path ("Env:" + $l.Substring(0, $i)) -Value $l.Substring($i + 1) }
    }
    if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) { throw 'cl.exe still not on PATH after vcvars64' }
}

Import-VsDevEnv
foreach ($tool in 'cmake.exe', 'ninja.exe', 'ctest.exe') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool is not on PATH" }
}

if (Test-Path $BuildDir) { Remove-Item -Recurse -Force $BuildDir }

$out = & cmake.exe -S $SourceDir -B $BuildDir -G Ninja -DCMAKE_C_COMPILER=cl -DCMAKE_CXX_COMPILER=cl 2>&1 | ForEach-Object { "$_" }
$cmakeExit = $LASTEXITCODE
$out | ForEach-Object { Write-Host $_ }
if ($cmakeExit -ne 0) { Write-Error "MSVC configure of tests/host failed: cmake exit $cmakeExit"; exit 1 }

$bad = @($out | Where-Object { $_ -match '^CMake (Warning|Error)' })
if ($bad.Count -gt 0) { Write-Error "MSVC configure printed $($bad.Count) CMake warning/error line(s)"; exit 1 }

$compiler = Select-String -Path (Join-Path $BuildDir 'CMakeCache.txt') -Pattern '^CMAKE_CXX_COMPILER:[A-Z]+=(.*)$'
if (-not $compiler -or $compiler.Matches[0].Groups[1].Value -notmatch '(?i)[\\/]cl\.exe$') {
    Write-Error 'resolved C++ compiler is not cl.exe'; exit 1
}

$list = & ctest.exe --test-dir $BuildDir -N 2>&1 | ForEach-Object { "$_" }
$total = ($list | Select-String -Pattern '^Total Tests:\s*(\d+)$')
if (-not $total) { Write-Error 'ctest -N printed no "Total Tests" line'; exit 1 }
$n = [int]$total.Matches[0].Groups[1].Value
Write-Host "MSVC configure: $n tests registered (floor $MinTests)"
if ($n -lt $MinTests) { Write-Error "only $n tests registered, expected at least $MinTests"; exit 1 }
Write-Host 'MSVC configure of tests/host: OK'
exit 0
