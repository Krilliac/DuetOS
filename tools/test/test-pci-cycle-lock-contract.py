#!/usr/bin/env python3
"""Pin PCI device-table writer serialisation (drivers-misc:pci-rescan-unlocked).

Every writer of the PCI device table holds the PCI cycle mutex
(PciCycleGuard in kernel/drivers/pci/pci.cpp); the Device Manager rescan
never sleeps on it (PciTryRescan, BUSY status); a "pci" fault-domain restart
is one atomic PciRescan; and the device count is published with a release
store after each record is written. The host test
tests/host/test_pci_rescan_gate.cpp covers the seqcount and the reader side.

Usage: tools/test/test-pci-cycle-lock-contract.py [repo-root]
"""
import re
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[2]
fails = []


def body(src, signature):
    """Return the brace-balanced body that follows `signature`, or None."""
    i = src.find(signature)
    if i < 0:
        return None
    j = src.find('{', i)
    if j < 0:
        return None
    depth = 0
    for k in range(j, len(src)):
        if src[k] == '{':
            depth += 1
        elif src[k] == '}':
            depth -= 1
            if depth == 0:
                return src[j:k + 1]
    return None


pci = (ROOT / 'kernel/drivers/pci/pci.cpp').read_text(encoding='utf-8')

guard = body(pci, '\nclass PciCycleGuard')
if guard is None:
    fails.append('pci.cpp must define class PciCycleGuard')
else:
    for tok in ('AdaptiveMutexTryLock', 'AdaptiveMutexLock', 'AdaptiveMutexUnlock', 'InterruptsEnabled',
                'Panic', 'PciTableWriteBegin', 'PciTableWriteEnd'):
        if tok not in guard:
            fails.append(f'PciCycleGuard must use {tok}')

for sig in ('void PciEnumerate()', 'void PciTeardown()', 'void PciRescan()'):
    b = body(pci, '\n' + sig + '\n{')
    if b is None or 'PciCycleGuard guard;' not in b:
        fails.append(f'{sig} must hold a blocking PciCycleGuard')

tb = body(pci, '\nbool PciTryRescan()\n{')
if tb is None or 'PciCycleGuard guard(PciCycleTryOnly{});' not in tb or '.Owned()' not in tb:
    fails.append('PciTryRescan must try-acquire the cycle and bail when it is not owned')

for helper in ('EnumerateHoldingCycle', 'TeardownHoldingCycle'):
    calls = len(re.findall(r'\b' + helper + r'\(\)\s*;', pci))
    if calls != 3:  # its own wrapper + PciRescan + PciTryRescan
        fails.append(f'{helper} called {calls}x, expected 3 (the locked wrappers only)')

if re.search(r'g_device_count\s*\+\+|\+\+\s*g_device_count', pci):
    fails.append('the device count must be published with a release store, never ++')

pd = body(pci, '\nconst Device& PciDevice(u64 index)\n{')
if pd is None or 'kAbsentDevice' not in pd or 'kMaxDevices' not in pd:
    fails.append('PciDevice must return kAbsentDevice for a stale index and assert only past kMaxDevices')

snap = body(pci, '\nbool PciDeviceSnapshot(u64 index, Device* out)\n{')
if snap is None or 'PciTableSnapshot' not in snap:
    fails.append('PciDeviceSnapshot must read through the device-table seqcount')

dm = (ROOT / 'kernel/apps/devicemgr.cpp').read_text(encoding='utf-8')
rb = body(dm, '\nbool RescanPciBus()\n{')
if rb is None or 'PciTryRescan()' not in rb or 'PciTeardown' in rb or 'PciEnumerate' in rb:
    fails.append('devicemgr RescanPciBus must call PciTryRescan() only (never sleep in UI dispatch)')
cb = body(dm, '\nvoid ClickRescan()\n{')
if cb is None or 'RESCAN: BUSY' not in cb:
    fails.append('ClickRescan must report a busy rescan')
tg = body(dm, '\nvoid RebuildTreeGroups()\n{')
if tg is None or '0xFFFF' not in tg:
    fails.append('RebuildTreeGroups must skip absent records a raced cycle hands back')

boot = (ROOT / 'kernel/core/boot_bringup.cpp').read_text(encoding='utf-8')
m = re.search(r'RegisterDriverDomain\(\s*"pci",(.*?)\}\);\n', boot, re.S)
if m is None:
    fails.append('boot_bringup.cpp must register the "pci" fault domain')
else:
    hooks = m.group(1)
    if 'PciRescan()' not in hooks or 'PciTeardown' in hooks or 'PciEnumerate' in hooks:
        fails.append('"pci" fault-domain restart must be one PciRescan in the init hook (no-op teardown)')

for f in fails:
    print('FAIL', f)
if not fails:
    print('[pci-cycle-lock-contract] PASS')
sys.exit(1 if fails else 0)
