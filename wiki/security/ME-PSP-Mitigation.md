# Intel ME / AMD PSP Mitigation

> **Audience:** Security reviewers, operators evaluating platform posture,
> driver authors who touch low-level MMIO or DMA
>
> **Execution context:** Kernel — fence is installed at boot before any
> non-kernel code executes
>
> **Maturity:** v0 — host-side MMIO fence + AMT network blocks online;
> with an active Strict [IOMMU](../drivers/IOMMU.md) (the default policy) the
> fenced PCI functions can reach only firmware unity regions. Not validated
> on bare metal; AMD-Vi is implemented but unverified on hardware

## What this is

Intel's **Management Engine** (ME, marketed as CSME / TXE / GSC depending
on platform) and AMD's **Platform Security Processor** (PSP, including
the Cryptographic Co-Processor and System Management Unit mailbox) are
independent coprocessors that sit inside the chipset / SoC. Each runs
its own firmware on dedicated silicon, has full DMA reach into host RAM,
and on platforms that support Intel AMT or AMD DASH can transparently
intercept network traffic through the integrated Ethernet PHY.

The host OS cannot turn them off. Their power, firmware, and lifetime
are owned by the platform vendor and survive reboots, S3 / S5, and even
the host CPU being held in reset.

What the host OS *can* do — and what this module does — is fence the
host-visible interfaces the coprocessors expose, so a compromised host
cannot help them and a remote operator cannot reach AMT through the
normal network stack. This page documents what DuetOS fences, what it
does not, and how to verify the posture on a given platform.

## Threat model

| Attack | Mitigated by DuetOS? | How |
|---|---|---|
| Userland process re-maps the MEI / PSP MMIO BAR and pokes at it | **Yes** | MapMmio deny-list, registered by the kernel-internal probe |
| In-tree driver maps the management interface | **Only through the kernel APIs** | `MapMmio` and the AML evaluator refuse the recorded range. `mm::MapPage` has no such check, so hostile ring-0 code can still map it |
| Win32 / Linux subsystem mediates access to the BAR | **Yes** | Subsystems never reach the BAR; they call kernel APIs that go through the same gate |
| In-tree driver rewrites BARs, IRQs or capabilities in config space | **Only through the kernel APIs** | `PciConfigWrite32` consults the guard's BDF deny-list and refuses. Ring-0 code can still write ports 0xCF8/0xCFC itself |
| Coprocessor DMAs into host RAM via the standard PCIe BME path | **Yes** | Bus Master Enable is cleared on the fenced BDF at probe time |
| Coprocessor DMAs into host RAM via its own private chipset-internal route | **No** | The [IOMMU](../drivers/IOMMU.md) confines the fenced PCI function, not DMA the coprocessor makes through its own route |
| Remote attacker connects to AMT web UI / RAS over the host network stack | **Yes** | Kernel firewall drops AMT / vPro / IPMI ports in both directions |
| Operator can't tell if `me_cleaner` actually nerfed the chip | **Yes** | HFS1 register decoded at boot; `mode=DISABLED-HAP` is the success signal |
| ME / PSP receives traffic delivered to it below the OS (transparent NIC interception) | **No** | Architecturally impossible at OS level — the coprocessor sees the wire before the host stack does |
| ME firmware compromised at flash (vendor compromise, BadUSB-style flash attack) | **No** | Out of scope — the OS only sees what the platform exposes |

The fence stops accidental or well-behaved kernel callers, and user code
cannot reach any of these paths. It does not stop hostile ring-0 code. It
also covers only the range each probe records, which is BAR0: other memory
BARs and the function's ECAM page are not registered. And it cannot fix
the architectural fact that the coprocessor sits below the OS. For platforms that need stronger guarantees, the
established options are physical disabling at flash time
(`me_cleaner` for Intel chipsets that honour the HAP bit) or choosing
hardware without these coprocessors (e.g. Talos II / Raptor POWER9,
some RISC-V dev boards).

## What DuetOS does

### 0. Defense-in-depth stack at a glance

| Layer | What it does | Stops |
|---|---|---|
| MMIO deny-list (§1) | Refuses every `MapMmio` whose physical range overlaps a fenced device's BAR0 | Kernel callers of `MapMmio` reaching the register file after the one legitimate probe map |
| PCI config-write deny-list (§5) | Refuses every `PciConfigWrite32` whose BDF matches a fenced device | Kernel callers of the PCI helpers re-enabling BARs, rerouting IRQs, flipping capabilities |
| Bus-Master clear at probe (§6) | Clears the BME bit on the fenced device's PCI Command register | The standard PCIe DMA-initiator path the device uses |
| AMT firewall blocks (§2) | Drops AMT / vPro / IPMI ports in both directions on every interface | Remote operators reaching AMT through the host network stack |
| HFS observation (§7) | Decodes the ME's own state from HFS1 at probe time | Operators not being able to tell if `me_cleaner` worked |
| Boot-log + selftest (§3) | Loud sentinels for every fenced device + a synthetic deny exercise | Silent posture drift across kernel changes |
| Runtime status (§4) | `mepsp` shell command with hit counters | Lack of observability when something on the wire is probing AMT |

### 1. MMIO deny-list

[`kernel/security/me_psp_guard.{h,cpp}`](../../kernel/security/me_psp_guard.h)
holds a small table of fenced devices. Each entry records the BAR
physical range, the BDF, and the coprocessor kind. The table is
populated at boot by the MEI probe ([`kernel/drivers/mei/mei.cpp`](../../kernel/drivers/mei/mei.cpp))
and the PSP probe ([`kernel/drivers/psp/psp.cpp`](../../kernel/drivers/psp/psp.cpp))
*after* each probe has done its own single mapping. From that point on,
`mm::MapMmio(phys, bytes)` consults the table on every call; an overlap
returns `nullptr` and logs `[me-psp] WARN MapMmio refused phys=…` at
WARN level. `MapMmioShared` and the AML evaluator make the same check;
`mm::MapPage` does not.

Why "register after own map" rather than "block everything always":
the kernel-internal probe needs to see the BAR exists (size probe, role
classification). It maps once, registers, and never re-maps. The
registration happens before any non-kernel code executes, so the
"one legitimate map" is provably the only one.

### 2. AMT / vPro / IPMI network blocks

`MePspGuardActivate()` installs firewall rules covering the canonical
AMT and IPMI management ports, in both Ingress and Egress directions:

| Proto | Port | Service |
|-------|------|---------|
| TCP | 16992 | AMT web UI (HTTP) |
| TCP | 16993 | AMT web UI (HTTPS) |
| TCP | 16994 | AMT redirection (SOL / IDE-R) |
| TCP | 16995 | AMT redirection over TLS |
| TCP/UDP | 623 | IPMI / RMCP (ASF) |
| TCP/UDP | 664 | RMCP+ (IPMI 2.0 secure) |

Egress rules matter too — they stop an OS-side actor (a misbehaving
driver, a Win32 PE riding the network stack) from initiating an AMT
dial-home through the host stack. They do *not* stop the coprocessor
from talking directly through the NIC below the host stack: that
traffic never crosses the firewall hook. The rule set is install-once
and idempotent.

Not blocked by default:

- **TCP 5900 (VNC)** — Intel AMT KVM Remote Control rides on 5900 on
  some configurations, but 5900 is also the standard VNC port for
  unrelated legitimate workloads. Blocking it would break those. An
  operator who never uses VNC can add the rule manually via the
  `firewall` shell command.
- **TCP 9971 (Intel Mesh Commander)** — niche; surface here so an
  operator who never uses it can add the rule manually.

### 3. Boot-log evidence + selftest

Every fenced device produces a `[me-psp] WARN fence registered …` line
in the boot log. After activation, a single `[me-psp] activated
fenced=N fw_rules_new=M` summary line lands, followed by
`[me-psp-selftest] PASS (fenced=N refused=K)`. The selftest exercises
the deny path with a synthetic fenced range so it is meaningful even
on platforms with no real ME / PSP device.

Boot-log signal to verify (no coprocessor present is fine — the
selftest still passes):

```
[boot] Arming Intel ME / AMD PSP fence.
[boot] Detecting Intel MEI/HECI devices.
[mei] selftest pass
[boot] Detecting AMD PSP / SMU devices.
[psp] selftest pass
…
[boot] Activating ME/PSP guard (AMT / vPro firewall blocks).
[me-psp] activated fenced=<N> fw_rules_new=<16>
[me-psp] fenced=<N> devices …
[me-psp-selftest] PASS (fenced=<N> refused=0)
```

### 4. Runtime status — `mepsp` shell command

The kernel shell exposes `mepsp` (alias `vpro`, `amt`). It prints:

- Every fenced device with its BDF and physical range.
- Lifetime count of refused `MapMmio` calls (any non-zero value is a
  signal — log who tried and why).
- Active AMT firewall rule count and total lifetime hits (hits are an
  intrusion signal — something on the wire is trying to reach AMT).
- An IOMMU line. It is a fixed text that always says DMA fencing is not
  yet active, whatever the real state is. Use the `[iommu]` boot lines and
  the `iommu_strict=` field of the `[psp]` boot line instead.

### 5. PCI config-write deny-list

`mm::MapMmio` is the kernel's chokepoint for MMIO, but the legacy
0xCF8/0xCFC config port pair and the MMCONFIG ECAM aperture are a
separate path that lets any kernel caller reach into a device's
config space without going through MMIO at all. A driver that knows the
fenced BDF could otherwise use `PciConfigWrite32` to:

- Re-enable Bus Master Enable (re-opening the DMA initiator path we
  closed at probe time).
- Rewrite a BAR to a value the driver controls, then map THAT range
  — the MapMmio fence would not match because the physical address
  no longer matches the originally-fenced range.
- Reroute interrupts by editing the MSI/MSI-X capability.
- Disable / enable arbitrary capabilities.

The guard's BDF deny-list ([`PciConfigWrite32`](../../kernel/drivers/pci/pci.cpp))
refuses every config-space write whose `(bus, device, function)` matches
a fenced device. Reads remain unconditionally allowed — they only
observe, and a real attacker already knows the device exists from
PCI enumeration. The check is in the PCI helpers: code in ring 0 that
writes the ports or the ECAM page directly is not stopped.

The MEI and PSP probes deliberately call us BEFORE registering with
the guard, so they can do the one-time BME-clear (§6) and capture
the HFS state (§7). After registration, every config write to that
BDF is refused and counted.

### 6. Bus Master clear at probe

Each fenced probe does a read-modify-write on the device's PCI
Command register at config offset 0x04 to clear bit 2 (Bus Master
Enable). The status register's RW1C bits are preserved (we write
0 to them, which is a no-op for sticky bits). A read-back confirms
the clear actually took.

What this stops: the standard PCIe DMA-initiator path on the fenced
BDF. A device with BME=0 cannot initiate memory-write transactions
on the bus.

What this does NOT stop: ME and PSP have private DMA routes through
the chipset that bypass the standard PCI device's BME bit. An active
Strict IOMMU backs up the clear for the PCI function itself (it can then
reach only firmware unity regions), but does not cover the private routes
either.

The `bme_cleared=yes/NO` field in the `mei` and `psp` shell command
output reports whether the read-back confirmed the clear took. On
some Intel chipsets the ME silently re-asserts BME after a few
hundred microseconds; the read-back catches that and reports `NO`.
For AMD PSP / SMU devices (`PspInit`), if BME remains set on read-back:
- `MePspGuardRegister` still fences MMIO and PCI config writes for
  defense-in-depth, with `dma_quarantine` reflecting
  `iommu::IommuStrictIsolationActive()`.
- If strict IOMMU isolation is active, `PspInit` warns that it is
  relying on IOMMU isolation rather than BME clear.
- If strict IOMMU isolation is NOT active, `PspInit` emits
  `[psp] SECURITY FAILURE` and `KLOG_ERROR` (`DEGRADED`) instead of
  claiming the device is fenced, and panics fail-closed when
  `iommu::IommuRequireEffective()` (`DUETOS_IOMMU_REQUIRE`) is set.
- `PspInit` also guards against unprogrammed zero BAR0 addresses and
  continues fencing devices beyond the 4-slot shell inventory table.

### 7. HFS observation — "did `me_cleaner` actually work?"

Intel ME's HFS1 register (PCI config offset 0x40 on the MEI device)
holds the ME's self-reported state. Bits 16:19 encode the operating
mode:

| Mode | Tag | Meaning |
|------|-----|---------|
| 0x0 | `normal-active` | ME is running, full management stack loaded |
| 0x1 | `alt-disable` | Alternate disable mode (vendor-specific) |
| 0x2 | `soft-temp-disable` | Soft temporary disable (re-enables on reboot) |
| 0x3 | `security-jumper` | Security-override jumper engaged |
| 0x4 | `security-mei` | Security override via MEI message |
| 0x5 | `enhanced-debug` | Enhanced debug mode |
| 0x6, 0x7 | `DISABLED-HAP` | **HAP bit honoured — ME halted after BRINGUP** |

`DISABLED-HAP` is the operator's evidence that an external
`me_cleaner` run worked. The ME firmware read the HAP bit in the
flash region, ran BRINGUP, then halted itself instead of loading
the full management stack. The chipset still exposes the MEI device
(which is why we still probe and fence it), but the ME firmware
inside is quiescent.

`normal-active` is the loud signal: an active ME is a running
coprocessor with DMA reach. The boot log emits a WARN line
explicitly telling the operator to use `me_cleaner` or a vendor
BIOS option to neutralise.

We read HFS1 / HFS2 once, before fencing the BDF, and stash the
raw values in `MeiDeviceInfo` for the shell to display. The fence
prevents further config writes to the device but reads are allowed,
so a future slice can re-read HFS at any time without giving up
the fence.

## Deferred

These are real gaps.

- **Dedicated deny-all IOMMU domain.** The default domain still maps the
  firmware unity regions (RMRR / IVMD) for the fenced BDFs. No domain
  denies them everything, and the confinement has not been validated on
  bare metal.
- **`dma_quarantine` for the MEI devices.** No driver attaches to the
  fenced functions, so under an active Strict IOMMU they stay in the
  unity-only default domain. The PSP probe records that state in
  `dma_quarantine`; the MEI probe does not set the field yet.
- **Fence every memory BAR and the ECAM page.** Only BAR0 is registered.
- **PSP fuses / fTPM disable.** AMD fuses are platform-final and set
  by AGESA before the OS ever runs. The OS can only observe what was
  fused. Out of scope.
- **SPI flash protection.** A future slice could refuse to map the SPI
  controller's BAR for write access, raising the bar for an OS-side
  flash-rewrite attack on the ME / PSP firmware region.

## Verifying on a real platform

1. Boot with serial logging enabled (`tools/qemu/run.sh` does this by
   default).
2. `grep -E '^\[me-psp\]|\[mei\]|\[psp\]|me-psp-selftest' <log>`
3. From the kernel shell: `mepsp` — should show the same device count
   as the boot log, zero `MapMmio refused`, sixteen active AMT rules.
4. From another machine, connect to port 16992 of this host's address
   (for example `nc <host> 16992`), then check `mepsp` and `firewall log`
   here. Loopback traffic never reaches the firewall hook, so a local
   connection does not test it.
5. Force-trip the MMIO guard from a debug shell command (planned —
   currently exercised only by the selftest). The refusal counter
   should increment and a WARN line should land on the serial console.

## See also

- [Capabilities](Capabilities.md) — how kernel privilege gates are
  organised; ME/PSP guard is a peer to the cap-system, not built on it
- [Driver Domains](Driver-Domains.md) — the surrounding restartability
  contract; the guard itself is not restartable (it is boot-only state)
- [Firewall Roadmap](../networking/Firewall-Roadmap.md) — the rule
  evaluation engine the AMT blocks plug into
- [`kernel/security/me_psp_guard.h`](../../kernel/security/me_psp_guard.h)
  — public API
- [`kernel/drivers/mei/mei.h`](../../kernel/drivers/mei/mei.h),
  [`kernel/drivers/psp/psp.h`](../../kernel/drivers/psp/psp.h) —
  per-vendor probes
