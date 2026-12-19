#pragma once

/*
 * DuetOS — kernel reboot.
 *
 * Try the firmware-defined ACPI reset register first (FADT
 * RESET_REG / RESET_VALUE, wired via `acpi::AcpiReset()`), fall
 * back to chipset-specific I/O (port 0xCF9 on PC-AT), then the
 * 8042 keyboard-controller reset line, and triple-fault as a
 * guaranteed-last-resort. Each step logs at Warn so the serial
 * log makes it clear which path actually reset the machine.
 *
 * NEVER returns. Both KernelReboot and KernelHalt first run
 * power::PowerShutdownPrepare (power/shutdown.h): session + klog
 * persist, a flush of every block device's write cache, NVMe normal
 * shutdown, and (power-off only) ATA STANDBY IMMEDIATE. That step is
 * skipped inside a kernel panic or with interrupts off, so these stay
 * safe to call from any context; such a caller simply gets the hard
 * reset without the flush.
 *
 * Context: kernel. Every reboot / power-off entry point (shell, Start
 * menu, settings, ACPI power button, A/B slot rollback) must go
 * through these two functions, never straight to acpi::AcpiReset /
 * acpi::AcpiShutdown, or it skips the flush
 * (tools/test/test-power-shutdown-wiring-contract.py pins this).
 */

namespace duetos::core
{

[[noreturn]] void KernelReboot();

// KernelHalt — ACPI S5 soft-off path. Tries `acpi::AcpiShutdown()`
// first (parses AML `\_S5_` from DSDT/SSDT for the SLP_TYP value
// and writes `(SLP_TYP << 10) | SLP_EN` to PM1A/PM1B). On hardware
// where the AML extractor or PM1 block is unavailable, falls
// through to QEMU-known shutdown ports, then masks interrupts and
// parks the boot CPU. Real hardware that needs `_PTS` / `_GTS`
// method execution to drive the chipset to soft-off may stay
// powered (the AML interpreter parses Names, not Methods); the
// happy path covers QEMU and most consumer firmware that
// pre-evaluates `_PTS` to a no-op.
[[noreturn]] void KernelHalt();

} // namespace duetos::core
