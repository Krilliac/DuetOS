/*
 * DuetOS — PCI / PCIe enumeration: implementation.
 *
 * Companion to pci.h — see there for the device record shape,
 * config-space accessors, and the public API
 * (`PciInit`, `PciFind`, `PciForEach`).
 *
 * WHAT
 *   Walks every (bus, device, function) tuple, reads vendor +
 *   device + class + BAR config-space, and stashes a `PciDev`
 *   record per non-empty function. Drivers query the table at
 *   probe time via class / vendor / device matching.
 *
 * HOW
 *   ECAM (Enhanced Configuration Access Mechanism) is preferred
 *   when ACPI provides an MCFG entry — it's a flat MMIO
 *   window; legacy 0xCF8/0xCFC port pair is the fallback for
 *   pre-PCIe systems. Both paths funnel through `PciCfgRead*`
 *   so callers never branch.
 *
 *   There is no class-code dispatch here: each driver walks the
 *   cached table itself (PciDeviceCount + PciDeviceSnapshot) from
 *   its own Init and claims the class it drives -- NVMe
 *   (0x01/0x08) in nvme.cpp, AHCI (0x01/0x06) in ahci.cpp, SD hosts
 *   (0x08/0x05) in sdhci_pci.cpp, GPUs (0x03) in drivers/gpu, etc.
 *
 * WHY THIS FILE IS LARGE
 *   Both config-access paths (ECAM and 0xCF8/0xCFC), the MCFG
 *   ECAM window mapping, the bus walk and the device-table cycle
 *   lock, capability / extended-capability walks, BAR sizing,
 *   MSI-X table mapping and routing, and the shell `pci`
 *   command's pretty-printer (which reads the same class-code
 *   lookup tables without exporting them).
 */

#include "drivers/pci/pci.h"

#include "acpi/acpi.h"
#include "acpi/aml.h"
#include "acpi/pci_roots.h"
#include "arch/arch_cpu.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "diag/log_names.h"
#include "drivers/pci/pci_cycle.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/paging.h"
#include "pci_caps_rust.h"
#include "security/me_psp_guard.h"
#include "sync/adaptive_mutex.h"
#include "sync/spinlock.h"

namespace duetos::drivers::pci
{

namespace
{

// Configuration Mechanism #1 — legacy port-IO fallback. Write a
// 32-bit address to 0xCF8, then read/write the matching 32-bit word
// at 0xCFC.
//
// The address-then-data dance is NOT atomic — between the outl to
// 0xCF8 and the outl/inl to 0xCFC, a peer CPU could write its own
// address and race us to the data port. On SMP the global spinlock
// below serialises every config-space access; on single CPU the
// spinlock's CLI save/restore is the only overhead.
constexpr u16 kConfigAddressPort = 0xCF8;
constexpr u16 kConfigDataPort = 0xCFC;
constexpr u32 kConfigEnable = 1U << 31;
constexpr u16 kCommandIoDecode = 1U << 0;
constexpr u16 kCommandMemoryDecode = 1U << 1;

// Tagged with `kLockClassPciConfig` for lockdep.
constinit sync::SpinLock g_pci_config_lock{
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassPciConfig};

constinit Device g_devices[kMaxDevices] = {};
// Published with a release store after each record is fully written, and
// zeroed first on teardown, so a reader bounded by PciDeviceCount() never
// indexes a record that is still being filled.
constinit u64 g_device_count = 0;

// PCI cycle owner. Every device-table writer (PciEnumerate incl. the ECAM
// mapping pass and the enumeration BAR cache, PciTeardown, PciRescan,
// PciTryRescan) holds this sleeping mutex, so a Device Manager rescan and a
// "pci" fault-domain restart never interleave. A spinlock is the wrong tool:
// enumeration maps MMIO, sizes BARs and logs, far too long with IRQs off.
// Not recursive: nothing inside a cycle may call a public PCI writer.
// Task context only; uncontended at boot.
constinit sync::AdaptiveMutex g_pci_cycle_mutex{};
// Reader side: odd while a cycle rewrites the table (pci_cycle.h).
constinit detail::PciTableSeq g_pci_table_seq{};
// Snapshot attempts before PciDeviceSnapshot reports "cycle in flight".
constexpr u32 kPciSnapshotTries = 64u;
// PciDmaAlias logs a full device table once per boot.
constinit bool g_dma_alias_full_table_logged = false;
// Root buses of segment 0, read from ACPI by the first PCI cycle that finds
// the namespace built and constant afterwards. Until then the list counts as
// incomplete. PciDmaAlias reads count and complete inside its table
// generation, the array after it: a complete list is never written again.
constinit u8 g_root_buses[::duetos::acpi::kMaxPciRootBuses] = {};
constinit u32 g_root_bus_count = 0;
constinit bool g_root_buses_complete = false;
constinit bool g_root_buses_loaded = false;

struct PciCycleTryOnly
{
};

// RAII owner of one PCI cycle: the mutex plus the odd seqcount window.
class PciCycleGuard
{
  public:
    // Blocking: sleeps while a peer cycle runs. Sleeping is only legal with
    // IRQs on; a contended acquire with IF=0 is a caller bug and stops loudly
    // instead of deadlocking.
    PciCycleGuard() : m_owned(true)
    {
        if (!sync::AdaptiveMutexTryLock(g_pci_cycle_mutex))
        {
            if (!arch::InterruptsEnabled())
            {
                ::duetos::core::Panic("drivers/pci", "PCI cycle contended with IRQs off");
            }
            KLOG_DEBUG("drivers/pci", "PCI cycle waiting for a concurrent rescan");
            sync::AdaptiveMutexLock(g_pci_cycle_mutex);
        }
        detail::PciTableWriteBegin(g_pci_table_seq);
    }

    // Non-blocking: owns the cycle only when no peer holds it.
    explicit PciCycleGuard(PciCycleTryOnly) : m_owned(sync::AdaptiveMutexTryLock(g_pci_cycle_mutex))
    {
        if (m_owned)
        {
            detail::PciTableWriteBegin(g_pci_table_seq);
        }
    }

    ~PciCycleGuard()
    {
        if (m_owned)
        {
            detail::PciTableWriteEnd(g_pci_table_seq);
            sync::AdaptiveMutexUnlock(g_pci_cycle_mutex);
        }
    }

    bool Owned() const { return m_owned; }

    PciCycleGuard(const PciCycleGuard&) = delete;
    PciCycleGuard& operator=(const PciCycleGuard&) = delete;

  private:
    bool m_owned;
};

// Returned by PciDevice for an index at/past the live count (a reader that
// raced a rescan). vendor 0xFFFF = "no device"; class 0 matches no driver.
constexpr Device MakeAbsentDevice()
{
    Device d{};
    d.vendor_id = 0xFFFFu;
    d.device_id = 0xFFFFu;
    return d;
}
constinit const Device kAbsentDevice = MakeAbsentDevice();

// MCFG / ECAM state. Populated by PciEnumerate() from every ACPI MCFG
// entry (multi-segment capable; up to 64 buses / 64 MiB bounded total
// MMIO arena budget). When a window covers `(segment=0, addr.bus)`, every
// PciConfigRead*/Write routes through the flat MMIO region instead of
// legacy 0xCF8/0xCFC, and 12-bit extended config space (`0x100..0xFFC`)
// becomes directly readable via `PciConfigReadExt*`.
struct EcamWindow
{
    u64 phys;
    volatile u8* virt;
    u16 segment;
    u8 start_bus;
    u8 end_bus;
};

constinit EcamWindow g_ecam_windows[kMaxEcamWindows] = {};
constinit u32 g_ecam_window_count = 0;
// Init-once gate, hoisted out of PciEnumerate so PciTeardown can
// reset it. Init returns early if already enumerated; teardown
// clears it so a subsequent enumerate runs the bus walk again.
constinit bool g_pci_enumerated = false;
// What the last per-device boot-log dump covered. A re-walk (Device
// Manager Rescan, the "pci" fault-domain restart, PciRescanSelfTest)
// that finds the same device count through the same ECAM windows logs
// only its count line, so a clean boot prints the device table once.
constinit bool g_device_table_logged = false;
constinit u64 g_logged_device_count = 0;
constinit u32 g_logged_ecam_windows = 0;

// BAR sets the enumeration has sized this boot, keyed by function identity
// (address + vendor/device ID). PciValidateMsixBar checks an MSI-X table
// against them, and the device table prints them. BAR sizing disables
// memory/I/O decode for the probe window; the config lock serialises config
// cycles but not a live driver's MMIO on another CPU, which would read
// all-ones or lose doorbell writes mid-probe. So a rescan (Device Manager,
// "pci" fault-domain restart) keeps the cached set of a function it has seen
// before and sizes only functions new to this boot (nothing bound yet).
// Cached values stay valid because this layer never relocates BARs.
// Survives PciTeardown by design. 128 * 152 B = 19 KiB of BSS. Written only
// inside PciEnumerate (one PCI cycle at a time); a set is published by the
// count's release store and never changes after it, so PciValidateMsixBar
// reads without the cycle.
struct EnumerationBarSet
{
    u64 key;
    Bar bars[6]; // upper half of a 64-bit pair stays Bar{}
};
constexpr u32 kMaxEnumerationBarSets = static_cast<u32>(kMaxDevices);
constinit EnumerationBarSet g_enum_bar_sets[kMaxEnumerationBarSets] = {};
constinit u32 g_enum_bar_set_count = 0;

// Cached firmware E820 memory map parsed from MultibootInfoSnapshot() once on
// first ECAM or MSI-X validation. Fail-closed if the snapshot is absent or
// malformed so untrusted MCFG entries or PCI BARs can never target system RAM.
constexpr u32 kMaxE820Ranges = 256u;
constinit detail::E820Range g_e820_ranges[kMaxE820Ranges] = {};
constinit u32 g_e820_range_count = 0;
constinit bool g_e820_loaded = false;
constinit bool g_e820_valid = false;

void EnsurePhysicalMemoryMapLoaded()
{
    if (g_e820_loaded)
    {
        return;
    }
    const void* snap = mm::MultibootInfoSnapshot();
    const u64 snap_size = mm::MultibootInfoSnapshotSize();
    if (snap == nullptr || snap_size < 8ULL)
    {
        g_e820_range_count = 0;
        g_e820_valid = false;
        g_e820_loaded = true;
        return;
    }
    bool valid = false;
    g_e820_range_count = detail::ParseMultiboot2MmapRanges(static_cast<const u8*>(snap), snap_size, g_e820_ranges,
                                                           kMaxE820Ranges, &valid);
    g_e820_valid = valid;
    g_e820_loaded = true;
}

bool PciValidateEcamRange(u64 phys_base, u64 map_bytes)
{
    EnsurePhysicalMemoryMapLoaded();
    return detail::EcamRangeValidInE820(phys_base, map_bytes, g_e820_ranges, g_e820_range_count, g_e820_valid);
}

inline u32 MakeAddress(DeviceAddress addr, u8 offset)
{
    // offset must be 4-byte aligned for legacy port IO — the low 2 bits
    // of the address register are reserved.
    return kConfigEnable | (static_cast<u32>(addr.bus) << 16) | (static_cast<u32>(addr.device & 0x1F) << 11) |
           (static_cast<u32>(addr.function & 0x07) << 8) | (static_cast<u32>(offset & 0xFC));
}

inline const EcamWindow* FindEcamWindow(u16 segment, u8 bus)
{
    for (u32 i = 0; i < g_ecam_window_count; ++i)
    {
        const EcamWindow& w = g_ecam_windows[i];
        if (w.virt != nullptr && w.segment == segment && bus >= w.start_bus && bus <= w.end_bus)
        {
            return &w;
        }
    }
    return nullptr;
}

// Callers must hold g_pci_config_lock. Keeping both ECAM and legacy
// accesses behind the same lock makes a sequence of config dwords one
// transaction rather than a collection of individually atomic accesses.
u32 PciConfigRead32LockHeld(DeviceAddress addr, u8 offset)
{
    const EcamWindow* win = FindEcamWindow(0u, addr.bus);
    if (win != nullptr)
    {
        const u64 off = detail::EcamByteOffset(win->start_bus, addr, static_cast<u16>(offset & 0xFCu));
        return *reinterpret_cast<const volatile u32*>(win->virt + off);
    }

    const u32 address = MakeAddress(addr, offset);
    asm volatile("outl %0, %w1" : : "a"(address), "Nd"(kConfigAddressPort));
    u32 value;
    asm volatile("inl %w1, %0" : "=a"(value) : "Nd"(kConfigDataPort));
    return value;
}

u32 PciConfigReadExt32LockHeld(DeviceAddress addr, u16 offset)
{
    if (offset >= 0x1000u)
    {
        return 0xFFFFFFFFu;
    }
    if (offset < 0x100u)
    {
        return PciConfigRead32LockHeld(addr, static_cast<u8>(offset));
    }
    const EcamWindow* win = FindEcamWindow(0u, addr.bus);
    if (win == nullptr)
    {
        return 0xFFFFFFFFu;
    }
    const u64 off = detail::EcamByteOffset(win->start_bus, addr, static_cast<u16>(offset & 0xFFCu));
    return *reinterpret_cast<const volatile u32*>(win->virt + off);
}

// Callers must hold g_pci_config_lock and must have passed the ME/PSP
// write fence before entering the transaction.
void PciConfigWrite32LockHeld(DeviceAddress addr, u8 offset, u32 value)
{
    const EcamWindow* win = FindEcamWindow(0u, addr.bus);
    if (win != nullptr)
    {
        const u64 off = detail::EcamByteOffset(win->start_bus, addr, static_cast<u16>(offset & 0xFCu));
        *reinterpret_cast<volatile u32*>(win->virt + off) = value;
        return;
    }

    const u32 address = MakeAddress(addr, offset);
    asm volatile("outl %0, %w1" : : "a"(address), "Nd"(kConfigAddressPort));
    asm volatile("outl %0, %w1" : : "a"(value), "Nd"(kConfigDataPort));
}

bool RefuseForbiddenConfigWrite(DeviceAddress addr, u16 offset)
{
    if (!::duetos::security::MePspGuardIsForbiddenBdf(addr.bus, addr.device, addr.function))
    {
        return false;
    }

    arch::SerialWrite("[me-psp] WARN PCI config write refused bdf=");
    arch::SerialWriteHex(addr.bus);
    arch::SerialWrite(":");
    arch::SerialWriteHex(addr.device);
    arch::SerialWrite(".");
    arch::SerialWriteHex(addr.function);
    arch::SerialWrite(" offset=");
    arch::SerialWriteHex(offset);
    arch::SerialWrite("\n");
    KLOG_WARN("security/me-psp", "PCI config write refused — caller tried to reconfigure fenced coprocessor");
    return true;
}

} // namespace

u32 PciConfigRead32(DeviceAddress addr, u8 offset)
{
    sync::SpinLockGuard guard(g_pci_config_lock);
    return PciConfigRead32LockHeld(addr, offset);
}

u16 PciConfigRead16(DeviceAddress addr, u8 offset)
{
    const u32 word = PciConfigRead32(addr, offset & 0xFC);
    const u32 shift = (offset & 0x02) * 8;
    return static_cast<u16>((word >> shift) & 0xFFFF);
}

u8 PciConfigRead8(DeviceAddress addr, u8 offset)
{
    const u32 word = PciConfigRead32(addr, offset & 0xFC);
    const u32 shift = (offset & 0x03) * 8;
    return static_cast<u8>((word >> shift) & 0xFF);
}

void PciConfigWrite32(DeviceAddress addr, u8 offset, u32 value)
{
    // Intel ME / AMD PSP fence — defense in depth. Once a
    // coprocessor BDF is registered with the guard, every config
    // write to that BDF (BARs, command register, capabilities, MSI
    // routing) is refused. The MEI/PSP probes call us BEFORE
    // registration to clear BME and capture HFS state, and reads
    // are unconditionally allowed (they only observe). This
    // closes the legacy 0xCF8/0xCFC reconfiguration path against a
    // compromised driver that knows the BDF but has no other
    // legitimate reason to touch the device.
    if (RefuseForbiddenConfigWrite(addr, offset))
    {
        return;
    }
    sync::SpinLockGuard guard(g_pci_config_lock);
    PciConfigWrite32LockHeld(addr, offset, value);
}

u32 PciConfigReadSized(DeviceAddress addr, u8 offset, u8 width)
{
    sync::SpinLockGuard guard(g_pci_config_lock);
    const EcamWindow* win = FindEcamWindow(0u, addr.bus);
    if (win != nullptr)
    {
        const auto at = win->virt + detail::EcamByteOffset(win->start_bus, addr, offset);
        if (width == 1u)
            return *reinterpret_cast<const volatile u8*>(at);
        if (width == 2u)
            return *reinterpret_cast<const volatile u16*>(at);
        return *reinterpret_cast<const volatile u32*>(at);
    }
    arch::Outl(kConfigAddressPort, MakeAddress(addr, offset));
    const u16 port = static_cast<u16>(kConfigDataPort + (offset & 3u));
    if (width == 1u)
        return arch::Inb(port);
    return width == 2u ? arch::Inw(port) : arch::Inl(port);
}

void PciConfigWriteSized(DeviceAddress addr, u8 offset, u8 width, u32 value)
{
    if (RefuseForbiddenConfigWrite(addr, offset))
        return;
    sync::SpinLockGuard guard(g_pci_config_lock);
    const EcamWindow* win = FindEcamWindow(0u, addr.bus);
    if (win != nullptr)
    {
        const auto at = win->virt + detail::EcamByteOffset(win->start_bus, addr, offset);
        if (width == 1u)
            *reinterpret_cast<volatile u8*>(at) = static_cast<u8>(value);
        else if (width == 2u)
            *reinterpret_cast<volatile u16*>(at) = static_cast<u16>(value);
        else
            *reinterpret_cast<volatile u32*>(at) = value;
        return;
    }
    arch::Outl(kConfigAddressPort, MakeAddress(addr, offset));
    const u16 port = static_cast<u16>(kConfigDataPort + (offset & 3u));
    if (width == 1u)
        arch::Outb(port, static_cast<u8>(value));
    else if (width == 2u)
        arch::Outw(port, static_cast<u16>(value));
    else
        arch::Outl(port, value);
}

u32 PciConfigReadExt32(DeviceAddress addr, u16 offset)
{
    sync::SpinLockGuard guard(g_pci_config_lock);
    return PciConfigReadExt32LockHeld(addr, offset);
}

void PciConfigWriteExt32(DeviceAddress addr, u16 offset, u32 value)
{
    if (offset >= 0x1000u)
    {
        return;
    }
    if (offset < 0x100u)
    {
        PciConfigWrite32(addr, static_cast<u8>(offset), value);
        return;
    }
    if (RefuseForbiddenConfigWrite(addr, offset))
    {
        return;
    }
    sync::SpinLockGuard guard(g_pci_config_lock);
    const EcamWindow* win = FindEcamWindow(0u, addr.bus);
    if (win == nullptr)
    {
        return;
    }
    const u64 off = detail::EcamByteOffset(win->start_bus, addr, static_cast<u16>(offset & 0xFFCu));
    *reinterpret_cast<volatile u32*>(win->virt + off) = value;
}

u16 PciConfigReadExt16(DeviceAddress addr, u16 offset)
{
    if (offset >= 0x1000u)
    {
        return 0xFFFFu;
    }
    const u32 word = PciConfigReadExt32(addr, static_cast<u16>(offset & 0xFFCu));
    const u32 shift = static_cast<u32>(offset & 0x02u) * 8u;
    return static_cast<u16>((word >> shift) & 0xFFFFu);
}

u8 PciConfigReadExt8(DeviceAddress addr, u16 offset)
{
    if (offset >= 0x1000u)
    {
        return 0xFFu;
    }
    const u32 word = PciConfigReadExt32(addr, static_cast<u16>(offset & 0xFFCu));
    const u32 shift = static_cast<u32>(offset & 0x03u) * 8u;
    return static_cast<u8>((word >> shift) & 0xFFu);
}

Bar PciReadBar(DeviceAddress addr, u8 index)
{
    if (index >= 6)
    {
        return Bar{};
    }

    const u8 offset = static_cast<u8>(0x10 + index * 4);
    if (RefuseForbiddenConfigWrite(addr, offset))
    {
        return Bar{};
    }

    // The lock spans header validation, Command decode suppression, every
    // all-ones write/read, and exact restoration. Public config accessors
    // use this same lock for ECAM as well as CF8/CFC, so no peer can observe
    // a transient BAR or splice an access into a 64-bit pair probe.
    sync::SpinLockGuard guard(g_pci_config_lock);

    const u8 header_type = static_cast<u8>((PciConfigRead32LockHeld(addr, 0x0C) >> 16) & 0x7Fu);
    if (header_type != 0)
    {
        return Bar{};
    }

    // Reject the high slot of an earlier 64-bit BAR. Treating that dword as
    // an independent BAR would write all ones into half of a live address.
    for (u8 slot = 0; slot < index;)
    {
        const u8 slot_offset = static_cast<u8>(0x10 + slot * 4);
        const u32 slot_value = PciConfigRead32LockHeld(addr, slot_offset);
        const bool slot_is_64bit = (slot_value & 0x1u) == 0 && ((slot_value >> 1) & 0x3u) == 0x2u;
        if (slot_is_64bit)
        {
            if (slot + 1 == index)
            {
                return Bar{};
            }
            slot = static_cast<u8>(slot + 2);
        }
        else
        {
            ++slot;
        }
    }

    const u32 original_low = PciConfigRead32LockHeld(addr, offset);
    if (original_low == 0 || original_low == 0xFFFFFFFFu)
    {
        return Bar{};
    }

    const bool is_io = (original_low & 0x1u) != 0;
    const u32 memory_type = (original_low >> 1) & 0x3u;
    const bool is_below_1m = !is_io && memory_type == 0x1u;
    const bool is_64bit = !is_io && memory_type == 0x2u;
    if ((!is_io && memory_type == 0x3u) || (is_64bit && index + 1 >= 6) ||
        (is_below_1m && (original_low & 0xFFF00000u) != 0))
    {
        return Bar{};
    }

    const u8 high_offset = static_cast<u8>(offset + 4);
    const u32 original_high = is_64bit ? PciConfigRead32LockHeld(addr, high_offset) : 0;

    // Command and Status share dword 0x04. Capture only Command's low 16
    // bits and always write a zero high half: echoing captured Status bits
    // would clear write-one-to-clear events. Clear only I/O + memory decode;
    // BME and every unrelated Command bit remain exactly as observed.
    const u16 original_command = static_cast<u16>(PciConfigRead32LockHeld(addr, 0x04) & 0xFFFFu);
    const u16 decode_disabled_command = static_cast<u16>(original_command & ~(kCommandIoDecode | kCommandMemoryDecode));
    PciConfigWrite32LockHeld(addr, 0x04, static_cast<u32>(decode_disabled_command));
    const u16 disabled_readback = static_cast<u16>(PciConfigRead32LockHeld(addr, 0x04) & 0xFFFFu);
    if (disabled_readback != decode_disabled_command)
    {
        PciConfigWrite32LockHeld(addr, 0x04, static_cast<u32>(original_command));
        (void)PciConfigRead32LockHeld(addr, 0x04);
        return Bar{};
    }

    // For a 64-bit BAR, both all-ones writes happen before either probe
    // read. The pair is therefore sized as one indivisible config-space
    // transaction rather than two independently visible 32-bit probes.
    PciConfigWrite32LockHeld(addr, offset, 0xFFFFFFFFu);
    if (is_64bit)
    {
        PciConfigWrite32LockHeld(addr, high_offset, 0xFFFFFFFFu);
    }
    const u32 probe_low = PciConfigRead32LockHeld(addr, offset);
    const u32 probe_high = is_64bit ? PciConfigRead32LockHeld(addr, high_offset) : 0;

    // Restore every BAR dword before Command decode is restored. High-first
    // keeps the low dword (which identifies the pair) transient for the
    // shortest possible interval; decode remains disabled throughout.
    if (is_64bit)
    {
        PciConfigWrite32LockHeld(addr, high_offset, original_high);
    }
    PciConfigWrite32LockHeld(addr, offset, original_low);
    const bool low_restored = PciConfigRead32LockHeld(addr, offset) == original_low;
    const bool high_restored = !is_64bit || PciConfigRead32LockHeld(addr, high_offset) == original_high;

    PciConfigWrite32LockHeld(addr, 0x04, static_cast<u32>(original_command));
    const bool command_restored = static_cast<u16>(PciConfigRead32LockHeld(addr, 0x04) & 0xFFFFu) == original_command;
    if (!low_restored || !high_restored || !command_restored)
    {
        return Bar{};
    }

    return detail::DecodeBarProbe(index, original_low, original_high, probe_low, probe_high);
}

bool PciMsixFind(DeviceAddress addr, MsixInfo* info)
{
    KASSERT(info != nullptr, "drivers/pci", "PciMsixFind null info");

    const u8 cap = PciFindCapability(addr, kPciCapMsix);
    if (cap < 0x40u || cap > 0xF4u)
    {
        return false;
    }

    // MSI-X capability layout:
    //   cap + 0  : {id (u8), next (u8)}
    //   cap + 2  : message_control (u16)
    //   cap + 4  : table offset/BIR (u32)
    //   cap + 8  : pba   offset/BIR (u32)
    //
    // Table size lives in message_control bits 10..0 minus 1 (so read
    // and add 1). BIR lives in bits 2..0 of table_offset/BIR; the offset
    // is bits 31..3 shifted (the low 3 bits are always zero because the
    // table is 8-byte aligned within the BAR).
    const u16 msg_ctrl = PciConfigRead16(addr, static_cast<u8>(cap + 2));
    const u32 table_reg = PciConfigRead32(addr, static_cast<u8>(cap + 4));
    const u32 pba_reg = PciConfigRead32(addr, static_cast<u8>(cap + 8));

    info->cap_offset = cap;
    info->table_size = static_cast<u16>((msg_ctrl & 0x7FF) + 1);
    info->table_bir = static_cast<u8>(table_reg & 0x7);
    info->table_offset = table_reg & ~0x7u;
    info->pba_bir = static_cast<u8>(pba_reg & 0x7);
    info->pba_offset = pba_reg & ~0x7u;
    info->_pad = 0;
    info->_pad2 = 0;
    return true;
}

void PciMsixSetEntry(volatile void* table_base, u16 table_size, u16 index, u8 lapic_id, u8 vector)
{
    KASSERT(table_base != nullptr, "drivers/pci", "PciMsixSetEntry null table");
    // Index must be inside the capability-reported table_size. The
    // MSI-X table is mapped with MapMmio(table_size * sizeof(MsixEntry))
    // by the caller, so `table[index]` past table_size walks into
    // whatever happens to sit after the mapping — adjacent MMIO
    // registers, another device, or unmapped memory. A malicious or
    // buggy device reporting a short table_size plus a driver that
    // trusts its own index arithmetic is the exact combination that
    // turns a capability into an arbitrary-write primitive.
    if (index >= table_size)
    {
        // Debug: panic so the bad caller is found. Release:
        // refuse the write rather than scribble past the mapping
        // — turning a capability into an arbitrary-write primitive
        // is exactly the regression this guard exists to stop.
        core::DebugPanicOrWarnWithValue("drivers/pci", "PciMsixSetEntry: index past table_size", index);
        return;
    }

    auto* table = static_cast<volatile MsixEntry*>(table_base);
    volatile MsixEntry& entry = table[index];

    // Message address: 0xFEE_xxxxx encodes "deliver to LAPIC"; high 20 bits
    // fixed, bits 19..12 carry the destination APIC ID when redirection
    // hint (RH) and destination mode (DM) are both zero (physical
    // destination to the specified APIC ID). Bits 11..4 are reserved/0.
    const u32 addr_lo = 0xFEE00000u | (static_cast<u32>(lapic_id) << 12);

    // Message data: low 8 bits = vector, bits 10..8 = delivery mode
    // (000 = fixed), bit 14 = level (1 = assert), bit 15 = trigger
    // (0 = edge). For v0 we always emit {fixed, edge, assert}.
    const u32 data = static_cast<u32>(vector);

    // Mask the entry before rewriting address/data so no stale
    // half-update ever delivers. Writing vector_control with bit 0=1
    // sets mask.
    entry.vector_control = 1;
    entry.addr_lo = addr_lo;
    entry.addr_hi = 0;
    entry.data = data;
    // Leave the entry masked; caller unmasks when they're ready. This
    // matches the mask-at-init pattern already in use for IOAPIC.
}

void PciMsixMaskEntry(volatile void* table_base, u16 table_size, u16 index)
{
    if (index >= table_size)
    {
        core::DebugPanicOrWarnWithValue("drivers/pci", "PciMsixMaskEntry: index past table_size", index);
        return;
    }
    auto* table = static_cast<volatile MsixEntry*>(table_base);
    table[index].vector_control = 1;
}

void PciMsixUnmaskEntry(volatile void* table_base, u16 table_size, u16 index)
{
    if (index >= table_size)
    {
        core::DebugPanicOrWarnWithValue("drivers/pci", "PciMsixUnmaskEntry: index past table_size", index);
        return;
    }
    auto* table = static_cast<volatile MsixEntry*>(table_base);
    table[index].vector_control = 0;
}

void PciMsixEnable(DeviceAddress addr)
{
    const u8 cap = PciFindCapability(addr, kPciCapMsix);
    if (cap < 0x40u || cap > 0xF4u)
    {
        // Debug: panic — the caller asked to enable a feature the
        // device doesn't expose. Release: refuse silently so the
        // driver gets a chance to fall back (legacy IRQ, MSI) on
        // a misdetected capability rather than halting the box.
        core::DebugPanicOrWarn("drivers/pci", "PciMsixEnable on device without MSI-X");
        return;
    }
    // Read-modify-write message_control: set bit 15 = Enable, clear
    // bit 14 = Function Mask (leave per-entry mask bits as-is).
    u16 msg_ctrl = PciConfigRead16(addr, static_cast<u8>(cap + 2));
    msg_ctrl |= (1U << 15);
    msg_ctrl &= ~(1U << 14);
    // Write via PciConfigWrite32 on the 32-bit word; the other 16 bits
    // contain capability id + next_pointer which are read-only.
    const u32 word = PciConfigRead32(addr, static_cast<u8>(cap + 0));
    const u32 updated = (word & 0x0000FFFFu) | (static_cast<u32>(msg_ctrl) << 16);
    PciConfigWrite32(addr, static_cast<u8>(cap + 0), updated);
}

void PciMsixFunctionMask(DeviceAddress addr)
{
    const u8 cap = PciFindCapability(addr, kPciCapMsix);
    if (cap < 0x40u || cap > 0xF4u)
    {
        return;
    }
    const u32 word = PciConfigRead32(addr, static_cast<u8>(cap + 0));
    u16 msg_ctrl = static_cast<u16>(word >> 16);
    msg_ctrl |= (1U << 14);
    PciConfigWrite32(addr, static_cast<u8>(cap + 0), (word & 0x0000FFFFu) | (static_cast<u32>(msg_ctrl) << 16));
}

void PciMsixFunctionUnmask(DeviceAddress addr)
{
    const u8 cap = PciFindCapability(addr, kPciCapMsix);
    if (cap < 0x40u || cap > 0xF4u)
    {
        return;
    }
    const u32 word = PciConfigRead32(addr, static_cast<u8>(cap + 0));
    u16 msg_ctrl = static_cast<u16>(word >> 16);
    msg_ctrl &= ~(1U << 14);
    PciConfigWrite32(addr, static_cast<u8>(cap + 0), (word & 0x0000FFFFu) | (static_cast<u32>(msg_ctrl) << 16));
}

::duetos::core::Result<u8> PciMsixBindSimple(DeviceAddress addr, u16 entry_index, ::duetos::arch::IrqHandler handler,
                                             MsixRoute* out_route)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    if (handler == nullptr)
        return Err{ErrorCode::InvalidArgument};

    // Destination = this CPU's APIC ID, mode-normalised: x2APIC's ID register
    // is the full 32-bit value, so an open-coded `LapicRead(0x20) >> 24`
    // would target APIC 0 from every CPU. A compatibility-format MSI address
    // carries only 8 destination bits (19:12); an ID above 0xFF is not
    // addressable and truncating it would interrupt a different CPU.
    // GAP: IDs above 0xFF need a remappable-format route through the IOMMU
    // interrupt-remapping table (IommuAllocIntrRemapEntry) — revisit when MSI-X
    // binds allocate IRTEs; the IRTE source id must then be PciDmaAlias's id
    // for a function behind a bridge, or SID validation blocks its MSIs.
    const u32 apic_id = ::duetos::arch::LapicCurrentId();
    if (apic_id > 0xFFu)
        return Err{ErrorCode::Unsupported};
    const u8 lapic_id = static_cast<u8>(apic_id);

    const u8 vector = ::duetos::arch::IrqAllocVector();
    if (vector == 0)
        return Err{ErrorCode::OutOfMemory};

    // Register the C handler BEFORE enabling the MSI-X entry so a
    // fast-arriving interrupt finds a real callback instead of the
    // dispatcher's "unhandled vector" log path.
    ::duetos::arch::IrqInstall(vector, handler);

    auto r = PciMsixRouteSimple(addr, entry_index, lapic_id, vector);
    if (!r.has_value())
    {
        // Every PciMsixRouteSimple failure returns before the MSI-X entry
        // is programmed, so the device cannot signal `vector`: hand it back
        // to the pool (clears the handler too) instead of leaking it.
        ::duetos::arch::IrqFreeVector(vector);
        return Err{r.error()};
    }
    if (out_route != nullptr)
        *out_route = r.value();
    return vector;
}

bool PciValidateMsixBar(DeviceAddress addr, const MsixInfo& info, const Bar& bar, u64* out_phys, u64* out_bytes)
{
    u64 phys = 0;
    u64 table_bytes = 0;
    if (!detail::ValidateMsixTableGeometry(info.table_bir, bar, info.table_offset, info.table_size, &phys,
                                           &table_bytes))
    {
        return false;
    }
    EnsurePhysicalMemoryMapLoaded();
    if (detail::MmioBarExcludedByE820(bar.address, bar.size, g_e820_ranges, g_e820_range_count, g_e820_valid))
    {
        return false;
    }
    const u32 ecam_count = g_ecam_window_count;
    for (u32 w = 0u; w < ecam_count && w < kMaxEcamWindows; ++w)
    {
        const EcamWindow& win = g_ecam_windows[w];
        if (win.virt == nullptr || win.end_bus < win.start_bus)
        {
            continue;
        }
        const u64 win_bytes = (static_cast<u64>(win.end_bus - win.start_bus) + 1ULL) << 20u;
        if (detail::PhysRangesOverlap(bar.address, bar.size, win.phys, win_bytes))
        {
            return false;
        }
    }
    const u32 bar_set_count = __atomic_load_n(&g_enum_bar_set_count, __ATOMIC_ACQUIRE);
    for (u32 i = 0u; i < bar_set_count && i < kMaxEnumerationBarSets; ++i)
    {
        const EnumerationBarSet& set = g_enum_bar_sets[i];
        const u8 e_bus = static_cast<u8>((set.key >> 48u) & 0xFFu);
        const u8 e_dev = static_cast<u8>((set.key >> 40u) & 0xFFu);
        const u8 e_fn = static_cast<u8>((set.key >> 32u) & 0xFFu);
        const bool same_dev = (e_bus == addr.bus && e_dev == addr.device && e_fn == addr.function);
        if (same_dev)
        {
            const Bar& recorded = set.bars[info.table_bir];
            if (recorded.size != bar.size || recorded.address != bar.address || recorded.is_io != bar.is_io)
            {
                return false;
            }
        }
        for (u8 slot = 0u; slot < 6u; ++slot)
        {
            if (same_dev && slot == info.table_bir)
            {
                continue;
            }
            const Bar& other = set.bars[slot];
            if (other.size == 0ULL || other.is_io)
            {
                continue;
            }
            if (detail::PhysRangesOverlap(bar.address, bar.size, other.address, other.size))
            {
                return false;
            }
        }
    }
    *out_phys = phys;
    *out_bytes = table_bytes;
    return true;
}

namespace
{

struct MsixTableMap
{
    volatile u8* base; // VA of the first table entry
    u64 phys;          // physical address of the first table entry
};

// Map (or reuse) the MSI-X table window of `addr`. The table sits at a
// firmware-fixed BAR offset, so every route of the device (per-queue virtio
// vectors, config vectors, driver restarts, rescans) shares one arena
// mapping (mm::MapMmioShared) instead of bump-allocating a fresh VA per
// call. The BAR is read once; the caller gets both addresses.
::duetos::core::Result<MsixTableMap> MapMsixTable(DeviceAddress addr, const MsixInfo& info)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;
    const Bar bar = PciReadBar(addr, info.table_bir);
    if (bar.size == 0 || bar.is_io || bar.address == 0)
        return Err{ErrorCode::IoError};
    u64 phys = 0;
    u64 table_bytes = 0;
    if (!PciValidateMsixBar(addr, info, bar, &phys, &table_bytes))
        return Err{ErrorCode::InvalidArgument};
    void* virt = mm::MapMmioShared(phys, table_bytes);
    if (virt == nullptr)
        return Err{ErrorCode::OutOfMemory};
    return MsixTableMap{static_cast<volatile u8*>(virt), phys};
}

} // namespace

::duetos::core::Result<MsixRoute> PciMsixRouteSimple(DeviceAddress addr, u16 entry_index, u8 lapic_id, u8 vector)
{
    using ::duetos::core::Err;
    using ::duetos::core::ErrorCode;

    MsixRoute out{};
    out.entry_index = entry_index;

    if (!PciMsixFind(addr, &out.info))
        return Err{ErrorCode::Unsupported};
    if (entry_index >= out.info.table_size)
        return Err{ErrorCode::InvalidArgument};

    // Only the table region itself, not the whole BAR, through the shared
    // arena table: a rebind of the same device reuses the mapping.
    auto table = MapMsixTable(addr, out.info);
    if (!table.has_value())
        return Err{table.error()};
    out.table_base = table.value().base;
    out.table_phys = table.value().phys;
    out.table_size = out.info.table_size;

    PciMsixSetEntry(out.table_base, out.table_size, entry_index, lapic_id, vector);
    PciMsixUnmaskEntry(out.table_base, out.table_size, entry_index);
    PciMsixEnable(addr);
    return out;
}

namespace
{

// Materialise the 256-byte standard configuration space of a
// device into a stack buffer, then hand the slice to the Rust
// walker. Reading via the I/O-port accessors is the only way to
// hit the device's config registers; reading them once into a
// flat buffer (a) gives Rust a real `&[u8]` to bounds-check
// against, and (b) avoids paying for any byte twice if the
// device's chain walker reads each byte more than once.
void MaterialiseStandardConfig(DeviceAddress addr, u8* dst)
{
    for (u64 dword = 0; dword < 64; ++dword)
    {
        const u32 v = PciConfigRead32(addr, static_cast<u8>(dword * 4));
        dst[dword * 4 + 0] = static_cast<u8>(v & 0xFFU);
        dst[dword * 4 + 1] = static_cast<u8>((v >> 8) & 0xFFU);
        dst[dword * 4 + 2] = static_cast<u8>((v >> 16) & 0xFFU);
        dst[dword * 4 + 3] = static_cast<u8>((v >> 24) & 0xFFU);
    }
}

} // namespace

u8 PciFindCapability(DeviceAddress addr, u8 cap_id)
{
    // Status register bit 4 at offset 0x06 == "Capabilities List
    // present". The Rust walker re-checks the head pointer, but
    // an early "no caps" return is faster than materialising the
    // whole 256-byte config.
    const u16 status = PciConfigRead16(addr, 0x06);
    if ((status & (1U << 4)) == 0)
    {
        return 0;
    }

    u8 config[256] = {};
    MaterialiseStandardConfig(addr, config);

    ::duetos::drivers::pci::caps_rust::DuetosPciCap out = {};
    if (::duetos::drivers::pci::caps_rust::duetos_pci_caps_find_standard(config, sizeof(config), cap_id, &out))
    {
        return static_cast<u8>(out.offset);
    }
    return 0;
}

DmaAliasBridge PciDescribeDmaAliasBridge(DeviceAddress bridge)
{
    // Type-1 Bus Number register: primary [7:0], secondary [15:8],
    // subordinate [23:16]. Class register: base class [31:24], subclass
    // [23:16].
    const u32 buses = PciConfigRead32(bridge, 0x18);
    const u32 class_reg = PciConfigRead32(bridge, 0x08);
    const u8 pcie_cap = PciFindCapability(bridge, kDmaAliasPciCapIdPcie);
    u8 port_type = 0u;
    if (pcie_cap != 0u)
    {
        const u16 caps = PciConfigRead16(bridge, static_cast<u8>(pcie_cap + 2u));
        port_type = static_cast<u8>((caps >> 4u) & 0xFu);
    }
    DmaAliasBridge out{};
    out.bdf = DmaAliasEncodeBdf(bridge.bus, bridge.device, bridge.function);
    out.secondary_bus = static_cast<u8>((buses >> 8u) & 0xFFu);
    out.subordinate_bus = static_cast<u8>((buses >> 16u) & 0xFFu);
    out.class_code = static_cast<u8>((class_reg >> 24u) & 0xFFu);
    out.subclass = static_cast<u8>((class_reg >> 16u) & 0xFFu);
    out.kind = DmaAliasClassifyBridge(pcie_cap != 0u, port_type);
    return out;
}

PciDmaAliasResult PciDmaAlias(DeviceAddress addr, DeviceAddress* alias_out)
{
    if (alias_out == nullptr)
    {
        return PciDmaAliasResult::Untrusted;
    }
    // One generation for the whole walk: each PciDeviceSnapshot below is
    // coherent on its own, but a full rescan completing between two indexes
    // would mix two enumerations and could drop a second claimant of a bus,
    // which DmaAliasResolve's uniqueness check relies on seeing.
    const u64 table_gen = detail::PciTableReadBegin(g_pci_table_seq);
    if ((table_gen & 1u) != 0u)
    {
        return PciDmaAliasResult::Busy;
    }
    const u64 device_count = PciDeviceCount();
    if (device_count >= kMaxDevices)
    {
        // CacheDevice dropped every function past the cap: a second claimant
        // of a bus may be among them, so uniqueness cannot be proven. Under
        // iommu=strict every DMA attach is then refused; say why, once.
        if (!__atomic_exchange_n(&g_dma_alias_full_table_logged, true, __ATOMIC_RELAXED))
        {
            KLOG_WARN("drivers/pci", "device table full (kMaxDevices functions): requester-id aliases unprovable, "
                                     "iommu=strict refuses every DMA attach");
        }
        return PciDmaAliasResult::Untrusted;
    }
    // 128 * 7 B on the stack; called from driver probe (task context).
    DmaAliasBridge bridges[kMaxDevices] = {};
    u32 count = 0u;
    for (u64 i = 0; i < device_count; ++i)
    {
        Device d{};
        if (!PciDeviceSnapshot(i, &d))
        {
            // A rescan is rewriting the table: the topology is unknown.
            return PciDmaAliasResult::Busy;
        }
        // Every type-1 function, whatever its class: DmaAliasResolve needs
        // all claimants of a bus to refuse a duplicate.
        if ((d.header_type & 0x7Fu) != kDmaAliasHeaderTypeBridge)
        {
            continue;
        }
        bridges[count++] = PciDescribeDmaAliasBridge(d.addr);
    }
    const DmaAliasRootBuses roots{g_root_buses, g_root_bus_count, g_root_buses_complete};
    if (!detail::PciTableReadValid(g_pci_table_seq, table_gen))
    {
        // A cycle started (or completed) during the walk: the table above is
        // not one enumeration.
        return PciDmaAliasResult::Busy;
    }
    const u16 own = DmaAliasEncodeBdf(addr.bus, addr.device, addr.function);
    u16 alias = own;
    if (DmaAliasResolve(own, bridges, count, roots, &alias) != DmaAliasStatus::Resolved)
    {
        return PciDmaAliasResult::Untrusted;
    }
    if (alias == own)
    {
        return PciDmaAliasResult::OwnId;
    }
    *alias_out = DeviceAddress{.bus = static_cast<u8>(alias >> 8u),
                               .device = static_cast<u8>((alias >> 3u) & 0x1Fu),
                               .function = static_cast<u8>(alias & 0x7u),
                               ._pad = 0u};
    return PciDmaAliasResult::Alias;
}

u16 PciFindExtCapability(DeviceAddress addr, u16 ext_cap_id)
{
    if (ext_cap_id == 0u)
    {
        return 0u;
    }

    // Walk PCIe extended capabilities (0x100..0xFFC) directly via bounded
    // 32-bit ECAM reads with cycle protection. Legacy CF8/CFC devices return
    // 0xFFFFFFFF at 0x100 and terminate immediately on hop 0.
    u8 visited[128]{};
    u16 cursor = 0x100u;
    for (u32 hop = 0u; hop < 256u; ++hop)
    {
        if (cursor < 0x100u || cursor > 0xFFCu || (cursor & 0x3u) != 0u)
        {
            return 0u;
        }
        const u32 slot = static_cast<u32>(cursor >> 2u);
        if ((visited[slot >> 3u] & static_cast<u8>(1u << (slot & 7u))) != 0u)
        {
            return 0u;
        }
        visited[slot >> 3u] |= static_cast<u8>(1u << (slot & 7u));

        const u32 raw = PciConfigReadExt32(addr, cursor);
        const detail::PcieExtCapHeader hdr = detail::DecodeExtCapHeader(raw, cursor);
        if (!hdr.valid)
        {
            return 0u;
        }
        if (hdr.cap_id == ext_cap_id)
        {
            return cursor;
        }
        if (hdr.next_offset == 0u)
        {
            return 0u;
        }
        cursor = hdr.next_offset;
    }
    return 0u;
}

bool PciReadPcieLinkInfo(DeviceAddress addr, PcieLinkInfo* out)
{
    if (out == nullptr)
    {
        return false;
    }
    *out = PcieLinkInfo{};
    const u8 cap = PciFindCapability(addr, kPciCapPcie);
    if (cap == 0u || cap > 0xECu)
    {
        return false;
    }
    const u16 pcie_caps = PciConfigRead16(addr, static_cast<u8>(cap + 0x02u));
    const u32 dev_caps = PciConfigRead32(addr, static_cast<u8>(cap + 0x04u));
    const u16 dev_ctrl = PciConfigRead16(addr, static_cast<u8>(cap + 0x08u));
    const u32 link_caps = PciConfigRead32(addr, static_cast<u8>(cap + 0x0Cu));
    const u16 link_status = PciConfigRead16(addr, static_cast<u8>(cap + 0x12u));
    *out = detail::DecodePcieLinkInfo(cap, pcie_caps, dev_caps, dev_ctrl, link_caps, link_status);
    return true;
}

bool PciReadResizableBarInfo(DeviceAddress addr, PcieResizableBarInfo* out)
{
    if (out == nullptr)
    {
        return false;
    }
    *out = PcieResizableBarInfo{};
    const u16 off = PciFindExtCapability(addr, kPciExtCapResizableBar);
    if (off == 0u || off > 0xFF0u)
    {
        return false;
    }
    const u32 ctrl0 = PciConfigReadExt32(addr, static_cast<u16>(off + 8u));
    const u8 count = detail::DecodeRebarEntryCount(ctrl0);
    if (count == 0u)
    {
        return false;
    }
    out->ext_cap_offset = off;
    u8 valid_entries = 0u;
    for (u8 i = 0u; i < count; ++i)
    {
        const u16 entry_off = static_cast<u16>(off + 4u + static_cast<u16>(i) * 8u);
        if (entry_off > 0xFF8u)
        {
            break;
        }
        const u32 cap_reg = PciConfigReadExt32(addr, entry_off);
        const u32 ctrl_reg = PciConfigReadExt32(addr, static_cast<u16>(entry_off + 4u));
        const PcieResizableBarEntry entry = detail::DecodeRebarEntry(cap_reg, ctrl_reg);
        if (entry.bar_index >= 6u)
        {
            continue;
        }
        out->entries[valid_entries++] = entry;
    }
    out->entry_count = valid_entries;
    return valid_entries > 0u;
}

u64 PciDeviceCount()
{
    return __atomic_load_n(&g_device_count, __ATOMIC_ACQUIRE);
}

const Device& PciDevice(u64 index)
{
    KASSERT_WITH_VALUE(index < kMaxDevices, "drivers/pci", "PciDevice index beyond the device table", index);
    if (!detail::PciIndexLive(index, __atomic_load_n(&g_device_count, __ATOMIC_ACQUIRE)))
    {
        // A reader that raced a rescan: the record is gone, not a caller bug.
        return kAbsentDevice;
    }
    return g_devices[index];
}

bool PciDeviceSnapshot(u64 index, Device* out)
{
    if (out == nullptr || index >= kMaxDevices)
    {
        return false;
    }
    bool live = false;
    Device copy{};
    const bool stable = detail::PciTableSnapshot(
        g_pci_table_seq, kPciSnapshotTries,
        [&]
        {
            live = detail::PciIndexLive(index, __atomic_load_n(&g_device_count, __ATOMIC_RELAXED));
            if (live)
            {
                copy = g_devices[index];
            }
        },
        [] { ::duetos::arch::CpuRelaxHint(); });
    if (!stable || !live)
    {
        return false;
    }
    *out = copy;
    return true;
}

u64 PciTableGeneration()
{
    return detail::PciTableReadBegin(g_pci_table_seq);
}

const char* PciClassName(u8 class_code)
{
    // Subset of the PCI SIG base-class codes. Extend as we grow drivers
    // that care.
    switch (class_code)
    {
    case 0x00:
        return "legacy";
    case 0x01:
        return "mass storage";
    case 0x02:
        return "network";
    case 0x03:
        return "display";
    case 0x04:
        return "multimedia";
    case 0x05:
        return "memory";
    case 0x06:
        return "bridge";
    case 0x07:
        return "comm";
    case 0x08:
        return "system";
    case 0x09:
        return "input";
    case 0x0A:
        return "docking";
    case 0x0B:
        return "processor";
    case 0x0C:
        return "serial bus";
    case 0x0D:
        return "wireless";
    case 0x0E:
        return "intelligent";
    case 0x0F:
        return "satellite";
    case 0x10:
        return "crypto";
    case 0x11:
        return "signal proc";
    case 0xFF:
        return "unassigned";
    default:
        return "unknown";
    }
}

const char* PciSubclassDetail(u8 class_code, u8 subclass, u8 prog_if)
{
    // Pinpoint names for the subclass/prog_if triples we actually
    // care about — anything more specific than the bare class name
    // helps a reader spot "ah, that's the NVMe drive" or "the xHCI
    // controller" without cross-referencing the PCI SIG database.
    switch (class_code)
    {
    case 0x01: // mass storage
        switch (subclass)
        {
        case 0x01:
            return "IDE";
        case 0x06:
            return (prog_if == 0x01) ? "SATA AHCI" : "SATA";
        case 0x07:
            return "SAS";
        case 0x08:
            return (prog_if == 0x02) ? "NVMe" : "NVM";
        }
        break;
    case 0x02: // network
        switch (subclass)
        {
        case 0x00:
            return "Ethernet";
        case 0x80:
            return "wireless/other";
        }
        break;
    case 0x03: // display
        switch (subclass)
        {
        case 0x00:
            return "VGA";
        case 0x01:
            return "XGA";
        case 0x02:
            return "3D";
        }
        break;
    case 0x06: // bridge
        switch (subclass)
        {
        case 0x00:
            return "host bridge";
        case 0x01:
            return "ISA bridge";
        case 0x04:
            return "PCI-PCI bridge";
        }
        break;
    case 0x0C: // serial bus
        switch (subclass)
        {
        case 0x03: // USB
            switch (prog_if)
            {
            case 0x00:
                return "USB UHCI";
            case 0x10:
                return "USB OHCI";
            case 0x20:
                return "USB EHCI";
            case 0x30:
                return "USB xHCI";
            case 0x40:
                return "USB4";
            default:
                return "USB";
            }
        case 0x05:
            return "SMBus";
        case 0x07:
            return "IPMI";
        }
        break;
    case 0x0D: // wireless
        switch (subclass)
        {
        case 0x10:
            return "802.11a";
        case 0x11:
            return "802.11b";
        case 0x20:
            return "802.11";
        }
        break;
    }
    return "";
}

namespace
{

// The six BAR slots of type-0 function `d`. The first enumeration this boot
// that sees `d`'s identity sizes them (PciReadBar) and caches the set; later
// enumerations get the cached set without touching the device, since a driver
// may own it by then. nullptr when the cache is full and `d` is new.
const Bar* EnumerationBars(const Device& d)
{
    const u64 key = (static_cast<u64>(d.addr.bus) << 48u) | (static_cast<u64>(d.addr.device) << 40u) |
                    (static_cast<u64>(d.addr.function) << 32u) | (static_cast<u64>(d.vendor_id) << 16u) |
                    static_cast<u64>(d.device_id);
    for (u32 i = 0u; i < g_enum_bar_set_count; ++i)
    {
        if (g_enum_bar_sets[i].key == key)
        {
            return g_enum_bar_sets[i].bars;
        }
    }
    if (g_enum_bar_set_count >= kMaxEnumerationBarSets)
    {
        return nullptr;
    }
    EnumerationBarSet& set = g_enum_bar_sets[g_enum_bar_set_count];
    set.key = key;
    for (u8 slot = 0u; slot < 6u;)
    {
        set.bars[slot] = PciReadBar(d.addr, slot);
        slot = static_cast<u8>(slot + (set.bars[slot].is_64bit ? 2u : 1u));
    }
    __atomic_store_n(&g_enum_bar_set_count, g_enum_bar_set_count + 1u, __ATOMIC_RELEASE);
    return set.bars;
}

void CacheDevice(DeviceAddress addr, u32 vendor_device, u32 class_reg, u32 header_reg, u32 subsystem_reg,
                 bool subsystem_register_read)
{
    if (g_device_count >= kMaxDevices)
    {
        KLOG_ONCE_WARN("drivers/pci", "device table full; further devices ignored");
        return;
    }
    // Write the record, then publish the count (release): a reader bounded
    // by PciDeviceCount() never sees an index whose record is half written.
    const u64 slot = g_device_count;
    g_devices[slot] = detail::DecodeDeviceIdentity(addr, vendor_device, class_reg, header_reg, subsystem_reg,
                                                   subsystem_register_read);
    __atomic_store_n(&g_device_count, slot + 1u, __ATOMIC_RELEASE);
    const Device& d = g_devices[slot];
    // Structured per-device log line — gives an analyst a single
    // grep-able record per discovered device. The verbose dump in
    // PciEnumerate stays for the human-readable boot log.
    KLOG_DEBUG_AS(::duetos::core::LogArea::PCI, "drivers/pci", "device discovered", "vendor",
                  ::duetos::core::PciVendorName(d.vendor_id));
    KLOG_DEBUG_AV(::duetos::core::LogArea::PCI, "drivers/pci", "  vid:did packed",
                  (static_cast<u64>(d.vendor_id) << 16) | static_cast<u64>(d.device_id));
    KLOG_DEBUG_AV(::duetos::core::LogArea::PCI, "drivers/pci", "  class:sub:progif packed",
                  (static_cast<u64>(d.class_code) << 16) | (static_cast<u64>(d.subclass) << 8) |
                      static_cast<u64>(d.programming_interface));
}

// Probe a single (bus, device, function). Returns true if a device was
// present + cached; false if the slot is empty.
bool Probe(u8 bus, u8 dev, u8 fn)
{
    const DeviceAddress addr{.bus = bus, .device = dev, .function = fn, ._pad = 0};
    const u32 vd = PciConfigRead32(addr, 0x00);
    if ((vd & 0xFFFF) == 0xFFFF)
    {
        return false;
    }
    const u32 cls = PciConfigRead32(addr, 0x08);
    const u32 hdr = PciConfigRead32(addr, 0x0C);
    const u8 header_type = static_cast<u8>((hdr >> 16) & 0xFFu);
    u32 subsystem = 0;
    bool subsystem_register_read = false;
    if ((header_type & 0x7Fu) == 0x00)
    {
        subsystem = PciConfigRead32(addr, 0x2C);
        subsystem_register_read = true;
    }
    CacheDevice(addr, vd, cls, hdr, subsystem, subsystem_register_read);
    return true;
}

// Forward-declare for recursive bus descent through PCI-to-PCI
// bridges: a type-1 header exposes primary/secondary/subordinate
// bus numbers and all buses in [secondary, subordinate] live behind
// that bridge. We probe those buses immediately so single-pass
// enumeration covers the full tree regardless of declaration order.
constexpr u32 kMaxPciBridgeDepth = 16;

bool BusVisited(const u8 visited[32], u8 bus)
{
    return (visited[bus >> 3] & (1u << (bus & 7))) != 0;
}

void MarkBusVisited(u8 visited[32], u8 bus)
{
    visited[bus >> 3] |= static_cast<u8>(1u << (bus & 7));
}

void EnumerateBus(u8 bus, u8& highest_bus_seen, u8 visited[32], u32 depth);

void EnumerateFunction(u8 bus, u8 dev, u8 fn, u8& highest_bus_seen, u8 visited[32], u32 depth)
{
    const DeviceAddress addr{.bus = bus, .device = dev, .function = fn, ._pad = 0};
    if (!Probe(bus, dev, fn))
        return;
    const u32 cls_word = PciConfigRead32(addr, 0x08);
    const u8 base_class = u8(cls_word >> 24);
    const u8 sub_class = u8(cls_word >> 16);
    const u8 header = PciConfigRead8(addr, 0x0E) & 0x7F;

    // Type-1 header + class 0x06/0x04 = PCI-to-PCI bridge. Read the
    // secondary-bus field (offset 0x19) and descend if it's non-zero
    // and we haven't already visited it. BIOS/UEFI sets up the bus
    // numbers before boot — we trust them on a first pass. A real
    // driver would ALSO be prepared to rewrite them if
    // primary==secondary==0 (unconfigured), but that's a later slice.
    if (header == 0x01 && base_class == 0x06 && sub_class == 0x04)
    {
        const u8 secondary = PciConfigRead8(addr, 0x19);
        if (secondary != 0 && secondary != bus && !BusVisited(visited, secondary) && depth < kMaxPciBridgeDepth)
        {
            KLOG_INFO_AV(::duetos::core::LogArea::PCI, "drivers/pci", "descending P2P bridge — secondary bus",
                         static_cast<u64>(secondary));
            arch::SerialWrite("  pci: descending P2P bridge ");
            arch::SerialWriteHex(bus);
            arch::SerialWrite(":");
            arch::SerialWriteHex(dev);
            arch::SerialWrite(".");
            arch::SerialWriteHex(fn);
            arch::SerialWrite(" -> secondary bus ");
            arch::SerialWriteHex(secondary);
            arch::SerialWrite("\n");
            EnumerateBus(secondary, highest_bus_seen, visited, depth + 1);
        }
    }
}

void EnumerateBus(u8 bus, u8& highest_bus_seen, u8 visited[32], u32 depth)
{
    if (g_device_count >= kMaxDevices || BusVisited(visited, bus) || depth > kMaxPciBridgeDepth)
        return;
    MarkBusVisited(visited, bus);
    if (bus > highest_bus_seen)
        highest_bus_seen = bus;
    for (u8 dev = 0; dev < 32; ++dev)
    {
        const DeviceAddress fn0{.bus = bus, .device = dev, .function = 0, ._pad = 0};
        const u32 vd = PciConfigRead32(fn0, 0x00);
        if ((vd & 0xFFFF) == 0xFFFF)
            continue;
        EnumerateFunction(bus, dev, 0, highest_bus_seen, visited, depth);
        const u8 hdr = PciConfigRead8(fn0, 0x0E);
        if ((hdr & 0x80) != 0)
        {
            for (u8 fn = 1; fn < 8; ++fn)
                EnumerateFunction(bus, dev, fn, highest_bus_seen, visited, depth);
        }
        if (g_device_count >= kMaxDevices)
            break;
    }
}

void MapMcfgRecord(const ::duetos::acpi::McfgRecord& rec, u64& remaining_budget)
{
    const detail::EcamWindowPlan plan = detail::PlanEcamWindow(rec.base_address, rec.segment_group, rec.start_bus,
                                                               rec.end_bus, remaining_budget, kMaxEcamBytesPerEntry);
    if (!plan.valid)
    {
        if (rec.segment_group != 0u)
        {
            // GAP: PCI segment groups other than 0 are not enumerated —
            // DeviceAddress carries no segment and the IOMMU source-id
            // lookups are segment-0 only. Revisit when DeviceAddress grows
            // a segment and VT-d/AMD-Vi units are keyed by segment.
            KLOG_WARN_V("drivers/pci", "MCFG segment group not enumerated (devices on it are invisible)",
                        static_cast<u64>(rec.segment_group));
        }
        return;
    }
    if (g_ecam_window_count >= kMaxEcamWindows)
    {
        return;
    }
    if (!PciValidateEcamRange(plan.phys_base, plan.map_bytes))
    {
        KLOG_WARN_V("drivers/pci", "MCFG ECAM range rejected against E820 memory map (phys_base)", plan.phys_base);
        return;
    }

    // Graceful fallback if the MMIO arena is tight: halve the requested bus
    // count down to a 16-bus (16 MiB) floor so every retry stays 1-MiB aligned.
    u64 try_buses = plan.map_bytes >> 20u;
    u64 try_bytes = try_buses << 20u;
    void* virt = mm::MapMmio(plan.phys_base, try_bytes);
    while (virt == nullptr && try_buses > 16ULL)
    {
        try_buses >>= 1u;
        try_bytes = try_buses << 20u;
        virt = mm::MapMmio(plan.phys_base, try_bytes);
    }
    if (virt == nullptr)
    {
        KLOG_WARN_V("drivers/pci", "MCFG present but MapMmio failed — falling back to port-IO (base)", plan.phys_base);
        return;
    }

    const u64 mapped_buses = try_bytes >> 20u;
    const u8 end_bus = static_cast<u8>(static_cast<u64>(plan.start_bus) + mapped_buses - 1ULL);
    {
        // FindEcamWindow reads the table under g_pci_config_lock: store the
        // window before publishing the count that makes it visible.
        sync::SpinLockGuard guard(g_pci_config_lock);
        g_ecam_windows[g_ecam_window_count] = EcamWindow{
            .phys = plan.phys_base,
            .virt = static_cast<volatile u8*>(virt),
            .segment = plan.segment_group,
            .start_bus = plan.start_bus,
            .end_bus = end_bus,
        };
        ++g_ecam_window_count;
    }
    remaining_budget = (remaining_budget >= try_bytes) ? (remaining_budget - try_bytes) : 0ULL;

    arch::SerialWrite("[pci] ECAM online seg=");
    arch::SerialWriteHex(plan.segment_group);
    arch::SerialWrite(" base=");
    arch::SerialWriteHex(plan.phys_base);
    arch::SerialWrite(" buses=");
    arch::SerialWriteHex(u32(plan.start_bus));
    arch::SerialWrite("..");
    arch::SerialWriteHex(u32(end_bus));
    arch::SerialWrite(" virt=");
    arch::SerialWriteHex(reinterpret_cast<u64>(virt));
    arch::SerialWrite("\n");
}

// Map the ACPI MCFG ECAM apertures into the kernel MMIO arena within a
// bounded 64 MiB total budget (up to 64 buses per segment entry) so real
// desktop/laptop PCIe hierarchies beyond bus 15 are reachable without
// exhausting the 512 MiB MMIO arena.
//
// Maps at most once per boot. MCFG is a static firmware table (the
// apertures never move) and the MMIO arena is a bump allocator that never
// recycles virtual space, so re-mapping on every Teardown/Enumerate cycle
// (Device Manager Rescan, the "pci" fault-domain restart) leaked up to
// 64 MiB of arena per cycle until MapMmio failed for every later driver.
// The windows survive PciTeardown and every later PciEnumerate reuses them.
// While no window is mapped yet the pass is retried: an enumeration that
// ran before the ACPI tables were parsed saw no MCFG, and a failed MapMmio
// consumes no arena.
void MapEcamWindows()
{
    if (g_ecam_window_count != 0u)
    {
        return;
    }

    u64 ecam_budget = kMaxEcamTotalBytes;
    const u32 mcfg_count = ::duetos::acpi::McfgEntryCount();
    if (mcfg_count > 0u)
    {
        for (u32 i = 0u; i < mcfg_count; ++i)
        {
            MapMcfgRecord(::duetos::acpi::McfgEntry(i), ecam_budget);
        }
    }
    else
    {
        const u64 mcfg_base = ::duetos::acpi::McfgAddress();
        const u8 mcfg_start = ::duetos::acpi::McfgStartBus();
        const u8 mcfg_end = ::duetos::acpi::McfgEndBus();
        if (mcfg_base != 0ULL && mcfg_end >= mcfg_start)
        {
            const ::duetos::acpi::McfgRecord fallback_rec{
                .base_address = mcfg_base,
                .segment_group = 0u,
                .start_bus = mcfg_start,
                .end_bus = mcfg_end,
            };
            MapMcfgRecord(fallback_rec, ecam_budget);
        }
    }

    if (g_ecam_window_count == 0u)
    {
        // No MCFG at all — typical on QEMU TCG or very old firmware.
        // Not an error; logged at info so a regression that hides a
        // real MCFG behind an enumerator bug is still spottable, but
        // a clean boot doesn't get a warn-tagged line. Once per boot: the
        // pass is retried on every enumeration while no window is mapped.
        KLOG_ONCE_INFO("drivers/pci", "no MCFG — using legacy port-IO (bus 0 only)");
    }
}

// Read the ACPI host bridges once per boot: the firmware's root buses do not
// move, and a later "acpi/aml" fault-domain restart must not lose them.
// A cycle that runs before the namespace is built (the Device Manager
// self-test rescans that early) leaves the job to the next one, which
// boot's own PciEnumerate is. Caller owns the PCI cycle.
void LoadRootBuses()
{
    if (g_root_buses_loaded || !::duetos::acpi::AmlNamespaceReady())
    {
        return;
    }
    g_root_buses_loaded = true;
    g_root_buses_complete =
        ::duetos::acpi::AcpiPciRootBuses(g_root_buses, ::duetos::acpi::kMaxPciRootBuses, &g_root_bus_count);
    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[pci] ACPI root buses:");
        for (u32 i = 0u; i < g_root_bus_count; ++i)
        {
            arch::SerialWrite(" ");
            arch::SerialWriteHex(g_root_buses[i]);
        }
        arch::SerialWrite(g_root_buses_complete ? " complete=1\n" : " complete=0\n");
    }
    if (!g_root_buses_complete)
    {
        // The reason was logged by acpi/pci-roots.
        KLOG_WARN("drivers/pci", "the list of PCI root buses is incomplete: iommu=strict refuses devices "
                                 "behind bridges that rewrite the requester id");
    }
}

// The enumeration walk. Caller owns the PCI cycle (PciCycleGuard).
void EnumerateHoldingCycle()
{
    KLOG_TRACE_SCOPE("drivers/pci", "PciEnumerate");
    if (g_pci_enumerated)
    {
        // The driver-fault-domain restart path runs Teardown +
        // Enumerate; Teardown clears the gate so this fast-return
        // doesn't fire on the legitimate second call. Direct
        // PciEnumerate() callers without an intervening teardown
        // legitimately want a no-op.
        return;
    }
    g_pci_enumerated = true;

    MapEcamWindows();
    LoadRootBuses();

    // Walk bus 0 first; recursive bridge descent picks up the rest
    // of the tree. When ECAM is online we also sweep every mapped
    // segment-0 ECAM bus as a safety net for multi-root / hot-add layouts.
    u8 visited[32] = {};
    u8 highest = 0;
    EnumerateBus(0, highest, visited, 0);
    for (u32 w = 0u; w < g_ecam_window_count; ++w)
    {
        if (g_ecam_windows[w].segment != 0u || g_ecam_windows[w].virt == nullptr)
        {
            continue;
        }
        for (u32 bus = u32(g_ecam_windows[w].start_bus); bus <= u32(g_ecam_windows[w].end_bus); ++bus)
        {
            if (g_device_count >= kMaxDevices)
            {
                break;
            }
            if (bus == 0u || BusVisited(visited, static_cast<u8>(bus)))
            {
                continue;
            }
            u8 stub = 0;
            EnumerateBus(static_cast<u8>(bus), stub, visited, 0);
        }
    }

    core::LogWithValue(core::LogLevel::Info, "drivers/pci", "enumerated devices", g_device_count);
    // Record the BARs of every function new to this boot now, while no driver
    // owns it, whatever gets printed below: PciValidateMsixBar needs the table,
    // and a later walk must not size a function that is in use.
    for (u64 i = 0; i < g_device_count; ++i)
    {
        if ((g_devices[i].header_type & 0x7F) == 0x00 && EnumerationBars(g_devices[i]) == nullptr)
        {
            KLOG_ONCE_WARN("drivers/pci", "BAR table full: MSI-X tables are not checked against a new function's BARs");
        }
    }
    if (g_device_table_logged && g_device_count == g_logged_device_count &&
        g_ecam_window_count == g_logged_ecam_windows)
    {
        return;
    }
    g_device_table_logged = true;
    g_logged_device_count = g_device_count;
    g_logged_ecam_windows = g_ecam_window_count;
    // The device table is trace; the count above and `lspci` stay.
    if (!core::SerialTraceEnabled())
    {
        return;
    }
    for (u64 i = 0; i < g_device_count; ++i)
    {
        const Device& d = g_devices[i];
        // Structured one-liner per device, plus a "caps:" tail listing
        // which interesting capabilities were found. Drivers auditing
        // the boot log can confirm at a glance that (say) the xHCI
        // controller exposes MSI-X before trying to use it.
        arch::SerialWrite("  pci ");
        arch::SerialWriteHex(d.addr.bus);
        arch::SerialWrite(":");
        arch::SerialWriteHex(d.addr.device);
        arch::SerialWrite(".");
        arch::SerialWriteHex(d.addr.function);
        arch::SerialWrite("  vid=");
        arch::SerialWriteHex(d.vendor_id);
        arch::SerialWrite("(");
        arch::SerialWrite(::duetos::core::PciVendorName(d.vendor_id));
        arch::SerialWrite(") did=");
        arch::SerialWriteHex(d.device_id);
        arch::SerialWrite(" class=");
        arch::SerialWriteHex(d.class_code);
        arch::SerialWrite("/");
        arch::SerialWriteHex(d.subclass);
        arch::SerialWrite("/");
        arch::SerialWriteHex(d.programming_interface);
        arch::SerialWrite(" (");
        arch::SerialWrite(PciClassName(d.class_code));
        const char* detail = PciSubclassDetail(d.class_code, d.subclass, d.programming_interface);
        if (detail[0] != 0)
        {
            arch::SerialWrite(" / ");
            arch::SerialWrite(detail);
        }
        arch::SerialWrite(")");

        // Type-0 endpoints expose up to 6 BAR slots (64-bit BARs consume two
        // adjacent slots). Inspect every slot so >4 GiB 64-bit GPU/ReBAR/NVMe
        // apertures on BAR1/BAR2+ surface cleanly in the boot log while
        // preserving the exact `bar0=` tag format. The set was recorded
        // above; nothing is sized here (EnumerationBars).
        if ((d.header_type & 0x7F) == 0x00)
        {
            const Bar* bars = EnumerationBars(d);
            if (bars == nullptr)
            {
                arch::SerialWrite(" bars=unsized");
            }
            for (u8 slot = 0u; bars != nullptr && slot < 6u;)
            {
                const Bar bar = bars[slot];
                if (bar.size != 0ULL)
                {
                    arch::SerialWrite(" bar");
                    arch::SerialWriteByte(static_cast<u8>('0' + slot));
                    arch::SerialWrite("=");
                    arch::SerialWriteHex(bar.address);
                    arch::SerialWrite("/");
                    arch::SerialWriteHex(bar.size);
                    arch::SerialWrite(bar.is_io ? "(io)" : bar.is_64bit ? "(m64)" : "(m32)");
                    if (detail::BarIsAbove4GiB(bar))
                    {
                        arch::SerialWrite(">4g");
                    }
                }
                slot = static_cast<u8>(slot + (bar.is_64bit ? 2u : 1u));
            }

            // Short capability summary: print IDs we recognise.
            if (PciFindCapability(d.addr, kPciCapMsi) != 0)
            {
                arch::SerialWrite(" msi");
            }
            if (PciFindCapability(d.addr, kPciCapMsix) != 0)
            {
                arch::SerialWrite(" msix");
            }
            if (PciFindCapability(d.addr, kPciCapPcie) != 0)
            {
                arch::SerialWrite(" pcie");
                PcieLinkInfo link{};
                if (PciReadPcieLinkInfo(d.addr, &link) && link.current_link_gen != 0u && link.current_link_width != 0u)
                {
                    arch::SerialWrite(" link=");
                    arch::SerialWrite(detail::PcieLinkGenName(link.current_link_gen));
                    arch::SerialWrite("x");
                    arch::SerialWriteHex(link.current_link_width);
                }
            }
            if (PciFindExtCapability(d.addr, kPciExtCapResizableBar) != 0u)
            {
                arch::SerialWrite(" rebar");
            }
        }
        arch::SerialWrite("\n");
    }
}

// Drop the device table. Caller owns the PCI cycle (PciCycleGuard).
void TeardownHoldingCycle()
{
    if (!g_pci_enumerated)
    {
        return;
    }
    // Unpublish first: readers bounded by PciDeviceCount() stop indexing
    // before any row below is zeroed.
    __atomic_store_n(&g_device_count, static_cast<u64>(0), __ATOMIC_RELEASE);
    // Drop every cached device-table row. The Device struct is
    // POD so a memset-style loop is fine; no destructors run.
    for (u64 i = 0; i < kMaxDevices; ++i)
    {
        g_devices[i] = Device{};
    }
    // The ECAM windows are deliberately kept: the apertures are fixed by
    // firmware, and the bump MMIO arena could not reclaim them anyway, so
    // the next PciEnumerate reuses them instead of re-mapping (see
    // MapEcamWindows).
    g_pci_enumerated = false;
    KLOG_DEBUG("drivers/pci", "teardown — bus enumeration cleared");
}

} // namespace

void PciEnumerate()
{
    PciCycleGuard guard;
    EnumerateHoldingCycle();
}

void PciTeardown()
{
    PciCycleGuard guard;
    TeardownHoldingCycle();
}

void PciRescan()
{
    // One ownership across both halves: no other writer interleaves, and a
    // snapshot reader never sees the empty table between them.
    PciCycleGuard guard;
    TeardownHoldingCycle();
    EnumerateHoldingCycle();
}

bool PciTryRescan()
{
    // UI path: never sleep. A peer cycle in flight (a "pci" fault-domain
    // restart) is about to leave a fresh table anyway; the caller says BUSY.
    PciCycleGuard guard(PciCycleTryOnly{});
    if (!guard.Owned())
    {
        return false;
    }
    TeardownHoldingCycle();
    EnumerateHoldingCycle();
    return true;
}

void PciRescanSelfTest()
{
    // Snapshot the boot enumeration, then run the Rescan / "pci"
    // fault-domain cycle. The cycle must reuse the ECAM windows (same
    // count, same virtual bases), consume no MMIO arena, and find the
    // same devices. A regression that re-maps the MCFG apertures shows
    // up as new window bases and >= 16 MiB of arena per cycle; the arena
    // bound tolerates an unrelated small MapMmio on another CPU.
    constexpr u32 kCycles = 3u; // Teardown+Enumerate, PciRescan, PciTryRescan
    const u64 devices_before = g_device_count;
    const u32 windows_before = g_ecam_window_count;
    volatile u8* bases_before[kMaxEcamWindows] = {};
    for (u32 i = 0u; i < windows_before; ++i)
    {
        bases_before[i] = g_ecam_windows[i].virt;
    }
    const u64 arena_before = mm::PagingStatsRead().mmio_arena_used_bytes;

    u64 fail_mask = 0;
    PciTeardown();
    PciEnumerate();
    PciRescan();
    // Uncontended at boot: the UI's non-blocking rescan must own the cycle.
    if (!PciTryRescan())
    {
        fail_mask |= 16u;
    }
    // A snapshot of a live record matches the reference accessor.
    Device snap{};
    if (g_device_count != 0u && (!PciDeviceSnapshot(0, &snap) || snap.vendor_id != PciDevice(0).vendor_id ||
                                 snap.device_id != PciDevice(0).device_id))
    {
        fail_mask |= 32u;
    }

    if (g_ecam_window_count != windows_before)
    {
        fail_mask |= 1u;
    }
    for (u32 i = 0u; i < windows_before && i < g_ecam_window_count; ++i)
    {
        if (g_ecam_windows[i].virt != bases_before[i])
        {
            fail_mask |= 2u;
        }
    }
    const u64 arena_growth = mm::PagingStatsRead().mmio_arena_used_bytes - arena_before;
    if (arena_growth >= (16ULL << 20u))
    {
        fail_mask |= 4u;
    }
    if (g_device_count != devices_before)
    {
        fail_mask |= 8u;
    }

    if (fail_mask != 0u)
    {
        KLOG_WARN_V("drivers/pci",
                    "rescan selftest FAIL (1=window count 2=window base 4=arena 8=devices 16=try 32=snapshot)",
                    fail_mask);
        KLOG_DEBUG_V("drivers/pci", "rescan selftest arena growth (bytes)", arena_growth);
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x50430000u /* 'PC' */ | fail_mask);
        arch::SerialWrite("[pci-rescan-selftest] FAIL\n");
        return;
    }
    arch::SerialWrite("[pci-rescan-selftest] PASS (cycles=");
    arch::SerialWriteHex(kCycles);
    arch::SerialWrite(" ecam_windows=");
    arch::SerialWriteHex(windows_before);
    arch::SerialWrite(" devices=");
    arch::SerialWriteHex(devices_before);
    arch::SerialWrite(")\n");
}

void PciMsixMapSelfTest()
{
    // Only functions a driver already MSI-X-enabled (every enabler routes
    // through PciMsixRouteSimple first): their table window must already be
    // recorded, so this map creates no mapping and costs no arena. Unclaimed
    // and ME/PSP-fenced functions are never mapped here. Pre-fix the route
    // path called mm::MapMmio per bind, so this first lookup would allocate.
    constexpr u8 kCapIdMsix = 0x11;
    constexpr u16 kMsixEnable = 1u << 15;
    u32 checked = 0;
    bool ok = true;
    for (u64 i = 0; i < PciDeviceCount() && ok; ++i)
    {
        Device d{};
        if (!PciDeviceSnapshot(i, &d))
            continue;
        const u8 cap = PciFindCapability(d.addr, kCapIdMsix);
        if (cap == 0)
            continue;
        if ((PciConfigRead16(d.addr, static_cast<u8>(cap + 2u)) & kMsixEnable) == 0)
            continue;
        MsixInfo info{};
        if (!PciMsixFind(d.addr, &info))
            continue;
        bool leg_ok = false;
        // A peer MapMmio on another CPU may move the cursor between the two
        // reads; retry once and fail only if the window really was missing.
        for (u32 attempt = 0; attempt < 2u && !leg_ok; ++attempt)
        {
            const u64 before = mm::PagingStatsRead().mmio_arena_used_bytes;
            auto m = MapMsixTable(d.addr, info);
            const u64 after = mm::PagingStatsRead().mmio_arena_used_bytes;
            leg_ok = m.has_value() && after == before;
        }
        if (!leg_ok)
        {
            ok = false;
            KLOG_WARN_V("drivers/pci", "MSI-X table of a routed function was not reusable; bus", d.addr.bus);
        }
        ++checked;
    }
    if (ok)
    {
        // One physical line: a klog line from another context landed inside
        // the PASS line once and broke the smoke grep (run l18-c3-green3).
        arch::SerialLineGuard line;
        arch::SerialWrite("[pci-msix-map-selftest] PASS (tables=");
        arch::SerialWriteHex(checked);
        arch::SerialWrite(")\n");
        return;
    }
    arch::SerialWrite("[pci-msix-map-selftest] FAIL (routed MSI-X table re-map consumed arena)\n");
    KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x4D58u /* 'MX' */);
}

} // namespace duetos::drivers::pci
