#include "arch/x86_64/ioapic.h"

#if !defined(DUETOS_HOST_TEST)
#include "arch/x86_64/cpu.h"
#endif
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"

#include "acpi/acpi.h"
#include "log/klog.h"
#include "core/panic.h"
#include "mm/paging.h"

namespace duetos::arch
{

namespace
{

// IOAPIC has exactly two MMIO registers visible:
//   +0x00   IOREGSEL — write the index of the internal register to access
//   +0x10   IOWIN    — read/write the data of the selected register
constexpr u64 kIoApicRegSelOffset = 0x00;
constexpr u64 kIoApicRegWinOffset = 0x10;

// Indirect (IOREGSEL-addressed) registers.
constexpr u32 kIoApicRegVersion = 0x01;
constexpr u32 kIoApicRegRedirBase = 0x10;

// Redirection entry layout (64 bits, accessed as two 32-bit registers).
constexpr u32 kRedirLowMask = 1U << 16;      // bit 16 = mask pin
constexpr u32 kRedirLowLevel = 1U << 15;     // bit 15 = level-triggered
constexpr u32 kRedirLowActiveLow = 1U << 13; // bit 13 = active-low polarity

// MPS-style flag decode for MADT Interrupt Source Override entries.
// bits 0..1 polarity: 00 conforms, 01 active-high, 11 active-low.
// bits 2..3 trigger : 00 conforms, 01 edge,         11 level.
constexpr u16 kMpsPolarityMask = 0x3;
constexpr u16 kMpsPolarityActiveLow = 0x3;
constexpr u16 kMpsTriggerShift = 2;
constexpr u16 kMpsTriggerMask = 0x3;
constexpr u16 kMpsTriggerLevel = 0x3;

struct IoApic
{
    volatile u32* mmio; // base virtual address of the 4 KiB window
    u32 gsi_base;       // first GSI this IOAPIC handles
    u32 redir_count;    // MaxRedirEntry + 1 (typically 24 on q35)
    u8 id;
};

constinit IoApic g_ioapics[acpi::kMaxIoapics]{};
constinit u64 g_ioapic_count = 0;

// Interrupt-remapping translator (IoApicSetRteRemapHook). nullptr = program
// compatibility-format entries as-is.
constinit IoApicRteRemapHook g_rte_remap_hook = nullptr;
// Original entries of pins converted by IoApicSetRteRemapHook, kept only for
// the duration of one conversion so a refusal can restore them (8 KiB .bss
// instead of a kernel-stack array; boot-time, serialised by the caller).
constexpr u32 kMaxRedirPerIoapic = 256; // MaxRedirEntry is an 8-bit field
constinit u64 g_remap_saved_rte[acpi::kMaxIoapics][kMaxRedirPerIoapic]{};
constexpr u32 kMinRoutableVector = 0x10; // vectors 0..15 are never routed

[[noreturn]] void PanicIoApic(const char* message)
{
    core::Panic("arch/ioapic", message);
}

#if defined(DUETOS_HOST_TEST)
// Host tests model the IOREGSEL / IOWIN indirection (a plain array cannot).
// nullptr = touch `mmio` directly, as on hardware.
constinit u32 (*g_host_reg_read)(u8 ioapic_id, u32 reg) = nullptr;
constinit void (*g_host_reg_write)(u8 ioapic_id, u32 reg, u32 value) = nullptr;
#endif

u32 IoApicRead(const IoApic& io, u32 reg)
{
#if defined(DUETOS_HOST_TEST)
    if (g_host_reg_read != nullptr)
        return g_host_reg_read(io.id, reg);
#endif
    io.mmio[kIoApicRegSelOffset / sizeof(u32)] = reg;
    return io.mmio[kIoApicRegWinOffset / sizeof(u32)];
}

void IoApicWrite(IoApic& io, u32 reg, u32 value)
{
#if defined(DUETOS_HOST_TEST)
    if (g_host_reg_write != nullptr)
    {
        g_host_reg_write(io.id, reg, value);
        return;
    }
#endif
    io.mmio[kIoApicRegSelOffset / sizeof(u32)] = reg;
    io.mmio[kIoApicRegWinOffset / sizeof(u32)] = value;
}

IoApic* FindForGsi(u32 gsi)
{
    for (u64 i = 0; i < g_ioapic_count; ++i)
    {
        IoApic& io = g_ioapics[i];
        if (gsi >= io.gsi_base && gsi < io.gsi_base + io.redir_count)
        {
            return &io;
        }
    }
    return nullptr;
}

void WriteRedir(IoApic& io, u32 entry, u64 value)
{
    // Write the high half first so the low half (which carries the mask
    // bit) is the last thing touched — avoids a race window where the
    // pin is "live" pointing at a stale destination.
    const u32 reg_lo = kIoApicRegRedirBase + entry * 2;
    const u32 reg_hi = reg_lo + 1;
    IoApicWrite(io, reg_hi, static_cast<u32>(value >> 32));
    IoApicWrite(io, reg_lo, static_cast<u32>(value & 0xFFFFFFFFu));
}

u64 ReadRedir(const IoApic& io, u32 entry)
{
    const u32 reg_lo = kIoApicRegRedirBase + entry * 2;
    const u32 reg_hi = reg_lo + 1;
    const u64 lo = IoApicRead(io, reg_lo);
    const u64 hi = IoApicRead(io, reg_hi);
    return (hi << 32) | lo;
}

void MaskAllPins(IoApic& io)
{
    for (u32 e = 0; e < io.redir_count; ++e)
    {
        WriteRedir(io, e, static_cast<u64>(kRedirLowMask));
    }
}

} // namespace

void IoApicInit()
{
    KLOG_TRACE_SCOPE("arch/ioapic", "IoApicInit");
    const u64 count = acpi::IoApicCount();
    if (count == 0)
    {
        PanicIoApic("ACPI MADT reported zero IOAPICs");
    }
    if (count > acpi::kMaxIoapics)
    {
        PanicIoApic("more IOAPICs than we can track");
    }

    for (u64 i = 0; i < count; ++i)
    {
        const acpi::IoApicRecord& rec = acpi::IoApic(i);

        void* mmio = duetos::mm::MapMmio(rec.address, 0x1000);
        if (mmio == nullptr)
        {
            PanicIoApic("MapMmio failed for IOAPIC window");
        }

        IoApic& io = g_ioapics[i];
        io.mmio = static_cast<volatile u32*>(mmio);
        io.gsi_base = rec.gsi_base;
        io.id = rec.id;

        const u32 version_reg = IoApicRead(io, kIoApicRegVersion);
        io.redir_count = ((version_reg >> 16) & 0xFF) + 1;

        // Mask every redirection entry so stray IRQs can't surprise us
        // while drivers are still wiring up their handlers. Vector bits
        // are left zero; the first Unmask call will supply a real one.
        MaskAllPins(io);

        core::LogWith2Values(core::LogLevel::Info, "arch/ioapic", "mapped", "id", io.id, "mmio",
                             reinterpret_cast<u64>(io.mmio));
        core::LogWith2Values(core::LogLevel::Info, "arch/ioapic", "  config", "version", version_reg & 0xFF, "entries",
                             io.redir_count);
        core::LogWithValue(core::LogLevel::Info, "arch/ioapic", "  gsi_base", io.gsi_base);
    }
    g_ioapic_count = count;

    // Lightweight self-test: write a distinctive value to the first
    // entry of IOAPIC 0 with the mask bit set, read it back, then
    // re-mask. Verifies the IOREGSEL / IOWIN indirection is wired up
    // correctly. Any bit lost on round-trip means the MMIO mapping
    // landed with the wrong caching (PCD not set) or a bad physaddr.
    IoApic& io0 = g_ioapics[0];
    constexpr u64 kProbe = static_cast<u64>(kRedirLowMask) | 0x5A;
    WriteRedir(io0, 0, kProbe);
    const u64 got = ReadRedir(io0, 0);
    if ((got & 0xFFFF) != (kProbe & 0xFFFF))
    {
        PanicIoApic("IOAPIC redirection register round-trip failed");
    }
    WriteRedir(io0, 0, static_cast<u64>(kRedirLowMask));

    core::LogWithValue(core::LogLevel::Info, "arch/ioapic", "init OK, controllers online (all pins masked)",
                       g_ioapic_count);
}

void IoApicResume()
{
    // Re-mask every pin on every IOAPIC. The g_ioapics[] array and
    // its MMIO pointers survive S3 in RAM; only the register contents
    // are lost (the platform resets the IOAPIC on wake). Re-masking
    // mirrors what IoApicInit does on first boot; downstream device
    // resume callbacks will re-route and unmask the pins they own.
    for (u64 i = 0; i < g_ioapic_count; ++i)
    {
        IoApic& io = g_ioapics[i];
        if (io.mmio == nullptr)
        {
            continue;
        }
        MaskAllPins(io);
    }
}

#if defined(DUETOS_HOST_TEST)
void IoApicResetForHostTest()
{
    for (u64 i = 0; i < acpi::kMaxIoapics; ++i)
    {
        g_ioapics[i] = {};
    }
    g_ioapic_count = 0;
    g_rte_remap_hook = nullptr;
    g_host_reg_read = nullptr;
    g_host_reg_write = nullptr;
}

void IoApicSetHostRegModelForTest(u32 (*rd)(u8, u32), void (*wr)(u8, u32, u32))
{
    g_host_reg_read = rd;
    g_host_reg_write = wr;
}
#endif

void IoApicRoute(u32 gsi, u8 vector, u8 lapic_id, u8 isa_irq)
{
    IoApic* io = FindForGsi(gsi);
    if (io == nullptr)
    {
        PanicIoApic("IoApicRoute: GSI outside any IOAPIC window");
    }

    // Decode MPS-style polarity/trigger flags from the MADT override.
    // For non-ISA callers (isa_irq = 0xFF) we default to edge-triggered
    // active-high, matching the PCI-less bus-default convention that
    // every legacy ISA IRQ uses.
    u32 low = static_cast<u32>(vector);
    if (isa_irq < 16)
    {
        const u16 mps = acpi::IsaIrqFlags(isa_irq);
        if ((mps & kMpsPolarityMask) == kMpsPolarityActiveLow)
        {
            low |= kRedirLowActiveLow;
        }
        if (((mps >> kMpsTriggerShift) & kMpsTriggerMask) == kMpsTriggerLevel)
        {
            low |= kRedirLowLevel;
        }
    }
    const u32 high = static_cast<u32>(lapic_id) << 24;
    const u64 value = (static_cast<u64>(high) << 32) | low;

    // Mask briefly while rewriting to ensure no IRQ is delivered with
    // a half-updated destination. With interrupt remapping, the hook
    // programs + invalidates the remap-table entry while the pin is masked
    // (mask -> program -> unmask); a refusal leaves the pin masked.
    const u32 entry = gsi - io->gsi_base;
    WriteRedir(*io, entry, static_cast<u64>(kRedirLowMask));
    u64 to_write = value;
    if (g_rte_remap_hook != nullptr)
    {
        u64 remapped = 0;
        if (!g_rte_remap_hook(io->id, entry, value, &remapped))
        {
            core::LogWithValue(core::LogLevel::Warn, "arch/ioapic", "remap hook refused route; pin left masked, gsi",
                               gsi);
            return;
        }
        // Mask / trigger / polarity stay the layer's: `value` is unmasked
        // here on purpose (this is the route), everything else is the hook's.
        to_write = IoApicMergeRemappedRte(value, remapped);
    }
    WriteRedir(*io, entry, to_write);

    // Diagnostic (Debug-gated, kept per the keep-it/gate-it discipline):
    // read the entry back so a debug-build serial capture proves whether
    // the IOAPIC actually latched the route — some emulated IOAPICs
    // silently drop writes to certain entries. gsi/vector identify the
    // device (GSI1 = PS/2 kbd, GSI12 = PS/2 mouse); bit 16 of the low
    // dword set in the read-back means still masked = no IRQ will fire.
    const u64 readback = ReadRedir(*io, entry);
    core::LogWithValue(core::LogLevel::Debug, "arch/ioapic", "route gsi", gsi);
    core::LogWithValue(core::LogLevel::Debug, "arch/ioapic", "  vector", vector);
    core::LogWithValue(core::LogLevel::Debug, "arch/ioapic", "  wrote", to_write);
    core::LogWithValue(core::LogLevel::Debug, "arch/ioapic", "  readback", readback);
}

bool IoApicSetRteRemapHook(IoApicRteRemapHook hook)
{
    if (hook == nullptr)
    {
        g_rte_remap_hook = nullptr;
        return true;
    }

    // Convert already-routed pins. `done` counts converted pins in
    // (ioapic, pin) order so a refusal can restore exactly those.
    bool ok = true;
    u64 fail_io = 0;
    u32 fail_pin = 0;
    for (u64 i = 0; i < g_ioapic_count && ok; ++i)
    {
        IoApic& io = g_ioapics[i];
        if (io.mmio == nullptr)
            continue;
        const u32 pins = io.redir_count < kMaxRedirPerIoapic ? io.redir_count : kMaxRedirPerIoapic;
        for (u32 e = 0; e < pins; ++e)
        {
            const u64 old = ReadRedir(io, e);
            g_remap_saved_rte[i][e] = old;
            if ((old & 0xFFu) < kMinRoutableVector)
                continue;
            WriteRedir(io, e, old | static_cast<u64>(kRedirLowMask));
            u64 converted = 0;
            if (!hook(io.id, e, old, &converted))
            {
                ok = false;
                fail_io = i;
                fail_pin = e;
                break;
            }
            // Never let the translation change the pin's mask state (a
            // deliberately masked pin stays masked) or its trigger / polarity.
            WriteRedir(io, e, IoApicMergeRemappedRte(old, converted));
        }
    }

    if (!ok)
    {
        // Restore every entry visited so far, including the refused pin.
        for (u64 i = 0; i <= fail_io; ++i)
        {
            IoApic& io = g_ioapics[i];
            if (io.mmio == nullptr)
                continue;
            const u32 pins = io.redir_count < kMaxRedirPerIoapic ? io.redir_count : kMaxRedirPerIoapic;
            const u32 last = (i == fail_io) ? fail_pin + 1 : pins;
            for (u32 e = 0; e < last; ++e)
            {
                if ((g_remap_saved_rte[i][e] & 0xFFu) < kMinRoutableVector)
                    continue;
                WriteRedir(io, e, g_remap_saved_rte[i][e] | static_cast<u64>(kRedirLowMask));
                WriteRedir(io, e, g_remap_saved_rte[i][e]);
            }
        }
        core::LogWithValue(core::LogLevel::Warn, "arch/ioapic", "remap hook refused an existing route; restored, pin",
                           fail_pin);
        return false;
    }

    g_rte_remap_hook = hook;
    return true;
}

void IoApicMask(u32 gsi)
{
    IoApic* io = FindForGsi(gsi);
    if (io == nullptr)
    {
        return; // silent no-op — teardown paths may call after partial init
    }
    const u32 entry = gsi - io->gsi_base;
    u64 v = ReadRedir(*io, entry);
    v |= static_cast<u64>(kRedirLowMask);
    WriteRedir(*io, entry, v);
}

void IoApicUnmask(u32 gsi)
{
    IoApic* io = FindForGsi(gsi);
    if (io == nullptr)
    {
        return;
    }
    const u32 entry = gsi - io->gsi_base;
    u64 v = ReadRedir(*io, entry);
    v &= ~static_cast<u64>(kRedirLowMask);
    WriteRedir(*io, entry, v);
}

} // namespace duetos::arch
