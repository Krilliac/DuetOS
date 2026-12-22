#include "drivers/pci/pci_aer.h"

#include "acpi/acpi.h"
#include "diag/fma/ereport.h"
#include "log/klog.h"
#include "security/me_psp_guard.h"

namespace duetos::drivers::pci
{

namespace
{

// One function the poller has seen. `addr` never changes after the slot is
// published through g_slot_count, and `published` is read lock-free by
// PciAerCountsFor; everything else belongs to the heartbeat thread. `label`
// is rewritten when another function appears at this address, so the log
// ring is never handed a pointer to it (see g_lines).
struct Slot
{
    DeviceAddress addr;
    u32 id; // vendor | device << 16: a different function here starts over
    u16 aer_offset;
    bool baselined;
    bool vanished;
    aer::Tracker tracker;
    u32 published[aer::kSeverityCount];
    char label[aer::kLabelBytes];
};

enum class Mode : u8
{
    Unchecked,
    Polling,
    LeftToFirmware,
};

constinit Slot g_slots[kMaxDevices] = {};
constinit u32 g_slot_count = 0;
constinit Mode g_mode = Mode::Unchecked;
constinit u64 g_generation = 0; // PciTableGeneration() the baselines belong to

// Report lines, device included. The log ring keeps a line's message pointer
// and no string value, so each distinct line is stored here once and never
// changed or freed. Heartbeat thread only.
// GAP: 64 distinct (function, error type) lines per boot; a later one reaches
// serial with its dev= but the ring without it -- revisit if a machine gets there.
constexpr u32 kLineCount = 64;
constinit char g_lines[kLineCount][aer::kLineBytes] = {};
constinit u32 g_line_count = 0;

// The stored copy of `text`. Null when the table is full.
const char* InternLine(const char (&text)[aer::kLineBytes])
{
    for (u32 i = 0; i < g_line_count; ++i)
    {
        u32 at = 0;
        while (text[at] != '\0' && g_lines[i][at] == text[at])
        {
            ++at;
        }
        if (g_lines[i][at] == text[at])
        {
            return g_lines[i];
        }
    }
    if (g_line_count >= kLineCount)
    {
        return nullptr;
    }
    char* line = g_lines[g_line_count++];
    for (u32 i = 0; i < aer::kLineBytes; ++i)
    {
        line[i] = text[i];
    }
    return line;
}

struct ConfigIo
{
    DeviceAddress addr;
    u16 base;

    u32 Read32(u16 reg) const { return PciConfigReadExt32(addr, static_cast<u16>(base + reg)); }
    void Write32(u16 reg, u32 value) const { PciConfigWriteExt32(addr, static_cast<u16>(base + reg), value); }
};

bool SameFunction(const DeviceAddress& a, const DeviceAddress& b)
{
    return a.bus == b.bus && a.device == b.device && a.function == b.function;
}

aer::Owner FirmwareOwnership()
{
    constexpr u32 kHestCap = 64u * 1024u;
    u64 phys = 0;
    u32 len = 0;
    switch (::duetos::acpi::AcpiLookupTable("HEST", &phys, &len))
    {
    case ::duetos::acpi::AcpiTableLookup::Found:
        break;
    case ::duetos::acpi::AcpiTableLookup::Absent:
        return aer::Owner::Os;
    case ::duetos::acpi::AcpiTableLookup::Unusable:
    case ::duetos::acpi::AcpiTableLookup::Unreadable:
        // The firmware may own AER and we cannot tell.
        return aer::Owner::Unreadable;
    }
    if (len > kHestCap)
    {
        return aer::Owner::Unreadable;
    }
    const auto* table = static_cast<const u8*>(::duetos::acpi::AcpiMapTable(phys, len));
    return aer::ParseHestOwner(table, len);
}

// Find or create the slot for `d`. Null only when the table is full.
Slot* SlotFor(const Device& d)
{
    const u32 id = static_cast<u32>(d.vendor_id) | (static_cast<u32>(d.device_id) << 16);
    Slot* slot = nullptr;
    for (u32 i = 0; i < g_slot_count; ++i)
    {
        if (SameFunction(g_slots[i].addr, d.addr))
        {
            slot = &g_slots[i];
            break;
        }
    }
    if (slot != nullptr && slot->id == id)
    {
        return slot;
    }
    const bool fresh = slot == nullptr;
    if (fresh)
    {
        if (g_slot_count >= kMaxDevices)
        {
            return nullptr;
        }
        slot = &g_slots[g_slot_count];
        slot->addr = d.addr;
    }
    slot->id = id;
    slot->aer_offset = PciFindExtCapability(d.addr, kPciExtCapAer);
    slot->baselined = false;
    slot->vanished = false;
    slot->tracker = {};
    for (u32 sev = 0; sev < aer::kSeverityCount; ++sev)
    {
        __atomic_store_n(&slot->published[sev], 0u, __ATOMIC_RELAXED);
    }
    aer::FormatLabel(slot->label, d.addr.bus, d.addr.device, d.addr.function, d.vendor_id, d.device_id);
    if (fresh)
    {
        __atomic_store_n(&g_slot_count, g_slot_count + 1u, __ATOMIC_RELEASE);
    }
    return slot;
}

// One log line naming the error type and the function.
void LogError(const Slot& slot, aer::Severity severity, u32 bits)
{
    const char* message = aer::ErrorMessage(severity, bits);
    char text[aer::kLineBytes];
    aer::FormatLine(text, message, slot.label);
    const char* line = InternLine(text);
    if (severity == aer::Severity::Fatal)
    {
        if (line != nullptr)
        {
            KLOG_ERROR("pci-aer", line);
        }
        else
        {
            KLOG_ERROR_S("pci-aer", message, "dev", slot.label);
        }
    }
    else if (line != nullptr)
    {
        KLOG_WARN("pci-aer", line);
    }
    else
    {
        KLOG_WARN_S("pci-aer", message, "dev", slot.label);
    }
}

// Announce `bits` of one class: log lines and one ereport naming the function.
// Corrected errors get one line (the lowest bit names it); each uncorrectable
// type gets its own.
void ReportErrors(const Slot& slot, aer::Severity severity, u32 bits)
{
    namespace fma = ::duetos::diag::fma;
    const u32 total = slot.tracker.totals[static_cast<u32>(severity)];
    fma::EreportSeverity weight = fma::EreportSeverity::Recoverable;
    if (severity == aer::Severity::Corrected)
    {
        LogError(slot, severity, bits);
    }
    else
    {
        weight = severity == aer::Severity::Fatal ? fma::EreportSeverity::Critical : fma::EreportSeverity::Degraded;
        for (u32 rest = bits; rest != 0; rest &= rest - 1)
        {
            LogError(slot, severity, rest & (0u - rest));
        }
    }
    KLOG_DEBUG_V("pci-aer", "error status bits", bits);
    KLOG_DEBUG_V("pci-aer", "errors of this class on the function since boot", total);

    // "pcie.bb:dd.f": the BDF is the first seven characters of the label.
    char detector[16] = {'p', 'c', 'i', 'e', '.'};
    for (u32 i = 0; i < 7; ++i)
    {
        detector[5 + i] = slot.label[i];
    }
    const u64 bdf = (static_cast<u64>(slot.addr.bus) << 8) | (static_cast<u64>(slot.addr.device) << 3) |
                    static_cast<u64>(slot.addr.function);
    fma::EreportPost(fma::EreportClass::PcieError, weight, bdf, bits, total, detector);
}

void PollSlot(Slot& slot)
{
    ConfigIo io{slot.addr, slot.aer_offset};
    const aer::Sample sample = aer::SampleAndClear(io);
    if (sample.vanished)
    {
        if (!slot.vanished)
        {
            slot.vanished = true;
            KLOG_DEBUG_S("pci-aer", "config space reads all-ones (gone or powered off)", "dev", slot.label);
        }
        return;
    }
    slot.vanished = false;
    // Firmware and bus enumeration leave bits behind (Unsupported Request
    // above all): they are cleared, not counted. The generation check covers
    // a PCI cycle that started under this read; the next poll re-baselines.
    if (!slot.baselined || PciTableGeneration() != g_generation)
    {
        slot.baselined = true;
        const u32 corrected = sample.bits[static_cast<u32>(aer::Severity::Corrected)];
        const u32 nonfatal = sample.bits[static_cast<u32>(aer::Severity::NonFatal)];
        const u32 fatal = sample.bits[static_cast<u32>(aer::Severity::Fatal)];
        if ((corrected | nonfatal | fatal) != 0)
        {
            // A real error from boot time would be among these, so say what
            // they were.
            KLOG_INFO_S("pci-aer", "cleared status left from before the baseline", "dev", slot.label);
            KLOG_DEBUG_V("pci-aer", "discarded corrected status bits", corrected);
            KLOG_DEBUG_V("pci-aer", "discarded non-fatal status bits", nonfatal);
            KLOG_DEBUG_V("pci-aer", "discarded fatal status bits", fatal);
        }
        return;
    }

    const aer::Notice notice = aer::Note(slot.tracker, sample);
    for (u32 sev = 0; sev < aer::kSeverityCount; ++sev)
    {
        __atomic_store_n(&slot.published[sev], slot.tracker.totals[sev], __ATOMIC_RELAXED);
        if (notice.announce[sev] != 0)
        {
            ReportErrors(slot, static_cast<aer::Severity>(sev), notice.announce[sev]);
        }
    }
}

} // namespace

void PciAerPoll()
{
    // While a PCI cycle is rewriting the table, wait for the next beat.
    const u64 generation = PciTableGeneration();
    if ((generation & 1u) != 0)
    {
        return;
    }

    const bool first = g_mode == Mode::Unchecked;
    if (first)
    {
        const aer::Owner owner = FirmwareOwnership();
        g_mode = owner == aer::Owner::Os ? Mode::Polling : Mode::LeftToFirmware;
        if (owner == aer::Owner::Firmware)
        {
            KLOG_INFO("pci-aer", "HEST says firmware handles PCIe errors first; AER left alone");
        }
        else if (owner == aer::Owner::Unreadable)
        {
            KLOG_WARN("pci-aer", "HEST unreadable, ownership of PCIe errors unknown; AER left alone");
        }
    }
    if (g_mode != Mode::Polling)
    {
        return;
    }

    // A PCI cycle (boot, Device Manager rescan, "pci" domain restart) re-probes
    // the bus and leaves status behind: take a new baseline after one, keeping
    // the totals.
    if (generation != g_generation)
    {
        g_generation = generation;
        for (u32 i = 0; i < g_slot_count; ++i)
        {
            g_slots[i].baselined = false;
        }
    }

    u32 watched = 0;
    const u64 count = PciDeviceCount();
    for (u64 i = 0; i < count; ++i)
    {
        Device d{};
        // A function a rescan is rewriting is picked up next beat.
        if (!PciDeviceSnapshot(i, &d) || d.vendor_id == 0xFFFFu ||
            ::duetos::security::MePspGuardIsForbiddenBdf(d.addr.bus, d.addr.device, d.addr.function))
        {
            continue;
        }
        Slot* slot = SlotFor(d);
        if (slot == nullptr || slot->aer_offset == 0)
        {
            continue;
        }
        ++watched;
        PollSlot(*slot);
    }
    if (first)
    {
        KLOG_INFO_V("pci-aer", "functions with AER being watched", watched);
    }
}

bool PciAerCountsFor(DeviceAddress addr, AerCounts* out)
{
    const u32 count = __atomic_load_n(&g_slot_count, __ATOMIC_ACQUIRE);
    for (u32 i = 0; i < count; ++i)
    {
        const Slot& slot = g_slots[i];
        if (!SameFunction(slot.addr, addr))
        {
            continue;
        }
        out->corrected = __atomic_load_n(&slot.published[0], __ATOMIC_RELAXED);
        out->nonfatal = __atomic_load_n(&slot.published[1], __ATOMIC_RELAXED);
        out->fatal = __atomic_load_n(&slot.published[2], __ATOMIC_RELAXED);
        return true;
    }
    return false;
}

} // namespace duetos::drivers::pci
