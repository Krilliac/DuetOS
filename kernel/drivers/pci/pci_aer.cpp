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
// has static storage because the log ring keeps the pointer.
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
    if (!::duetos::acpi::AcpiFindTablePhys("HEST", &phys, &len))
    {
        return aer::Owner::Os;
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

// The one announcement of a burst: a log line and an ereport naming the
// function.
void ReportBurst(const Slot& slot, aer::Severity severity, u32 bits)
{
    namespace fma = ::duetos::diag::fma;
    const char* message = aer::ErrorMessage(severity, bits);
    const u32 total = slot.tracker.totals[static_cast<u32>(severity)];
    fma::EreportSeverity weight = fma::EreportSeverity::Recoverable;
    if (severity == aer::Severity::Fatal)
    {
        weight = fma::EreportSeverity::Critical;
        KLOG_ERROR_S("pci-aer", message, "dev", slot.label);
    }
    else
    {
        if (severity == aer::Severity::NonFatal)
        {
            weight = fma::EreportSeverity::Degraded;
        }
        KLOG_WARN_S("pci-aer", message, "dev", slot.label);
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
    if (!slot.baselined)
    {
        // Firmware and bus enumeration leave bits behind (Unsupported
        // Request above all): they are cleared, not counted.
        slot.baselined = true;
        if ((sample.bits[0] | sample.bits[1] | sample.bits[2]) != 0)
        {
            KLOG_INFO_S("pci-aer", "cleared status left from before the first poll", "dev", slot.label);
        }
        return;
    }

    const aer::Notice notice = aer::Note(slot.tracker, sample);
    for (u32 sev = 0; sev < aer::kSeverityCount; ++sev)
    {
        __atomic_store_n(&slot.published[sev], slot.tracker.totals[sev], __ATOMIC_RELAXED);
        if (notice.burst_start[sev])
        {
            ReportBurst(slot, static_cast<aer::Severity>(sev), sample.bits[sev]);
        }
    }
}

} // namespace

void PciAerPoll()
{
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
