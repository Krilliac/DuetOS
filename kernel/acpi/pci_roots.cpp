/*
 * DuetOS -- PCI root buses from the ACPI namespace: implementation.
 * See pci_roots.h.
 */

#include "acpi/pci_roots.h"

#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "log/klog.h"

namespace duetos::acpi
{

namespace
{

// EISAID("PNP0A03") and EISAID("PNP0A08"), as _HID / _CID integers.
constexpr u64 kPnp0a03EisaId = 0x030AD041ULL;
constexpr u64 kPnp0a08EisaId = 0x080AD041ULL;
constexpr u64 kStaPresent = 1ULL << 0;
constexpr u64 kStaFunctioning = 1ULL << 3;

// "<device>.<leaf>" with a 4-character leaf. False when it does not fit.
bool ChildPath(char (&out)[64], const char* device, const char* leaf)
{
    u32 n = 0u;
    while (device[n] != '\0')
    {
        if (n + 6u >= sizeof(out)) // '.' + leaf + NUL must still fit
        {
            return false;
        }
        out[n] = device[n];
        ++n;
    }
    out[n++] = '.';
    for (u32 i = 0u; i < 4u; ++i)
    {
        out[n++] = leaf[i];
    }
    out[n] = '\0';
    return true;
}

bool IsHostBridgeString(const u8* s)
{
    constexpr char kPrefix[] = "PNP0A0";
    for (u32 i = 0u; i < sizeof(kPrefix) - 1u; ++i)
    {
        if (s[i] != static_cast<u8>(kPrefix[i]))
        {
            return false;
        }
    }
    return (s[6] == '3' || s[6] == '8') && s[7] == 0u;
}

// `leaf` (_HID or _CID) of `device` names a PCI or PCIe host bridge.
bool IdIsHostBridge(const char* device, const char* leaf)
{
    char path[64];
    AmlValue id{};
    if (!ChildPath(path, device, leaf) || !AmlEvaluate(path, nullptr, 0u, &id).has_value())
    {
        return false;
    }
    if (id.type == AmlType::Integer)
    {
        return id.integer == kPnp0a03EisaId || id.integer == kPnp0a08EisaId;
    }
    if (id.type == AmlType::String)
    {
        return IsHostBridgeString(id.bytes);
    }
    if (id.type == AmlType::Package)
    {
        // A _CID list (a CXL host bridge has _HID ACPI0016 and both PNP ids
        // here). Its elements die with the evaluation, hence the flattener.
        u64 ids[kAmlPkgCap] = {};
        u32 n = 0u;
        if (!AmlEvaluatePackageInts(path, ids, kAmlPkgCap, &n))
        {
            return false;
        }
        for (u32 i = 0u; i < n; ++i)
        {
            if (ids[i] == kPnp0a03EisaId || ids[i] == kPnp0a08EisaId)
            {
                return true;
            }
        }
    }
    return false;
}

enum class Leaf : u8
{
    Absent,
    Unreadable,
    Read,
};

Leaf ReadIntegerLeaf(const char* device, const char* leaf, u64* out)
{
    char path[64];
    if (!ChildPath(path, device, leaf))
    {
        return Leaf::Unreadable;
    }
    if (AmlNamespaceFind(path) == nullptr && AmlFieldFind(path) == nullptr)
    {
        return Leaf::Absent;
    }
    return AmlEvaluateInteger(path, out) ? Leaf::Read : Leaf::Unreadable;
}

// Firmware for several sockets declares the host bridges of empty sockets too
// and reports them absent through _STA. A _STA that does not evaluate counts
// as present: a root bus too many refuses an alias, one too few hides a claim.
bool IsPresent(const char* device)
{
    u64 sta = 0u;
    return ReadIntegerLeaf(device, "_STA", &sta) != Leaf::Read || (sta & (kStaPresent | kStaFunctioning)) != 0u;
}

// Root bus of a host bridge. False when firmware states one we cannot read.
bool ReadRootBus(const char* device, u8* out)
{
    u64 bbn = 0u;
    Leaf state = ReadIntegerLeaf(device, "_BBN", &bbn);
    if (state == Leaf::Read && bbn > 0xFFu)
    {
        state = Leaf::Unreadable; // e.g. a field read that failed as all ones
    }
    if (state == Leaf::Read && bbn != 0u)
    {
        *out = static_cast<u8>(bbn);
        return true;
    }
    char path[64];
    AmlValue crs{};
    if (ChildPath(path, device, "_CRS") && AmlEvaluate(path, nullptr, 0u, &crs).has_value() &&
        crs.type == AmlType::Buffer && AmlParseCrsBusStart(crs.bytes, crs.len, out))
    {
        return true;
    }
    *out = 0u;
    return state != Leaf::Unreadable;
}

// The next present host bridge at or after namespace index `from`, which is
// moved past it; nullptr when there is none left.
const AmlNamespaceEntry* NextHostBridge(u32& from)
{
    const u32 total = AmlNamespaceCount();
    while (from < total)
    {
        const AmlNamespaceEntry* e = AmlNamespaceEntryAt(from++);
        if (e != nullptr && e->kind == AmlObjectKind::Device &&
            (IdIsHostBridge(e->path, "_HID") || IdIsHostBridge(e->path, "_CID")) && IsPresent(e->path))
        {
            return e;
        }
    }
    return nullptr;
}

} // namespace

bool AcpiPciRootBuses(u8* buses, u32 cap, u32* count)
{
    if (buses == nullptr || count == nullptr)
    {
        return false;
    }
    *count = 0u;

    const bool table_full = AmlNamespaceCount() >= kMaxAmlNsEntries;
    if (table_full)
    {
        KLOG_WARN("acpi/pci-roots", "AML namespace table full: a PCI host bridge may be missing");
    }

    u32 pos = 0u;
    const AmlNamespaceEntry* first = NextHostBridge(pos);
    const AmlNamespaceEntry* e = first != nullptr ? NextHostBridge(pos) : nullptr;
    if (e == nullptr)
    {
        // One host bridge, or no namespace: bus 0 is the only root bus.
        if (cap != 0u)
        {
            buses[(*count)++] = 0u;
        }
        return true;
    }

    bool complete = !table_full;
    pos = 0u;
    while ((e = NextHostBridge(pos)) != nullptr)
    {
        // A bridge in another segment group numbers its buses on its own. An
        // unreadable _SEG (all ones after a failed field read) counts as 0.
        u64 seg = 0u;
        if (ReadIntegerLeaf(e->path, "_SEG", &seg) == Leaf::Read && seg != 0u && seg <= 0xFFFFu)
        {
            continue;
        }
        u8 bus = 0u;
        if (!ReadRootBus(e->path, &bus))
        {
            KLOG_WARN_S("acpi/pci-roots", "PCI host bridge without a readable bus number", "device", e->path);
            complete = false;
            continue;
        }
        bool seen = false;
        for (u32 i = 0u; i < *count; ++i)
        {
            seen = seen || buses[i] == bus;
        }
        if (seen || *count >= cap)
        {
            // Two host bridges cannot share a bus: one of the numbers is wrong.
            KLOG_WARN_S("acpi/pci-roots", "PCI host bridge repeats another one's bus number", "device", e->path);
            complete = false;
            continue;
        }
        buses[(*count)++] = bus;
    }
    return complete;
}

} // namespace duetos::acpi
