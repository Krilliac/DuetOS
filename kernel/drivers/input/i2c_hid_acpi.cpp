#include "drivers/input/i2c_hid_acpi.h"

#include "acpi/aml.h"
#include "acpi/aml_crs_serial.h"
#include "acpi/aml_eval.h"
#include "drivers/pci/smbus_i2c.h"
#include "log/klog.h"

namespace duetos::drivers::input
{

namespace
{

using acpi::AmlNamespaceEntry;
using acpi::AmlObjectKind;
using acpi::AmlType;
using acpi::AmlValue;

constexpr u32 kPathCap = 64;

// EISAIDs as AML stores them.
constexpr u64 kEisaPnp0C50 = 0x500CD041u; // HID over I2C
constexpr u64 kEisaPnp0A03 = 0x030AD041u; // PCI root bridge
constexpr u64 kEisaPnp0A08 = 0x080AD041u; // PCI Express root bridge

// {3CDFF6F7-4267-4555-AD05-B30A3D8938DE}, HID over I2C 1.0 section 5.1.
constexpr u8 kHidI2cDsmUuid[16] = {0xF7, 0xF6, 0xDF, 0x3C, 0x67, 0x42, 0x55, 0x45,
                                   0xAD, 0x05, 0xB3, 0x0A, 0x3D, 0x89, 0x38, 0xDE};

// DesignWare controllers that sit in the ACPI namespace instead of on PCI.
// Not listed on purpose: AMDI0019 and 80860F41 share their bus with a platform
// processor through a semaphore this driver does not implement.
constexpr const char* kMmioControllerIds[] = {"AMDI0010", "AMD0010", "INT33C2", "INT33C3", "INT3432", "INT3433"};

bool StrEq(const char* a, const char* b)
{
    while (*a != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == *b;
}

u32 StrLen(const char* s)
{
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

void CopyPath(char (&dst)[kPathCap], const char* src)
{
    u32 i = 0;
    for (; i + 1u < kPathCap && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

// "<parent>.<child>" or "\<child>"; false when it does not fit.
bool ChildPath(const char* parent, const char* child, char (&out)[kPathCap])
{
    const u32 pl = StrLen(parent);
    const u32 cl = StrLen(child);
    const bool dot = pl > 0u && parent[pl - 1u] != '\\';
    if (pl + (dot ? 1u : 0u) + cl + 1u > kPathCap)
        return false;
    u32 w = 0;
    for (u32 i = 0; i < pl; ++i)
        out[w++] = parent[i];
    if (dot)
        out[w++] = '.';
    for (u32 i = 0; i < cl; ++i)
        out[w++] = child[i];
    out[w] = '\0';
    return true;
}

// Cut the last segment; false at the root.
bool ParentPath(char (&path)[kPathCap])
{
    u32 n = StrLen(path);
    while (n > 0u && path[n - 1u] != '.' && path[n - 1u] != '\\')
        --n;
    if (n == 0u)
        return false;
    if (path[n - 1u] == '\\')
    {
        if (path[n] == '\0')
            return false;
        path[n] = '\0';
        return true;
    }
    path[n - 1u] = '\0';
    return true;
}

bool EvaluateChild(const char* device, const char* child, AmlValue* out, const AmlValue* args = nullptr, u32 argc = 0)
{
    char path[kPathCap];
    return ChildPath(device, child, path) && acpi::AmlNamespaceFind(path) != nullptr &&
           acpi::AmlEvaluate(path, args, argc, out).has_value();
}

bool IdMatches(const AmlValue& v, u64 eisa, const char* text, const char* alias = nullptr)
{
    if (v.type == AmlType::Integer)
        return eisa != 0u && v.integer == eisa;
    if (v.type != AmlType::String)
        return false;
    const char* s = reinterpret_cast<const char*>(v.bytes);
    return StrEq(s, text) || (alias != nullptr && StrEq(s, alias));
}

bool IsHidOverI2c(const char* device)
{
    AmlValue id{};
    if (EvaluateChild(device, "_HID", &id) && IdMatches(id, kEisaPnp0C50, "PNP0C50", "ACPI0C50"))
        return true;
    if (!EvaluateChild(device, "_CID", &id))
        return false;
    if (id.type != AmlType::Package)
        return IdMatches(id, kEisaPnp0C50, "PNP0C50", "ACPI0C50");
    char path[kPathCap];
    u64 ids[8] = {};
    u32 count = 0;
    if (!ChildPath(device, "_CID", path) || !acpi::AmlEvaluatePackageInts(path, ids, 8u, &count))
        return false;
    for (u32 i = 0; i < count; ++i)
    {
        if (ids[i] == kEisaPnp0C50)
            return true;
    }
    return false;
}

// _STA bits 0 and 1: present and enabled. No _STA means both (ACPI 6.5, 6.3.7).
// A _STA that cannot be evaluated is not a yes.
bool IsPresent(const char* device)
{
    char path[kPathCap];
    if (!ChildPath(device, "_STA", path))
        return false;
    if (acpi::AmlNamespaceFind(path) == nullptr)
        return true;
    u64 sta = 0;
    return acpi::AmlEvaluateInteger(path, &sta) && (sta & 0x3u) == 0x3u;
}

bool ReadHidDescriptorRegister(const char* device, u16* out)
{
    AmlValue args[4] = {};
    args[0].type = AmlType::Buffer;
    args[0].len = sizeof(kHidI2cDsmUuid);
    for (u32 i = 0; i < sizeof(kHidI2cDsmUuid); ++i)
        args[0].bytes[i] = kHidI2cDsmUuid[i];
    args[1] = AmlValue::Int(1); // revision
    args[2] = AmlValue::Int(1); // function 1: HID descriptor address
    args[3].type = AmlType::Package;
    AmlValue v{};
    if (!EvaluateChild(device, "_DSM", &v, args, 4u) || v.type != AmlType::Integer || v.integer > 0xFFFFu)
        return false;
    *out = static_cast<u16>(v.integer);
    return true;
}

// Resolve the resource source name to a Device in the namespace. Descriptors
// spell "\_SB.PCI0.I2C1"; the namespace pads each segment to four characters.
bool ResolveController(const char* device, const char* source, char (&out)[kPathCap])
{
    char scope[kPathCap];
    CopyPath(scope, device);
    const char* s = source;
    const bool rooted = *s == '\\';
    bool fixed = rooted;
    if (rooted)
    {
        scope[0] = '\\';
        scope[1] = '\0';
        ++s;
    }
    while (*s == '^')
    {
        if (!ParentPath(scope))
            return false;
        fixed = true;
        ++s;
    }

    char tail[kPathCap] = {};
    u32 w = 0;
    while (*s != '\0')
    {
        u32 n = 0;
        for (; *s != '\0' && *s != '.'; ++s, ++n)
        {
            if (n >= 4u || w + 1u >= kPathCap)
                return false;
            tail[w++] = *s;
        }
        if (n == 0u)
            return false;
        for (; n < 4u; ++n)
        {
            if (w + 1u >= kPathCap)
                return false;
            tail[w++] = '_';
        }
        if (*s == '.')
        {
            if (w + 1u >= kPathCap)
                return false;
            tail[w++] = *s++;
            if (*s == '\0')
                return false;
        }
    }
    if (w == 0u)
        return false;

    for (;;)
    {
        if (ChildPath(scope, tail, out))
        {
            const AmlNamespaceEntry* e = acpi::AmlNamespaceFind(out);
            if (e != nullptr && e->kind == AmlObjectKind::Device)
                return true;
        }
        if (fixed || !ParentPath(scope))
            return false;
    }
}

I2cControllerCounts ReadCounts(const char* controller, const char* method)
{
    I2cControllerCounts c{};
    char path[kPathCap];
    u64 v[3] = {};
    u32 n = 0;
    if (!ChildPath(controller, method, path) || acpi::AmlNamespaceFind(path) == nullptr ||
        !acpi::AmlEvaluatePackageInts(path, v, 3u, &n) || n < 3u)
        return c;
    if (v[0] == 0u || v[0] > 0xFFFFu || v[1] == 0u || v[1] > 0xFFFFu || v[2] > 0xFFFFu)
        return c;
    c.valid = true;
    c.hcnt = static_cast<u16>(v[0]);
    c.lcnt = static_cast<u16>(v[1]);
    c.sda_hold = static_cast<u32>(v[2]);
    return c;
}

bool LocateOnPci(const char* controller, I2cControllerRef* out)
{
    char path[kPathCap];
    u64 adr = 0;
    if (!ChildPath(controller, "_ADR", path) || acpi::AmlNamespaceFind(path) == nullptr ||
        !acpi::AmlEvaluateInteger(path, &adr))
        return false;
    const u64 dev = adr >> 16u;
    const u64 fn = adr & 0xFFFFu;
    if (dev == 0u || dev > 31u || fn > 7u)
        return false;

    // Only a function directly below the root bridge: its bus number is known.
    char root[kPathCap];
    CopyPath(root, controller);
    AmlValue id{};
    if (!ParentPath(root) || !EvaluateChild(root, "_HID", &id) ||
        !(IdMatches(id, kEisaPnp0A08, "PNP0A08") || IdMatches(id, kEisaPnp0A03, "PNP0A03")))
        return false;
    u64 bus = 0;
    if (ChildPath(root, "_BBN", path) && acpi::AmlNamespaceFind(path) != nullptr &&
        (!acpi::AmlEvaluateInteger(path, &bus) || bus > 0xFFu))
        return false;
    out->site = I2cControllerSite::Pci;
    out->pci_bus = static_cast<u8>(bus);
    out->pci_device = static_cast<u8>(dev);
    out->pci_function = static_cast<u8>(fn);
    return true;
}

bool LocateInMemory(const char* controller, I2cControllerRef* out)
{
    AmlValue id{};
    if (!EvaluateChild(controller, "_HID", &id) || id.type != AmlType::String)
        return false;
    bool known = false;
    for (const char* want : kMmioControllerIds)
        known = known || StrEq(reinterpret_cast<const char*>(id.bytes), want);
    if (!known)
        return false;
    AmlValue crs{};
    if (!EvaluateChild(controller, "_CRS", &crs) || crs.type != AmlType::Buffer ||
        !acpi::AmlParseCrsMemory32Fixed(crs.bytes, crs.len, &out->mmio_base, &out->mmio_size))
        return false;
    // The register block is 256 bytes, and 4 KiB on every listed part.
    if (out->mmio_size < 0x100u)
        return false;
    if (!I2cMmioBaseUsable(out->mmio_base))
    {
        KLOG_WARN_V("drivers/i2c-hid", "I2C controller registers do not start on a page", out->mmio_base);
        return false;
    }
    out->site = I2cControllerSite::Mmio;
    return true;
}

bool ReadDevice(const char* device, I2cHidAcpiDevice* out)
{
    AmlValue crs{};
    acpi::AmlCrsI2cSerialBus bus{};
    if (!EvaluateChild(device, "_CRS", &crs) || crs.type != AmlType::Buffer ||
        !acpi::AmlParseCrsI2cSerialBus(crs.bytes, crs.len, &bus))
    {
        KLOG_WARN_S("drivers/i2c-hid", "device skipped: its _CRS gives no I2C connection", "path", device);
        return false;
    }
    if (bus.ten_bit || bus.address > 0x7Fu ||
        pci::ClassifySmbusAddress(static_cast<u8>(bus.address)) != pci::SmbusAddrClass::Safe)
    {
        KLOG_WARN_V("drivers/i2c-hid", "device skipped: its I2C address is reserved or protected", bus.address);
        return false;
    }
    I2cHidAcpiDevice d{};
    if (!ReadHidDescriptorRegister(device, &d.hid_descriptor_register))
    {
        KLOG_WARN_S("drivers/i2c-hid", "device skipped: _DSM gives no HID descriptor register", "path", device);
        return false;
    }
    if (!ResolveController(device, bus.controller, d.controller.path) || !IsPresent(d.controller.path) ||
        !(LocateOnPci(d.controller.path, &d.controller) || LocateInMemory(d.controller.path, &d.controller)))
    {
        KLOG_WARN_S("drivers/i2c-hid", "device skipped: I2C controller not found or not supported", "controller",
                    bus.controller);
        return false;
    }
    d.controller.fast = ReadCounts(d.controller.path, "FMCN");
    d.controller.standard = ReadCounts(d.controller.path, "SSCN");
    CopyPath(d.path, device);
    d.address = bus.address;
    d.speed_hz = bus.speed_hz;
    *out = d;
    return true;
}

} // namespace

u32 I2cHidFindAcpiDevices(I2cHidAcpiDevice* out, u32 cap, u32* out_named)
{
    u32 found = 0;
    u32 named = 0;
    const u32 count = acpi::AmlNamespaceCount();
    for (u32 i = 0; out != nullptr && i < count && found < cap; ++i)
    {
        const AmlNamespaceEntry* e = acpi::AmlNamespaceEntryAt(i);
        if (e == nullptr || e->kind != AmlObjectKind::Device || !IsHidOverI2c(e->path) || !IsPresent(e->path))
            continue;
        ++named;
        if (ReadDevice(e->path, &out[found]))
            ++found;
    }
    if (out_named != nullptr)
        *out_named = named;
    return found;
}

} // namespace duetos::drivers::input
