/*
 * DuetOS -- Apple gmux backlight: runtime half.
 *
 * Identity: only an ACPI device whose `_HID` is "APP000B" (string or EISAID)
 * and whose `_STA` (when present) reports "present" is probed; no port is
 * touched otherwise. Resource (apple_gmux_detect()): the first I/O range of
 * `_CRS` when it covers GMUX_MIN_IO_LEN (PIO / indexed); otherwise the first
 * memory range (MMIO gmux, apple_gmux_mmio.h).
 *
 * Concurrency: process context (AML evaluation, udelay busy-waits). Serialised
 * by the backlight I/O mutex in kernel/drivers/power/backlight.cpp, which
 * plays the role of Linux's gmux_data->index_lock.
 */

#include "drivers/video/backlight/apple_gmux_bl.h"

#include "drivers/video/backlight/apple_gmux_mmio.h"

#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "mm/frame_allocator.h"
#include "mm/paging.h"
#include "time/timekeeper.h"

namespace duetos::drivers::video::backlight
{

namespace
{

using ::duetos::acpi::AmlEvaluate;
using ::duetos::acpi::AmlEvaluateInteger;
using ::duetos::acpi::AmlNamespaceCount;
using ::duetos::acpi::AmlNamespaceEntry;
using ::duetos::acpi::AmlNamespaceEntryAt;
using ::duetos::acpi::AmlNamespaceFind;
using ::duetos::acpi::AmlObjectKind;
using ::duetos::acpi::AmlType;
using ::duetos::acpi::AmlValue;

constexpr u32 kPathCap = 64u;
constexpr u32 kGmuxEisaId = AcpiEisaIdEncode("APP000B");
static_assert(AcpiEisaIdEncode("PNP0C09") == 0x090CD041u, "EISAID encoder matches kernel/acpi/ec.cpp");
static_assert(kGmuxEisaId == 0x0B001006u, "APP000B EISAID");

struct GmuxState
{
    GmuxPort port;
    GmuxMmioPort mmio;
    bool use_mmio; // true: Read32/Write32 go through `mmio`
    u32 max;
    bool ready;
};

constinit GmuxState g_gmux{};

// The one mapped gmux window. MapMmio's arena never reclaims, so a re-probe
// at the same base reuses this mapping instead of growing the arena; it
// outlives AppleGmuxBacklightReset on purpose. Written only by the probe
// (backlight I/O mutex).
constinit volatile u8* g_mmio_va = nullptr;
constinit u64 g_mmio_phys = 0u;

u8 IoInb(void* /*ctx*/, u16 port)
{
    return arch::Inb(port);
}

u32 IoInl(void* /*ctx*/, u16 port)
{
    return arch::Inl(port);
}

void IoOutb(void* /*ctx*/, u16 port, u8 value)
{
    arch::Outb(port, value);
}

// udelay(): bounded busy-wait on the monotonic clock; before the clocksource
// is up (MonotonicNs() == 0) fall back to a fixed pause count.
void IoUdelay(void* /*ctx*/, u32 us)
{
    const u64 start = ::duetos::time::MonotonicNs();
    const u64 budget = static_cast<u64>(us) * 1000ull;
    for (u32 iter = 0u; iter < (1u << 20); ++iter)
    {
        asm volatile("pause" ::: "memory");
        if (start == 0u)
        {
            if (iter >= us * 64u)
                return;
            continue;
        }
        const u64 now = ::duetos::time::MonotonicNs();
        if (now >= start && now - start >= budget)
            return;
    }
}

constexpr GmuxIoOps kGmuxIo = {IoInb, IoInl, IoOutb, IoUdelay, nullptr};

volatile u8* MmioBase(void* ctx)
{
    return static_cast<volatile u8*>(ctx);
}

u8 MmioRead8(void* ctx, u32 off)
{
    if (off >= kGmuxMmioWindowLen)
        return 0xFFu;
    return MmioBase(ctx)[off];
}

u32 MmioRead32(void* ctx, u32 off)
{
    if ((off & 0x3u) != 0u || off > kGmuxMmioWindowLen - sizeof(u32))
        return kGmuxMmioError;
    return *reinterpret_cast<volatile u32*>(MmioBase(ctx) + off);
}

void MmioWrite8(void* ctx, u32 off, u8 v)
{
    if (off >= kGmuxMmioWindowLen)
        return;
    MmioBase(ctx)[off] = v;
}

void MmioWrite32(void* ctx, u32 off, u32 v)
{
    if ((off & 0x3u) != 0u || off > kGmuxMmioWindowLen - sizeof(u32))
        return;
    *reinterpret_cast<volatile u32*>(MmioBase(ctx) + off) = v;
}

// Map the `_CRS` memory resource (validated >= 16 bytes, 4-byte aligned,
// untranslated) once and run apple_gmux_is_mmio(). Reads one byte; writes no
// gmux register during detection.
// GAP: the `_CRS` memory base is trusted as a device window. Linux's
// ioremap refuses usable RAM; mm exposes no "is this range RAM" query here
// -- revisit when it does (reject such a base before MapMmio).
bool AttachMmio(u64 phys, u32 mem_len)
{
    u64 page = 0u;
    u64 off = 0u;
    u64 bytes = 0u;
    if (!GmuxMmioMapPlan(phys, mem_len, mm::kPageSize, &page, &off, &bytes))
        return false;
    if (g_mmio_va == nullptr || g_mmio_phys != phys)
    {
        // MapMmio rounds the base down itself and returns the VA of the
        // rounded page; add the window's offset in it.
        void* va = mm::MapMmio(page, bytes);
        if (va == nullptr)
        {
            arch::SerialWrite("[backlight/gmux] MMIO window map failed\n");
            return false;
        }
        g_mmio_va = static_cast<volatile u8*>(va) + off;
        g_mmio_phys = phys;
    }
    const GmuxMmioOps ops{MmioRead8, MmioRead32, MmioWrite8, MmioWrite32, IoUdelay, const_cast<u8*>(g_mmio_va)};
    return g_gmux.mmio.Attach(ops);
}

u32 GmuxRead32(u16 port)
{
    return g_gmux.use_mmio ? g_gmux.mmio.Read32(port) : g_gmux.port.Read32(port);
}

bool GmuxWrite32(u16 port, u32 value)
{
    if (g_gmux.use_mmio)
        return g_gmux.mmio.Write32(port, value);
    g_gmux.port.Write32(port, value);
    return true;
}

bool ChildPath(char* out, u32 cap, const char* parent, const char* leaf)
{
    u32 w = 0u;
    for (; parent[w] != '\0'; ++w)
    {
        if (w + 1u >= cap)
            return false;
        out[w] = parent[w];
    }
    if (w > 0u && out[w - 1u] != '\\')
    {
        if (w + 1u >= cap)
            return false;
        out[w++] = '.';
    }
    for (u32 i = 0u; leaf[i] != '\0'; ++i)
    {
        if (w + 1u >= cap)
            return false;
        out[w++] = leaf[i];
    }
    out[w] = '\0';
    return true;
}

bool HidIsGmux(const AmlValue& hid)
{
    if (hid.type == AmlType::Integer)
        return hid.integer == kGmuxEisaId;
    if (hid.type != AmlType::String)
        return false;
    for (u32 i = 0u; i < 8u; ++i)
    {
        const char c = static_cast<char>(hid.bytes[i]);
        if (c != kGmuxAcpiHid[i])
            return false;
        if (c == '\0')
            return true;
    }
    return false;
}

// First present APP000B device; copies its path into `out`.
bool FindGmuxDevice(char* out, u32 cap)
{
    const u32 count = AmlNamespaceCount();
    for (u32 i = 0u; i < count; ++i)
    {
        const AmlNamespaceEntry* e = AmlNamespaceEntryAt(i);
        if (e == nullptr || e->kind != AmlObjectKind::Device)
            continue;
        char p[kPathCap];
        if (!ChildPath(p, sizeof(p), e->path, "_HID"))
            continue;
        AmlValue hid{};
        if (!AmlEvaluate(p, nullptr, 0u, &hid).has_value() || !HidIsGmux(hid))
            continue;
        if (ChildPath(p, sizeof(p), e->path, "_STA") && AmlNamespaceFind(p) != nullptr)
        {
            u64 sta = 0u;
            if (!AmlEvaluateInteger(p, &sta) || (sta & 0x1u) == 0u)
                continue; // not present
        }
        u32 n = 0u;
        while (e->path[n] != '\0')
            ++n;
        if (n + 1u > cap)
            return false;
        for (u32 k = 0u; k <= n; ++k)
            out[k] = e->path[k];
        return true;
    }
    return false;
}

bool GmuxGet(void* /*ctx*/, u32* raw)
{
    if (!g_gmux.ready || raw == nullptr)
        return false;
    const u32 v = GmuxRead32(kGmuxPortBrightness);
    if (v == 0xFFFFFFFFu)
        return false;
    const u32 b = v & kGmuxBrightnessMask;
    *raw = (b > g_gmux.max) ? g_gmux.max : b;
    return true;
}

bool GmuxSet(void* /*ctx*/, u32 raw)
{
    if (!g_gmux.ready)
        return false;
    const u32 v = (raw > g_gmux.max) ? g_gmux.max : raw;
    return GmuxWrite32(kGmuxPortBrightness, v); // gmux_update_status()
}

} // namespace

bool AppleGmuxBacklightProbe(BacklightDeviceDesc* out_desc, AppleGmuxProbeInfo* out_info)
{
    AppleGmuxBacklightReset();
    AppleGmuxProbeInfo info{};
    if (out_info != nullptr)
        *out_info = info;
    if (out_desc == nullptr)
        return false;

    char dev[kPathCap];
    if (!FindGmuxDevice(dev, sizeof(dev)))
        return false;
    info.acpi_device = true;

    char crs_path[kPathCap];
    AmlValue crs{};
    GmuxCrsResources res{};
    if (!ChildPath(crs_path, sizeof(crs_path), dev, "_CRS") || !AmlEvaluate(crs_path, nullptr, 0u, &crs).has_value() ||
        crs.type != AmlType::Buffer || !GmuxParseCrs(crs.bytes, crs.len, &res))
    {
        if (out_info != nullptr)
            *out_info = info;
        return false;
    }

    if (res.has_io && res.io_len >= kGmuxMinIoLen)
    {
        info.io_base = res.io_base;
        info.io_len = res.io_len;
        info.type = g_gmux.port.Detect(kGmuxIo, res.io_base, res.io_len);
    }
    else if (res.has_mem && res.mem_len >= kGmuxMmioWindowLen)
    {
        // APPLE_GMUX_TYPE_MMIO (T2-era Macs): apple_gmux_detect() falls back
        // to the first memory resource when no usable I/O range exists, only
        // when the firmware-declared window covers all 16 register bytes.
        info.mem_base = res.mem_base;
        info.mem_len = res.mem_len;
        if (AttachMmio(res.mem_base, res.mem_len))
        {
            g_gmux.use_mmio = true;
            info.type = GmuxType::Mmio;
        }
    }
    if (info.type != GmuxType::Pio && info.type != GmuxType::Indexed && info.type != GmuxType::Mmio)
    {
        arch::SerialWrite("[backlight/gmux] APP000B present but no gmux detected\n");
        if (out_info != nullptr)
            *out_info = info;
        return false;
    }

    // gmux_probe(): every MMIO gmux gets MMIO_GMUX_MAX_BRIGHTNESS (some
    // report a wrong GMUX_PORT_MAX_BRIGHTNESS); PIO / indexed read theirs.
    g_gmux.max = g_gmux.use_mmio ? kGmuxMmioMaxBrightness : GmuxSanitizeMax(GmuxRead32(kGmuxPortMaxBrightness));
    if (g_gmux.max == 0u)
    {
        arch::SerialWrite("[backlight/gmux] max brightness 0: refused\n");
        if (out_info != nullptr)
            *out_info = info;
        return false;
    }
    g_gmux.ready = true;

    BacklightDeviceDesc d{};
    d.name = "gmux_backlight";
    d.type = BacklightType::Platform;
    d.provider = BacklightProvider::AppleGmux;
    d.max_brightness = g_gmux.max;
    d.min_safe_raw = BacklightDefaultMinSafeRaw(g_gmux.max);
    d.ops = BacklightDeviceOps{GmuxGet, GmuxSet, nullptr};
    *out_desc = d;
    if (out_info != nullptr)
        *out_info = info;

    arch::SerialWrite("[backlight/gmux] type=");
    if (info.type == GmuxType::Mmio)
    {
        arch::SerialWrite("mmio mem=");
        arch::SerialWriteHex(res.mem_base);
    }
    else
    {
        arch::SerialWrite(info.type == GmuxType::Pio ? "classic" : "indexed");
        arch::SerialWrite(" io=");
        arch::SerialWriteHex(res.io_base);
    }
    arch::SerialWrite(" max=");
    arch::SerialWriteHex(g_gmux.max);
    arch::SerialWrite("\n");
    return true;
}

void AppleGmuxBacklightReset()
{
    g_gmux = GmuxState{};
}

} // namespace duetos::drivers::video::backlight
