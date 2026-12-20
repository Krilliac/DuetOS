#include "drivers/gpu/gpu_telemetry.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/gpu/nvidia_gpu.h"

namespace duetos::drivers::gpu
{

namespace
{

constexpr u16 kIntelVid = 0x8086u;
constexpr u16 kAmdVid = 0x1002u;
constexpr u16 kNvidiaVid = 0x10DEu;

constexpr u32 kNvidiaThermInvalidBit = 1u << 30u;
constexpr u32 kNvidiaThermSignBit = 1u << 16u;
constexpr u32 kNvidiaThermMaxSaneC = 130u;

bool ContainsSubstr(const char* haystack, const char* needle)
{
    if (haystack == nullptr || needle == nullptr || needle[0] == '\0')
        return false;
    for (const char* h = haystack; *h != '\0'; ++h)
    {
        const char* a = h;
        const char* b = needle;
        while (*a != '\0' && *b != '\0' && *a == *b)
        {
            ++a;
            ++b;
        }
        if (*b == '\0')
            return true;
    }
    return false;
}

u32 NvidiaReadMmio32ReadOnly(const GpuInfo& g, u64 offset)
{
    if (g.mmio_virt == nullptr || offset + 4u > g.mmio_size)
        return 0xFFFFFFFFu;
    const auto* p = reinterpret_cast<const volatile u32*>(static_cast<const u8*>(g.mmio_virt) + offset);
    return *p;
}

} // namespace

IntelGtFreqGen GpuIntelClassifyFreqGen(u16 device_id, const char* family)
{
    // Xe-LPG / Xe2-LPG / Xe2-HPG (Meteor Lake, Arrow Lake, Lunar Lake,
    // Battlemage Arc B-series) — 25 MHz GT_PERF_STATUS step.
    if ((device_id >= 0x7D40u && device_id <= 0x7DD5u) || // Meteor Lake / Arrow Lake
        (device_id >= 0x6420u && device_id <= 0x64B0u) || // Lunar Lake (Xe2-LPG)
        (device_id >= 0xE202u && device_id <= 0xE223u))   // Battlemage (Xe2-HPG)
    {
        return IntelGtFreqGen::Xe2Battlemage;
    }

    // Gen12 Xe-LP & Xe-HPG (Tiger Lake, Rocket Lake, Alder Lake,
    // Raptor Lake, DG2 / Arc Alchemist) — GEN12_RPSTAT1 [19:11], 50/3 MHz.
    if ((device_id >= 0x9A40u && device_id <= 0x9A7Fu) || // Tiger Lake
        (device_id >= 0x4C80u && device_id <= 0x4C9Au) || // Rocket Lake
        (device_id >= 0x4680u && device_id <= 0x46ABu) || // Alder Lake
        (device_id >= 0xA780u && device_id <= 0xA7ABu) || // Raptor Lake
        (device_id >= 0x5690u && device_id <= 0x56C1u))   // DG2 / Arc Alchemist
    {
        return IntelGtFreqGen::Gen12XeLp;
    }

    // Gen9..Gen11 (Skylake, Kaby Lake, Coffee Lake, Ice Lake).
    if ((device_id >= 0x1900u && device_id <= 0x193Bu) || (device_id >= 0x5900u && device_id <= 0x593Bu) ||
        (device_id >= 0x3E90u && device_id <= 0x3EA7u) || (device_id >= 0x8A50u && device_id <= 0x8A7Cu))
    {
        return IntelGtFreqGen::Gen9To11;
    }

    // Family-tag fallback when device_id is a newer SKU outside the
    // explicit ID ranges above.
    if (ContainsSubstr(family, "xe2") || ContainsSubstr(family, "battlemage") || ContainsSubstr(family, "lunar") ||
        ContainsSubstr(family, "meteor") || ContainsSubstr(family, "arrow"))
    {
        return IntelGtFreqGen::Xe2Battlemage;
    }
    if (ContainsSubstr(family, "gen12") || ContainsSubstr(family, "gen13") || ContainsSubstr(family, "alderlake") ||
        ContainsSubstr(family, "tigerlake") || ContainsSubstr(family, "arc") || ContainsSubstr(family, "dg2"))
    {
        return IntelGtFreqGen::Gen12XeLp;
    }

    return IntelGtFreqGen::Gen9To11;
}

u64 GpuIntelRpstatRegOffset(IntelGtFreqGen gen)
{
    if (gen == IntelGtFreqGen::Gen9To11)
        return kIntelRegGen6Rpstat1;
    return kIntelRegGen12Rpstat1;
}

u32 GpuIntelDecodeFreqMhz(IntelGtFreqGen gen, u32 rpstat_raw)
{
    switch (gen)
    {
    case IntelGtFreqGen::Gen9To11:
    {
        const u32 cagf = (rpstat_raw >> 23u) & 0x1FFu;
        return (cagf * 50u) / 3u;
    }
    case IntelGtFreqGen::Gen12XeLp:
    {
        // GEN12_RPSTAT1 (0x1381B4): CAGF sits in bits [19:11], 50/3 MHz step.
        const u32 cagf = (rpstat_raw >> 11u) & 0x1FFu;
        return (cagf * 50u) / 3u;
    }
    case IntelGtFreqGen::Xe2Battlemage:
    {
        // Xe-LPG / Xe2 Battlemage GT_PERF_STATUS (0x1381B4): bits [19:11], 25 MHz step.
        const u32 cagf = (rpstat_raw >> 11u) & 0x1FFu;
        return cagf * 25u;
    }
    default:
        return 0u;
    }
}

u32 GpuIntelCagfToMhz(u32 rpstat1)
{
    return GpuIntelDecodeFreqMhz(IntelGtFreqGen::Gen9To11, rpstat1);
}

bool GpuNvidiaDecodeThermTempC(u32 therm_raw, u32* out_temp_c)
{
    if (out_temp_c != nullptr)
        *out_temp_c = 0u;

    if (therm_raw == 0u || therm_raw == 0xFFFFFFFFu)
        return false;
    if ((therm_raw & kNvidiaThermInvalidBit) != 0u)
        return false;
    // Signed 9.5 fixed point in bits [16:3]: reject negative readings.
    if ((therm_raw & kNvidiaThermSignBit) != 0u)
        return false;

    const u32 deg_c = (therm_raw >> 8u) & 0xFFu;
    if (deg_c == 0u || deg_c > kNvidiaThermMaxSaneC)
        return false;

    if (out_temp_c != nullptr)
        *out_temp_c = deg_c;
    return true;
}

GpuTelemetryReading GpuTelemetryRead(u64 index)
{
    GpuTelemetryReading r = {};
    // Snapshot, not GpuCount() + Gpu(): a driver-domain restart may drop
    // the table between the two.
    GpuInfo g{};
    if (!GpuSnapshot(index, &g))
        return r;
    r.valid = true;
    r.vendor_id = g.vendor_id;
    r.device_id = g.device_id;
    r.vendor = g.vendor;
    r.family = g.family;
    r.mmio_live = g.mmio_live;
    r.is_intel = (g.vendor_id == kIntelVid);
    r.is_nvidia = (g.vendor_id == kNvidiaVid);
    r.is_amd = (g.vendor_id == kAmdVid);

    if (r.is_intel && g.mmio_live)
    {
        r.intel_freq_gen = GpuIntelClassifyFreqGen(g.device_id, g.family);
        const u64 rpstat_off = GpuIntelRpstatRegOffset(r.intel_freq_gen);
        const u32 rpstat = intel::IntelReg32(g, rpstat_off);
        if (rpstat != 0xFFFFFFFFu)
        {
            r.rpstat_valid = true;
            r.rpstat_raw = rpstat;
            r.freq_mhz_est = GpuIntelDecodeFreqMhz(r.intel_freq_gen, rpstat);
        }
    }
    else if (r.is_nvidia)
    {
        // Strictly read-only BAR1 / VRAM cached values + NV_THERM_TEMP read.
        r.bar1_size_bytes = nvidia::Bar1SizeBytes();
        r.vram_size_bytes = nvidia::VramSizeBytes();
        if (g.mmio_live && g.mmio_virt != nullptr)
        {
            const u32 raw = NvidiaReadMmio32ReadOnly(g, kNvidiaRegThermTempOff);
            r.therm_raw = raw;
            u32 deg_c = 0u;
            if (GpuNvidiaDecodeThermTempC(raw, &deg_c))
            {
                r.temp_valid = true;
                r.temp_c = deg_c;
            }
        }
    }

    // QEMU Bochs-VGA (0x1234), virtio-gpu (0x1AF4), and AMD (SMU-mediated)
    // leave temp_valid=false honestly.
    return r;
}

void GpuTelemetryProbe()
{
    using arch::SerialWrite;
    const u64 n = GpuCount();
    if (n == 0)
    {
        SerialWrite("[gpu-telem] no display controllers discovered\n");
        return;
    }
    for (u64 i = 0; i < n; ++i)
    {
        const GpuTelemetryReading r = GpuTelemetryRead(i);
        SerialWrite("[gpu-telem] ");
        SerialWrite(r.vendor != nullptr ? r.vendor : "unknown");
        SerialWrite(" ");
        SerialWrite(r.family != nullptr ? r.family : "(no family)");
        if (r.rpstat_valid)
        {
            SerialWrite(" rpstat1=");
            arch::SerialWriteHex(r.rpstat_raw);
            SerialWrite(" freq_mhz~");
            arch::SerialWriteHex(r.freq_mhz_est);
        }
        else
        {
            SerialWrite(" freq=unavailable");
        }
        if (r.bar1_size_bytes != 0u)
        {
            SerialWrite(" bar1=");
            arch::SerialWriteHex(r.bar1_size_bytes);
        }
        if (r.temp_valid)
        {
            SerialWrite(" temp_c=");
            arch::SerialWriteHex(r.temp_c);
            SerialWrite("\n");
        }
        else
        {
            SerialWrite(" temp=unavailable\n");
        }
    }
}

void GpuTelemetrySelfTest()
{
    using core::PanicWithValue;

    // Gen9..Gen11: CAGF field is bits [31:23], 50/3 MHz per unit.
    // CAGF=0x1B (27) => 27*50/3 = 450 MHz.
    const u32 rp = 0x1Bu << 23u;
    if (GpuIntelCagfToMhz(rp) != 450u)
        PanicWithValue("drivers/gpu", "CAGF 0x1B != 450 MHz", GpuIntelCagfToMhz(rp));

    // Low bits below bits [31:23] must not leak into Gen9 decode.
    if (GpuIntelCagfToMhz(0x007FFFFFu) != 0u)
        PanicWithValue("drivers/gpu", "sub-CAGF bits leaked", GpuIntelCagfToMhz(0x007FFFFFu));

    // CAGF=0x48 (72) => 72*50/3 = 1200 MHz.
    if (GpuIntelCagfToMhz(0x48u << 23u) != 1200u)
        PanicWithValue("drivers/gpu", "CAGF 0x48 != 1200 MHz", GpuIntelCagfToMhz(0x48u << 23u));

    // Gen12 Xe-LP / Arc Alchemist: bits [19:11], 50/3 MHz per unit.
    // CAGF=0x5A (90) => 90*50/3 = 1500 MHz.
    const u32 gen12_mhz = GpuIntelDecodeFreqMhz(IntelGtFreqGen::Gen12XeLp, 0x5Au << 11u);
    if (gen12_mhz != 1500u)
        PanicWithValue("drivers/gpu", "Gen12 CAGF 0x5A != 1500 MHz", gen12_mhz);

    // Xe2 Battlemage: bits [19:11], 25 MHz per unit.
    // CAGF=0x60 (96) => 96*25 = 2400 MHz.
    const u32 xe2_mhz = GpuIntelDecodeFreqMhz(IntelGtFreqGen::Xe2Battlemage, 0x60u << 11u);
    if (xe2_mhz != 2400u)
        PanicWithValue("drivers/gpu", "Xe2 CAGF 0x60 != 2400 MHz", xe2_mhz);

    // NVIDIA NV_THERM_TEMP decode: 65.5 C = (65 << 8) | 0x80 => 65 C; dead/invalid rejected.
    u32 nv_temp = 0u;
    if (!GpuNvidiaDecodeThermTempC(0x00004180u, &nv_temp) || nv_temp != 65u)
        PanicWithValue("drivers/gpu", "NV_THERM_TEMP 65.5C decode mismatch", nv_temp);
    if (GpuNvidiaDecodeThermTempC(0xFFFFFFFFu, &nv_temp) || GpuNvidiaDecodeThermTempC(0x40004100u, &nv_temp))
        PanicWithValue("drivers/gpu", "NV_THERM_TEMP invalid reading accepted", nv_temp);

    arch::SerialWrite("[gpu-telemetry-selftest] PASS (Gen9/Gen12/Xe2 CAGF->MHz + NV_THERM_TEMP)\n");
}

} // namespace duetos::drivers::gpu
