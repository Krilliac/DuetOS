/*
 * DuetOS -- Intel native panel backlight (Gen9+): runtime half.
 *
 * See intel_backlight.h for the register sources. Hardware rules enforced
 * here:
 *   - Only an Intel iGPU with a live BAR0 whose generation the forcewake
 *     table verified (IntelForcewakeProfile().verified_gen) is touched;
 *     discrete parts (DG1/DG2/BMG) have no internal panel and are skipped.
 *   - The PCH type comes from the Intel ISA bridge device ID exactly like
 *     i915 intel_pch_detect(); MTL/LNL use i915's fake south-display PCH.
 *   - PWM: only a PWM firmware already enabled is adjusted (duty register
 *     only); nothing is written in intel_safe mode; every write is verified
 *     by readback.
 *   - eDP DPCD AUX: DDI-A (the eDP port on every Gen9+ part DuetOS verifies;
 *     i915 learns the port from VBT) via the native AUX helpers in
 *     drivers/gpu/intel_display.cpp; writes are refused in intel_safe mode.
 *
 * Concurrency: process context only (bounded MMIO polling inside the AUX
 * helpers). Serialised by the backlight I/O mutex in
 * kernel/drivers/power/backlight.cpp; `g_intel` is only touched under it.
 */

#include "drivers/video/backlight/intel_backlight.h"

#include "arch/x86_64/serial.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/intel_display.h"
#include "drivers/gpu/intel_forcewake.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/pci/pci.h"
#include "drivers/video/backlight/edp_aux_bl.h"

namespace duetos::drivers::video::backlight
{

namespace
{

namespace gpu = ::duetos::drivers::gpu;
namespace igpu = ::duetos::drivers::gpu::intel;
namespace pci = ::duetos::drivers::pci;

constexpr u8 kPciClassBridge = 0x06u;
constexpr u8 kPciSubclassIsa = 0x01u;
constexpr u32 kEdpDdiPort = 0u; // DDI-A

struct IntelPwmCtx
{
    gpu::GpuInfo gpu;
    IntelBlcVariant variant;
    IntelBlcRegSet regs;
    u32 probe_max; // pwm_level_max at probe (descriptor raw units)
    u32 floor;     // min_safe_raw in probe units
    bool valid;
};

struct IntelAuxCtx
{
    gpu::GpuInfo gpu;
    u32 port;
    bool valid;
};

struct IntelBacklightState
{
    IntelPwmCtx pwm;
    IntelAuxCtx aux_ctx;
    EdpAuxBacklight edp;
    bool pwm_ready;
    bool aux_ready;
};

constinit IntelBacklightState g_intel{};

// ---- PCH ------------------------------------------------------------------

IntelPchType DetectPch(const gpu::GpuInfo& g)
{
    // i915 intel_pch_fake_for_south_display().
    switch (igpu::IntelClassifyGen(g.device_id))
    {
    case igpu::IntelGpuGen::XeLpgMeteorLake:
        return IntelPchType::Mtl;
    case igpu::IntelGpuGen::Xe2Battlemage:
        // LNL is display version 20 -> PCH_LNL; BMG -> PCH_MTL (discrete,
        // refused by the caller anyway).
        return igpu::IntelIsDiscreteDevice(g.device_id) ? IntelPchType::Mtl : IntelPchType::Lnl;
    case igpu::IntelGpuGen::XeHpgAlchemist:
        return IntelPchType::Dg2;
    default:
        break;
    }
    if (igpu::IntelIsDiscreteDevice(g.device_id))
        return IntelPchType::Dg1;

    // i915 intel_pch_detect(): first Intel ISA bridge with a known type.
    const u64 n = pci::PciDeviceCount();
    for (u64 i = 0u; i < n; ++i)
    {
        const pci::Device& d = pci::PciDevice(i);
        if (d.vendor_id != gpu::kVendorIntel || d.class_code != kPciClassBridge || d.subclass != kPciSubclassIsa)
            continue;
        const IntelPchType t = IntelPchTypeFromIsaDeviceId(d.device_id);
        if (t != IntelPchType::None)
            return t;
    }
    return IntelPchType::None;
}

// ---- PWM ------------------------------------------------------------------

IntelBlcState ReadState(const IntelPwmCtx& c)
{
    const gpu::GpuInfo& g = c.gpu;
    if (c.variant == IntelBlcVariant::SptPch)
        return IntelDecodeSptPch(igpu::IntelReg32(g, c.regs.ctl), igpu::IntelReg32(g, c.regs.duty));
    return IntelDecodeBxt(igpu::IntelReg32(g, c.regs.ctl), igpu::IntelReg32(g, c.regs.freq),
                          igpu::IntelReg32(g, c.regs.duty));
}

bool PwmGet(void* ctx, u32* raw)
{
    auto* c = static_cast<IntelPwmCtx*>(ctx);
    if (c == nullptr || !c->valid || c->gpu.mmio_virt == nullptr || !c->gpu.mmio_live || raw == nullptr)
        return false;
    const IntelBlcState s = ReadState(*c);
    if (!s.usable)
        return false;
    // Firmware may reprogram the PWM frequency; report in probe units.
    *raw = (s.max == c->probe_max) ? s.duty : BacklightRescale(s.duty, s.max, c->probe_max);
    return true;
}

bool PwmSet(void* ctx, u32 raw)
{
    auto* c = static_cast<IntelPwmCtx*>(ctx);
    if (c == nullptr || !c->valid || c->gpu.mmio_virt == nullptr || !c->gpu.mmio_live || igpu::IntelSafeModeEnabled())
        return false;
    const gpu::GpuInfo& g = c->gpu;
    const IntelBlcState s = ReadState(*c);
    if (!s.usable)
        return false; // PWM disabled since probe (panel off): never enable it here
    u32 want = (s.max == c->probe_max) ? raw : BacklightRescale(raw, c->probe_max, s.max);
    const u32 live_floor = (s.max == c->probe_max) ? c->floor : BacklightDefaultMinSafeRaw(s.max);
    want = IntelClampDuty(want, s.max, live_floor);

    if (c->variant == IntelBlcVariant::SptPch)
    {
        // lpt_set_backlight(): rewrite only the duty field of BLC_PWM_PCH_CTL2.
        const u32 cur = igpu::IntelReg32(g, c->regs.duty);
        if (cur == 0xFFFFFFFFu)
            return false;
        const u32 next = IntelSptComposeCtl2(cur, want);
        igpu::IntelReg32Write(g, c->regs.duty, next);
        const u32 rb = igpu::IntelReg32(g, c->regs.duty);
        return rb == next;
    }
    // bxt/cnp_set_backlight(): BXT_BLC_PWM_DUTY(controller) = level.
    igpu::IntelReg32Write(g, c->regs.duty, want);
    return igpu::IntelReg32(g, c->regs.duty) == want;
}

bool ProbePwm(const gpu::GpuInfo& g, IntelPchType pch, IntelBacklightProbeInfo* info)
{
    const IntelBlcVariant v = IntelSelectBlcVariant(g.device_id, pch);
    info->variant = v;
    if (v == IntelBlcVariant::None)
        return false;

    u32 ncontrollers = 1u;
    u32 schicken1 = 0u;
    if (v == IntelBlcVariant::Cnp)
    {
        ncontrollers = IntelCnpControllerCount(pch);
        if (ncontrollers > 1u)
            schicken1 = igpu::IntelReg32(g, kIntelSouthChicken1);
    }
    else if (v == IntelBlcVariant::Bxt)
    {
        ncontrollers = 2u;
    }

    for (u32 c = 0u; c < ncontrollers; ++c)
    {
        if (v == IntelBlcVariant::Cnp && !IntelCnpControllerValid(pch, c, schicken1))
            continue;
        if (v == IntelBlcVariant::Bxt && c == 1u && !IntelUtilPinIsPwm(igpu::IntelReg32(g, kIntelUtilPinCtl)))
            continue;
        IntelPwmCtx ctx{};
        ctx.gpu = g;
        ctx.valid = true;
        ctx.variant = v;
        ctx.regs = IntelBlcRegs(v, c);
        if (ctx.regs.ctl == 0u)
            continue;
        const IntelBlcState s = ReadState(ctx);
        if (!s.usable)
            continue;
        ctx.probe_max = s.max;
        ctx.floor = BacklightDefaultMinSafeRaw(s.max);
        g_intel.pwm = ctx;
        g_intel.pwm_ready = true;
        info->controller = c;
        info->pwm_ready = true;
        arch::SerialWrite("[backlight/intel] pwm variant=");
        arch::SerialWrite(IntelBlcVariantName(v));
        arch::SerialWrite(" pch=");
        arch::SerialWrite(IntelPchTypeName(pch));
        arch::SerialWrite(" controller=");
        arch::SerialWriteHex(c);
        arch::SerialWrite(" max=");
        arch::SerialWriteHex(s.max);
        arch::SerialWrite(" duty=");
        arch::SerialWriteHex(s.duty);
        arch::SerialWrite(s.active_low ? " active-low\n" : "\n");
        return true;
    }
    arch::SerialWrite("[backlight/intel] no firmware-enabled PWM (variant=");
    arch::SerialWrite(IntelBlcVariantName(v));
    arch::SerialWrite(" pch=");
    arch::SerialWrite(IntelPchTypeName(pch));
    arch::SerialWrite(")\n");
    return false;
}

// ---- eDP DPCD AUX ------------------------------------------------------------

bool AuxRead(void* ctx, u32 addr, u8* buf, u32 len)
{
    auto* c = static_cast<IntelAuxCtx*>(ctx);
    if (c == nullptr || !c->valid || c->gpu.mmio_virt == nullptr || !c->gpu.mmio_live || buf == nullptr)
        return false;
    u32 done = 0u;
    while (done < len)
    {
        const u32 chunk = (len - done > 16u) ? 16u : len - done;
        if (!igpu::DpAuxNativeReadDpcd(c->gpu, c->port, addr + done, buf + done, chunk))
            return false;
        done += chunk;
    }
    return true;
}

bool AuxWrite(void* ctx, u32 addr, const u8* buf, u32 len)
{
    auto* c = static_cast<IntelAuxCtx*>(ctx);
    if (c == nullptr || !c->valid || c->gpu.mmio_virt == nullptr || !c->gpu.mmio_live || buf == nullptr ||
        igpu::IntelSafeModeEnabled())
        return false;
    u32 done = 0u;
    while (done < len)
    {
        const u32 chunk = (len - done > 16u) ? 16u : len - done;
        if (!igpu::DpAuxNativeWriteDpcd(c->gpu, c->port, addr + done, buf + done, chunk))
            return false;
        done += chunk;
    }
    return true;
}

bool EdpGet(void* /*ctx*/, u32* raw)
{
    return g_intel.aux_ready && g_intel.edp.Get(raw);
}

bool EdpSet(void* /*ctx*/, u32 raw)
{
    if (!g_intel.aux_ready || igpu::IntelSafeModeEnabled())
        return false;
    return g_intel.edp.Set(raw);
}

bool ProbeEdpAux(const gpu::GpuInfo& g, IntelBacklightProbeInfo* info)
{
    g_intel.aux_ctx = IntelAuxCtx{g, kEdpDdiPort, true};
    u8 caps[kEdpDisplayCtlCapSize]{};
    if (!AuxRead(&g_intel.aux_ctx, kDpEdpDpcdRev, caps, kEdpDisplayCtlCapSize))
    {
        g_intel.aux_ctx = IntelAuxCtx{};
        return false; // nothing answering on DDI-A
    }
    // An external DP sink reads the eDP-only block 0x700..0x702 as zero
    // (reserved); any eDP panel reports at least one capability bit.
    info->edp_dpcd_seen = (caps[0] | caps[1] | caps[2]) != 0u;
    info->edp_rev_ge_15 = caps[0] >= kDpEdp15;
    const DpAuxOps ops{AuxRead, AuxWrite, &g_intel.aux_ctx};
    if (!g_intel.edp.Probe(ops))
    {
        g_intel.aux_ctx = IntelAuxCtx{};
        return false;
    }
    g_intel.aux_ready = true;
    info->edp_aux_ready = true;
    arch::SerialWrite("[backlight/intel] edp-aux rev=");
    arch::SerialWriteHex(caps[0]);
    arch::SerialWrite(" max=");
    arch::SerialWriteHex(g_intel.edp.max);
    arch::SerialWrite(g_intel.edp.enabled ? " mode=dpcd\n" : " mode=pwm\n");
    return true;
}

} // namespace

bool IntelBacklightProbe(BacklightDeviceDesc* out_pwm, BacklightDeviceDesc* out_aux, IntelBacklightProbeInfo* out_info)
{
    IntelBacklightReset();
    IntelBacklightProbeInfo info{};
    if (out_info != nullptr)
        *out_info = info;
    if (out_pwm == nullptr || out_aux == nullptr)
        return false;
    *out_pwm = BacklightDeviceDesc{};
    *out_aux = BacklightDeviceDesc{};

    const u64 count = gpu::GpuCount();
    for (u64 i = 0u; i < count; ++i)
    {
        // Snapshot, not Gpu(i): a driver-domain restart may drop the table mid-walk.
        gpu::GpuInfo g{};
        if (!gpu::GpuSnapshot(i, &g))
            break;
        if (g.vendor_id != gpu::kVendorIntel || g.mmio_virt == nullptr || !g.mmio_live)
            continue;
        if (!igpu::IntelForcewakeProfile(g.device_id).verified_gen || igpu::IntelIsDiscreteDevice(g.device_id))
            continue;

        info.pch = DetectPch(g);
        const bool pwm = ProbePwm(g, info.pch, &info);
        const bool aux = ProbeEdpAux(g, &info);

        if (pwm)
        {
            BacklightDeviceDesc d{};
            d.name = "intel_backlight";
            d.type = BacklightType::Raw;
            d.provider = BacklightProvider::IntelPwm;
            d.max_brightness = g_intel.pwm.probe_max;
            d.min_safe_raw = g_intel.pwm.floor;
            d.ops = BacklightDeviceOps{PwmGet, PwmSet, &g_intel.pwm};
            *out_pwm = d;
        }
        if (aux)
        {
            BacklightDeviceDesc d{};
            d.name = "intel_edp_aux";
            d.type = BacklightType::Raw;
            d.provider = BacklightProvider::EdpDpcdAux;
            d.max_brightness = g_intel.edp.max;
            d.min_safe_raw = BacklightDefaultMinSafeRaw(g_intel.edp.max);
            d.ops = BacklightDeviceOps{EdpGet, EdpSet, nullptr};
            *out_aux = d;
        }
        if (out_info != nullptr)
            *out_info = info;
        return pwm || aux;
    }
    return false;
}

void IntelBacklightReset()
{
    g_intel = IntelBacklightState{};
}

} // namespace duetos::drivers::video::backlight
