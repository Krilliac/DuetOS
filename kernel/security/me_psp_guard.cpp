#include "security/me_psp_guard.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "net/firewall.h"

namespace duetos::security
{

namespace
{

constinit FencedDevice g_devices[kMaxFencedDevices] = {};
constinit u32 g_count = 0;
constinit u64 g_refused_calls = 0;
constinit u64 g_refused_config_writes = 0;
constinit bool g_init_done = false;
constinit bool g_network_blocks_installed = false;
constinit bool g_activated = false;
constinit CsmeHardwarePosture g_csme_posture = {};
constinit AmdPspHardwarePosture g_amd_psp_posture = {};

constexpr u64 kPageMask = 0xFFFULL;

// Compute closed page-aligned bounds [out_first, out_last] covering `[phys, phys + bytes)`.
// Uses saturating end-byte math so near-2^64 physical addresses and sizes never
// wrap to 0 and bypass overlap detection.
void NormalizeClosedRange(u64 phys, u64 bytes, u64& out_first, u64& out_last)
{
    out_first = phys & ~kPageMask;
    if (bytes == 0)
    {
        out_last = out_first;
        return;
    }
    const u64 max_u64 = ~u64(0);
    const u64 raw_last = ((bytes - 1) <= (max_u64 - phys)) ? (phys + bytes - 1) : max_u64;
    out_last = raw_last | kPageMask;
}

// Compute inclusive-exclusive end-clamped size for stored page-aligned BARs.
void NormalizeRange(u64 phys, u64 bytes, u64& out_base, u64& out_size)
{
    out_base = phys & ~kPageMask;
    if (bytes == 0)
    {
        out_size = 0;
        return;
    }
    u64 first = 0;
    u64 last = 0;
    NormalizeClosedRange(phys, bytes, first, last);
    const u64 span_minus_1 = last - first;
    out_size = (span_minus_1 == ~u64(0)) ? ~u64(0) : (span_minus_1 + 1);
}

bool RangesOverlapClosed(u64 a_first, u64 a_last, u64 b_first, u64 b_last)
{
    return a_first <= b_last && b_first <= a_last;
}

// One firewall rule: drop everything matching (dir, proto, dst_port_lo..hi).
// Wildcard src/dst IP so the rule fires on every interface and
// every remote peer.
duetos::net::firewall::Rule MakeAmtDrop(duetos::net::firewall::Direction dir, duetos::net::firewall::Proto proto,
                                        u16 port_lo, u16 port_hi)
{
    using namespace duetos::net::firewall;
    Rule r{};
    r.active = true;
    r.dir = dir;
    r.proto = proto;
    r.src = Ipv4Prefix{duetos::net::Ipv4Address{{0, 0, 0, 0}}, 0};
    r.dst = Ipv4Prefix{duetos::net::Ipv4Address{{0, 0, 0, 0}}, 0};
    r.src_port = PortRange{0, 0xFFFF};
    r.dst_port = PortRange{port_lo, port_hi};
    r.action = Action::Deny;
    r.hits = 0;
    return r;
}

// Snapshot the firewall table and return true if a rule with
// the same (dir, proto, dst_port_lo, dst_port_hi, Deny) already
// exists — so MePspGuardActivate is idempotent across boot
// retries / re-init paths.
bool AmtRuleAlreadyPresent(duetos::net::firewall::Direction dir, duetos::net::firewall::Proto proto, u16 port_lo,
                           u16 port_hi)
{
    using namespace duetos::net::firewall;
    Rule snap[kFwMaxRules];
    const u32 n = FwSnapshot(snap, kFwMaxRules);
    for (u32 i = 0; i < n; ++i)
    {
        if (!snap[i].active)
            continue;
        if (snap[i].dir != dir)
            continue;
        if (snap[i].proto != proto)
            continue;
        if (snap[i].action != Action::Deny)
            continue;
        if (snap[i].dst_port.lo != port_lo)
            continue;
        if (snap[i].dst_port.hi != port_hi)
            continue;
        return true;
    }
    return false;
}

void SerialWriteHexU64(u64 v)
{
    arch::SerialWriteHex(v);
}

void EmitBootSummary()
{
    arch::SerialWrite("[me-psp] fenced=");
    SerialWriteHexU64(g_count);
    arch::SerialWrite(" devices");
    for (u32 i = 0; i < g_count; ++i)
    {
        const auto& d = g_devices[i];
        arch::SerialWrite(" [");
        arch::SerialWrite(CoProcessorTag(d.kind));
        arch::SerialWrite(" vendor=");
        SerialWriteHexU64(d.vendor_id);
        arch::SerialWrite(" device=");
        SerialWriteHexU64(d.device_id);
        arch::SerialWrite(" mmio=");
        SerialWriteHexU64(d.mmio_phys);
        arch::SerialWrite("..");
        SerialWriteHexU64(d.mmio_phys + d.mmio_size);
        arch::SerialWrite("]");
    }
    arch::SerialWrite("\n");
}

} // namespace

const char* CoProcessorTag(CoProcessor c)
{
    switch (c)
    {
    case CoProcessor::None:
        return "none";
    case CoProcessor::IntelMeCsme:
        return "intel-csme";
    case CoProcessor::IntelMeGsc:
        return "intel-gsc";
    case CoProcessor::IntelMeTxe:
        return "intel-txe";
    case CoProcessor::IntelMeSps:
        return "intel-sps";
    case CoProcessor::AmdPspCcp:
        return "amd-psp-ccp";
    case CoProcessor::AmdSmu:
        return "amd-smu";
    }
    return "?";
}

void MePspGuardInit()
{
    for (u32 i = 0; i < kMaxFencedDevices; ++i)
        g_devices[i] = FencedDevice{};
    g_count = 0;
    g_refused_calls = 0;
    g_refused_config_writes = 0;
    g_network_blocks_installed = false;
    g_activated = false;
    g_csme_posture = CsmeHardwarePosture{};
    g_amd_psp_posture = AmdPspHardwarePosture{};
    g_init_done = true;
}

u32 MePspGuardRegister(const FencedDevice& dev)
{
    if (!g_init_done)
        MePspGuardInit();

    if (g_count >= kMaxFencedDevices)
    {
        // Surface, don't silently drop — if the platform ever grows
        // past the static cap we'd otherwise miss a coprocessor.
        KLOG_WARN("security/me-psp", "fenced-device table full — coprocessor NOT fenced");
        arch::SerialWrite("[me-psp] WARN fenced table full — vendor=");
        SerialWriteHexU64(dev.vendor_id);
        arch::SerialWrite(" device=");
        SerialWriteHexU64(dev.device_id);
        arch::SerialWrite("\n");
        return kMaxFencedDevices;
    }

    FencedDevice copy = dev;
    if (copy.mmio_size != 0)
    {
        u64 base = 0;
        u64 size = 0;
        NormalizeRange(copy.mmio_phys, copy.mmio_size, base, size);
        copy.mmio_phys = base;
        copy.mmio_size = size;
    }
    copy.live = true;

    const u32 idx = g_count;
    g_devices[idx] = copy;
    ++g_count;

    // Loud sentinel: this is a real-world security-relevant event
    // (a privileged coprocessor was detected). Stays at WARN level
    // so it shows up in every default-level boot log.
    arch::SerialWrite("[me-psp] WARN fence registered kind=");
    arch::SerialWrite(CoProcessorTag(copy.kind));
    arch::SerialWrite(" vendor=");
    SerialWriteHexU64(copy.vendor_id);
    arch::SerialWrite(" device=");
    SerialWriteHexU64(copy.device_id);
    arch::SerialWrite(" bdf=");
    SerialWriteHexU64(copy.bus);
    arch::SerialWrite(":");
    SerialWriteHexU64(copy.device);
    arch::SerialWrite(".");
    SerialWriteHexU64(copy.function);
    arch::SerialWrite(" mmio=");
    SerialWriteHexU64(copy.mmio_phys);
    arch::SerialWrite("+");
    SerialWriteHexU64(copy.mmio_size);
    arch::SerialWrite("\n");

    KLOG_WARN("security/me-psp", "privileged coprocessor detected and fenced");
    return idx;
}

u32 MePspGuardCount()
{
    return g_count;
}

const FencedDevice& MePspGuardDevice(u32 index)
{
    KASSERT(index < g_count, "security/me-psp", "MePspGuardDevice index out of range");
    return g_devices[index];
}

bool MePspGuardIsForbiddenMmio(u64 phys, u64 bytes)
{
    if (!g_init_done || g_count == 0 || bytes == 0)
        return false;
    u64 q_first = 0;
    u64 q_last = 0;
    NormalizeClosedRange(phys, bytes, q_first, q_last);
    for (u32 i = 0; i < g_count; ++i)
    {
        const auto& d = g_devices[i];
        if (!d.live || d.mmio_size == 0)
            continue;
        const u64 max_u64 = ~u64(0);
        const u64 d_last = ((d.mmio_size - 1) <= (max_u64 - d.mmio_phys)) ? (d.mmio_phys + d.mmio_size - 1) : max_u64;
        if (RangesOverlapClosed(q_first, q_last, d.mmio_phys, d_last))
        {
            ++g_refused_calls;
            return true;
        }
    }
    return false;
}

bool MePspGuardIsForbiddenBdf(u8 bus, u8 device, u8 function)
{
    if (!g_init_done || g_count == 0)
        return false;
    for (u32 i = 0; i < g_count; ++i)
    {
        const auto& d = g_devices[i];
        if (!d.live)
            continue;
        if (d.bus == bus && d.device == device && d.function == function)
        {
            ++g_refused_config_writes;
            return true;
        }
    }
    return false;
}

u64 MePspGuardConfigWriteRefusalCount()
{
    return g_refused_config_writes;
}

u32 MePspGuardInstallNetworkBlocks()
{
    using namespace duetos::net::firewall;

    // AMT (Intel Active Management Technology) and the parallel
    // IPMI / RMCP+ surface AMD's DASH equivalents share. The
    // canonical port set:
    //   TCP 16992 — AMT web UI over HTTP
    //   TCP 16993 — AMT web UI over HTTPS
    //   TCP 16994 — AMT redirection / RAS (SOL / IDE-R)
    //   TCP 16995 — AMT redirection over TLS
    //   UDP 623   — RMCP (IPMI 1.5)        — also DMTF ASF
    //   TCP 623   — IPMI session encapsulation
    //   UDP 664   — RMCP+ (IPMI 2.0 secure)
    //   TCP 664   — secure ASF session
    //
    // NOT blocked here:
    //   TCP 5900   — also used by legitimate VNC; blocking would
    //                trip non-AMT workloads. AMT KVM riding on
    //                5900 is a niche profile we surface to the
    //                operator in the wiki rather than break.
    //   TCP 9971   — Intel Mesh Commander. Niche; surface in wiki.
    //
    // We block both Ingress AND Egress for symmetry: blocking
    // egress prevents an OS-side actor from initiating an AMT
    // dial-home; blocking ingress prevents external operators
    // from reaching AMT via the host stack.
    struct Port
    {
        Proto proto;
        u16 port;
    };
    constexpr Port kAmtPorts[] = {
        {Proto::Tcp, 16992}, {Proto::Tcp, 16993}, {Proto::Tcp, 16994}, {Proto::Tcp, 16995},
        {Proto::Udp, 623},   {Proto::Tcp, 623},   {Proto::Udp, 664},   {Proto::Tcp, 664},
    };

    constexpr Direction kDirs[] = {Direction::Ingress, Direction::Egress};

    u32 installed = 0;
    for (const Port& p : kAmtPorts)
    {
        for (Direction dir : kDirs)
        {
            if (AmtRuleAlreadyPresent(dir, p.proto, p.port, p.port))
                continue;
            Rule r = MakeAmtDrop(dir, p.proto, p.port, p.port);
            const u32 slot = FwAdd(r);
            if (slot == kFwMaxRules)
            {
                arch::SerialWrite("[me-psp] WARN firewall full — AMT rule NOT installed for port=");
                SerialWriteHexU64(p.port);
                arch::SerialWrite("\n");
                continue;
            }
            ++installed;
        }
    }
    g_network_blocks_installed = (installed > 0) || g_network_blocks_installed;
    return installed;
}

void MePspGuardActivate()
{
    if (!g_init_done)
        MePspGuardInit();

    const u32 fw_installed = MePspGuardInstallNetworkBlocks();
    g_activated = true;

    arch::SerialWrite("[me-psp] activated fenced=");
    SerialWriteHexU64(g_count);
    arch::SerialWrite(" fw_rules_new=");
    SerialWriteHexU64(fw_installed);
    arch::SerialWrite("\n");

    EmitBootSummary();

    if (g_count == 0)
    {
        KLOG_INFO("security/me-psp", "no privileged coprocessor detected on this platform");
    }
    else
    {
        KLOG_WARN("security/me-psp", "coprocessor(s) detected — host interfaces fenced, AMT ports blocked");
    }
}

u64 MePspGuardRefusalCount()
{
    return g_refused_calls;
}

const char* CsmeOperationModeName(CsmeOperationMode mode)
{
    switch (mode)
    {
    case CsmeOperationMode::Unavailable:
        return "unavailable";
    case CsmeOperationMode::Normal:
        return "normal";
    case CsmeOperationMode::HapDisabled:
        return "hap-disabled";
    case CsmeOperationMode::Recovery:
        return "recovery";
    case CsmeOperationMode::Manufacturing:
        return "manufacturing";
    case CsmeOperationMode::Debug:
        return "debug";
    case CsmeOperationMode::SecurityOverride:
        return "security-override";
    case CsmeOperationMode::Unknown:
        return "unknown";
    }
    return "?";
}

CsmeHardwarePosture DecodeIntelCsmePosture(u32 hfsts1, u32 hfsts2)
{
    CsmeHardwarePosture out{};
    out.raw_hfsts1 = hfsts1;
    out.raw_hfsts2 = hfsts2;

    // Unbacked / detached PCI config space reads all-1s or all-0s — fail closed.
    if (hfsts1 == 0xFFFFFFFFu || hfsts1 == 0x00000000u)
    {
        out.valid = false;
        out.mode = CsmeOperationMode::Unavailable;
        return out;
    }

    out.valid = true;
    out.working_state = static_cast<u8>(hfsts1 & kHfsts1WorkingStateMask);
    out.raw_operation_mode = static_cast<u8>((hfsts1 & kHfsts1OpModeMask) >> kHfsts1OpModeShift);
    out.error_code = static_cast<u8>((hfsts1 & kHfsts1ErrorCodeMask) >> kHfsts1ErrorCodeShift);
    out.reset_count = static_cast<u8>((hfsts1 & kHfsts1ResetCountMask) >> kHfsts1ResetCountShift);
    out.fw_init_complete = (hfsts1 & kHfsts1FwInitComplete) != 0u;
    out.manufacturing_mode = (hfsts1 & kHfsts1ManufacturingMode) != 0u;
    out.fpt_bad = (hfsts1 & kHfsts1FptBad) != 0u;
    out.bup_load_failure = (hfsts1 & kHfsts1BupLoadFailure) != 0u;
    out.flash_descriptor_override = (out.raw_operation_mode == kCsmeRawOpModeSecOverrideJumper) ||
                                    (out.raw_operation_mode == kCsmeRawOpModeSecOverrideMei);

    const bool hfsts2_valid = (hfsts2 != 0xFFFFFFFFu);
    if (hfsts2_valid)
    {
        out.boot_phase = static_cast<u8>((hfsts2 & kHfsts2PhaseMask) >> kHfsts2PhaseShift);
        out.nftp_load_failure = (hfsts2 & kHfsts2NftpLoadFailure) != 0u;
        out.recovery_forced = (hfsts2 & kHfsts2ForceBootRecovery) != 0u;
        out.power_gated = (hfsts2 & kHfsts2PowerGated) != 0u;
    }

    if (out.raw_operation_mode == kCsmeRawOpModeSoftTempDisable ||
        out.raw_operation_mode == kCsmeRawOpModeHapAltDisable || out.working_state == kCsmeWorkStateDisabled)
    {
        out.mode = CsmeOperationMode::HapDisabled;
    }
    else if (out.working_state == kCsmeWorkStateRecovery || out.recovery_forced || out.fpt_bad || out.bup_load_failure)
    {
        out.mode = CsmeOperationMode::Recovery;
    }
    else if (out.flash_descriptor_override)
    {
        out.mode = CsmeOperationMode::SecurityOverride;
    }
    else if (out.manufacturing_mode)
    {
        out.mode = CsmeOperationMode::Manufacturing;
    }
    else if (out.raw_operation_mode == kCsmeRawOpModeDebug || out.raw_operation_mode == kCsmeRawOpModeEnhancedDebug)
    {
        out.mode = CsmeOperationMode::Debug;
    }
    else if (out.raw_operation_mode == kCsmeRawOpModeNormal)
    {
        out.mode = CsmeOperationMode::Normal;
    }
    else
    {
        out.mode = CsmeOperationMode::Unknown;
    }

    return out;
}

const char* AmdPspModeName(AmdPspMode mode)
{
    switch (mode)
    {
    case AmdPspMode::Unavailable:
        return "unavailable";
    case AmdPspMode::Operational:
        return "operational";
    case AmdPspMode::Recovery:
        return "recovery";
    case AmdPspMode::Fault:
        return "fault";
    }
    return "?";
}

AmdPspHardwarePosture DecodeAmdPspPosture(u32 c2pmsg_status, u32 cpuid_8000001f_eax)
{
    AmdPspHardwarePosture out{};
    out.raw_c2pmsg_status = c2pmsg_status;
    out.raw_cpuid_8000001f_eax = cpuid_8000001f_eax;

    if (cpuid_8000001f_eax != 0xFFFFFFFFu)
    {
        out.sme_supported = (cpuid_8000001f_eax & kAmdCpuid8000001fSme) != 0u;
        out.sev_supported = (cpuid_8000001f_eax & kAmdCpuid8000001fSev) != 0u;
        out.sev_es_supported = (cpuid_8000001f_eax & kAmdCpuid8000001fSevEs) != 0u;
        out.sev_snp_supported = (cpuid_8000001f_eax & kAmdCpuid8000001fSevSnp) != 0u;
    }

    if (c2pmsg_status == 0xFFFFFFFFu || c2pmsg_status == 0x00000000u)
    {
        out.valid = false;
        out.mode = AmdPspMode::Unavailable;
        return out;
    }

    out.valid = true;
    out.status_code = static_cast<u16>(c2pmsg_status & kPspC2pMsgStatusMask);
    out.psp_ready = (c2pmsg_status & kPspC2pMsgReady) != 0u;
    out.recovery_mode = (c2pmsg_status & kPspC2pMsgRecovery) != 0u;
    out.platform_secure_boot = (c2pmsg_status & kPspC2pMsgFusedSecureBoot) != 0u;
    out.debug_locked = (c2pmsg_status & kPspC2pMsgDebugLockOn) != 0u;
    out.ftpm_enabled = (c2pmsg_status & kPspC2pMsgFtpmEnabled) != 0u;
    out.tsme_enabled = (c2pmsg_status & kPspC2pMsgTsmeEnabled) != 0u;
    out.rom_armor_enabled = (c2pmsg_status & kPspC2pMsgRomArmorEnabled) != 0u;

    if (out.recovery_mode)
    {
        out.mode = AmdPspMode::Recovery;
    }
    else if (!out.psp_ready || out.status_code != 0u)
    {
        out.mode = AmdPspMode::Fault;
    }
    else
    {
        out.mode = AmdPspMode::Operational;
    }
    return out;
}

void MePspGuardRecordCsmePosture(u32 hfsts1, u32 hfsts2)
{
    g_csme_posture = DecodeIntelCsmePosture(hfsts1, hfsts2);
}

void MePspGuardRecordAmdPspPosture(u32 c2pmsg_status, u32 cpuid_8000001f_eax)
{
    g_amd_psp_posture = DecodeAmdPspPosture(c2pmsg_status, cpuid_8000001f_eax);
}

CsmeHardwarePosture MePspGuardCsmePosture()
{
    return g_csme_posture;
}

AmdPspHardwarePosture MePspGuardAmdPspPosture()
{
    return g_amd_psp_posture;
}

void MePspGuardSelfTest()
{
    // Drive the policy module through a tight set of asserts. We
    // restore the global state at the end so this is safe to call
    // at boot even on a platform that has live ME/PSP devices.
    const u32 saved_count = g_count;
    const u64 saved_refused = g_refused_calls;

    // 1. Tag lookup table is fully populated for every enumerator.
    auto eq_tag = [](CoProcessor c, char first_char)
    {
        const char* t = CoProcessorTag(c);
        if (t == nullptr || t[0] != first_char)
        {
            arch::SerialWrite("[me-psp-selftest] FAIL tag-mismatch kind=");
            SerialWriteHexU64(static_cast<u64>(c));
            arch::SerialWrite("\n");
            core::PanicWithValue("security/me-psp", "tag lookup mismatch", static_cast<u64>(c));
        }
    };
    eq_tag(CoProcessor::None, 'n');
    eq_tag(CoProcessor::IntelMeCsme, 'i');
    eq_tag(CoProcessor::IntelMeGsc, 'i');
    eq_tag(CoProcessor::IntelMeTxe, 'i');
    eq_tag(CoProcessor::IntelMeSps, 'i');
    eq_tag(CoProcessor::AmdPspCcp, 'a');
    eq_tag(CoProcessor::AmdSmu, 'a');

    // 2. Forbidden-range check.
    //    Insert a synthetic fenced range at a high physical
    //    address that no real BAR could collide with, then
    //    drive overlap / no-overlap / adjacent cases.
    constexpr u64 kSynthBase = 0x0000F00DBA5E0000ULL;
    constexpr u64 kSynthSize = 0x1000ULL;
    if (g_count >= kMaxFencedDevices)
    {
        arch::SerialWrite("[me-psp-selftest] FAIL guard table full at selftest entry\n");
        core::PanicWithValue("security/me-psp", "selftest table full", g_count);
    }
    FencedDevice synth{};
    synth.live = true;
    synth.kind = CoProcessor::IntelMeCsme;
    synth.mmio_phys = kSynthBase;
    synth.mmio_size = kSynthSize;
    g_devices[g_count] = synth;
    const u32 synth_idx = g_count;
    ++g_count;

    auto fail = [](const char* what)
    {
        arch::SerialWrite("[me-psp-selftest] FAIL ");
        arch::SerialWrite(what);
        arch::SerialWrite("\n");
        core::PanicWithValue("security/me-psp", "selftest failure", 0);
    };

    const u64 refused_before = g_refused_calls;
    if (MePspGuardIsForbiddenMmio(kSynthBase, kSynthSize) != true)
        fail("exact-range not refused");
    if (MePspGuardIsForbiddenMmio(kSynthBase + 0x100, 0x10) != true)
        fail("interior not refused");
    if (MePspGuardIsForbiddenMmio(kSynthBase - kSynthSize, kSynthSize) != false)
        fail("non-overlap-low refused incorrectly");
    if (MePspGuardIsForbiddenMmio(kSynthBase + kSynthSize, kSynthSize) != false)
        fail("non-overlap-high refused incorrectly");
    // Adjacent-by-page should overlap because NormalizeRange page-aligns.
    if (MePspGuardIsForbiddenMmio(kSynthBase + kSynthSize - 1, 2) != true)
        fail("byte-spanning overlap not refused");

    if (g_refused_calls < refused_before + 3)
        fail("refusal counter did not increment");

    // 2b. Read-only CSME & AMD PSP hardware posture decoders.
    const CsmeHardwarePosture csme_norm =
        DecodeIntelCsmePosture(static_cast<u32>(kCsmeWorkStateNormal) | kHfsts1FwInitComplete, 0u);
    if (!csme_norm.valid || csme_norm.mode != CsmeOperationMode::Normal || !csme_norm.fw_init_complete)
        fail("csme normal decode mismatch");

    const CsmeHardwarePosture csme_hap =
        DecodeIntelCsmePosture(static_cast<u32>(kCsmeWorkStateDisabled) |
                                   (static_cast<u32>(kCsmeRawOpModeSoftTempDisable) << kHfsts1OpModeShift),
                               kHfsts2PowerGated);
    if (!csme_hap.valid || csme_hap.mode != CsmeOperationMode::HapDisabled || !csme_hap.power_gated)
        fail("csme hap decode mismatch");

    const CsmeHardwarePosture csme_absent = DecodeIntelCsmePosture(0xFFFFFFFFu, 0xFFFFFFFFu);
    if (csme_absent.valid || csme_absent.mode != CsmeOperationMode::Unavailable)
        fail("csme absent decode did not fail closed");

    const AmdPspHardwarePosture psp_ok =
        DecodeAmdPspPosture(kPspC2pMsgReady | kPspC2pMsgFusedSecureBoot | kPspC2pMsgFtpmEnabled,
                            kAmdCpuid8000001fSme | kAmdCpuid8000001fSev | kAmdCpuid8000001fSevSnp);
    if (!psp_ok.valid || psp_ok.mode != AmdPspMode::Operational || !psp_ok.ftpm_enabled || !psp_ok.sev_snp_supported)
        fail("amd psp operational decode mismatch");

    const AmdPspHardwarePosture psp_absent = DecodeAmdPspPosture(0xFFFFFFFFu, 0u);
    if (psp_absent.valid || psp_absent.mode != AmdPspMode::Unavailable)
        fail("amd psp absent decode did not fail closed");

    // 3. Tear synthetic entry down — restore exact pre-selftest state.
    g_devices[synth_idx] = FencedDevice{};
    g_count = saved_count;
    g_refused_calls = saved_refused;

    arch::SerialWrite("[me-psp-selftest] PASS (fenced=");
    SerialWriteHexU64(g_count);
    arch::SerialWrite(" refused=");
    SerialWriteHexU64(g_refused_calls);
    arch::SerialWrite(")\n");
}

} // namespace duetos::security
