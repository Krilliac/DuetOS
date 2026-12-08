/*
 * DuetOS — Intel HDA driver: implementation.
 *
 * See `hda.h` for v0 scope. The bring-up + codec walker code was
 * moved here verbatim from `audio.cpp`; the stream descriptor
 * arming code (`StreamArm`) is new.
 */

#include "drivers/audio/hda.h"

#include "drivers/audio/hda_jack.h"

#if defined(DUETOS_HOST_TEST)
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
#else
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/audio/hda_jack_inventory.h"
#include "drivers/pci/pci.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/paging.h"
#include "mm/zone.h"
#include "time/timekeeper.h"
#endif

namespace duetos::drivers::audio::hda
{

namespace
{

#if defined(DUETOS_HOST_TEST)
inline constexpr u32 kHdaJackInventoryCap = 32u;

struct HdaJackRecord
{
    bool live;
    u8 codec_slot;
    u8 pin_node;
    HdaPinConfigDefault config;
    bool jack_present_known;
    bool jack_present;
    u32 pin_caps;
};

struct HostJackInventory
{
    HdaJackRecord records[kHdaJackInventoryCap];
    u32 count;
};

constinit HostJackInventory g_host_jacks = {};

namespace mm
{
using PhysAddr = u64;
inline constexpr u64 kPageSize = 4096ULL;
enum class Zone : u8
{
    Dma32 = 0,
};
struct DmaBuffer
{
    void* virt;
    PhysAddr phys;
    u64 size;
};
inline ::duetos::core::Result<DmaBuffer> AllocDmaCoherent(u64, Zone)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}
inline void FreeDmaCoherent(const DmaBuffer&) {}
inline void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
inline void DmaSyncForCpu(const DmaBuffer&, u64, u64) {}
} // namespace mm

namespace arch
{
inline void Inb(u16) {}
inline void SerialWrite(const char*) {}
inline void SerialWriteHex(u64) {}
} // namespace arch

namespace pci
{
struct DeviceAddress
{
    u8 bus;
    u8 device;
    u8 function;
    u8 reserved;
};
inline u16 PciConfigRead16(const DeviceAddress&, u8)
{
    return 0u;
}
inline void PciConfigWrite32(const DeviceAddress&, u8, u32) {}
} // namespace pci

namespace time
{
constinit u64 g_host_ns = 0ULL;
inline u64 MonotonicNs()
{
    g_host_ns += 1000000ULL;
    return g_host_ns;
}
} // namespace time

#define KLOG_WARN(subsys, msg)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(subsys);                                                                                                \
        (void)(msg);                                                                                                   \
    } while (0)
#define KLOG_WARN_V(subsys, msg, val)                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(subsys);                                                                                                \
        (void)(msg);                                                                                                   \
        (void)(val);                                                                                                   \
    } while (0)
#define KLOG_DEBUG_V(subsys, msg, val)                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        (void)(subsys);                                                                                                \
        (void)(msg);                                                                                                   \
        (void)(val);                                                                                                   \
    } while (0)

void JackInvReset()
{
    for (u32 i = 0u; i < kHdaJackInventoryCap; ++i)
        g_host_jacks.records[i] = {};
    g_host_jacks.count = 0u;
}

bool JackInvRecord(u8 codec_slot, u8 pin_node, u32 config_default_raw)
{
    for (u32 i = 0u; i < kHdaJackInventoryCap; ++i)
    {
        if (g_host_jacks.records[i].live && g_host_jacks.records[i].codec_slot == codec_slot &&
            g_host_jacks.records[i].pin_node == pin_node)
        {
            g_host_jacks.records[i].config = HdaDecodePinConfigDefaultPure(config_default_raw);
            g_host_jacks.records[i].jack_present_known = false;
            g_host_jacks.records[i].jack_present = false;
            g_host_jacks.records[i].pin_caps = 0u;
            return true;
        }
    }
    for (u32 i = 0u; i < kHdaJackInventoryCap; ++i)
    {
        if (!g_host_jacks.records[i].live)
        {
            g_host_jacks.records[i] = {};
            g_host_jacks.records[i].live = true;
            g_host_jacks.records[i].codec_slot = codec_slot;
            g_host_jacks.records[i].pin_node = pin_node;
            g_host_jacks.records[i].config = HdaDecodePinConfigDefaultPure(config_default_raw);
            ++g_host_jacks.count;
            return true;
        }
    }
    return false;
}

void JackInvStampPinCaps(u8 codec_slot, u8 pin_node, u32 pin_caps)
{
    for (u32 i = 0u; i < kHdaJackInventoryCap; ++i)
    {
        if (g_host_jacks.records[i].live && g_host_jacks.records[i].codec_slot == codec_slot &&
            g_host_jacks.records[i].pin_node == pin_node)
        {
            g_host_jacks.records[i].pin_caps = pin_caps;
            return;
        }
    }
}

void JackInvStampPresence(u8 codec_slot, u8 pin_node, u32 pin_sense_response)
{
    for (u32 i = 0u; i < kHdaJackInventoryCap; ++i)
    {
        if (g_host_jacks.records[i].live && g_host_jacks.records[i].codec_slot == codec_slot &&
            g_host_jacks.records[i].pin_node == pin_node)
        {
            g_host_jacks.records[i].jack_present_known = true;
            g_host_jacks.records[i].jack_present = HdaJackPresent(pin_sense_response);
            return;
        }
    }
}

u32 JackInvCount()
{
    return g_host_jacks.count;
}

bool JackInvRead(u32 index, HdaJackRecord* out)
{
    if (out == nullptr || index >= g_host_jacks.count)
        return false;
    u32 seen = 0u;
    for (u32 i = 0u; i < kHdaJackInventoryCap; ++i)
    {
        if (!g_host_jacks.records[i].live)
            continue;
        if (seen == index)
        {
            *out = g_host_jacks.records[i];
            return true;
        }
        ++seen;
    }
    return false;
}

bool JackInvFindByCodecPin(u8 codec_slot, u8 pin_node, HdaJackRecord* out)
{
    if (out == nullptr)
        return false;
    for (u32 i = 0u; i < kHdaJackInventoryCap; ++i)
    {
        if (g_host_jacks.records[i].live && g_host_jacks.records[i].codec_slot == codec_slot &&
            g_host_jacks.records[i].pin_node == pin_node)
        {
            *out = g_host_jacks.records[i];
            return true;
        }
    }
    return false;
}

HdaPinConfigDefault DecodePinCfg(u32 raw)
{
    return HdaDecodePinConfigDefaultPure(raw);
}

void LogPinCfg(u8, u8, const HdaPinConfigDefault&) {}

u64 DiscoveredControllerCount()
{
    return 0ULL;
}

AudioControllerInfo DiscoveredController(u64)
{
    return AudioControllerInfo{};
}

void LogBringUpInfo(u64, u32) {}

void SelfTestFail(const char*, u64) {}

#else

void JackInvReset()
{
    HdaJackInventoryReset();
}

bool JackInvRecord(u8 codec_slot, u8 pin_node, u32 config_default_raw)
{
    return HdaJackInventoryRecord(codec_slot, pin_node, config_default_raw);
}

void JackInvStampPinCaps(u8 codec_slot, u8 pin_node, u32 pin_caps)
{
    HdaJackInventoryStampPinCaps(codec_slot, pin_node, pin_caps);
}

void JackInvStampPresence(u8 codec_slot, u8 pin_node, u32 pin_sense_response)
{
    HdaJackInventoryStampPresence(codec_slot, pin_node, pin_sense_response);
}

u32 JackInvCount()
{
    return HdaJackInventoryCount();
}

bool JackInvRead(u32 index, HdaJackRecord* out)
{
    return HdaJackInventoryRead(index, out);
}

bool JackInvFindByCodecPin(u8 codec_slot, u8 pin_node, HdaJackRecord* out)
{
    return HdaJackInventoryFindByCodecPin(codec_slot, pin_node, out);
}

HdaPinConfigDefault DecodePinCfg(u32 raw)
{
    return HdaDecodePinConfigDefault(raw);
}

void LogPinCfg(u8 codec, u8 pin_node, const HdaPinConfigDefault& cfg)
{
    HdaPinConfigDefaultLog(codec, pin_node, cfg);
}

u64 DiscoveredControllerCount()
{
    return AudioControllerCount();
}

AudioControllerInfo DiscoveredController(u64 index)
{
    return AudioController(index);
}

void LogBringUpInfo(u64 rings_phys, u32 codecs_responded)
{
    core::LogWith2Values(core::LogLevel::Info, "drivers/audio", "  hda bring-up", "rings_phys", rings_phys,
                         "codecs_responded", codecs_responded);
}

void SelfTestFail(const char* msg, u64 value)
{
    core::PanicWithValue("drivers/audio/hda", msg, value);
}

#endif

inline void CpuPause()
{
#if defined(_MSC_VER) && !defined(__clang__)
    _mm_pause();
#elif defined(__x86_64__) || defined(__i386__)
    asm volatile("pause" ::: "memory");
#endif
}

constinit HdaVerbTransportFn g_verb_transport = nullptr;
constinit void* g_verb_transport_ctx = nullptr;

// ----------------------------------------------------------------------------
// Register offsets and bit fields. See HDA spec §3.3 (controller
// registers) and §3.4 (stream descriptor block).
// ----------------------------------------------------------------------------

// Global control / capability registers.
constexpr u64 kHdaRegGcap = 0x00;
constexpr u64 kHdaRegGctl = 0x08;
constexpr u64 kHdaRegStatests = 0x0E;
constexpr u64 kHdaRegRirbwp = 0x58;

// CORB / RIRB.
constexpr u64 kHdaRegCorblbase = 0x40;
constexpr u64 kHdaRegCorbubase = 0x44;
constexpr u64 kHdaRegCorbwp = 0x48;
constexpr u64 kHdaRegCorbrp = 0x4A;
constexpr u64 kHdaRegCorbctl = 0x4C;
constexpr u64 kHdaRegCorbsize = 0x4E;
constexpr u64 kHdaRegRirblbase = 0x50;
constexpr u64 kHdaRegRirbubase = 0x54;
constexpr u64 kHdaRegRintcnt = 0x5A;
constexpr u64 kHdaRegRirbctl = 0x5C;
constexpr u64 kHdaRegRirbsts = 0x5D;
constexpr u64 kHdaRegRirbsize = 0x5E;

// Immediate Command Interface (HDA spec §3.4.3). The single-verb
// fallback used when the CORB/RIRB DMA engine isn't advancing
// (QEMU's intel-hda only runs the CORB engine once; this is also
// Linux's `single_cmd` path and is implemented by virtually every
// real Intel/AMD HDA controller).
constexpr u64 kHdaRegIcoi = 0x60;    // Immediate Command Output (32-bit)
constexpr u64 kHdaRegIcii = 0x64;    // Immediate Command Input  (32-bit)
constexpr u64 kHdaRegIcis = 0x68;    // Immediate Command Status (16-bit)
constexpr u16 kHdaIcisIcb = 1u << 0; // Immediate Command Busy
constexpr u16 kHdaIcisIrv = 1u << 1; // Immediate Result Valid

// DMA Position Buffer base registers (HDA spec §3.3.26-27).
constexpr u64 kHdaRegDplbase = kHdaRegDplbaseOffset; // 0x70
constexpr u64 kHdaRegDpubase = kHdaRegDpubaseOffset; // 0x74

constexpr u32 kHdaGctlCrst = 1u << 0;
constexpr u8 kHdaCorbctlRun = 1u << 1;
constexpr u8 kHdaRirbctlDmaen = 1u << 1;
constexpr u8 kHdaSizeSel256 = 0x02;
constexpr u16 kHdaCorbrpRst = 1u << 15;
constexpr u16 kHdaRirbwpRst = 1u << 15;

// Per-stream descriptor offsets. Each SD lives in a 0x20-byte
// block starting at MMIO 0x80. SD0 is at 0x80; SDn is at
// 0x80 + n*0x20.
constexpr u64 kHdaSdBase = 0x80;
constexpr u64 kHdaSdStride = 0x20;
constexpr u64 kHdaSdRegCtl = 0x00;    // 3 bytes (CTL[0..23])
constexpr u64 kHdaSdRegLpib = 0x04;   // 4 bytes — Link Position In Buffer (RO)
constexpr u64 kHdaSdRegCbl = 0x08;    // 4 bytes — Cyclic Buffer Length
constexpr u64 kHdaSdRegLvi = 0x0C;    // 2 bytes — Last Valid Index
constexpr u64 kHdaSdRegFormat = 0x12; // 2 bytes
constexpr u64 kHdaSdRegBdlPl = 0x18;  // 4 bytes — BDL phys low
constexpr u64 kHdaSdRegBdlPu = 0x1C;  // 4 bytes — BDL phys high

// Stream descriptor CTL bits (24-bit field, low byte). SRST
// resets the descriptor; RUN starts the DMA engine pulling from
// the BDL into the link. StreamArm() programs SRST + BDL pointer
// + CBL/LVI/FORMAT + the stream tag, leaving RUN clear; StreamRun()
// flips RUN once the caller's BDL points at real buffer pages.
// STS (interrupt/error status) and FIFOD bits are not consumed
// yet; StreamPosition() reads the DMA Position Buffer (DPLBASE/
// DPUBASE) with fallback to SD_LPIB.
constexpr u8 kHdaSdCtlSrst = 1u << 0; // Stream reset
constexpr u8 kHdaSdCtlRun = 1u << 1;  // Stream run

constexpr u32 kHdaVerbGetParameter = 0xF00u;
constexpr u32 kHdaVerbGetConnListEntry = 0xF02u;
constexpr u8 kHdaParamVendorId = 0x00u;
constexpr u8 kHdaParamRevisionId = 0x02u;
constexpr u8 kHdaParamSubordinateNodeCount = 0x04u;
constexpr u8 kHdaParamFunctionGroupType = 0x05u;
constexpr u8 kHdaParamAudioWidgetCaps = 0x09u;
constexpr u8 kHdaParamAmpCapsInput = 0x0Du;
constexpr u8 kHdaParamConnListLength = 0x0Eu;
constexpr u8 kHdaParamAmpCapsOutput = 0x12u;
constexpr u32 kHdaWidgetCapInAmp = 1u << 1;
constexpr u32 kHdaWidgetCapOutAmp = 1u << 2;
constexpr u32 kHdaWidgetCapConnList = 1u << 8;
constexpr u32 kHdaWidgetAudioOutput = 0x0;
constexpr u32 kHdaWidgetAudioInput = 0x1;
constexpr u32 kHdaWidgetPinComplex = 0x4;
constexpr u32 kHdaFunctionGroupAudio = 0x01;
constexpr u32 kHdaFunctionGroupModem = 0x02;

constexpr u64 kHdaCorbOffset = 0;
constexpr u64 kHdaRirbOffset = kHdaCorbBytes;
// Place the 256-byte DMA Position Buffer at 0xC00 inside the 4 KiB DMA32
// scratch page (1024-byte aligned, satisfying HDA's 128-byte requirement).
constexpr u64 kHdaPosBufOffset = kHdaRirbOffset + kHdaRirbBytes;
constexpr u64 kHdaScratchBytes = mm::kPageSize;
static_assert((kHdaPosBufOffset & 0x7Fu) == 0, "HDA DMA position buffer must be 128-byte aligned");
static_assert(kHdaPosBufOffset + kHdaPosBufBytes <= kHdaScratchBytes, "HDA posbuf must fit inside scratch DMA page");

// ----------------------------------------------------------------------------
// MMIO accessor helpers. Read-only on null `mmio_virt` returns 0;
// writes silently no-op so an unmapped controller never faults.
// ----------------------------------------------------------------------------
u8 Mmio8(const AudioControllerInfo& a, u64 offset)
{
    if (a.mmio_virt == nullptr)
        return 0;
    return *reinterpret_cast<volatile u8*>(static_cast<u8*>(a.mmio_virt) + offset);
}
u16 Mmio16(const AudioControllerInfo& a, u64 offset)
{
    if (a.mmio_virt == nullptr)
        return 0;
    return *reinterpret_cast<volatile u16*>(static_cast<u8*>(a.mmio_virt) + offset);
}
u32 Mmio32(const AudioControllerInfo& a, u64 offset)
{
    if (a.mmio_virt == nullptr)
        return 0;
    return *reinterpret_cast<volatile u32*>(static_cast<u8*>(a.mmio_virt) + offset);
}
void Mmio8Write(const AudioControllerInfo& a, u64 offset, u8 v)
{
    if (a.mmio_virt == nullptr)
        return;
    *reinterpret_cast<volatile u8*>(static_cast<u8*>(a.mmio_virt) + offset) = v;
}
void Mmio16Write(const AudioControllerInfo& a, u64 offset, u16 v)
{
    if (a.mmio_virt == nullptr)
        return;
    *reinterpret_cast<volatile u16*>(static_cast<u8*>(a.mmio_virt) + offset) = v;
}
void Mmio32Write(const AudioControllerInfo& a, u64 offset, u32 v)
{
    if (a.mmio_virt == nullptr)
        return;
    *reinterpret_cast<volatile u32*>(static_cast<u8*>(a.mmio_virt) + offset) = v;
}

u32 EncodeVerb(u8 codec, u8 node, u32 verb12, u8 data8)
{
    return (static_cast<u32>(codec) << 28) | (static_cast<u32>(node) << 20) | ((verb12 & 0xFFFu) << 8) | data8;
}

// 4-bit-verb / 16-bit-payload encoder. HDA spec §7.3.1: the verb
// id occupies bits 19:16 and the payload occupies bits 15:0.
// Used for SET_CONVERTER_FORMAT (verb 0x2), SET_AMP_GAIN_MUTE
// (verb 0x3), and any other verb whose payload exceeds 8 bits.
// Callers pass verb12 in the same 0x2NN / 0x3NN form they use
// for the 12-bit shape; we extract the high nibble.
u32 EncodeVerb16(u8 codec, u8 node, u32 verb12, u16 payload16)
{
    return (static_cast<u32>(codec) << 28) | (static_cast<u32>(node) << 20) |
           ((static_cast<u32>(verb12) & 0xF00u) << 8) | static_cast<u32>(payload16);
}

// HDA stream FORMAT register layout (HDA spec §3.7.1 / §7.2.5):
//   bits 14    = Sample-base rate (1 = 44.1 kHz, 0 = 48 kHz)
//   bits 13:11 = Base-rate multiplier (×1, ×2, ×3, ×4)
//   bits 10:8  = Base-rate divisor (÷1, ÷2, ÷3, ÷4, ÷5, ÷6, ÷7, ÷8)
//   bits 6:4   = Bits per sample (0=8, 1=16, 2=20, 3=24, 4=32)
//   bits 3:0   = Number of channels - 1
u16 EncodeFormat(const StreamFormat& fmt)
{
    u16 v = static_cast<u16>((fmt.channels == 0u ? 0u : static_cast<u32>(fmt.channels - 1u)) & 0xFu);

    u16 bps_field = 0u;
    switch (fmt.bits_per_sample)
    {
    case 8u:
        bps_field = 0u;
        break;
    case 16u:
        bps_field = 1u;
        break;
    case 20u:
        bps_field = 2u;
        break;
    case 24u:
        bps_field = 3u;
        break;
    case 32u:
        bps_field = 4u;
        break;
    default:
        bps_field = 1u;
        break;
    }
    v = static_cast<u16>(v | (bps_field << 4u));

    // 48 kHz multiples take base=0; 44.1 kHz multiples take base=1.
    // Supports all 7 CEA-861 LPCM rates (32k..192k); anything else falls back
    // to 48 kHz.
    u16 base = 0u;
    u16 mult = 0u;
    u16 div = 0u;
    switch (fmt.sample_rate)
    {
    case 32000u:
        // 48 kHz * 2 / 3 = 32 kHz
        base = 0u;
        mult = 1u;
        div = 2u;
        break;
    case 48000u:
        base = 0u;
        mult = 0u;
        div = 0u;
        break;
    case 96000u:
        base = 0u;
        mult = 1u;
        div = 0u;
        break;
    case 192000u:
        base = 0u;
        mult = 3u;
        div = 0u;
        break;
    case 44100u:
        base = 1u;
        mult = 0u;
        div = 0u;
        break;
    case 88200u:
        base = 1u;
        mult = 1u;
        div = 0u;
        break;
    case 176400u:
        base = 1u;
        mult = 3u;
        div = 0u;
        break;
    default:
        base = 0u;
        mult = 0u;
        div = 0u;
        break;
    }
    v = static_cast<u16>(v | (base << 14u) | (mult << 11u) | (div << 8u));
    return v;
}

// One global HDA bring-up state — only one HDA controller is
// expected on consumer hardware. Multi-controller systems would
// need this to become a per-controller record.
struct HdaState
{
    AudioControllerInfo controller;
    mm::DmaBuffer dma;
    bool live;
    bool use_ici; // sticky: CORB/RIRB stalled, use Immediate Command IF
    bool last_verb_timed_out;
    u16 corb_wp;
    u32 codec_vendor[15];
    u8 codec_afg_node[15];
    bool codec_is_hdmi[15];
    u32 codec_dac_count[15];
    u8 codec_first_dac_node[15];
    u32 codec_adc_count[15];
    u8 codec_first_adc_node[15];
    u32 codec_pin_count[15];
    u32 codec_amp_widget_count[15];
    u32 codec_conn_total[15];
    u32 codec_conn_widgets_read[15];
    HdaHdmiEndpointInfo hdmi_pins[kHdaMaxHdmiPins];
    u32 hdmi_pin_count;
    bool brought_up;
    u8 input_stream_count;  // ISS field of GCAP
    u8 output_stream_count; // OSS field of GCAP
    u32 streams_armed;
    // Per-SD bitmap of slots currently armed by StreamArm.
    // Size must match ISS+OSS+BSS upper bound (15+15+30 = 60);
    // a 64-bit mask is the cleanest fit.
    u64 armed_mask;
    bool posbuf_enabled;
    u32 sd_cbl[kHdaPosBufMaxStreams];
};
constinit HdaState g = {};

void ClearHdmiPinEldCache(HdaHdmiEndpointInfo* rec)
{
    if (rec == nullptr)
        return;
    rec->eld = {};
    rec->eld_parsed = false;
    rec->max_lpcm_channels = 0u;
    rec->best_lpcm_rate_hz = 0u;
}

void RecordHdmiPinSense(u8 codec_slot, u8 pin_node, HdaDefaultDevice dev, u32 raw_sense)
{
    const HdaPinSenseStatus ps = HdaDecodePinSense(raw_sense, /*is_digital_pin=*/true);
    for (u32 i = 0u; i < g.hdmi_pin_count && i < kHdaMaxHdmiPins; ++i)
    {
        if (g.hdmi_pins[i].live && g.hdmi_pins[i].codec_slot == codec_slot && g.hdmi_pins[i].pin_node == pin_node)
        {
            g.hdmi_pins[i].presence_detect = ps.presence_detect;
            g.hdmi_pins[i].eld_valid = ps.eld_valid;
            g.hdmi_pins[i].device = dev;
            if (!ps.presence_detect || !ps.eld_valid)
                ClearHdmiPinEldCache(&g.hdmi_pins[i]);
            return;
        }
    }
    if (g.hdmi_pin_count >= kHdaMaxHdmiPins)
        return;
    HdaHdmiEndpointInfo& rec = g.hdmi_pins[g.hdmi_pin_count++];
    rec = {};
    rec.live = true;
    rec.codec_slot = codec_slot;
    rec.pin_node = pin_node;
    rec.dac_node = 0u;
    rec.unsol_tag = static_cast<u8>(pin_node & kHdaUnsolTagMask);
    rec.presence_detect = ps.presence_detect;
    rec.eld_valid = ps.eld_valid;
    rec.device = dev;
}

bool LookupHdmiPinEldValid(u8 codec_slot, u8 pin_node)
{
    for (u32 i = 0u; i < g.hdmi_pin_count && i < kHdaMaxHdmiPins; ++i)
    {
        if (g.hdmi_pins[i].live && g.hdmi_pins[i].codec_slot == codec_slot && g.hdmi_pins[i].pin_node == pin_node)
            return g.hdmi_pins[i].eld_valid;
    }
    return false;
}

const char* WidgetTypeName(u32 type_code)
{
    switch (type_code)
    {
    case kHdaWidgetAudioOutput:
        return "audio-output";
    case kHdaWidgetAudioInput:
        return "audio-input";
    case kHdaWidgetPinComplex:
        return "pin-complex";
    default:
        return "other";
    }
}

void WalkCodec(const AudioControllerInfo& a, u8 slot);

} // namespace

namespace
{

// Per-verb response timeout. QEMU's intel-hda processes the CORB
// from a controller transfer that is NOT synchronous with the
// CORBWP MMIO write — the response can land tens of microseconds to
// a millisecond later. The old fixed 1024-`pause` bound (a few µs
// on TCG) timed out for every verb after the first warm one, which
// is why the codec walker read SubordinateNodeCount == 0. A
// monotonic-clock deadline is correct regardless of host speed.
constexpr u64 kHdaVerbTimeoutNs = 20ULL * 1000 * 1000; // 20 ms
constexpr u64 kHdaStatestsWaitNs = 2ULL * 1000 * 1000; // 2 ms (spec >= 521 us)
constexpr u32 kHdaMaxCodecConsecutiveTimeouts = 4u;

const AudioControllerInfo& ActiveCtrl(const AudioControllerInfo& a)
{
    if (g.live && g.controller.mmio_virt != nullptr)
        return g.controller;
    return a;
}

bool SameControllerBdf(const AudioControllerInfo& lhs, const AudioControllerInfo& rhs)
{
    return lhs.bus == rhs.bus && lhs.device == rhs.device && lhs.function == rhs.function &&
           lhs.vendor_id == rhs.vendor_id && lhs.device_id == rhs.device_id;
}

// Immediate Command Interface single-verb roundtrip (HDA §3.4.3).
// Synchronous: write ICOI, set ICS.ICB, poll ICB clear + IRV set,
// read ICII. Returns the response, or 0 on timeout. This is the
// real-hardware-valid fallback (≈ Linux's `single_cmd`) for when
// the CORB/RIRB DMA engine doesn't advance.
u32 IciDispatch(const AudioControllerInfo& a, u32 verb)
{
    g.last_verb_timed_out = false;
    const u64 idle_deadline = time::MonotonicNs() + kHdaVerbTimeoutNs;
    while ((Mmio16(a, kHdaRegIcis) & kHdaIcisIcb) != 0)
    {
        if (time::MonotonicNs() >= idle_deadline)
        {
            g.last_verb_timed_out = true;
            return 0;
        }
        arch::Inb(0x80);
    }
    // Clear a stale Immediate-Result-Valid (write-1-to-clear) so we
    // observe THIS command's completion, then issue.
    Mmio16Write(a, kHdaRegIcis, kHdaIcisIrv);
    Mmio32Write(a, kHdaRegIcoi, verb);
    Mmio16Write(a, kHdaRegIcis, kHdaIcisIcb);

    const u64 deadline = time::MonotonicNs() + kHdaVerbTimeoutNs;
    for (;;)
    {
        const u16 ics = Mmio16(a, kHdaRegIcis);
        if ((ics & kHdaIcisIcb) == 0 && (ics & kHdaIcisIrv) != 0)
        {
            const u32 resp = Mmio32(a, kHdaRegIcii);
            Mmio16Write(a, kHdaRegIcis, kHdaIcisIrv); // ack IRV
            return resp;
        }
        if (time::MonotonicNs() >= deadline)
        {
            g.last_verb_timed_out = true;
            return 0;
        }
        arch::Inb(0x80);
        CpuPause();
    }
}

// Shared verb dispatch. Primary path is CORB/RIRB DMA (what real
// hardware prefers). If the CORB engine doesn't advance the RIRB
// within the deadline — QEMU's intel-hda runs the CORB engine only
// once (verified: CORBRP freezes at 1 while CORBWP advances and
// CORBCTL.RUN stays set) — we latch a sticky `use_ici` and serve
// this and all future verbs through the Immediate Command
// Interface. Mirrors Linux's CORB→single_cmd fallback.
u32 DispatchVerb(const AudioControllerInfo& a, u32 verb)
{
    if (g_verb_transport != nullptr)
    {
        bool timed_out = false;
        const u32 resp = g_verb_transport(g_verb_transport_ctx, verb, &timed_out);
        g.last_verb_timed_out = timed_out;
        return resp;
    }
    if (!g.live)
    {
        g.last_verb_timed_out = true;
        return 0;
    }
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    g.last_verb_timed_out = false;
    if (g.use_ici)
        return IciDispatch(ctrl, verb);

    auto* corb = static_cast<volatile u32*>(g.dma.virt) + (kHdaCorbOffset / sizeof(u32));
    auto* rirb = reinterpret_cast<volatile u64*>(static_cast<u8*>(g.dma.virt) + kHdaRirbOffset);

    const u16 rirb_wp_before = static_cast<u16>(Mmio16(ctrl, kHdaRegRirbwp) & 0xFFu);
    g.corb_wp = static_cast<u16>((static_cast<u32>(g.corb_wp) + 1u) % kHdaCorbEntries);
    corb[g.corb_wp] = verb;
    mm::DmaSyncForDevice(g.dma, kHdaCorbOffset, kHdaCorbBytes);
    Mmio16Write(ctrl, kHdaRegCorbwp, g.corb_wp);

    const u64 deadline = time::MonotonicNs() + kHdaVerbTimeoutNs;
    for (;;)
    {
        const u16 rirb_wp_now = static_cast<u16>(Mmio16(ctrl, kHdaRegRirbwp) & 0xFFu);
        if (rirb_wp_now != rirb_wp_before)
        {
            mm::DmaSyncForCpu(g.dma, kHdaRirbOffset, kHdaRirbBytes);
            return static_cast<u32>(rirb[rirb_wp_now] & 0xFFFFFFFFu);
        }
        if (time::MonotonicNs() >= deadline)
        {
            // One-time, kept (gated) diagnostic — the CORB stall
            // fingerprint a future regression in this area needs.
            g.use_ici = true;
            KLOG_WARN_V("drivers/audio/hda", "CORB/RIRB stalled — switching to Immediate Command IF; verb", verb);
            KLOG_DEBUG_V("drivers/audio/hda", "  CORBWP", Mmio16(ctrl, kHdaRegCorbwp) & 0xFFu);
            KLOG_DEBUG_V("drivers/audio/hda", "  CORBRP", Mmio16(ctrl, kHdaRegCorbrp) & 0xFFu);
            KLOG_DEBUG_V("drivers/audio/hda", "  CORBCTL", Mmio8(ctrl, kHdaRegCorbctl));
            KLOG_DEBUG_V("drivers/audio/hda", "  RIRBSTS", Mmio8(ctrl, kHdaRegRirbsts));
            return IciDispatch(ctrl, verb);
        }
        arch::Inb(0x80); // ~1 µs IO-port delay so QEMU advances time
        CpuPause();
    }
}

u32 IssueVerbRawAndPoll(const AudioControllerInfo& a, u32 verb)
{
    return DispatchVerb(a, verb);
}

} // namespace

u32 IssueVerbAndPoll(const AudioControllerInfo& a, u8 codec, u8 node, u32 verb12, u8 data8)
{
    return DispatchVerb(a, EncodeVerb(codec, node, verb12, data8));
}

namespace
{

void WalkCodec(const AudioControllerInfo& a, u8 slot)
{
    const HdaCodecQuirkEntry quirk = HdaLookupCodecQuirk(g.codec_vendor[slot]);
    g.codec_is_hdmi[slot] = quirk.is_hdmi_dp_codec;

    const u32 root_subordinates = IssueVerbAndPoll(a, slot, 0, kHdaVerbGetParameter, kHdaParamSubordinateNodeCount);
    if (g.last_verb_timed_out)
    {
        KLOG_WARN_V("drivers/audio/hda", "codec root subordinate query timed out — skipping slot", slot);
        return;
    }
    const u32 fg_start = (root_subordinates >> 16) & 0xFFu;
    const u32 fg_count = root_subordinates & 0xFFu;

    arch::SerialWrite("[hda]   slot=");
    arch::SerialWriteHex(slot);
    arch::SerialWrite(" codec=\"");
    arch::SerialWrite(quirk.name);
    arch::SerialWrite(quirk.is_hdmi_dp_codec ? "\" (gpu-hdmi/dp)" : "\" (analog)");
    arch::SerialWrite(" function-groups: start=");
    arch::SerialWriteHex(fg_start);
    arch::SerialWrite(" count=");
    arch::SerialWriteHex(fg_count);
    arch::SerialWrite("\n");

    if (fg_count == 0 || fg_start == 0)
        return;

    u32 dac = 0;
    u8 first_dac_node = 0;
    u32 adc = 0;
    u8 first_adc_node = 0;
    u32 pin = 0;
    u32 amp_widgets = 0;
    u32 conn_total = 0;
    u32 conn_widgets_read = 0;
    u32 consecutive_timeouts = 0;
    const u32 fg_walk_limit = (fg_count > 4) ? 4 : fg_count;
    for (u32 fg_idx = 0; fg_idx < fg_walk_limit; ++fg_idx)
    {
        const u8 fg_node = static_cast<u8>(fg_start + fg_idx);
        const u32 fg_type = IssueVerbAndPoll(a, slot, fg_node, kHdaVerbGetParameter, kHdaParamFunctionGroupType);
        if (g.last_verb_timed_out)
        {
            if (++consecutive_timeouts >= kHdaMaxCodecConsecutiveTimeouts)
            {
                KLOG_WARN_V("drivers/audio/hda", "codec timed out repeatedly during FG walk — aborting slot", slot);
                break;
            }
            continue;
        }
        consecutive_timeouts = 0;

        const u32 fg_type_code = fg_type & 0x7Fu;
        arch::SerialWrite("[hda]     fg node=");
        arch::SerialWriteHex(fg_node);
        arch::SerialWrite(" type=");
        arch::SerialWriteHex(fg_type_code);
        if (fg_type_code == kHdaFunctionGroupAudio)
            arch::SerialWrite(" (audio)");
        else if (fg_type_code == kHdaFunctionGroupModem)
            arch::SerialWrite(" (modem)");
        arch::SerialWrite("\n");

        if (fg_type_code != kHdaFunctionGroupAudio)
            continue;

        if (g.codec_afg_node[slot] == 0)
            g.codec_afg_node[slot] = fg_node;

        // Bring the Audio Function Group to D0 before inspecting pin sense or
        // capabilities on real Realtek/Conexant/Cirrus analog codecs.
        if ((quirk.flags & kHdaQuirkPowerUpD0) != 0u && !quirk.is_hdmi_dp_codec)
            (void)IssueVerbAndPoll(a, slot, fg_node, kHdaVerbSetPowerState, kHdaPowerStateD0);

        const u32 fg_subnodes = IssueVerbAndPoll(a, slot, fg_node, kHdaVerbGetParameter, kHdaParamSubordinateNodeCount);
        if (g.last_verb_timed_out)
        {
            KLOG_WARN_V("drivers/audio/hda", "AFG subordinate query timed out — skipping slot", slot);
            break;
        }
        const u32 widget_start = (fg_subnodes >> 16) & 0xFFu;
        const u32 widget_count = fg_subnodes & 0xFFu;
        const u32 widget_walk_limit = (widget_count > 64) ? 64 : widget_count;
        for (u32 w_idx = 0; w_idx < widget_walk_limit; ++w_idx)
        {
            const u8 widget_node = static_cast<u8>(widget_start + w_idx);
            const u32 caps = IssueVerbAndPoll(a, slot, widget_node, kHdaVerbGetParameter, kHdaParamAudioWidgetCaps);
            if (g.last_verb_timed_out)
            {
                if (++consecutive_timeouts >= kHdaMaxCodecConsecutiveTimeouts)
                {
                    KLOG_WARN_V("drivers/audio/hda", "codec widget walk stalled — bailing out of slot", slot);
                    break;
                }
                continue;
            }
            consecutive_timeouts = 0;

            const u32 wtype = (caps >> 20) & 0xFu;
            switch (wtype)
            {
            case kHdaWidgetAudioOutput:
                if (dac == 0)
                    first_dac_node = widget_node;
                ++dac;
                break;
            case kHdaWidgetAudioInput:
                if (adc == 0)
                    first_adc_node = widget_node;
                ++adc;
                break;
            case kHdaWidgetPinComplex:
                ++pin;
                {
                    // Pull the 32-bit Pin Configuration Default
                    // (verb 0xF1C, see hda_jack.h) and stamp the
                    // inventory.
                    const u32 cfg_raw = IssueVerbAndPoll(a, slot, widget_node, kHdaVerbGetConfigDefault, 0);
                    HdaPinConfigDefault decoded = DecodePinCfg(cfg_raw);

                    // Safely skip unconnected pins on GPU HDMI/DP digital audio
                    // codecs without polling sense/amp verbs that can stall on
                    // powered-down display links.
                    if (quirk.is_hdmi_dp_codec && decoded.port_connectivity == HdaPortConnectivity::NoPhysicalConn)
                    {
                        break;
                    }

                    JackInvRecord(slot, widget_node, cfg_raw);

                    const u32 pin_caps =
                        IssueVerbAndPoll(a, slot, widget_node, kHdaVerbGetParameter, static_cast<u8>(kHdaParamPinCaps));
                    if (!g.last_verb_timed_out && pin_caps != 0u)
                        JackInvStampPinCaps(slot, widget_node, pin_caps);

                    // Initial presence read. For presence-detect-capable pins,
                    // a zero response without timeout genuinely means unplugged
                    // (bit 31 == 0), enabling headphone-vs-speaker auto-select.
                    const u32 sense = IssueVerbAndPoll(a, slot, widget_node, kHdaVerbGetPinSense, 0);
                    if (!g.last_verb_timed_out && (sense != 0u || (pin_caps & kHdaPinCapPresenceDetect) != 0u))
                    {
                        JackInvStampPresence(slot, widget_node, sense);
                        if (quirk.is_hdmi_dp_codec || decoded.default_device == HdaDefaultDevice::DigitalOtherOut)
                            RecordHdmiPinSense(slot, widget_node, decoded.default_device, sense);
                    }

                    LogPinCfg(slot, widget_node, decoded);
                }
                break;
            default:
                break;
            }
            (void)WidgetTypeName(wtype);

            // Skip amp/connection-list verbs on GPU HDMI/DP codecs to keep
            // unconnected display audio codecs fast and non-wedging.
            if (quirk.is_hdmi_dp_codec)
                continue;

            if ((caps & (kHdaWidgetCapInAmp | kHdaWidgetCapOutAmp)) != 0)
            {
                if ((caps & kHdaWidgetCapInAmp) != 0)
                {
                    (void)IssueVerbAndPoll(a, slot, widget_node, kHdaVerbGetParameter, kHdaParamAmpCapsInput);
                }
                if ((caps & kHdaWidgetCapOutAmp) != 0)
                {
                    (void)IssueVerbAndPoll(a, slot, widget_node, kHdaVerbGetParameter, kHdaParamAmpCapsOutput);
                }
                ++amp_widgets;
            }
            if ((caps & kHdaWidgetCapConnList) != 0)
            {
                const u32 conn = IssueVerbAndPoll(a, slot, widget_node, kHdaVerbGetParameter, kHdaParamConnListLength);
                const u32 conn_count = conn & 0x7Fu;
                conn_total += conn_count;
                if (conn_count > 0)
                {
                    const u32 entries = IssueVerbAndPoll(a, slot, widget_node, kHdaVerbGetConnListEntry, 0);
                    if (entries != 0)
                        ++conn_widgets_read;
                }
            }
        }
    }

    g.codec_dac_count[slot] = dac;
    g.codec_first_dac_node[slot] = first_dac_node;
    for (u32 h_idx = 0u; h_idx < g.hdmi_pin_count && h_idx < kHdaMaxHdmiPins; ++h_idx)
    {
        if (g.hdmi_pins[h_idx].live && g.hdmi_pins[h_idx].codec_slot == slot)
        {
            if (g.hdmi_pins[h_idx].dac_node == 0u)
                g.hdmi_pins[h_idx].dac_node = first_dac_node;
            if (g.hdmi_pins[h_idx].presence_detect && g.hdmi_pins[h_idx].eld_valid)
                (void)HdaRefreshHdmiPinEld(h_idx);
        }
    }
    g.codec_adc_count[slot] = adc;
    g.codec_first_adc_node[slot] = first_adc_node;
    g.codec_pin_count[slot] = pin;
    g.codec_amp_widget_count[slot] = amp_widgets;
    g.codec_conn_total[slot] = conn_total;
    g.codec_conn_widgets_read[slot] = conn_widgets_read;
    arch::SerialWrite("[hda]     slot=");
    arch::SerialWriteHex(slot);
    arch::SerialWrite(" widgets: dac=");
    arch::SerialWriteHex(dac);
    arch::SerialWrite(" adc=");
    arch::SerialWriteHex(adc);
    arch::SerialWrite(" pin=");
    arch::SerialWriteHex(pin);
    arch::SerialWrite(" amp=");
    arch::SerialWriteHex(amp_widgets);
    arch::SerialWrite(" conn_entries=");
    arch::SerialWriteHex(conn_total);
    arch::SerialWrite(" conn_widgets_read=");
    arch::SerialWriteHex(conn_widgets_read);
    arch::SerialWrite("\n");
}

} // namespace

::duetos::core::Result<void> BringUp(const AudioControllerInfo& a)
{
    if (g.live)
        return ::duetos::core::Err{::duetos::core::ErrorCode::AlreadyExists};

    // Multi-controller prioritization: real desktop platforms (e.g. RX 9060 XT
    // `0x1002` or RTX 5070 Ti `0x10DE` paired with Intel PCH `0x8086` or AMD
    // FCH `0x1022`) often expose the GPU HDMI/DP HDA controller before the
    // motherboard analog HDA controller in PCI order. Prefer the onboard
    // analog PCH/FCH controller when present among discovered controllers.
    AudioControllerInfo target = a;
    const u64 discovered = DiscoveredControllerCount();
    if (discovered > 1ULL && discovered <= kMaxAudioControllers)
    {
        AudioControllerInfo list[kMaxAudioControllers] = {};
        bool caller_in_list = false;
        for (u64 i = 0ULL; i < discovered; ++i)
        {
            list[i] = DiscoveredController(i);
            if (SameControllerBdf(list[i], a))
                caller_in_list = true;
        }
        if (caller_in_list)
        {
            const u64 pref = HdaSelectPreferredController(list, discovered, /*require_mmio=*/true);
            if (pref != kHdaNoControllerIndex && !SameControllerBdf(list[pref], a))
            {
                arch::SerialWrite("[hda] preferring ");
                arch::SerialWrite(
                    HdaControllerClassName(HdaClassifyController(list[pref].vendor_id, list[pref].device_id)));
                arch::SerialWrite(" controller vid=");
                arch::SerialWriteHex(list[pref].vendor_id);
                arch::SerialWrite(" did=");
                arch::SerialWriteHex(list[pref].device_id);
                arch::SerialWrite(" over ");
                arch::SerialWrite(HdaControllerClassName(HdaClassifyController(a.vendor_id, a.device_id)));
                arch::SerialWrite(" vid=");
                arch::SerialWriteHex(a.vendor_id);
                arch::SerialWrite("\n");
                target = list[pref];
            }
        }
    }

    if (target.mmio_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    // Ensure memory-space decode + PCI Bus Master Enable are set (Teardown clears BME).
    const pci::DeviceAddress pci_addr{target.bus, target.device, target.function, 0};
    const u16 pci_cmd = pci::PciConfigRead16(pci_addr, 0x04);
    constexpr u16 kPciCmdMemAndBme = (1u << 1) | (1u << 2);
    if ((pci_cmd & kPciCmdMemAndBme) != kPciCmdMemAndBme)
        pci::PciConfigWrite32(pci_addr, 0x04, static_cast<u32>(pci_cmd | kPciCmdMemAndBme));

    g.controller = target;

    Mmio32Write(target, kHdaRegGctl, kHdaGctlCrst);
    for (u32 spin = 0; spin < 1024; ++spin)
    {
        if ((Mmio32(target, kHdaRegGctl) & kHdaGctlCrst) != 0)
            break;
        CpuPause();
    }

    // HDA spec §4.3 requires >= 521 us after CRST=1 for codecs to assert SDI
    // wake events in STATESTS. Only wait when STATESTS is initially zero so
    // emulators and fast codecs proceed immediately.
    u16 statests = Mmio16(target, kHdaRegStatests);
    if (statests == 0u)
    {
        const u64 wake_deadline = time::MonotonicNs() + kHdaStatestsWaitNs;
        while (time::MonotonicNs() < wake_deadline)
        {
            statests = Mmio16(target, kHdaRegStatests);
            if (statests != 0u)
                break;
            arch::Inb(0x80);
            CpuPause();
        }
    }
    Mmio16Write(target, kHdaRegStatests, statests);

    auto r = mm::AllocDmaCoherent(kHdaScratchBytes, mm::Zone::Dma32);
    if (!r.has_value())
        return ::duetos::core::Err{r.error()};
    g.dma = r.value();
    g.live = true;
    JackInvReset();

    // Read GCAP so the StreamArm() helper knows ISS / OSS bounds.
    const u16 gcap = Mmio16(target, kHdaRegGcap);
    g.input_stream_count = static_cast<u8>((gcap >> 8) & 0x0F);
    g.output_stream_count = static_cast<u8>((gcap >> 12) & 0x0F);

    const mm::PhysAddr corb_phys = g.dma.phys + kHdaCorbOffset;
    const mm::PhysAddr rirb_phys = g.dma.phys + kHdaRirbOffset;

    Mmio8Write(target, kHdaRegCorbctl, 0);
    Mmio8Write(target, kHdaRegRirbctl, 0);
    Mmio32Write(target, kHdaRegCorblbase, static_cast<u32>(corb_phys & 0xFFFFFFFFu));
    Mmio32Write(target, kHdaRegCorbubase, static_cast<u32>(corb_phys >> 32));
    Mmio8Write(target, kHdaRegCorbsize, kHdaSizeSel256);
    Mmio16Write(target, kHdaRegCorbrp, kHdaCorbrpRst);
    for (u32 spin = 0; spin < 1024; ++spin)
    {
        if ((Mmio16(target, kHdaRegCorbrp) & kHdaCorbrpRst) != 0)
            break;
        CpuPause();
    }
    Mmio16Write(target, kHdaRegCorbrp, 0);
    Mmio16Write(target, kHdaRegCorbwp, 0);
    g.corb_wp = 0;

    Mmio32Write(target, kHdaRegRirblbase, static_cast<u32>(rirb_phys & 0xFFFFFFFFu));
    Mmio32Write(target, kHdaRegRirbubase, static_cast<u32>(rirb_phys >> 32));
    Mmio8Write(target, kHdaRegRirbsize, kHdaSizeSel256);
    Mmio16Write(target, kHdaRegRirbwp, kHdaRirbwpRst);
    Mmio16Write(target, kHdaRegRintcnt, 1);

    Mmio8Write(target, kHdaRegCorbctl, kHdaCorbctlRun);
    Mmio8Write(target, kHdaRegRirbctl, kHdaRirbctlDmaen);

    // Enable the HDA DMA Position Buffer (DPLBASE/DPUBASE) inside the
    // coherent DMA32 scratch page so StreamPosition() can read live DPIB
    // updates without MMIO stalls, with automatic fallback to SD_LPIB if
    // the controller/emulator ignores DPLBASE or leaves entries zeroed.
    const mm::PhysAddr posbuf_phys = g.dma.phys + kHdaPosBufOffset;
    auto* posbuf = reinterpret_cast<volatile u32*>(static_cast<u8*>(g.dma.virt) + kHdaPosBufOffset);
    for (u32 i = 0; i < kHdaPosBufMaxStreams * 2u; ++i)
        posbuf[i] = 0;
    mm::DmaSyncForDevice(g.dma, kHdaPosBufOffset, kHdaPosBufBytes);
    Mmio32Write(target, kHdaRegDpubase, EncodeDpubase(posbuf_phys));
    Mmio32Write(target, kHdaRegDplbase, EncodeDplbase(posbuf_phys, true));
    const u32 dpl_readback = Mmio32(target, kHdaRegDplbase);
    g.posbuf_enabled = ((dpl_readback & kHdaDplbaseEnableBit) != 0);
    KLOG_DEBUG_V("drivers/audio/hda", "DPLBASE readback", dpl_readback);

    u32 found = 0;
    for (u32 slot = 0; slot < 15; ++slot)
    {
        if ((statests & (1u << slot)) == 0)
            continue;
        const u32 vendor = IssueVerbAndPoll(target, static_cast<u8>(slot), 0, kHdaVerbGetParameter, kHdaParamVendorId);
        if (g.last_verb_timed_out || vendor == 0u || vendor == 0xFFFFFFFFu)
        {
            g.codec_vendor[slot] = 0;
            arch::SerialWrite("[hda]   codec slot=");
            arch::SerialWriteHex(slot);
            arch::SerialWrite(" (no response — codec absent or timeout)\n");
            continue;
        }
        g.codec_vendor[slot] = vendor;
        ++found;
        arch::SerialWrite("[hda]   codec slot=");
        arch::SerialWriteHex(slot);
        arch::SerialWrite(" vendor_id=");
        arch::SerialWriteHex(vendor);
        const u32 revision =
            IssueVerbAndPoll(target, static_cast<u8>(slot), 0, kHdaVerbGetParameter, kHdaParamRevisionId);
        arch::SerialWrite(" revision=");
        arch::SerialWriteHex(revision);
        arch::SerialWrite("\n");
        WalkCodec(target, static_cast<u8>(slot));
    }
    LogBringUpInfo(g.dma.phys, found);
    arch::SerialWrite("[hda]   stream descriptors: iss=");
    arch::SerialWriteHex(g.input_stream_count);
    arch::SerialWrite(" oss=");
    arch::SerialWriteHex(g.output_stream_count);
    arch::SerialWrite(" total=");
    arch::SerialWriteHex(static_cast<u64>(g.input_stream_count) + static_cast<u64>(g.output_stream_count));
    arch::SerialWrite("\n");

    g.brought_up = true;
    return {};
}

// Both output (`StreamDirection::Output`) and input/capture
// (`StreamDirection::Input`) stream descriptors are supported here and
// wired to the in-kernel playback mixer and capture ring in
// `kernel/subsystems/audio/audio_backend.{h,cpp}`.
::duetos::core::Result<u8> StreamArm(const AudioControllerInfo& a, StreamDirection dir, const StreamFormat& fmt,
                                     u64 bdl_phys, u32 buffer_bytes, u8 last_valid_index)
{
    if (!g.brought_up)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (ctrl.mmio_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (buffer_bytes == 0 || (buffer_bytes & 0x7F) != 0)
    {
        // CBL must be a multiple of 128 bytes (HDA spec §3.7.4).
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    // Pick the lowest free SD slot that matches the direction.
    u8 sd_lo = 0;
    u8 sd_hi = 0;
    if (dir == StreamDirection::Input)
    {
        sd_lo = 0;
        sd_hi = g.input_stream_count;
    }
    else
    {
        sd_lo = g.input_stream_count;
        sd_hi = static_cast<u8>(g.input_stream_count + g.output_stream_count);
    }
    if (sd_hi == sd_lo)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};

    u8 sd_idx = 0xFF;
    for (u8 i = sd_lo; i < sd_hi; ++i)
    {
        if ((g.armed_mask & (1ULL << i)) == 0)
        {
            sd_idx = i;
            break;
        }
    }
    if (sd_idx == 0xFF)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Busy};

    const u64 sd_off = kHdaSdBase + static_cast<u64>(sd_idx) * kHdaSdStride;

    // SRST + clear: bring the SD out of any leftover state.
    Mmio8Write(ctrl, sd_off + kHdaSdRegCtl, kHdaSdCtlSrst);
    for (u32 spin = 0; spin < 1024; ++spin)
    {
        if ((Mmio8(ctrl, sd_off + kHdaSdRegCtl) & kHdaSdCtlSrst) != 0)
            break;
        CpuPause();
    }
    Mmio8Write(ctrl, sd_off + kHdaSdRegCtl, 0);
    for (u32 spin = 0; spin < 1024; ++spin)
    {
        if ((Mmio8(ctrl, sd_off + kHdaSdRegCtl) & kHdaSdCtlSrst) == 0)
            break;
        CpuPause();
    }

    // Program BDL pointer + cyclic buffer length + last valid
    // index + format. The RUN bit stays clear — caller is
    // responsible for the BDL + buffer pages and decides when
    // to flip RUN.
    Mmio32Write(ctrl, sd_off + kHdaSdRegBdlPl, static_cast<u32>(bdl_phys & 0xFFFFFFFFu));
    Mmio32Write(ctrl, sd_off + kHdaSdRegBdlPu, static_cast<u32>(bdl_phys >> 32));
    Mmio32Write(ctrl, sd_off + kHdaSdRegCbl, buffer_bytes);
    Mmio16Write(ctrl, sd_off + kHdaSdRegLvi, last_valid_index);
    Mmio16Write(ctrl, sd_off + kHdaSdRegFormat, EncodeFormat(fmt));

    // Stream tag goes in CTL bits [23:20]. We use `sd_idx + 1`
    // so the tag is unique per controller (HDA spec recommends
    // tag != 0; 0 is reserved as "unassigned"). The tag also
    // gets written to the codec's converter-stream verb later
    // by the audio server.
    const u8 stream_tag = static_cast<u8>(sd_idx + 1);
    const u8 ctl_byte_2 = static_cast<u8>((stream_tag & 0xF) << 4);
    auto* ctl_lo = static_cast<u8*>(ctrl.mmio_virt) + sd_off + kHdaSdRegCtl;
    *reinterpret_cast<volatile u8*>(ctl_lo + 2) = ctl_byte_2;

    g.armed_mask |= (1ULL << sd_idx);
    ++g.streams_armed;
    if (sd_idx < kHdaPosBufMaxStreams)
    {
        g.sd_cbl[sd_idx] = buffer_bytes;
        if (g.dma.virt != nullptr)
        {
            auto* posbuf = reinterpret_cast<volatile u32*>(static_cast<u8*>(g.dma.virt) + kHdaPosBufOffset);
            posbuf[static_cast<u32>(sd_idx) * 2u] = 0;
            posbuf[static_cast<u32>(sd_idx) * 2u + 1u] = 0;
            mm::DmaSyncForDevice(g.dma, kHdaPosBufOffset, kHdaPosBufBytes);
        }
    }

    arch::SerialWrite("[hda]   stream-arm sd=");
    arch::SerialWriteHex(sd_idx);
    arch::SerialWrite(dir == StreamDirection::Output ? " (out)" : " (in)");
    arch::SerialWrite(" tag=");
    arch::SerialWriteHex(stream_tag);
    arch::SerialWrite(" cbl=");
    arch::SerialWriteHex(buffer_bytes);
    arch::SerialWrite(" lvi=");
    arch::SerialWriteHex(last_valid_index);
    arch::SerialWrite(" fmt=");
    arch::SerialWriteHex(EncodeFormat(fmt));
    arch::SerialWrite(" — RUN not set (caller fills BDL)\n");

    return sd_idx;
}

void Teardown()
{
    if (!g.live)
        return;

    // Gate all new StreamArm/StreamRun/StreamPosition callers before halting DMA.
    g.brought_up = false;

    const AudioControllerInfo& a = g.controller;
    bool streams_halted = true;
    const u8 total_streams = static_cast<u8>(g.input_stream_count + g.output_stream_count);
    const u8 clamped_streams = (total_streams > 30) ? 30 : total_streams;
    for (u8 sd_idx = 0; sd_idx < clamped_streams; ++sd_idx)
    {
        const u64 sd_off = kHdaSdBase + static_cast<u64>(sd_idx) * kHdaSdStride;
        const u8 ctl = Mmio8(a, sd_off + kHdaSdRegCtl);
        if ((ctl & kHdaSdCtlRun) != 0)
        {
            Mmio8Write(a, sd_off + kHdaSdRegCtl, static_cast<u8>(ctl & ~kHdaSdCtlRun));
            bool stopped = false;
            for (u32 spin = 0; spin < 1024; ++spin)
            {
                if ((Mmio8(a, sd_off + kHdaSdRegCtl) & kHdaSdCtlRun) == 0)
                {
                    stopped = true;
                    break;
                }
                CpuPause();
            }
            if (!stopped)
                streams_halted = false;
        }
    }
    g.armed_mask = 0;
    g.streams_armed = 0;

    // Disable DMA Position Buffer before halting CORB/RIRB and freeing DMA.
    Mmio32Write(a, kHdaRegDplbase, 0);
    Mmio32Write(a, kHdaRegDpubase, 0);
    g.posbuf_enabled = false;

    // Halt CORB and RIRB DMA engines and wait for hardware acknowledgement.
    Mmio8Write(a, kHdaRegCorbctl, 0);
    Mmio8Write(a, kHdaRegRirbctl, 0);
    bool corb_rirb_halted = false;
    for (u32 spin = 0; spin < 1024; ++spin)
    {
        const bool corb_stopped = (Mmio8(a, kHdaRegCorbctl) & kHdaCorbctlRun) == 0;
        const bool rirb_stopped = (Mmio8(a, kHdaRegRirbctl) & kHdaRirbctlDmaen) == 0;
        if (corb_stopped && rirb_stopped)
        {
            corb_rirb_halted = true;
            break;
        }
        CpuPause();
    }

    // Clear PCI Bus Master Enable so the HDA controller cannot issue DMA writes
    // against the CORB/RIRB allocation after FreeDmaCoherent.
    constexpr u16 kPciCmdBusMaster = 1u << 2;
    const pci::DeviceAddress pci_addr{a.bus, a.device, a.function, 0};
    const u16 cmd = pci::PciConfigRead16(pci_addr, 0x04);
    pci::PciConfigWrite32(pci_addr, 0x04, static_cast<u32>(cmd & ~kPciCmdBusMaster));
    const bool bus_master_disabled = (pci::PciConfigRead16(pci_addr, 0x04) & kPciCmdBusMaster) == 0;

    // Assert controller reset (CRST=0) as belt-and-suspenders quiesce.
    Mmio32Write(a, kHdaRegGctl, 0);
    for (u32 spin = 0; spin < 1024; ++spin)
    {
        if ((Mmio32(a, kHdaRegGctl) & kHdaGctlCrst) == 0)
            break;
        CpuPause();
    }

    if (!HdaTeardownQuiesced(streams_halted, corb_rirb_halted, bus_master_disabled))
    {
        KLOG_WARN("drivers/audio/hda", "Teardown: HDA DMA quiesce incomplete; retaining DMA buffer");
        g.live = false;
        return;
    }

    mm::FreeDmaCoherent(g.dma);
    g = {};
}

bool IsBroughtUp()
{
    return g.brought_up;
}

bool IsPosBufEnabled()
{
    return g.brought_up && g.posbuf_enabled;
}

const AudioControllerInfo* ActiveController()
{
    return g.brought_up ? &g.controller : nullptr;
}

u32 CodecVendorId(u8 slot)
{
    if (slot >= 15)
        return 0;
    return g.codec_vendor[slot];
}
u32 CodecDacCount(u8 slot)
{
    if (slot >= 15)
        return 0;
    return g.codec_dac_count[slot];
}
u32 CodecAdcCount(u8 slot)
{
    if (slot >= 15)
        return 0;
    return g.codec_adc_count[slot];
}
u32 CodecPinCount(u8 slot)
{
    if (slot >= 15)
        return 0;
    return g.codec_pin_count[slot];
}
u32 CodecAmpWidgetCount(u8 slot)
{
    if (slot >= 15)
        return 0;
    return g.codec_amp_widget_count[slot];
}
u32 CodecConnTotal(u8 slot)
{
    if (slot >= 15)
        return 0;
    return g.codec_conn_total[slot];
}
u32 CodecConnWidgetsRead(u8 slot)
{
    if (slot >= 15)
        return 0;
    return g.codec_conn_widgets_read[slot];
}
u8 TotalStreamCount()
{
    return static_cast<u8>(g.input_stream_count + g.output_stream_count);
}
u32 ArmedStreamCount()
{
    return g.streams_armed;
}

::duetos::core::Result<void> StreamRun(const AudioControllerInfo& a, u8 sd_idx, bool run)
{
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (!g.brought_up || ctrl.mmio_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    const u8 total = static_cast<u8>(g.input_stream_count + g.output_stream_count);
    if (sd_idx >= total)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if ((g.armed_mask & (1ULL << sd_idx)) == 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    const u64 sd_off = kHdaSdBase + static_cast<u64>(sd_idx) * kHdaSdStride;
    u8 ctl = Mmio8(ctrl, sd_off + kHdaSdRegCtl);
    if (run)
        ctl |= kHdaSdCtlRun;
    else
        ctl = static_cast<u8>(ctl & ~kHdaSdCtlRun);
    Mmio8Write(ctrl, sd_off + kHdaSdRegCtl, ctl);
    KLOG_DEBUG_V("drivers/audio/hda", run ? "StreamRun: set RUN sd_idx" : "StreamRun: clear RUN sd_idx", sd_idx);
    return {};
}

::duetos::core::Result<void> StreamDisarm(const AudioControllerInfo& a, u8 sd_idx)
{
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (!g.brought_up || ctrl.mmio_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    const u8 total = static_cast<u8>(g.input_stream_count + g.output_stream_count);
    if (sd_idx >= total)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if ((g.armed_mask & (1ULL << sd_idx)) == 0)
        return {};
    (void)StreamRun(ctrl, sd_idx, false);
    const u64 sd_off = kHdaSdBase + static_cast<u64>(sd_idx) * kHdaSdStride;
    bool stopped = false;
    for (u32 spin = 0; spin < 1024; ++spin)
    {
        if ((Mmio8(ctrl, sd_off + kHdaSdRegCtl) & kHdaSdCtlRun) == 0)
        {
            stopped = true;
            break;
        }
        CpuPause();
    }
    if (!stopped)
    {
        KLOG_WARN_V("drivers/audio/hda", "StreamDisarm: RUN bit did not clear for sd_idx", sd_idx);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    }
    g.armed_mask &= ~(1ULL << sd_idx);
    if (g.streams_armed > 0)
        --g.streams_armed;
    if (sd_idx < kHdaPosBufMaxStreams)
        g.sd_cbl[sd_idx] = 0;
    return {};
}

// Read stream position using the HDA DMA Position Buffer (DPLBASE/DPUBASE)
// when enabled and populated with a valid in-range offset, falling back
// cleanly to SD_LPIB when posbuf is disabled or left at 0 by an emulator.
u32 StreamPosition(const AudioControllerInfo& a, u8 sd_idx)
{
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (!g.brought_up || ctrl.mmio_virt == nullptr)
        return 0;
    const u8 total = static_cast<u8>(g.input_stream_count + g.output_stream_count);
    if (sd_idx >= total)
        return 0;
    const u64 sd_off = kHdaSdBase + static_cast<u64>(sd_idx) * kHdaSdStride;
    const u32 lpib = Mmio32(ctrl, sd_off + kHdaSdRegLpib);
    if (g.posbuf_enabled && g.dma.virt != nullptr && sd_idx < kHdaPosBufMaxStreams)
    {
        mm::DmaSyncForCpu(g.dma, kHdaPosBufOffset, kHdaPosBufBytes);
        const auto* posbuf =
            reinterpret_cast<const volatile u32*>(static_cast<const u8*>(g.dma.virt) + kHdaPosBufOffset);
        const u32 posbuf_val = posbuf[static_cast<u32>(sd_idx) * 2u];
        return SelectStreamPosition(posbuf_val, true, lpib, g.sd_cbl[sd_idx]);
    }
    return lpib;
}

::duetos::core::Result<void> StreamFillBdl(void* bdl_virt, const BdlEntry* entries, u32 count)
{
    if (bdl_virt == nullptr || entries == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (count == 0 || count > kHdaBdlEntries)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    // Each entry is 16 bytes: 8-byte phys address, 4-byte
    // length, 4-byte flags. The descriptor table itself lives
    // in the caller's DMA-coherent allocation.
    auto* bdl = static_cast<volatile u32*>(bdl_virt);
    for (u32 i = 0; i < count; ++i)
    {
        const BdlEntry& e = entries[i];
        bdl[i * 4 + 0] = static_cast<u32>(e.phys & 0xFFFFFFFFu);
        bdl[i * 4 + 1] = static_cast<u32>(e.phys >> 32);
        bdl[i * 4 + 2] = e.length;
        bdl[i * 4 + 3] = e.flags & 0x1u; // only IOC bit defined
    }
    return {};
}

u32 IssueVerbAndPoll16(const AudioControllerInfo& a, u8 codec, u8 node, u32 verb12, u16 payload16)
{
    if (!g.live && g_verb_transport == nullptr)
        return 0;
    return IssueVerbRawAndPoll(a, EncodeVerb16(codec, node, verb12, payload16));
}

::duetos::core::Result<OutputPath> FindFirstOutputPath()
{
    if (!g.brought_up)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    const u32 jack_count = JackInvCount();
    KLOG_DEBUG_V("drivers/audio/hda", "FindFirstOutputPath: jack_count", jack_count);
    HdaPinCandidate candidates[kHdaJackInventoryCap] = {};
    u32 cand_count = 0u;

    for (u32 idx = 0u; idx < jack_count && cand_count < kHdaJackInventoryCap; ++idx)
    {
        HdaJackRecord rec{};
        if (!JackInvRead(idx, &rec))
            continue;
        if (rec.codec_slot >= 15u)
            continue;
        if (g.codec_dac_count[rec.codec_slot] == 0u || g.codec_first_dac_node[rec.codec_slot] == 0u)
            continue;

        HdaPinCandidate& c = candidates[cand_count++];
        c.codec_slot = rec.codec_slot;
        c.pin_node = rec.pin_node;
        c.converter_node = g.codec_first_dac_node[rec.codec_slot];
        c.codec_vendor_id = g.codec_vendor[rec.codec_slot];
        c.config = rec.config;
        c.jack_present_known = rec.jack_present_known;
        c.jack_present = rec.jack_present;
    }

    const i32 chosen = HdaSelectOutputCandidate(candidates, cand_count);
    if (chosen < 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};

    const HdaPinCandidate& best = candidates[static_cast<u32>(chosen)];
    OutputPath path{};
    path.codec = best.codec_slot;
    path.dac_node = best.converter_node;
    path.pin_node = best.pin_node;
    path.target = best.config.default_device;
    return path;
}

::duetos::core::Result<void> CodecSetConverterFormat(const AudioControllerInfo& a, u8 codec, u8 node, u16 format)
{
    // Verb 0x2 — Set Converter Format. 4-bit-verb / 16-bit-payload
    // form: verb id 0x2 lives in bits 19:16, full 16-bit format
    // value occupies bits 15:0 (matches the SD_FORMAT register the
    // controller is running). EncodeVerb16 picks the high nibble
    // out of the 12-bit `0x200` constant for back-compat with the
    // existing verb numbering convention.
    (void)IssueVerbAndPoll16(a, codec, node, /*verb12=*/0x200, format);
    return {};
}

::duetos::core::Result<void> CodecSetAmpGainMute(const AudioControllerInfo& a, u8 codec, u8 node, u16 payload)
{
    // Verb 0x3 — Set Amp Gain/Mute. 4-bit-verb / 16-bit-payload
    // form. Payload bit layout:
    //   bit 15 = set output amp
    //   bit 14 = set input amp
    //   bit 13 = set left
    //   bit 12 = set right
    //   bits 11:8 = index (for input amps; 0 for output)
    //   bit 7 = mute
    //   bits 6:0 = gain
    // For "unmute output amp at moderate gain" pass payload =
    // (1<<15) | (1<<13) | (1<<12) | gain ≈ 0xB000 | gain.
    (void)IssueVerbAndPoll16(a, codec, node, /*verb12=*/0x300, payload);
    return {};
}

::duetos::core::Result<void> CodecSetConverterStream(const AudioControllerInfo& a, u8 codec, u8 node, u8 stream_tag,
                                                     u8 channel)
{
    // Verb 0x706 — Set Converter Stream/Channel. Payload bits
    // 7:4 = stream tag, 3:0 = channel.
    const u32 verb = 0x706;
    const u8 payload = static_cast<u8>(((stream_tag & 0xF) << 4) | (channel & 0xF));
    IssueVerbAndPoll(a, codec, node, verb, payload);
    return {};
}

::duetos::core::Result<void> CodecSetPinWidgetControl(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload)
{
    // Verb 0x707 — Set Pin Widget Control.
    IssueVerbAndPoll(a, codec, node, kHdaVerbSetPinWidgetControl, payload);
    return {};
}

::duetos::core::Result<void> CodecSetEapdBtlEnable(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload)
{
    // Verb 0x70C — Set EAPD/BTL Enable (bit 1 = EAPD).
    IssueVerbAndPoll(a, codec, node, kHdaVerbSetEapdBtlEnable, payload);
    return {};
}

::duetos::core::Result<void> CodecSetPowerState(const AudioControllerInfo& a, u8 codec, u8 node, u8 power_state)
{
    // Verb 0x705 — Set Power State (0x00 = D0).
    IssueVerbAndPoll(a, codec, node, kHdaVerbSetPowerState, power_state);
    return {};
}

u32 CodecGetPinSense(const AudioControllerInfo& a, u8 codec, u8 node)
{
    return IssueVerbAndPoll(a, codec, node, kHdaVerbGetPinSense, 0u);
}

::duetos::core::Result<void> CodecSetDigiConvert1(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload)
{
    (void)IssueVerbAndPoll(a, codec, node, kHdaVerbSetDigiConvert1, payload);
    return {};
}

::duetos::core::Result<void> CodecSetDigiConvert2(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload)
{
    (void)IssueVerbAndPoll(a, codec, node, kHdaVerbSetDigiConvert2, payload);
    return {};
}

::duetos::core::Result<void> CodecSetDigiConvert3(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload)
{
    (void)IssueVerbAndPoll(a, codec, node, kHdaVerbSetDigiConvert3, payload);
    return {};
}

::duetos::core::Result<void> CodecSetConverterChanCount(const AudioControllerInfo& a, u8 codec, u8 node, u8 channels)
{
    if (channels == 0u || channels > 16u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    (void)IssueVerbAndPoll(a, codec, node, kHdaVerbSetConverterChanCount, static_cast<u8>((channels - 1u) & 0x0Fu));
    return {};
}

::duetos::core::Result<void> CodecSetHdmiChanSlot(const AudioControllerInfo& a, u8 codec, u8 pin_node, u8 payload)
{
    (void)IssueVerbAndPoll(a, codec, pin_node, kHdaVerbSetHdmiChanSlot, payload);
    return {};
}

::duetos::core::Result<void> CodecSetUnsolEnable(const AudioControllerInfo& a, u8 codec, u8 pin_node, bool enable,
                                                 u8 tag)
{
    (void)IssueVerbAndPoll(a, codec, pin_node, kHdaVerbSetUnsolEnable, HdaEncodeUnsolEnable(enable, tag));
    return {};
}

::duetos::core::Result<void> CodecReadEld(const AudioControllerInfo& a, u8 codec, u8 pin_node, u8* out_buf, u32 max_len,
                                          u32* out_len)
{
    if (out_len != nullptr)
        *out_len = 0u;
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (g_verb_transport == nullptr && (ctrl.mmio_virt == nullptr || !g.live))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (codec >= 15u || pin_node == 0u || out_buf == nullptr || max_len < kHdaEldMinTotalBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 eld_size_raw = IssueVerbAndPoll(ctrl, codec, pin_node, kHdaVerbGetHdmiDipSize, kHdaDipSizeEldBuffer);
    if (g.last_verb_timed_out)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    const u32 eld_size = eld_size_raw & 0xFFu;
    if (eld_size < kHdaEldMinTotalBytes || eld_size > max_len)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    for (u32 offset = 0u; offset < eld_size; ++offset)
    {
        const u32 resp = IssueVerbAndPoll(ctrl, codec, pin_node, kHdaVerbGetHdmiEldData, static_cast<u8>(offset));
        if (g.last_verb_timed_out)
            return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
        // Bit 31 (ELD_Valid) must stay set while reading ELD bytes.
        if ((resp & kHdaEldDataValidBit) == 0u)
            return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
        out_buf[offset] = static_cast<u8>(resp & 0xFFu);
    }

    if (out_len != nullptr)
        *out_len = eld_size;
    return {};
}

::duetos::core::Result<void> CodecWriteAudioInfoFrame(const AudioControllerInfo& a, u8 codec, u8 pin_node,
                                                      const u8* frame, u32 len)
{
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (g_verb_transport == nullptr && (ctrl.mmio_virt == nullptr || !g.live))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (codec >= 15u || pin_node == 0u || !HdaVerifyAudioInfoFrameChecksum(frame, len))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    // Disable DIP transmit while programming the packet buffer, reset index to 0,
    // stream all 14 InfoFrame bytes, then re-enable periodic best-effort xmit.
    (void)IssueVerbAndPoll(ctrl, codec, pin_node, kHdaVerbSetHdmiDipXmit, kHdaDipXmitDisable);
    (void)IssueVerbAndPoll(ctrl, codec, pin_node, kHdaVerbSetHdmiDipIndex, 0x00u);
    for (u32 i = 0u; i < kHdaAudioInfoFrameBytes; ++i)
        (void)IssueVerbAndPoll(ctrl, codec, pin_node, kHdaVerbSetHdmiDipData, frame[i]);
    (void)IssueVerbAndPoll(ctrl, codec, pin_node, kHdaVerbSetHdmiDipXmit, kHdaDipXmitBestEffort);
    return {};
}

namespace
{

::duetos::core::Result<void> ConfigureHdmiPathInternal(const AudioControllerInfo& a, u8 codec, u8 dac_node, u8 pin_node,
                                                       u8 stream_tag, u16 format, u8 channels, HdaChannelLayout layout,
                                                       bool keep_alive, u8 unsol_tag)
{
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (g_verb_transport == nullptr && (ctrl.mmio_virt == nullptr || !g.live))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (codec >= 15u || dac_node == 0u || pin_node == 0u || stream_tag == 0u || stream_tag >= 16u || channels == 0u ||
        channels > 8u)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    }

    if (g.codec_afg_node[codec] != 0u)
        (void)CodecSetPowerState(ctrl, codec, g.codec_afg_node[codec], kHdaPowerStateD0);
    (void)CodecSetPowerState(ctrl, codec, dac_node, kHdaPowerStateD0);
    (void)CodecSetPowerState(ctrl, codec, pin_node, kHdaPowerStateD0);

    auto r_fmt = CodecSetConverterFormat(ctrl, codec, dac_node, format);
    if (!r_fmt.has_value())
        return r_fmt;

    auto r_ch = CodecSetConverterChanCount(ctrl, codec, dac_node, channels);
    if (!r_ch.has_value())
        return r_ch;

    const u8 dig1 = HdaEncodeDigCvt1(/*digen=*/true, /*non_audio=*/false, /*pro=*/false);
    const u8 dig2 = HdaEncodeDigCvt2(/*category_code=*/0x00u, /*keep_alive_enable=*/keep_alive);
    const u8 dig3 = HdaEncodeDigCvt3(/*keep_alive_enable=*/keep_alive, /*content_type=*/0x00u);
    (void)CodecSetDigiConvert1(ctrl, codec, dac_node, dig1);
    (void)CodecSetDigiConvert2(ctrl, codec, dac_node, dig2);
    (void)CodecSetDigiConvert3(ctrl, codec, dac_node, dig3);

    u8 slot_map[8] = {};
    if (HdaEncodeChannelSlotMap(layout, slot_map, 8u) == 8u)
    {
        for (u32 s = 0u; s < 8u; ++s)
            (void)CodecSetHdmiChanSlot(ctrl, codec, pin_node, slot_map[s]);
    }

    HdaAudioInfoFrameParams if_params{};
    if_params.channels = channels;
    if_params.speaker_alloc_ca = HdaDefaultSpeakerAllocationCa(channels);
    u8 infoframe[kHdaAudioInfoFrameBytes] = {};
    if (HdaBuildAudioInfoFrame(if_params, infoframe, kHdaAudioInfoFrameBytes) == kHdaAudioInfoFrameBytes)
        (void)CodecWriteAudioInfoFrame(ctrl, codec, pin_node, infoframe, kHdaAudioInfoFrameBytes);

    const u16 pin_unmute = HdaEncodeAmpGainMute(/*set_output=*/true, /*set_input=*/false, /*mute=*/false, 0x00u);
    (void)CodecSetAmpGainMute(ctrl, codec, pin_node, pin_unmute);
    (void)CodecSetPinWidgetControl(ctrl, codec, pin_node, kHdaPinCtlOutEnable);
    (void)CodecSetConverterStream(ctrl, codec, dac_node, stream_tag, /*channel=*/0u);
    (void)CodecSetUnsolEnable(ctrl, codec, pin_node, /*enable=*/true, static_cast<u8>(unsol_tag & kHdaUnsolTagMask));
    return {};
}

} // namespace

void HdaSetVerbTransport(HdaVerbTransportFn fn, void* ctx)
{
    g_verb_transport = fn;
    g_verb_transport_ctx = ctx;
}

u32 HdaHdmiPinCount()
{
    return g.hdmi_pin_count;
}

bool HdaGetHdmiPinInfo(u32 hdmi_idx, HdaHdmiEndpointInfo* out)
{
    if (out == nullptr || hdmi_idx >= g.hdmi_pin_count || hdmi_idx >= kHdaMaxHdmiPins || !g.hdmi_pins[hdmi_idx].live)
        return false;
    *out = g.hdmi_pins[hdmi_idx];
    return true;
}

i32 HdaFindActiveHdmiPinIndex()
{
    i32 best_idx = -1;
    u32 best_score = 0u;
    for (u32 i = 0u; i < g.hdmi_pin_count && i < kHdaMaxHdmiPins; ++i)
    {
        const HdaHdmiEndpointInfo& rec = g.hdmi_pins[i];
        if (!rec.live || !rec.presence_detect || !rec.eld_valid)
            continue;
        u32 score = 100u;
        if (rec.eld_parsed && rec.eld.valid)
        {
            score += 100u;
            if (rec.max_lpcm_channels >= 2u)
                score += static_cast<u32>(rec.max_lpcm_channels);
        }
        if (rec.device == HdaDefaultDevice::DigitalOtherOut)
            score += 20u;
        if (score > best_score)
        {
            best_score = score;
            best_idx = static_cast<i32>(i);
        }
    }
    return best_idx;
}

bool HdaHasActiveHdmiOutput()
{
    return HdaFindActiveHdmiPinIndex() >= 0;
}

i32 HdaRegisterHdmiPin(u8 codec_slot, u8 pin_node, u8 dac_node, HdaDefaultDevice device, u8 unsol_tag)
{
    if (codec_slot >= 15u || pin_node == 0u)
        return -1;
    const u8 resolved_tag = static_cast<u8>((unsol_tag != 0u ? unsol_tag : pin_node) & kHdaUnsolTagMask);
    for (u32 i = 0u; i < g.hdmi_pin_count && i < kHdaMaxHdmiPins; ++i)
    {
        if (g.hdmi_pins[i].live && g.hdmi_pins[i].codec_slot == codec_slot && g.hdmi_pins[i].pin_node == pin_node)
        {
            if (dac_node != 0u)
                g.hdmi_pins[i].dac_node = dac_node;
            g.hdmi_pins[i].device = device;
            g.hdmi_pins[i].unsol_tag = resolved_tag;
            return static_cast<i32>(i);
        }
    }
    if (g.hdmi_pin_count >= kHdaMaxHdmiPins)
        return -1;
    const u32 idx = g.hdmi_pin_count++;
    HdaHdmiEndpointInfo& rec = g.hdmi_pins[idx];
    rec = {};
    rec.live = true;
    rec.codec_slot = codec_slot;
    rec.pin_node = pin_node;
    rec.dac_node = dac_node;
    rec.unsol_tag = resolved_tag;
    rec.device = device;
    return static_cast<i32>(idx);
}

void HdaResetHdmiState()
{
    for (u32 i = 0u; i < kHdaMaxHdmiPins; ++i)
        g.hdmi_pins[i] = {};
    g.hdmi_pin_count = 0u;
}

::duetos::core::Result<void> HdaRefreshHdmiPinEld(u32 hdmi_idx)
{
    if (hdmi_idx >= g.hdmi_pin_count || hdmi_idx >= kHdaMaxHdmiPins || !g.hdmi_pins[hdmi_idx].live)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!g.live && g_verb_transport == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    HdaHdmiEndpointInfo& rec = g.hdmi_pins[hdmi_idx];
    const u32 raw_sense = CodecGetPinSense(g.controller, rec.codec_slot, rec.pin_node);
    if (g.last_verb_timed_out)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    const HdaPinSenseStatus ps = HdaDecodePinSense(raw_sense, /*is_digital_pin=*/true);
    rec.presence_detect = ps.presence_detect;
    rec.eld_valid = ps.eld_valid;
    JackInvStampPresence(rec.codec_slot, rec.pin_node, raw_sense);

    if (!ps.presence_detect || !ps.eld_valid)
    {
        ClearHdmiPinEldCache(&rec);
        return {};
    }

    u8 raw_eld[256] = {};
    u32 eld_len = 0u;
    auto read_r =
        CodecReadEld(g.controller, rec.codec_slot, rec.pin_node, raw_eld, static_cast<u32>(sizeof(raw_eld)), &eld_len);
    if (!read_r.has_value())
    {
        ClearHdmiPinEldCache(&rec);
        return ::duetos::core::Err{read_r.error()};
    }

    HdaEldInfo parsed{};
    if (!HdaParseEld(raw_eld, eld_len, &parsed))
    {
        ClearHdmiPinEldCache(&rec);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    rec.eld = parsed;
    rec.eld_parsed = true;
    rec.max_lpcm_channels = HdaEldMaxLpcmChannels(parsed);
    rec.best_lpcm_rate_hz = HdaEldBestLpcmRate(parsed, 48000u);
    return {};
}

bool HdaHandleUnsolicitedResponse(u32 resp, u32 resp_ex)
{
    const HdaUnsolResponse unsol = HdaDecodeRirbUnsol(resp, resp_ex);
    if (!unsol.is_unsolicited)
        return false;

    u32 matched_idx = kHdaMaxHdmiPins;
    for (u32 i = 0u; i < g.hdmi_pin_count && i < kHdaMaxHdmiPins; ++i)
    {
        const HdaHdmiEndpointInfo& rec = g.hdmi_pins[i];
        if (!rec.live || rec.codec_slot != unsol.codec_addr)
            continue;
        const u8 pin_tag = static_cast<u8>(rec.pin_node & kHdaUnsolTagMask);
        if (rec.unsol_tag == unsol.tag || pin_tag == unsol.tag)
        {
            matched_idx = i;
            break;
        }
    }
    if (matched_idx >= kHdaMaxHdmiPins)
        return false;

    if (!g.live && g_verb_transport == nullptr)
    {
        HdaHdmiEndpointInfo& rec = g.hdmi_pins[matched_idx];
        rec.presence_detect = unsol.pd_flag;
        rec.eld_valid = unsol.eldv_flag;
        if (!rec.presence_detect || !rec.eld_valid)
            ClearHdmiPinEldCache(&rec);
        return true;
    }

    auto r = HdaRefreshHdmiPinEld(matched_idx);
    return r.has_value();
}

::duetos::core::Result<void> HdaConfigureHdmiOutput(u32 hdmi_idx, u32 sample_rate_hz, u8 channels, u8 bits_per_sample,
                                                    u8 stream_tag)
{
    if (hdmi_idx >= g.hdmi_pin_count || hdmi_idx >= kHdaMaxHdmiPins || !g.hdmi_pins[hdmi_idx].live)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    HdaHdmiEndpointInfo& rec = g.hdmi_pins[hdmi_idx];
    if (rec.codec_slot >= 15u || rec.dac_node == 0u || rec.pin_node == 0u || stream_tag == 0u || stream_tag >= 16u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    if (!g.live && g_verb_transport == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    if (!rec.presence_detect || !rec.eld_valid || !rec.eld_parsed || !rec.eld.valid)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    if (!HdaEldSupportsLpcm(rec.eld, sample_rate_hz, channels, bits_per_sample))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};

    StreamFormat fmt{};
    fmt.channels = channels;
    fmt.bits_per_sample = bits_per_sample;
    fmt.sample_rate = sample_rate_hz;
    const u16 format_word = EncodeFormat(fmt);

    HdaChannelLayout layout = HdaChannelLayout::Stereo2_0;
    if (channels >= 7u)
        layout = HdaChannelLayout::Surround7_1;
    else if (channels >= 5u)
        layout = HdaChannelLayout::Surround5_1;

    auto r = ConfigureHdmiPathInternal(g.controller, rec.codec_slot, rec.dac_node, rec.pin_node, stream_tag,
                                       format_word, channels, layout, /*keep_alive=*/true, rec.unsol_tag);
    if (!r.has_value())
        return r;

    rec.configured_rate_hz = sample_rate_hz;
    rec.configured_channels = channels;
    rec.configured_bits_per_sample = bits_per_sample;
    rec.configured_stream_tag = stream_tag;
    return {};
}

#if defined(DUETOS_HOST_TEST)
void HdaHostTestReset()
{
    g = {};
    g_verb_transport = nullptr;
    g_verb_transport_ctx = nullptr;
    JackInvReset();
}

void HdaHostTestSeedCodecAndJack(u8 codec_slot, u32 vendor_id, u8 first_dac_node, u8 pin_node, u32 config_default_raw,
                                 bool presence_known, bool present, u32 pin_caps)
{
    if (codec_slot >= 15u || pin_node == 0u)
        return;
    g.live = true;
    g.brought_up = true;
    g.codec_vendor[codec_slot] = vendor_id;
    g.codec_is_hdmi[codec_slot] = HdaIsGpuHdmiCodec(vendor_id);
    if (first_dac_node != 0u)
    {
        if (g.codec_dac_count[codec_slot] == 0u)
            g.codec_first_dac_node[codec_slot] = first_dac_node;
        ++g.codec_dac_count[codec_slot];
    }
    (void)JackInvRecord(codec_slot, pin_node, config_default_raw);
    if (pin_caps != 0u)
        JackInvStampPinCaps(codec_slot, pin_node, pin_caps);
    if (presence_known)
        JackInvStampPresence(codec_slot, pin_node, present ? kHdaPinSensePresentBit : 0u);
}
#endif

::duetos::core::Result<HdmiOutputPath> FindFirstHdmiOutputPath()
{
    if (!g.brought_up)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    const u32 jack_count = JackInvCount();
    HdaPinCandidate candidates[kHdaJackInventoryCap] = {};
    u32 cand_count = 0u;

    for (u32 idx = 0u; idx < jack_count && cand_count < kHdaJackInventoryCap; ++idx)
    {
        HdaJackRecord rec{};
        if (!JackInvRead(idx, &rec))
            continue;
        if (rec.codec_slot >= 15u)
            continue;
        if (g.codec_dac_count[rec.codec_slot] == 0u || g.codec_first_dac_node[rec.codec_slot] == 0u)
            continue;

        HdaPinCandidate& c = candidates[cand_count++];
        c.codec_slot = rec.codec_slot;
        c.pin_node = rec.pin_node;
        c.converter_node = g.codec_first_dac_node[rec.codec_slot];
        c.codec_vendor_id = g.codec_vendor[rec.codec_slot];
        c.config = rec.config;
        c.jack_present_known = rec.jack_present_known;
        c.jack_present = rec.jack_present;
        c.eld_valid = LookupHdmiPinEldValid(rec.codec_slot, rec.pin_node);
    }

    const i32 chosen = HdaSelectHdmiOutputCandidate(candidates, cand_count);
    if (chosen < 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};

    const HdaPinCandidate& best = candidates[static_cast<u32>(chosen)];
    HdmiOutputPath path{};
    path.codec = best.codec_slot;
    path.dac_node = best.converter_node;
    path.pin_node = best.pin_node;
    path.eld_valid = best.eld_valid;
    path.target = best.config.default_device;
    return path;
}

::duetos::core::Result<void> ConfigureHdmiOutputPath(const AudioControllerInfo& a, u8 codec, u8 dac_node, u8 pin_node,
                                                     u8 stream_tag, u16 format, HdaChannelLayout layout,
                                                     bool keep_alive)
{
    u8 channels = 2u;
    if (layout == HdaChannelLayout::Surround5_1)
        channels = 6u;
    else if (layout == HdaChannelLayout::Surround7_1)
        channels = 8u;
    return ConfigureHdmiPathInternal(a, codec, dac_node, pin_node, stream_tag, format, channels, layout, keep_alive,
                                     static_cast<u8>(pin_node & kHdaUnsolTagMask));
}

void RefreshJackSense(const AudioControllerInfo& a)
{
    if (!g.brought_up)
        return;
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (ctrl.mmio_virt == nullptr && g_verb_transport == nullptr)
        return;
    const u32 jack_count = JackInvCount();
    for (u32 idx = 0u; idx < jack_count; ++idx)
    {
        HdaJackRecord rec{};
        if (!JackInvRead(idx, &rec))
            continue;
        if (rec.codec_slot >= 15u || g.codec_is_hdmi[rec.codec_slot])
            continue;
        if (rec.config.port_connectivity == HdaPortConnectivity::NoPhysicalConn)
            continue;
        const u32 sense = CodecGetPinSense(ctrl, rec.codec_slot, rec.pin_node);
        if (!g.last_verb_timed_out && (sense != 0u || (rec.pin_caps & kHdaPinCapPresenceDetect) != 0u))
            JackInvStampPresence(rec.codec_slot, rec.pin_node, sense);
    }
}

::duetos::core::Result<void> ConfigureOutputPath(const AudioControllerInfo& a, u8 codec, u8 dac_node, u8 pin_node,
                                                 u8 stream_tag, u16 format)
{
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (g_verb_transport == nullptr && (ctrl.mmio_virt == nullptr || !g.live))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    // Reject obviously-bogus inputs early — codec must be in the
    // 4-bit STATESTS slot range, nodes must be non-zero (node 0 is
    // the root node, never a DAC / pin), stream tag must fit in
    // the 4-bit field SET_CONVERTER_STREAM_CHANNEL takes.
    if (codec >= 15 || dac_node == 0 || pin_node == 0 || stream_tag == 0 || stream_tag >= 16)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 codec_vendor = g.codec_vendor[codec];
    const HdaCodecQuirkEntry quirk = HdaLookupCodecQuirk(codec_vendor);
    HdaJackRecord pin_rec{};
    const bool have_pin = JackInvFindByCodecPin(codec, pin_node, &pin_rec);
    const HdaDefaultDevice pin_dev = have_pin ? pin_rec.config.default_device : HdaDefaultDevice::Speaker;
    const u32 pin_caps = have_pin ? pin_rec.pin_caps : 0u;

    // Step 0: Bring AFG, DAC, and Pin to D0 on Realtek/Conexant/Cirrus codecs.
    if ((quirk.flags & kHdaQuirkPowerUpD0) != 0u)
    {
        if (g.codec_afg_node[codec] != 0u)
            (void)CodecSetPowerState(ctrl, codec, g.codec_afg_node[codec], kHdaPowerStateD0);
        (void)CodecSetPowerState(ctrl, codec, dac_node, kHdaPowerStateD0);
        (void)CodecSetPowerState(ctrl, codec, pin_node, kHdaPowerStateD0);
    }

    // Step 1: DAC converter format. Has to match the SD format
    // the controller is running so the codec pulls samples at the
    // same rate / depth / channel count.
    auto r1 = CodecSetConverterFormat(ctrl, codec, dac_node, format);
    if (!r1.has_value())
        return r1;

    // Step 2: un-mute the DAC's output amp at moderate gain.
    const u16 amp_out =
        HdaEncodeAmpGainMute(/*set_output=*/true, /*set_input=*/false, /*mute=*/false, quirk.default_out_gain);
    auto r2 = CodecSetAmpGainMute(ctrl, codec, dac_node, amp_out);
    if (!r2.has_value())
        return r2;

    // Step 3: un-mute the pin's output amp (no-op for pins without
    // an output amp — the codec acks the verb regardless).
    auto r3 = CodecSetAmpGainMute(ctrl, codec, pin_node, amp_out);
    if (!r3.has_value())
        return r3;

    // Step 4: drive the pin (OUT_EN, plus HP_EN bit 7 on headphone pins).
    const u8 pin_ctl = HdaComputeOutputPinControl(pin_dev, codec_vendor, pin_caps);
    auto r4 = CodecSetPinWidgetControl(ctrl, codec, pin_node, pin_ctl);
    if (!r4.has_value())
        return r4;

    // Step 4b: power up External Amplifier (EAPD, verb 0x70C bit 1) on
    // Realtek ALC887/892/897/1150/1200/1220, Conexant, and Cirrus output pins.
    if (HdaShouldEnableEapd(pin_dev, codec_vendor, pin_caps))
    {
        auto r_eapd = CodecSetEapdBtlEnable(ctrl, codec, pin_node, HdaComputeEapdPayload(true));
        if (!r_eapd.has_value())
            return r_eapd;
    }

    // Step 5: bind the DAC to a stream descriptor's tag. The
    // controller picks the tag at StreamArm time; the codec
    // converter has to match or it sees no samples.
    auto r5 = CodecSetConverterStream(ctrl, codec, dac_node, stream_tag, /*channel=*/0);
    if (!r5.has_value())
        return r5;

    KLOG_DEBUG_V("drivers/audio/hda", "ConfigureOutputPath: dac=", dac_node);
    KLOG_DEBUG_V("drivers/audio/hda", "ConfigureOutputPath: pin=", pin_node);
    KLOG_DEBUG_V("drivers/audio/hda", "ConfigureOutputPath: stream_tag=", stream_tag);
    return {};
}

::duetos::core::Result<InputPath> FindFirstInputPath()
{
    if (!g.brought_up)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    const u32 jack_count = JackInvCount();
    HdaPinCandidate candidates[kHdaJackInventoryCap] = {};
    u32 cand_count = 0u;

    for (u32 idx = 0u; idx < jack_count && cand_count < kHdaJackInventoryCap; ++idx)
    {
        HdaJackRecord rec{};
        if (!JackInvRead(idx, &rec))
            continue;
        if (rec.codec_slot >= 15u)
            continue;
        if (g.codec_adc_count[rec.codec_slot] == 0u || g.codec_first_adc_node[rec.codec_slot] == 0u)
            continue;

        HdaPinCandidate& c = candidates[cand_count++];
        c.codec_slot = rec.codec_slot;
        c.pin_node = rec.pin_node;
        c.converter_node = g.codec_first_adc_node[rec.codec_slot];
        c.codec_vendor_id = g.codec_vendor[rec.codec_slot];
        c.config = rec.config;
        c.jack_present_known = rec.jack_present_known;
        c.jack_present = rec.jack_present;
    }

    const i32 chosen = HdaSelectInputCandidate(candidates, cand_count);
    if (chosen < 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NoDevice};

    const HdaPinCandidate& best = candidates[static_cast<u32>(chosen)];
    InputPath path{};
    path.codec = best.codec_slot;
    path.adc_node = best.converter_node;
    path.pin_node = best.pin_node;
    path.target = best.config.default_device;
    return path;
}

::duetos::core::Result<void> ConfigureInputPath(const AudioControllerInfo& a, u8 codec, u8 adc_node, u8 pin_node,
                                                u8 stream_tag, u16 format)
{
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (g_verb_transport == nullptr && (ctrl.mmio_virt == nullptr || !g.live))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (codec >= 15 || adc_node == 0 || pin_node == 0 || stream_tag == 0 || stream_tag >= 16)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 codec_vendor = g.codec_vendor[codec];
    const HdaCodecQuirkEntry quirk = HdaLookupCodecQuirk(codec_vendor);
    HdaJackRecord pin_rec{};
    const bool have_pin = JackInvFindByCodecPin(codec, pin_node, &pin_rec);
    const HdaDefaultDevice pin_dev = have_pin ? pin_rec.config.default_device : HdaDefaultDevice::MicIn;
    const u32 pin_caps = have_pin ? pin_rec.pin_caps : 0u;

    if ((quirk.flags & kHdaQuirkPowerUpD0) != 0u)
    {
        if (g.codec_afg_node[codec] != 0u)
            (void)CodecSetPowerState(ctrl, codec, g.codec_afg_node[codec], kHdaPowerStateD0);
        (void)CodecSetPowerState(ctrl, codec, adc_node, kHdaPowerStateD0);
        (void)CodecSetPowerState(ctrl, codec, pin_node, kHdaPowerStateD0);
    }

    auto r1 = CodecSetConverterFormat(ctrl, codec, adc_node, format);
    if (!r1.has_value())
        return r1;
    const u16 amp_in =
        HdaEncodeAmpGainMute(/*set_output=*/false, /*set_input=*/true, /*mute=*/false, quirk.default_in_gain);
    auto r2 = CodecSetAmpGainMute(ctrl, codec, adc_node, amp_in);
    if (!r2.has_value())
        return r2;
    auto r3 = CodecSetAmpGainMute(ctrl, codec, pin_node, amp_in);
    if (!r3.has_value())
        return r3;
    const u8 pin_ctl = HdaComputeInputPinControl(pin_dev, codec_vendor, pin_caps);
    auto r4 = CodecSetPinWidgetControl(ctrl, codec, pin_node, pin_ctl);
    if (!r4.has_value())
        return r4;
    auto r5 = CodecSetConverterStream(ctrl, codec, adc_node, stream_tag, /*channel=*/0);
    if (!r5.has_value())
        return r5;

    KLOG_DEBUG_V("drivers/audio/hda", "ConfigureInputPath: adc=", adc_node);
    KLOG_DEBUG_V("drivers/audio/hda", "ConfigureInputPath: pin=", pin_node);
    KLOG_DEBUG_V("drivers/audio/hda", "ConfigureInputPath: stream_tag=", stream_tag);
    return {};
}

void VerbEncodingSelfTest()
{
    arch::SerialWrite("[hda] verb-encoding self-test\n");

    // 12-bit-verb / 8-bit-data: GET_PARAMETER on codec 0, node 0,
    // parameter 0x04 (Audio Widget Caps).
    //   bits 31:28 = 0x0 (codec)
    //   bits 27:20 = 0x00 (node)
    //   bits 19:8  = 0xF00 (verb)
    //   bits 7:0   = 0x04 (parameter)
    // = 0x000F0004
    const u32 v_12 = EncodeVerb(/*codec=*/0, /*node=*/0, /*verb12=*/0xF00, /*data8=*/0x04);
    if (v_12 != 0x000F0004u)
    {
        SelfTestFail("verb encoding 12+8 mismatch", v_12);
    }

    // 4-bit-verb / 16-bit-data: SET_CONVERTER_FORMAT on codec 1,
    // node 5, format 0x4011 (16-bit / 48 kHz / stereo).
    //   bits 31:28 = 0x1 (codec)
    //   bits 27:20 = 0x05 (node)
    //   bits 19:16 = 0x2 (verb id)
    //   bits 15:0  = 0x4011 (payload)
    // = 0x10524011
    const u32 v_16 = EncodeVerb16(/*codec=*/1, /*node=*/5, /*verb12=*/0x200, /*payload16=*/0x4011);
    if (v_16 != 0x10524011u)
    {
        SelfTestFail("verb encoding 4+16 mismatch", v_16);
    }

    // SET_AMP_GAIN_MUTE on codec 0, node 0x10, payload 0xB040
    // (set out, both channels, mid gain).
    const u32 v_amp = EncodeVerb16(0, 0x10, 0x300, 0xB040);
    if (v_amp != 0x0103B040u)
    {
        SelfTestFail("verb encoding amp-gain mismatch", v_amp);
    }

    // Boundary: 12-bit form's `data8` upper bits cleared. If a
    // caller accidentally passes data8=0x100 it overflows — the
    // helper's `data8` parameter is u8 so the compiler clamps,
    // but we sanity-check at the encode level.
    const u32 v_clamp = EncodeVerb(0xF, 0xFF, 0xFFF, 0xFF);
    if (v_clamp != 0xFFFFFFFFu)
    {
        SelfTestFail("verb encoding all-ones mismatch", v_clamp);
    }

    arch::SerialWrite("[hda] verb-encoding self-test OK\n");
}

} // namespace duetos::drivers::audio::hda
