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
#include <atomic>
#include <cstdlib>
#include <mutex>
#include <thread>
#else
#include "arch/x86_64/cpu.h"
#include "arch/x86_64/lapic.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "drivers/audio/hda_jack_inventory.h"
#include "drivers/pci/pci.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/paging.h"
#include "mm/zone.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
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
std::atomic<bool> g_host_dma_enabled{false};
std::atomic<u32> g_host_dma_live_allocs{0u};
std::atomic<u64> g_host_dma_next_phys{0x00100000ULL};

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
// The real registry slot type stays incomplete here: the host attach returns
// either Unsupported or an opaque sentinel address that is never dereferenced.
using DmaDevice = ::duetos::mm::DmaDevice;
inline ::duetos::core::Result<DmaDevice*> DmaDeviceAttach(u16, u8, u8, u8, const char*)
{
    if (!g_host_dma_enabled.load(std::memory_order_acquire))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    return reinterpret_cast<DmaDevice*>(static_cast<usize>(0x1000u));
}
inline void DmaDeviceDetach(DmaDevice*) {}
inline ::duetos::core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice&, u64 bytes, Zone)
{
    void* virt = nullptr;
    u64 phys = 0ULL;
    if (!HdaHostTestAllocDma(bytes, &virt, &phys))
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    return DmaBuffer{virt, phys, bytes};
}
inline void FreeDmaCoherent(const DmaBuffer& buf)
{
    HdaHostTestFreeDma(buf.virt);
}
inline void DmaSyncForDevice(const DmaBuffer&, u64, u64) {}
// Lets a test change the controller's side right after the driver has seen new
// data (HdaHostTestSetCpuSyncHook).
HdaHostTestCpuSyncFn g_cpu_sync_hook = nullptr;
inline void DmaSyncForCpu(const DmaBuffer& buf, u64 offset, u64 bytes)
{
    if (g_cpu_sync_hook != nullptr)
        g_cpu_sync_hook(static_cast<u8*>(buf.virt) + offset, bytes);
}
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
// Same one-read-per-arm / one-read-per-check shape as the kernel's
// time::SpinDeadline, over the fake clock above.
struct SpinDeadline
{
    u64 deadline_ns;
};
inline SpinDeadline SpinDeadlineAfterNs(u64 ns)
{
    return SpinDeadline{MonotonicNs() + ns};
}
inline bool SpinDeadlineExpired(const SpinDeadline& d)
{
    return MonotonicNs() >= d.deadline_ns;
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
constinit HdaHdmiHotplugFn g_hdmi_hotplug_fn = nullptr;
constinit void* g_hdmi_hotplug_ctx = nullptr;

// ----------------------------------------------------------------------------
// Register offsets and bit fields. See HDA spec §3.3 (controller
// registers) and §3.4 (stream descriptor block).
// ----------------------------------------------------------------------------

// Global control / capability registers.
constexpr u64 kHdaRegGcap = 0x00;
constexpr u64 kHdaRegGctl = 0x08;
constexpr u64 kHdaRegWakeen = 0x0C;
constexpr u64 kHdaRegStatests = 0x0E;
constexpr u64 kHdaRegIntctl = 0x20;
[[maybe_unused]] constexpr u64 kHdaRegIntsts = 0x24; // read by the (kernel-only) IRQ handler
constexpr u64 kHdaRegRirbwp = 0x58;

// INTCTL / INTSTS (HDA spec section 3.3.14-15).
constexpr u32 kHdaIntctlGie = 1u << 31;
constexpr u32 kHdaIntSisMask = 0x3FFFFFFFu;
// RIRBSTS bits (write-1-to-clear): response interrupt + overrun.
constexpr u8 kHdaRirbstsRintfl = 1u << 0;
constexpr u8 kHdaRirbstsRirbois = 1u << 2;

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
constexpr u32 kHdaGctlUnsol = 1u << 8; // put unsolicited responses into the RIRB
constexpr u8 kHdaCorbctlRun = 1u << 1;
constexpr u8 kHdaRirbctlDmaen = 1u << 1;
// RIRBCTL.RINTCTL: latch RIRBSTS.RINTFL after RINTCNT responses. Needed even
// with INTCTL.CIE clear (responses are polled): QEMU's intel-hda stops the
// CORB engine at RINTCNT and only restarts it when software clears a set
// RINTFL, which never latches unless this bit is on. Linux sets it too.
constexpr u8 kHdaRirbctlRintctl = 1u << 0;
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
constexpr u8 kHdaSdCtlSrst = 1u << 0;                  // Stream reset
constexpr u8 kHdaSdCtlRun = 1u << 1;                   // Stream run
constexpr u8 kHdaSdCtlIrqMask = 0x1Cu;                 // IOCE | FEIE | DEIE
constexpr u64 kHdaSdRegSts = 0x03;                     // 1 byte, RW1C: BCIS(2) FIFOE(3) DESE(4)
[[maybe_unused]] constexpr u8 kHdaSdStsBcis = 1u << 2; // IRQ handler only
constexpr u8 kHdaSdStsAll = 0x1Cu;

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
// MMIO accessor helpers. Bounds-checked against HdaMappedMmioBytes(a.mmio_size)
// so an undersized/truncated BAR0 or inflated GCAP stream count can never
// read or write past the mapped MMIO window.
// ----------------------------------------------------------------------------
u8 Mmio8(const AudioControllerInfo& a, u64 offset)
{
    if (a.mmio_virt == nullptr || !HdaMmioRangeValid(a.mmio_size, offset, sizeof(u8)))
        return 0;
    return *reinterpret_cast<volatile u8*>(static_cast<u8*>(a.mmio_virt) + offset);
}
u16 Mmio16(const AudioControllerInfo& a, u64 offset)
{
    if (a.mmio_virt == nullptr || !HdaMmioRangeValid(a.mmio_size, offset, sizeof(u16)))
        return 0;
    return *reinterpret_cast<volatile u16*>(static_cast<u8*>(a.mmio_virt) + offset);
}
u32 Mmio32(const AudioControllerInfo& a, u64 offset)
{
    if (a.mmio_virt == nullptr || !HdaMmioRangeValid(a.mmio_size, offset, sizeof(u32)))
        return 0;
    return *reinterpret_cast<volatile u32*>(static_cast<u8*>(a.mmio_virt) + offset);
}
void Mmio8Write(const AudioControllerInfo& a, u64 offset, u8 v)
{
    if (a.mmio_virt == nullptr || !HdaMmioRangeValid(a.mmio_size, offset, sizeof(u8)))
        return;
    *reinterpret_cast<volatile u8*>(static_cast<u8*>(a.mmio_virt) + offset) = v;
}
void Mmio16Write(const AudioControllerInfo& a, u64 offset, u16 v)
{
    if (a.mmio_virt == nullptr || !HdaMmioRangeValid(a.mmio_size, offset, sizeof(u16)))
        return;
    *reinterpret_cast<volatile u16*>(static_cast<u8*>(a.mmio_virt) + offset) = v;
}
void Mmio32Write(const AudioControllerInfo& a, u64 offset, u32 v)
{
    if (a.mmio_virt == nullptr || !HdaMmioRangeValid(a.mmio_size, offset, sizeof(u32)))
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
    // DMA identity of `controller` (DP-20). Attached in BringUp before bus
    // mastering, detached by a complete Teardown. Non-owning registry slot.
    mm::DmaDevice* dma_device;
    bool use_ici; // sticky: CORB/RIRB stalled, use Immediate Command IF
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
    u8 input_stream_count;  // ISS field of GCAP
    u8 output_stream_count; // OSS field of GCAP
    u32 streams_armed;
    // Per-SD bitmap of slots currently armed by StreamArm.
    // Size must match ISS+OSS+BSS upper bound (15+15+30 = 60);
    // a 64-bit mask is the cleanest fit.
    u64 armed_mask;
    bool posbuf_enabled;
    u32 sd_cbl[kHdaPosBufMaxStreams];
    // RIRB software read pointer + unsolicited-response queue (filled by
    // the verb dispatcher, drained by HdaDrainUnsolicited in task context).
    u16 rirb_rp;
    u32 unsol_head;
    u32 unsol_tail;
    u32 unsol_dropped;
    u64 unsol_queue[16];
    // Codec widget graphs (first kHdaMaxGraphs codecs with an AFG).
    // graph_of_slot[slot] = graph index + 1, 0 = none.
    u8 graph_of_slot[15];
    u8 graph_count;
    HdaCodecGraph graphs[4];
    // Interrupts (MSI). Counters live outside HdaState so Teardown's `g = {}`
    // never issues a non-atomic store over atomically-loaded state.
    u8 msi_cap;
    u8 msi_vector;
    bool msi_intx_was_disabled; // PCI command bit 10 before SetupMsi set it
    u32 intctl_shadow;
};
constexpr u32 kHdaMaxGraphs = 4u;
constexpr u32 kHdaUnsolQueueCap = 16u;
constinit HdaState g = {};
constinit bool g_live = false;
constinit bool g_brought_up = false;
constinit u64 g_irq_count = 0u;
constinit u64 g_sd_ioc_count[kHdaPosBufMaxStreams] = {};

// Verb-transport lock. Serialises one verb's whole CORB write -> RIRB
// drain (g.corb_wp, g.rirb_rp, the unsolicited queue, the ICI fallback
// latch, an injected transport) and every unsolicited-queue pop, so two
// tasks issuing verbs (audio backend route changes, HDMI ELD reads, the
// PCM layer's service pump, the codec walker) can never interleave CORB
// slots or steal each other's RIRB responses. Every verb issuer is task
// context after SchedInit (bring-up runs from AudioInit; the MSI handler
// never touches the verb path), so this is the sleeping scheduler mutex:
// a verb can poll for up to kHdaVerbTimeoutNs. Never held across
// HdaHandleUnsolicitedResponse (which issues verbs itself; the mutex is not
// recursive). The host build uses std::mutex so the hosted tests exercise
// real mutual exclusion.
// Two-tier HDA lock hierarchy (strictly acyclic):
//   1. g_hda_lifecycle_mutex (sleeping; task context): BringUp, Teardown,
//      StreamArm, StreamRun, StreamDisarm, StreamSetInterrupts.
//   2. g_verb_mutex (sleeping; task context): CORB/RIRB & ICI verb dispatch,
//      unsolicited queue, and Teardown drain.
//   3. g_hda_dma_lock (non-sleeping spinlock): protects g.brought_up / g.live /
//      g.dma / g.controller / stream counts / sd_cbl / posbuf reads in
//      StreamPosition (which HdaPcmService calls while holding its stream
//      spinlock) and hotplug callback registration.
#if defined(DUETOS_HOST_TEST)
std::mutex g_hda_lifecycle_mutex;
struct HdaLifecycleLockGuard
{
    HdaLifecycleLockGuard() { g_hda_lifecycle_mutex.lock(); }
    ~HdaLifecycleLockGuard() { g_hda_lifecycle_mutex.unlock(); }
    HdaLifecycleLockGuard(const HdaLifecycleLockGuard&) = delete;
    HdaLifecycleLockGuard& operator=(const HdaLifecycleLockGuard&) = delete;
};

std::mutex g_verb_mutex;
struct VerbLockGuard
{
    VerbLockGuard() { g_verb_mutex.lock(); }
    ~VerbLockGuard() { g_verb_mutex.unlock(); }
    VerbLockGuard(const VerbLockGuard&) = delete;
    VerbLockGuard& operator=(const VerbLockGuard&) = delete;
};

struct HdaDmaSpinLock
{
    std::atomic<u32> state{0u};
};
HdaDmaSpinLock g_hda_dma_lock{};
struct HdaDmaLockGuard
{
    HdaDmaLockGuard()
    {
        while (g_hda_dma_lock.state.exchange(1u, std::memory_order_acquire) != 0u)
            std::this_thread::yield();
    }
    ~HdaDmaLockGuard() { g_hda_dma_lock.state.store(0u, std::memory_order_release); }
    HdaDmaLockGuard(const HdaDmaLockGuard&) = delete;
    HdaDmaLockGuard& operator=(const HdaDmaLockGuard&) = delete;
};
#else
constinit sched::Mutex g_hda_lifecycle_mutex{};
struct HdaLifecycleLockGuard
{
    HdaLifecycleLockGuard() { sched::MutexLock(&g_hda_lifecycle_mutex); }
    ~HdaLifecycleLockGuard() { sched::MutexUnlock(&g_hda_lifecycle_mutex); }
    HdaLifecycleLockGuard(const HdaLifecycleLockGuard&) = delete;
    HdaLifecycleLockGuard& operator=(const HdaLifecycleLockGuard&) = delete;
};

constinit sched::Mutex g_verb_mutex{};
struct VerbLockGuard
{
    VerbLockGuard() { sched::MutexLock(&g_verb_mutex); }
    ~VerbLockGuard() { sched::MutexUnlock(&g_verb_mutex); }
    VerbLockGuard(const VerbLockGuard&) = delete;
    VerbLockGuard& operator=(const VerbLockGuard&) = delete;
};

constinit sync::SpinLock g_hda_dma_lock{};
struct HdaDmaLockGuard
{
    sync::SpinLockGuard guard;
    HdaDmaLockGuard() : guard(g_hda_dma_lock) {}
    HdaDmaLockGuard(const HdaDmaLockGuard&) = delete;
    HdaDmaLockGuard& operator=(const HdaDmaLockGuard&) = delete;
};
#endif

inline bool LoadLive()
{
#if defined(_MSC_VER) && !defined(__clang__)
    const bool v = *reinterpret_cast<const volatile bool*>(&g_live);
    _ReadWriteBarrier();
    return v;
#else
    return __atomic_load_n(&g_live, __ATOMIC_ACQUIRE);
#endif
}

inline void StoreLive(bool v)
{
#if defined(_MSC_VER) && !defined(__clang__)
    _ReadWriteBarrier();
    *reinterpret_cast<volatile bool*>(&g_live) = v;
    _ReadWriteBarrier();
#else
    __atomic_store_n(&g_live, v, __ATOMIC_RELEASE);
#endif
}

inline bool LoadBroughtUp()
{
#if defined(_MSC_VER) && !defined(__clang__)
    const bool v = *reinterpret_cast<const volatile bool*>(&g_brought_up);
    _ReadWriteBarrier();
    return v;
#else
    return __atomic_load_n(&g_brought_up, __ATOMIC_ACQUIRE);
#endif
}

inline void StoreBroughtUp(bool v)
{
#if defined(_MSC_VER) && !defined(__clang__)
    _ReadWriteBarrier();
    *reinterpret_cast<volatile bool*>(&g_brought_up) = v;
    _ReadWriteBarrier();
#else
    __atomic_store_n(&g_brought_up, v, __ATOMIC_RELEASE);
#endif
}

inline void ResetIrqCountersAtomic()
{
#if defined(_MSC_VER) && !defined(__clang__)
    _ReadWriteBarrier();
    *reinterpret_cast<volatile u64*>(&g_irq_count) = 0u;
    for (u32 i = 0u; i < kHdaPosBufMaxStreams; ++i)
        *reinterpret_cast<volatile u64*>(&g_sd_ioc_count[i]) = 0u;
    _ReadWriteBarrier();
#else
    __atomic_store_n(&g_irq_count, 0u, __ATOMIC_RELAXED);
    for (u32 i = 0u; i < kHdaPosBufMaxStreams; ++i)
        __atomic_store_n(&g_sd_ioc_count[i], 0u, __ATOMIC_RELAXED);
#endif
}

u8 ClampStreamCountToBar(u64 mmio_size)
{
    const u64 mapped = HdaMappedMmioBytes(mmio_size);
    if (mapped <= kHdaSdBase)
        return 0u;
    const u64 fit = (mapped - kHdaSdBase) / kHdaSdStride;
    return (fit > 30ULL) ? 30u : static_cast<u8>(fit);
}

void NotifyHdmiHotplug(u32 hdmi_idx, bool active)
{
    HdaHdmiHotplugFn fn = nullptr;
    void* ctx = nullptr;
    {
        HdaDmaLockGuard guard;
        fn = g_hdmi_hotplug_fn;
        ctx = g_hdmi_hotplug_ctx;
    }
    if (fn != nullptr)
        fn(ctx, hdmi_idx, active);
}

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
    if (LoadLive() && g.controller.mmio_virt != nullptr)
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
// the CORB/RIRB DMA engine doesn't advance. `*timed_out` (non-null)
// reports this verb's outcome.
u32 IciDispatch(const AudioControllerInfo& a, u32 verb, bool* timed_out)
{
    *timed_out = false;
    // SpinDeadline, not a raw MonotonicNs() deadline: it stays bounded
    // when no clocksource exists (MonotonicNs() frozen at 0).
    const time::SpinDeadline idle_deadline = time::SpinDeadlineAfterNs(kHdaVerbTimeoutNs);
    while ((Mmio16(a, kHdaRegIcis) & kHdaIcisIcb) != 0)
    {
        if (time::SpinDeadlineExpired(idle_deadline))
        {
            *timed_out = true;
            return 0;
        }
        arch::Inb(0x80);
    }
    // Clear a stale Immediate-Result-Valid (write-1-to-clear) so we
    // observe THIS command's completion, then issue.
    Mmio16Write(a, kHdaRegIcis, kHdaIcisIrv);
    Mmio32Write(a, kHdaRegIcoi, verb);
    Mmio16Write(a, kHdaRegIcis, kHdaIcisIcb);

    const time::SpinDeadline deadline = time::SpinDeadlineAfterNs(kHdaVerbTimeoutNs);
    for (;;)
    {
        const u16 ics = Mmio16(a, kHdaRegIcis);
        if ((ics & kHdaIcisIcb) == 0 && (ics & kHdaIcisIrv) != 0)
        {
            const u32 resp = Mmio32(a, kHdaRegIcii);
            Mmio16Write(a, kHdaRegIcis, kHdaIcisIrv); // ack IRV
            return resp;
        }
        if (time::SpinDeadlineExpired(deadline))
        {
            *timed_out = true;
            return 0;
        }
        arch::Inb(0x80);
        CpuPause();
    }
}

// While GCTL.UNSOL is clear the controller drops jack and HDMI hot-plug
// events. On only while the RIRB is running and read.
void SetUnsolAccept(const AudioControllerInfo& a, bool accept)
{
    const u32 gctl = Mmio32(a, kHdaRegGctl);
    Mmio32Write(a, kHdaRegGctl, accept ? (gctl | kHdaGctlUnsol) : (gctl & ~kHdaGctlUnsol));
}

// Shared verb dispatch. Primary path is CORB/RIRB DMA (what real
// hardware prefers). If the CORB engine doesn't advance the RIRB
// within the deadline (historically QEMU's intel-hda froze CORBRP at 1
// because RIRBCTL.RINTCTL was off, so RINTFL never latched and the
// RINTCNT gate never reopened; fixed in BringUp) we latch a sticky
// `use_ici` and serve
// this and all future verbs through the Immediate Command
// Interface. Mirrors Linux's CORB→single_cmd fallback.
//
// The timeout status is returned per call (`*timed_out`), never through
// shared state: another task's verb can complete between this call
// releasing g_verb_mutex and its caller looking at a shared flag.
u32 DispatchVerbLocked(const AudioControllerInfo& a, u32 verb, bool* timed_out);

/// `timed_out` may be null when the caller does not need the status.
u32 DispatchVerb(const AudioControllerInfo& a, u32 verb, bool* timed_out = nullptr)
{
    bool t = false;
    u32 resp = 0;
    {
        VerbLockGuard guard;
        resp = DispatchVerbLocked(a, verb, &t);
    }
    if (timed_out != nullptr)
        *timed_out = t;
    return resp;
}

// Consume every RIRB entry up to `wp`. Unsolicited responses (RIRB extended
// bit 4) are queued for HdaDrainUnsolicited; the last solicited entry is the
// response to the verb in flight (returns true and stores it). Then
// acknowledge RIRBSTS.RINTFL/RIRBOIS: with RINTCNT=1 the controller stops
// feeding the CORB until software clears RINTFL (this is why QEMU's intel-hda
// appeared to "run the CORB engine once"). Verb lock held, g.dma mapped.
bool ConsumeRirbLocked(const AudioControllerInfo& ctrl, u16 wp, u32* solicited)
{
    auto* rirb = reinterpret_cast<volatile u64*>(static_cast<u8*>(g.dma.virt) + kHdaRirbOffset);
    mm::DmaSyncForCpu(g.dma, kHdaRirbOffset, kHdaRirbBytes);
    bool have_solicited = false;
    while (g.rirb_rp != wp)
    {
        g.rirb_rp = static_cast<u16>((static_cast<u32>(g.rirb_rp) + 1u) % kHdaRirbEntries);
        const u64 entry = rirb[g.rirb_rp];
        const u32 resp_ex = static_cast<u32>(entry >> 32);
        if ((resp_ex & kHdaRirbExUnsolBit) != 0u)
        {
            const u32 next = (g.unsol_tail + 1u) % kHdaUnsolQueueCap;
            if (next == g.unsol_head)
                ++g.unsol_dropped;
            else
            {
                g.unsol_queue[g.unsol_tail] = entry;
                g.unsol_tail = next;
            }
            continue;
        }
        have_solicited = true;
        *solicited = static_cast<u32>(entry & 0xFFFFFFFFu);
    }
    Mmio8Write(ctrl, kHdaRegRirbsts, static_cast<u8>(kHdaRirbstsRintfl | kHdaRirbstsRirbois));
    return have_solicited;
}

// Caller holds g_verb_mutex (via DispatchVerb). `*timed_out` non-null.
u32 DispatchVerbLocked(const AudioControllerInfo& a, u32 verb, bool* timed_out)
{
    *timed_out = false;
    if (g_verb_transport != nullptr)
        return g_verb_transport(g_verb_transport_ctx, verb, timed_out);
    if (!LoadLive() || g.dma.virt == nullptr)
    {
        *timed_out = true;
        return 0;
    }
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (g.use_ici)
        return IciDispatch(ctrl, verb, timed_out);

    auto* corb = static_cast<volatile u32*>(g.dma.virt) + (kHdaCorbOffset / sizeof(u32));

    g.corb_wp = static_cast<u16>((static_cast<u32>(g.corb_wp) + 1u) % kHdaCorbEntries);
    corb[g.corb_wp] = verb;
    mm::DmaSyncForDevice(g.dma, kHdaCorbOffset, kHdaCorbBytes);
    Mmio16Write(ctrl, kHdaRegCorbwp, g.corb_wp);

    const time::SpinDeadline deadline = time::SpinDeadlineAfterNs(kHdaVerbTimeoutNs);
    for (;;)
    {
        const u16 rirb_wp_now = static_cast<u16>(Mmio16(ctrl, kHdaRegRirbwp) & 0xFFu);
        if (rirb_wp_now != g.rirb_rp)
        {
            u32 solicited = 0u;
            if (ConsumeRirbLocked(ctrl, rirb_wp_now, &solicited))
                return solicited;
            // Only unsolicited responses so far. Keep waiting, but still look at
            // the deadline: a controller that never stops sending them must not
            // hold g_verb_mutex for good.
        }
        if (time::SpinDeadlineExpired(deadline))
        {
            // One-time, kept (gated) diagnostic — the CORB stall
            // fingerprint a future regression in this area needs.
            g.use_ici = true;
            SetUnsolAccept(ctrl, false);
            KLOG_WARN_V("drivers/audio/hda", "CORB/RIRB stalled — switching to Immediate Command IF; verb", verb);
            KLOG_DEBUG_V("drivers/audio/hda", "  CORBWP", Mmio16(ctrl, kHdaRegCorbwp) & 0xFFu);
            KLOG_DEBUG_V("drivers/audio/hda", "  CORBRP", Mmio16(ctrl, kHdaRegCorbrp) & 0xFFu);
            KLOG_DEBUG_V("drivers/audio/hda", "  CORBCTL", Mmio8(ctrl, kHdaRegCorbctl));
            KLOG_DEBUG_V("drivers/audio/hda", "  RIRBSTS", Mmio8(ctrl, kHdaRegRirbsts));
            return IciDispatch(ctrl, verb, timed_out);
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

/// IssueVerbAndPoll that also reports THIS verb's timeout (`*timed_out`,
/// non-null) -- see DispatchVerb.
u32 IssueVerbTimed(const AudioControllerInfo& a, u8 codec, u8 node, u32 verb12, u8 data8, bool* timed_out)
{
    return DispatchVerb(a, EncodeVerb(codec, node, verb12, data8), timed_out);
}

u32 IssueVerbTimed16(const AudioControllerInfo& a, u8 codec, u8 node, u32 verb12, u16 payload16, bool* timed_out)
{
    return DispatchVerb(a, EncodeVerb16(codec, node, verb12, payload16), timed_out);
}

// HdaGraphVerbFn adapter: routes the graph builder's GET verbs through the
// normal CORB/RIRB (or ICI / injected transport) dispatcher.
u32 GraphVerbThunk(void* ctx, u32 encoded_verb, bool* timed_out)
{
    const auto* a = static_cast<const AudioControllerInfo*>(ctx);
    return DispatchVerb(*a, encoded_verb, timed_out);
}

void LogGraph(const HdaCodecGraph& cg)
{
    arch::SerialWrite("[hda-graph] codec=");
    arch::SerialWriteHex(cg.codec_addr);
    arch::SerialWrite(" vendor=");
    arch::SerialWriteHex(cg.vendor_id);
    arch::SerialWrite(" afg=");
    arch::SerialWriteHex(cg.afg_nid);
    arch::SerialWrite(" widgets=");
    arch::SerialWriteHex(cg.widget_count);
    arch::SerialWrite(" verbs=");
    arch::SerialWriteHex(cg.verbs_issued);
    arch::SerialWrite(" timeouts=");
    arch::SerialWriteHex(cg.verb_timeouts);
    arch::SerialWrite("\n");
    for (u32 i = 0u; i < cg.widget_count; ++i)
    {
        const HdaWidget& w = cg.widgets[i];
        if (w.type == HdaWidgetType::Absent || w.type == HdaWidgetType::VendorDefined)
            continue;
        arch::SerialWrite("[hda-graph]   nid=");
        arch::SerialWriteHex(w.nid);
        arch::SerialWrite(" ");
        arch::SerialWrite(HdaWidgetTypeName(w.type));
        arch::SerialWrite(" caps=");
        arch::SerialWriteHex(w.caps);
        if (w.type == HdaWidgetType::PinComplex)
        {
            arch::SerialWrite(" pincap=");
            arch::SerialWriteHex(w.pin_caps);
            arch::SerialWrite(" cfg=");
            arch::SerialWriteHex(w.pin_config);
        }
        if (w.amp_in_caps != 0u)
        {
            arch::SerialWrite(" ampin=");
            arch::SerialWriteHex(w.amp_in_caps);
        }
        if (w.amp_out_caps != 0u)
        {
            arch::SerialWrite(" ampout=");
            arch::SerialWriteHex(w.amp_out_caps);
        }
        if (w.conn_count != 0u)
        {
            arch::SerialWrite(" conn=");
            for (u32 c = 0u; c < w.conn_count; ++c)
            {
                if (c != 0u)
                    arch::SerialWrite(",");
                arch::SerialWriteHex(w.conn[c]);
            }
        }
        arch::SerialWrite("\n");
    }
}

void BuildGraphForSlot(const AudioControllerInfo& a, u8 slot)
{
    if (slot >= 15u || g.graph_of_slot[slot] != 0u || g.graph_count >= kHdaMaxGraphs)
        return;
    HdaCodecGraph& cg = g.graphs[g.graph_count];
    AudioControllerInfo ctrl = a;
    if (!HdaBuildCodecGraph(&GraphVerbThunk, &ctrl, slot, &cg))
    {
        cg = HdaCodecGraph{};
        KLOG_WARN_V("drivers/audio/hda", "codec graph walk found no AFG widgets; slot", slot);
        return;
    }
    ++g.graph_count;
    g.graph_of_slot[slot] = static_cast<u8>(g.graph_count);
    LogGraph(cg);
}

const HdaCodecGraph* GraphForSlot(u8 slot)
{
    if (slot >= 15u || g.graph_of_slot[slot] == 0u)
        return nullptr;
    const HdaCodecGraph& cg = g.graphs[g.graph_of_slot[slot] - 1u];
    return cg.valid ? &cg : nullptr;
}

struct PlanDispatchResult
{
    u32 timeouts;
    u32 required_timeouts;
};

// Send every verb of a plan; counts both total and required verb timeouts.
PlanDispatchResult DispatchPlan(const AudioControllerInfo& a, const HdaVerbPlan& plan)
{
    PlanDispatchResult res{};
    for (u32 i = 0u; i < plan.count; ++i)
    {
        bool timed_out = false;
        (void)DispatchVerb(a, plan.verbs[i], &timed_out);
        if (timed_out)
        {
            ++res.timeouts;
            if (HdaRouteVerbIsRequired(plan.verbs[i]))
                ++res.required_timeouts;
        }
    }
    return res;
}

::duetos::core::Result<void> RefreshHdmiPinEldInternal(u32 hdmi_idx, bool notify_hotplug);

void WalkCodec(const AudioControllerInfo& a, u8 slot)
{
    const HdaCodecQuirkEntry quirk = HdaLookupCodecQuirk(g.codec_vendor[slot]);
    g.codec_is_hdmi[slot] = quirk.is_hdmi_dp_codec;

    bool root_subordinates_timed_out = false;
    const u32 root_subordinates =
        IssueVerbTimed(a, slot, 0, kHdaVerbGetParameter, kHdaParamSubordinateNodeCount, &root_subordinates_timed_out);
    if (root_subordinates_timed_out)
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
        bool fg_type_timed_out = false;
        const u32 fg_type =
            IssueVerbTimed(a, slot, fg_node, kHdaVerbGetParameter, kHdaParamFunctionGroupType, &fg_type_timed_out);
        if (fg_type_timed_out)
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

        bool fg_subnodes_timed_out = false;
        const u32 fg_subnodes = IssueVerbTimed(a, slot, fg_node, kHdaVerbGetParameter, kHdaParamSubordinateNodeCount,
                                               &fg_subnodes_timed_out);
        if (fg_subnodes_timed_out)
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
            bool caps_timed_out = false;
            const u32 caps =
                IssueVerbTimed(a, slot, widget_node, kHdaVerbGetParameter, kHdaParamAudioWidgetCaps, &caps_timed_out);
            if (caps_timed_out)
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

                    bool pin_caps_timed_out = false;
                    const u32 pin_caps = IssueVerbTimed(a, slot, widget_node, kHdaVerbGetParameter,
                                                        static_cast<u8>(kHdaParamPinCaps), &pin_caps_timed_out);
                    if (!pin_caps_timed_out && pin_caps != 0u)
                        JackInvStampPinCaps(slot, widget_node, pin_caps);

                    // Initial presence read. For presence-detect-capable pins,
                    // a zero response without timeout genuinely means unplugged
                    // (bit 31 == 0), enabling headphone-vs-speaker auto-select.
                    bool sense_timed_out = false;
                    const u32 sense = IssueVerbTimed(a, slot, widget_node, kHdaVerbGetPinSense, 0, &sense_timed_out);
                    if (!sense_timed_out && (sense != 0u || (pin_caps & kHdaPinCapPresenceDetect) != 0u))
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
                (void)RefreshHdmiPinEldInternal(h_idx, /*notify_hotplug=*/false);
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

    // Full widget graph (types, amp caps, pin config, connection lists) for
    // route search. GPU HDMI/DP codecs are driven by the HDMI path instead.
    if (!quirk.is_hdmi_dp_codec)
        BuildGraphForSlot(a, slot);
}

// Busy-wait for `ns` of monotonic time with I/O-port delays (lets an
// emulator advance its clock). Bounded without a clocksource too.
void SpinWaitNs(u64 ns)
{
    const time::SpinDeadline deadline = time::SpinDeadlineAfterNs(ns);
    while (!time::SpinDeadlineExpired(deadline))
    {
        arch::Inb(0x80);
        CpuPause();
    }
}

// Poll `offset` until (value & mask) == want or `timeout_ns` passes.
bool WaitReg32(const AudioControllerInfo& a, u64 offset, u32 mask, u32 want, u64 timeout_ns)
{
    const time::SpinDeadline deadline = time::SpinDeadlineAfterNs(timeout_ns);
    for (;;)
    {
        if ((Mmio32(a, offset) & mask) == want)
            return true;
        if (time::SpinDeadlineExpired(deadline))
            return false;
        arch::Inb(0x80);
        CpuPause();
    }
}

bool ResetController(const AudioControllerInfo& a)
{
    constexpr u64 kResetTimeoutNs = 10ULL * 1000 * 1000; // 10 ms
    constexpr u64 kResetHoldNs = 200ULL * 1000;          // >= 100 us CRST# assertion

    // 1. Stop CORB/RIRB DMA and every stream descriptor.
    Mmio8Write(a, kHdaRegCorbctl, 0);
    Mmio8Write(a, kHdaRegRirbctl, 0);
    const u16 gcap = Mmio16(a, kHdaRegGcap);
    const u32 streams = ((gcap >> 8) & 0xFu) + ((gcap >> 12) & 0xFu) + ((gcap >> 3) & 0x1Fu);
    const u32 max_sd = ClampStreamCountToBar(a.mmio_size);
    for (u32 sd = 0; sd < streams && sd < max_sd; ++sd)
    {
        const u64 sd_off = kHdaSdBase + static_cast<u64>(sd) * kHdaSdStride;
        Mmio8Write(a, sd_off + kHdaSdRegCtl, 0);
        Mmio8Write(a, sd_off + kHdaSdRegSts, kHdaSdStsAll);
    }
    Mmio32Write(a, kHdaRegIntctl, 0);
    Mmio16Write(a, kHdaRegWakeen, 0);
    Mmio16Write(a, kHdaRegStatests, 0x7FFFu);

    // 2. Enter reset (CRST = 0) and hold it.
    Mmio32Write(a, kHdaRegGctl, Mmio32(a, kHdaRegGctl) & ~(kHdaGctlCrst | kHdaGctlUnsol));
    const bool entered = WaitReg32(a, kHdaRegGctl, kHdaGctlCrst, 0u, kResetTimeoutNs);
    SpinWaitNs(kResetHoldNs);

    // 3. Leave reset (CRST = 1) and wait for the controller to report it.
    Mmio32Write(a, kHdaRegGctl, Mmio32(a, kHdaRegGctl) | kHdaGctlCrst);
    const bool exited = WaitReg32(a, kHdaRegGctl, kHdaGctlCrst, kHdaGctlCrst, kResetTimeoutNs);
    return entered && exited;
}

#if !defined(DUETOS_HOST_TEST)
// MSI interrupt handler. Runs in hard-IRQ context on the BSP: touches only
// MMIO and atomic counters, never the ring buffers or the verb path. The
// dispatcher sends the LAPIC EOI.
void HdaIrqHandler()
{
    if (!LoadLive())
        return;
    const AudioControllerInfo& a = g.controller;
    if (a.mmio_virt == nullptr)
        return;
    const u32 intsts = Mmio32(a, kHdaRegIntsts);
    if (intsts == 0u || intsts == 0xFFFFFFFFu)
        return;
    __atomic_fetch_add(&g_irq_count, 1u, __ATOMIC_RELAXED);
    const u32 sis = intsts & kHdaIntSisMask;
    const u32 total = static_cast<u32>(g.input_stream_count) + static_cast<u32>(g.output_stream_count);
    for (u32 sd = 0; sd < total && sd < kHdaPosBufMaxStreams; ++sd)
    {
        if ((sis & (1u << sd)) == 0u)
            continue;
        const u64 sd_off = kHdaSdBase + static_cast<u64>(sd) * kHdaSdStride;
        const u8 sts = Mmio8(a, sd_off + kHdaSdRegSts);
        Mmio8Write(a, sd_off + kHdaSdRegSts, static_cast<u8>(sts & kHdaSdStsAll));
        if ((sts & kHdaSdStsBcis) != 0u)
            __atomic_fetch_add(&g_sd_ioc_count[sd], 1u, __ATOMIC_RELAXED);
    }
    if ((intsts & (1u << 30)) != 0u)
    {
        // Controller interrupt (RIRB / CORB memory error). Verb responses
        // are polled; just acknowledge so the line does not stay asserted.
        Mmio8Write(a, kHdaRegRirbsts, static_cast<u8>(kHdaRirbstsRintfl | kHdaRirbstsRirbois));
    }
}

// Program the function's MSI capability (single message, BSP LAPIC) the
// same way drivers/storage/ahci.cpp does. Returns false when the function
// has no MSI capability or the vector pool is exhausted.
bool SetupMsi(const AudioControllerInfo& a)
{
    const pci::DeviceAddress addr{a.bus, a.device, a.function, 0};
    const u8 cap = pci::PciFindCapability(addr, pci::kPciCapMsi);
    if (cap == 0u)
        return false;
    const u32 hdr = pci::PciConfigRead32(addr, cap);
    if (hdr == 0xFFFFFFFFu || (hdr & 0xFFu) != pci::kPciCapMsi)
        return false;
    // xAPIC-format MSI address carries an 8-bit destination ID.
    const u32 apic_id = arch::LapicCurrentId();
    if (apic_id > 0xFFu)
        return false;
    const u8 vector = arch::IrqAllocVector();
    if (vector == 0u)
        return false;
    arch::IrqInstall(vector, &HdaIrqHandler);

    u16 msg_ctrl = static_cast<u16>((hdr >> 16) & 0xFFFFu);
    const bool is_64 = (msg_ctrl & (1u << 7)) != 0u;
    const u8 bsp_id = static_cast<u8>(apic_id);
    pci::PciConfigWrite32(addr, static_cast<u8>(cap + 0x04u), 0xFEE00000u | (static_cast<u32>(bsp_id) << 12));
    const u8 data_off = is_64 ? static_cast<u8>(cap + 0x0Cu) : static_cast<u8>(cap + 0x08u);
    if (is_64)
        pci::PciConfigWrite32(addr, static_cast<u8>(cap + 0x08u), 0u);
    const u32 data_dw = pci::PciConfigRead32(addr, data_off);
    pci::PciConfigWrite32(addr, data_off, (data_dw & 0xFFFF0000u) | static_cast<u32>(vector));

    // INTx disable while MSI is active, then MSI enable with one message.
    const u32 cmd_status = pci::PciConfigRead32(addr, 0x04);
    g.msi_intx_was_disabled = (cmd_status == 0xFFFFFFFFu) || (cmd_status & (1u << 10)) != 0u;
    if (cmd_status != 0xFFFFFFFFu)
        pci::PciConfigWrite32(addr, 0x04, cmd_status | (1u << 10));
    msg_ctrl = static_cast<u16>((msg_ctrl & ~(0x7u << 4)) | 0x1u);
    pci::PciConfigWrite32(addr, cap, (hdr & 0x0000FFFFu) | (static_cast<u32>(msg_ctrl) << 16));

    g.msi_cap = cap;
    g.msi_vector = vector;
    return true;
}

void TeardownMsi(const AudioControllerInfo& a)
{
    if (g.msi_vector == 0u)
        return;
    // Silence the source before the vector goes back to the pool: controller
    // interrupts off (INTCTL), then MSI Enable cleared so the function can no
    // longer post this vector. Only then is the vector freed, so a later
    // IrqAllocVector owner never receives a stale HDA message.
    Mmio32Write(a, kHdaRegIntctl, 0);
    const pci::DeviceAddress addr{a.bus, a.device, a.function, 0};
    const u32 hdr = pci::PciConfigRead32(addr, g.msi_cap);
    if (hdr != 0xFFFFFFFFu && (hdr & 0xFFu) == pci::kPciCapMsi)
        pci::PciConfigWrite32(addr, g.msi_cap, hdr & ~(1u << 16));
    // IrqFreeVector clears the slot and waits until no CPU is still inside
    // HdaIrqHandler (MSI targets the BSP; teardown may run elsewhere), so g.*
    // may be torn down once it returns.
    arch::IrqFreeVector(g.msi_vector);
    g.msi_vector = 0u;
    // Hand INTx back as SetupMsi found it (Write32 at offset 0x04 writes 0 to
    // the RW1C status half, which leaves it unchanged).
    const u32 cmd_status = pci::PciConfigRead32(addr, 0x04);
    if (cmd_status != 0xFFFFFFFFu && !g.msi_intx_was_disabled)
        pci::PciConfigWrite32(addr, 0x04, (cmd_status & 0x0000FFFFu) & ~(1u << 10));
    g.msi_cap = 0u;
}
#endif

::duetos::core::Result<void> StreamRunLocked(const AudioControllerInfo& a, u8 sd_idx, bool run);
::duetos::core::Result<void> StreamSetInterruptsLocked(const AudioControllerInfo& a, u8 sd_idx, bool enable);

} // namespace

::duetos::core::Result<void> BringUp(const AudioControllerInfo& a)
{
    HdaLifecycleLockGuard lifecycle_guard;
    if (LoadLive())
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

    if (target.mmio_virt == nullptr || HdaMappedMmioBytes(target.mmio_size) < kHdaMinMmioBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    // DP-20: claim the controller's DMA identity BEFORE bus mastering, so an
    // isolated domain (Strict IOMMU) is in place before the controller can
    // issue its first DMA. Idempotent per BDF (a re-BringUp after a Teardown
    // that kept its buffers gets the same slot). A failed attach (domain pool
    // exhausted, IOMMU flush failure) means the driver must not bind.
    auto dma_dev = mm::DmaDeviceAttach(0, target.bus, target.device, target.function, "hda");
    if (!dma_dev.has_value())
    {
        KLOG_WARN("drivers/audio/hda", "DMA domain attach failed; controller not brought up");
        return ::duetos::core::Err{dma_dev.error()};
    }

    // Ensure memory-space decode + PCI Bus Master Enable are set (Teardown clears BME).
    const pci::DeviceAddress pci_addr{target.bus, target.device, target.function, 0};
    const u16 pci_cmd = pci::PciConfigRead16(pci_addr, 0x04);
    constexpr u16 kPciCmdMemAndBme = (1u << 1) | (1u << 2);
    if ((pci_cmd & kPciCmdMemAndBme) != kPciCmdMemAndBme)
        pci::PciConfigWrite32(pci_addr, 0x04, static_cast<u32>(pci_cmd | kPciCmdMemAndBme));

    {
        VerbLockGuard verb_guard;
        HdaDmaLockGuard dma_guard;
        g.controller = target;
    }

    // Controller reset per HDA 1.0a section 4.2.2: quiesce DMA engines, clear
    // wake status, assert CRST#=0, hold it, de-assert and wait for the link
    // to come back before codecs signal their SDI wake in STATESTS.
    if (!ResetController(target))
        KLOG_WARN("drivers/audio/hda", "controller reset handshake did not complete; continuing");

    // HDA spec section 4.3 requires >= 521 us after CRST=1 for codecs to
    // assert SDI wake events in STATESTS. Always give every codec that full
    // window before sampling (so a slow second codec is not missed when a
    // fast one already set its bit), then keep waiting up to 2 ms if none
    // has appeared yet.
    SpinWaitNs(600ULL * 1000);
    u16 statests = Mmio16(target, kHdaRegStatests);
    if (statests == 0u)
    {
        const time::SpinDeadline wake_deadline = time::SpinDeadlineAfterNs(kHdaStatestsWaitNs);
        while (!time::SpinDeadlineExpired(wake_deadline))
        {
            statests = Mmio16(target, kHdaRegStatests);
            if (statests != 0u)
                break;
            arch::Inb(0x80);
            CpuPause();
        }
    }
    Mmio16Write(target, kHdaRegStatests, statests);

    // CORB / RIRB / DMA position buffer: mapped in the controller's domain.
    auto r = mm::AllocDmaCoherent(*dma_dev.value(), kHdaScratchBytes, mm::Zone::Dma32);
    if (!r.has_value())
    {
        // Nothing of ours is in the domain: tear it down (device blocked).
        mm::DmaDeviceDetach(dma_dev.value());
        return ::duetos::core::Err{r.error()};
    }
    // Read GCAP so the StreamArm() helper knows ISS / OSS bounds, clamped to
    // the architectural max (30 SDs) and the BAR0 mapped MMIO window.
    const u16 gcap = Mmio16(target, kHdaRegGcap);
    const u8 max_sd = ClampStreamCountToBar(target.mmio_size);
    u8 iss = static_cast<u8>((gcap >> 8) & 0x0F);
    u8 oss = static_cast<u8>((gcap >> 12) & 0x0F);
    if (iss > max_sd)
        iss = max_sd;
    const u8 rem_sd = static_cast<u8>(max_sd - iss);
    if (oss > rem_sd)
        oss = rem_sd;

    {
        VerbLockGuard verb_guard;
        HdaDmaLockGuard dma_guard;
        g.dma = r.value();
        g.dma_device = dma_dev.value();
        g.input_stream_count = iss;
        g.output_stream_count = oss;
        g.corb_wp = 0;
        g.rirb_rp = 0;
        g.unsol_head = 0;
        g.unsol_tail = 0;
    }
    JackInvReset();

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

    Mmio32Write(target, kHdaRegRirblbase, static_cast<u32>(rirb_phys & 0xFFFFFFFFu));
    Mmio32Write(target, kHdaRegRirbubase, static_cast<u32>(rirb_phys >> 32));
    Mmio8Write(target, kHdaRegRirbsize, kHdaSizeSel256);
    Mmio16Write(target, kHdaRegRirbwp, kHdaRirbwpRst);
    Mmio16Write(target, kHdaRegRintcnt, 1);
    Mmio8Write(target, kHdaRegRirbsts, static_cast<u8>(kHdaRirbstsRintfl | kHdaRirbstsRirbois));

    Mmio8Write(target, kHdaRegCorbctl, kHdaCorbctlRun);
    Mmio8Write(target, kHdaRegRirbctl, static_cast<u8>(kHdaRirbctlDmaen | kHdaRirbctlRintctl));
    if (!g.use_ici)
        SetUnsolAccept(target, true);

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
    {
        VerbLockGuard verb_guard;
        HdaDmaLockGuard dma_guard;
        g.posbuf_enabled = ((dpl_readback & kHdaDplbaseEnableBit) != 0);
        StoreLive(true);
    }
    KLOG_DEBUG_V("drivers/audio/hda", "DPLBASE readback", dpl_readback);

    u32 found = 0;
    for (u32 slot = 0; slot < 15; ++slot)
    {
        if ((statests & (1u << slot)) == 0)
            continue;
        bool vendor_timed_out = false;
        const u32 vendor = IssueVerbTimed(target, static_cast<u8>(slot), 0, kHdaVerbGetParameter, kHdaParamVendorId,
                                          &vendor_timed_out);
        if (vendor_timed_out || vendor == 0u || vendor == 0xFFFFFFFFu)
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

#if !defined(DUETOS_HOST_TEST)
    // Interrupts: MSI when the function exposes it. INTCTL.GIE and per-stream
    // SIE bits are only set by StreamSetInterrupts once a stream wants IOC.
    if (SetupMsi(target))
    {
        arch::SerialWrite("[hda]   irq: msi vector=");
        arch::SerialWriteHex(g.msi_vector);
        arch::SerialWrite("\n");
    }
    else
    {
        arch::SerialWrite("[hda]   irq: no MSI - stream position is polled\n");
    }
#endif
    arch::SerialWrite("[hda]   verb transport: ");
    arch::SerialWrite(g.use_ici ? "immediate-command (CORB/RIRB stalled)\n" : "corb/rirb\n");

    {
        HdaDmaLockGuard dma_guard;
        StoreBroughtUp(true);
    }
    return {};
}

// Both output (`StreamDirection::Output`) and input/capture
// (`StreamDirection::Input`) stream descriptors are supported here and
// wired to the in-kernel playback mixer and capture ring in
// `kernel/subsystems/audio/audio_backend.{h,cpp}`.
::duetos::core::Result<u8> StreamArm(const AudioControllerInfo& a, StreamDirection dir, const StreamFormat& fmt,
                                     u64 bdl_phys, u32 buffer_bytes, u8 last_valid_index)
{
    HdaLifecycleLockGuard lifecycle_guard;
    if (!LoadBroughtUp())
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
    if (!HdaMmioRangeValid(ctrl.mmio_size, sd_off, kHdaSdStride))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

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

    // Clear any stale BCIS/FIFOE/DESE status (RW1C) left by a previous user.
    Mmio8Write(ctrl, sd_off + kHdaSdRegSts, kHdaSdStsAll);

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
    Mmio8Write(ctrl, sd_off + kHdaSdRegCtl + 2u, ctl_byte_2);

    {
        HdaDmaLockGuard dma_guard;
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
    HdaLifecycleLockGuard lifecycle_guard;
    AudioControllerInfo a{};
    u8 clamped_streams = 0u;
    {
        // Drain any in-flight verb issuer and StreamPosition reader before
        // halting DMA and releasing g.dma. Lock order: lifecycle -> verb -> dma.
        VerbLockGuard verb_guard;
        HdaDmaLockGuard dma_guard;
        if (!LoadLive())
            return;
        StoreBroughtUp(false);
        StoreLive(false);
        a = g.controller;
        const u8 total_streams = static_cast<u8>(g.input_stream_count + g.output_stream_count);
        const u8 bar_cap = ClampStreamCountToBar(a.mmio_size);
        clamped_streams = (total_streams > bar_cap) ? bar_cap : total_streams;
        g.posbuf_enabled = false;
        g.armed_mask = 0;
        g.streams_armed = 0;
    }

    bool streams_halted = true;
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

#if !defined(DUETOS_HOST_TEST)
    TeardownMsi(a);
#endif
    Mmio32Write(a, kHdaRegIntctl, 0);

    // Disable DMA Position Buffer before halting CORB/RIRB and freeing DMA.
    Mmio32Write(a, kHdaRegDplbase, 0);
    Mmio32Write(a, kHdaRegDpubase, 0);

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
        return;
    }

    // Unmapped from the domain before the frames are released (leaked if the
    // unmap fails). Then the domain itself goes: the controller is blocked,
    // and any BDL / PCM ring a stream layer still holds is unmapped with it
    // (its later FreeDmaCoherent finds no mapping and just frees).
    mm::FreeDmaCoherent(g.dma);
    mm::DmaDeviceDetach(g.dma_device);
    {
        VerbLockGuard verb_guard;
        HdaDmaLockGuard dma_guard;
        g = {};
        ResetIrqCountersAtomic();
    }
}

bool IsBroughtUp()
{
    return LoadBroughtUp();
}

bool IsPosBufEnabled()
{
    HdaDmaLockGuard dma_guard;
    return LoadBroughtUp() && g.posbuf_enabled;
}

const AudioControllerInfo* ActiveController()
{
    return LoadBroughtUp() ? &g.controller : nullptr;
}

::duetos::mm::DmaDevice* ControllerDmaDevice()
{
    HdaDmaLockGuard dma_guard;
    return LoadBroughtUp() ? g.dma_device : nullptr;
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
    HdaDmaLockGuard dma_guard;
    if (!LoadBroughtUp())
        return 0u;
    return static_cast<u8>(g.input_stream_count + g.output_stream_count);
}
u32 ArmedStreamCount()
{
    HdaDmaLockGuard dma_guard;
    return g.streams_armed;
}

namespace
{

::duetos::core::Result<void> StreamRunLocked(const AudioControllerInfo& a, u8 sd_idx, bool run)
{
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (!LoadBroughtUp() || ctrl.mmio_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    const u8 total = static_cast<u8>(g.input_stream_count + g.output_stream_count);
    if (sd_idx >= total)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if ((g.armed_mask & (1ULL << sd_idx)) == 0)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    const u64 sd_off = kHdaSdBase + static_cast<u64>(sd_idx) * kHdaSdStride;
    if (!HdaMmioRangeValid(ctrl.mmio_size, sd_off, kHdaSdStride))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    u8 ctl = Mmio8(ctrl, sd_off + kHdaSdRegCtl);
    if (run)
        ctl |= kHdaSdCtlRun;
    else
        ctl = static_cast<u8>(ctl & ~kHdaSdCtlRun);
    Mmio8Write(ctrl, sd_off + kHdaSdRegCtl, ctl);
    KLOG_DEBUG_V("drivers/audio/hda", run ? "StreamRun: set RUN sd_idx" : "StreamRun: clear RUN sd_idx", sd_idx);
    return {};
}

::duetos::core::Result<void> StreamSetInterruptsLocked(const AudioControllerInfo& a, u8 sd_idx, bool enable)
{
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (!LoadBroughtUp() || ctrl.mmio_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    const u8 total = static_cast<u8>(g.input_stream_count + g.output_stream_count);
    if (sd_idx >= total || sd_idx >= 30u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (enable && g.msi_vector == 0u)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
    const u64 sd_off = kHdaSdBase + static_cast<u64>(sd_idx) * kHdaSdStride;
    if (!HdaMmioRangeValid(ctrl.mmio_size, sd_off, kHdaSdStride))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    u8 ctl = Mmio8(ctrl, sd_off + kHdaSdRegCtl);
    if (enable)
    {
        Mmio8Write(ctrl, sd_off + kHdaSdRegSts, kHdaSdStsAll);
        ctl = static_cast<u8>(ctl | kHdaSdCtlIrqMask);
        g.intctl_shadow |= (1u << sd_idx) | kHdaIntctlGie;
    }
    else
    {
        ctl = static_cast<u8>(ctl & ~kHdaSdCtlIrqMask);
        g.intctl_shadow &= ~(1u << sd_idx);
        if ((g.intctl_shadow & kHdaIntSisMask) == 0u)
            g.intctl_shadow = 0u;
    }
    Mmio8Write(ctrl, sd_off + kHdaSdRegCtl, ctl);
    Mmio32Write(ctrl, kHdaRegIntctl, g.intctl_shadow);
    return {};
}

} // namespace

::duetos::core::Result<void> StreamRun(const AudioControllerInfo& a, u8 sd_idx, bool run)
{
    HdaLifecycleLockGuard lifecycle_guard;
    return StreamRunLocked(a, sd_idx, run);
}

::duetos::core::Result<void> StreamDisarm(const AudioControllerInfo& a, u8 sd_idx)
{
    HdaLifecycleLockGuard lifecycle_guard;
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (!LoadBroughtUp() || ctrl.mmio_virt == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    const u8 total = static_cast<u8>(g.input_stream_count + g.output_stream_count);
    if (sd_idx >= total)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if ((g.armed_mask & (1ULL << sd_idx)) == 0)
        return {};
    (void)StreamRunLocked(ctrl, sd_idx, false);
    const u64 sd_off = kHdaSdBase + static_cast<u64>(sd_idx) * kHdaSdStride;
    if (!HdaMmioRangeValid(ctrl.mmio_size, sd_off, kHdaSdStride))
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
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
    if (g.msi_vector != 0u)
        (void)StreamSetInterruptsLocked(ctrl, sd_idx, false);
    {
        HdaDmaLockGuard dma_guard;
        g.armed_mask &= ~(1ULL << sd_idx);
        if (g.streams_armed > 0)
            --g.streams_armed;
        if (sd_idx < kHdaPosBufMaxStreams)
            g.sd_cbl[sd_idx] = 0;
    }
    return {};
}

// Read stream position using the HDA DMA Position Buffer (DPLBASE/DPUBASE)
// when enabled and populated with a valid in-range offset, falling back
// cleanly to SD_LPIB when posbuf is disabled or left at 0 by an emulator.
u32 StreamPosition(const AudioControllerInfo& a, u8 sd_idx)
{
    HdaDmaLockGuard dma_guard;
    if (!LoadBroughtUp())
        return 0;
    const AudioControllerInfo& ctrl = (LoadLive() && g.controller.mmio_virt != nullptr) ? g.controller : a;
    if (ctrl.mmio_virt == nullptr)
        return 0;
    const u8 total = static_cast<u8>(g.input_stream_count + g.output_stream_count);
    if (sd_idx >= total)
        return 0;
    const u64 sd_off = kHdaSdBase + static_cast<u64>(sd_idx) * kHdaSdStride;
    if (!HdaMmioRangeValid(ctrl.mmio_size, sd_off, kHdaSdStride))
        return 0;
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
    if (!LoadLive() && g_verb_transport == nullptr)
        return 0;
    return IssueVerbRawAndPoll(a, EncodeVerb16(codec, node, verb12, payload16));
}

::duetos::core::Result<OutputPath> FindFirstOutputPath()
{
    if (!LoadBroughtUp())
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
        u8 converter = 0u;
        if (const HdaCodecGraph* cg = GraphForSlot(rec.codec_slot); cg != nullptr)
        {
            // Graph-backed codec: only pins with a real pin -> (mixer|selector)*
            // -> DAC route are candidates, and the converter is that route's DAC.
            const HdaWidget* w = HdaGraphWidget(*cg, rec.pin_node);
            if (w == nullptr || !HdaPinIsOutputCapable(*w))
                continue;
            const HdaRoute route = HdaFindOutputRoute(*cg, rec.pin_node);
            if (!route.valid)
                continue;
            converter = HdaRouteConverter(route, HdaRouteKind::Playback);
        }
        else
        {
            if (g.codec_dac_count[rec.codec_slot] == 0u || g.codec_first_dac_node[rec.codec_slot] == 0u)
                continue;
            converter = g.codec_first_dac_node[rec.codec_slot];
        }

        HdaPinCandidate& c = candidates[cand_count++];
        c.codec_slot = rec.codec_slot;
        c.pin_node = rec.pin_node;
        c.converter_node = converter;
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
    bool timed_out = false;
    (void)IssueVerbTimed16(a, codec, node, /*verb12=*/0x200, format, &timed_out);
    if (timed_out)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    return {};
}

::duetos::core::Result<void> CodecSetAmpGainMute(const AudioControllerInfo& a, u8 codec, u8 node, u16 payload)
{
    bool timed_out = false;
    (void)IssueVerbTimed16(a, codec, node, /*verb12=*/0x300, payload, &timed_out);
    if (timed_out)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    return {};
}

::duetos::core::Result<void> CodecSetConverterStream(const AudioControllerInfo& a, u8 codec, u8 node, u8 stream_tag,
                                                     u8 channel)
{
    const u32 verb = 0x706;
    const u8 payload = static_cast<u8>(((stream_tag & 0xF) << 4) | (channel & 0xF));
    bool timed_out = false;
    (void)IssueVerbTimed(a, codec, node, verb, payload, &timed_out);
    if (timed_out)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    return {};
}

::duetos::core::Result<void> CodecSetPinWidgetControl(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload)
{
    bool timed_out = false;
    (void)IssueVerbTimed(a, codec, node, kHdaVerbSetPinWidgetControl, payload, &timed_out);
    if (timed_out)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    return {};
}

::duetos::core::Result<void> CodecSetEapdBtlEnable(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload)
{
    bool timed_out = false;
    (void)IssueVerbTimed(a, codec, node, kHdaVerbSetEapdBtlEnable, payload, &timed_out);
    if (timed_out)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
    return {};
}

::duetos::core::Result<void> CodecSetPowerState(const AudioControllerInfo& a, u8 codec, u8 node, u8 power_state)
{
    bool timed_out = false;
    (void)IssueVerbTimed(a, codec, node, kHdaVerbSetPowerState, power_state, &timed_out);
    if (timed_out)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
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
    if (g_verb_transport == nullptr && (ctrl.mmio_virt == nullptr || !LoadLive()))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (codec >= 15u || pin_node == 0u || out_buf == nullptr || max_len < kHdaEldMinTotalBytes)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    bool eld_size_raw_timed_out = false;
    const u32 eld_size_raw =
        IssueVerbTimed(ctrl, codec, pin_node, kHdaVerbGetHdmiDipSize, kHdaDipSizeEldBuffer, &eld_size_raw_timed_out);
    if (eld_size_raw_timed_out)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    const u32 eld_size = eld_size_raw & 0xFFu;
    if (eld_size < kHdaEldMinTotalBytes || eld_size > max_len)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    for (u32 offset = 0u; offset < eld_size; ++offset)
    {
        bool resp_timed_out = false;
        const u32 resp =
            IssueVerbTimed(ctrl, codec, pin_node, kHdaVerbGetHdmiEldData, static_cast<u8>(offset), &resp_timed_out);
        if (resp_timed_out)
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
    if (g_verb_transport == nullptr && (ctrl.mmio_virt == nullptr || !LoadLive()))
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
    if (g_verb_transport == nullptr && (ctrl.mmio_virt == nullptr || !LoadLive()))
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
    VerbLockGuard guard;
    g_verb_transport = fn;
    g_verb_transport_ctx = ctx;
}

namespace
{
// [0] = Input route, [1] = Output route. Guarded by g_verb_mutex (claims are
// rare lifecycle events; reusing the verb lock keeps one HDA lock order).
constinit HdaRouteOwner g_route_owner[2] = {HdaRouteOwner::None, HdaRouteOwner::None};

inline u32 RouteSlot(StreamDirection dir)
{
    return dir == StreamDirection::Output ? 1u : 0u;
}
} // namespace

bool HdaClaimRoute(StreamDirection dir, HdaRouteOwner who)
{
    if (who == HdaRouteOwner::None)
        return false;
    VerbLockGuard guard;
    HdaRouteOwner& cur = g_route_owner[RouteSlot(dir)];
    if (cur != HdaRouteOwner::None && cur != who)
        return false;
    cur = who;
    return true;
}

void HdaReleaseRoute(StreamDirection dir, HdaRouteOwner who)
{
    VerbLockGuard guard;
    HdaRouteOwner& cur = g_route_owner[RouteSlot(dir)];
    if (cur == who)
        cur = HdaRouteOwner::None;
}

HdaRouteOwner HdaRouteOwnerOf(StreamDirection dir)
{
    VerbLockGuard guard;
    return g_route_owner[RouteSlot(dir)];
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

void HdaSetHdmiHotplugCallback(HdaHdmiHotplugFn fn, void* ctx)
{
    HdaDmaLockGuard dma_guard;
    g_hdmi_hotplug_fn = fn;
    g_hdmi_hotplug_ctx = ctx;
}

namespace
{

::duetos::core::Result<void> RefreshHdmiPinEldInternal(u32 hdmi_idx, bool notify_hotplug)
{
    if (hdmi_idx >= g.hdmi_pin_count || hdmi_idx >= kHdaMaxHdmiPins || !g.hdmi_pins[hdmi_idx].live)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};
    if (!LoadLive() && g_verb_transport == nullptr)
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};

    HdaHdmiEndpointInfo& rec = g.hdmi_pins[hdmi_idx];
    const bool was_active = rec.presence_detect && rec.eld_valid && rec.eld_parsed;

    bool raw_sense_timed_out = false;
    const u32 raw_sense =
        IssueVerbTimed(g.controller, rec.codec_slot, rec.pin_node, kHdaVerbGetPinSense, 0u, &raw_sense_timed_out);
    if (raw_sense_timed_out)
        return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};

    const HdaPinSenseStatus ps = HdaDecodePinSense(raw_sense, /*is_digital_pin=*/true);
    rec.presence_detect = ps.presence_detect;
    rec.eld_valid = ps.eld_valid;
    JackInvStampPresence(rec.codec_slot, rec.pin_node, raw_sense);

    if (!ps.presence_detect || !ps.eld_valid)
    {
        ClearHdmiPinEldCache(&rec);
        if (notify_hotplug && was_active)
            NotifyHdmiHotplug(hdmi_idx, false);
        return {};
    }

    u8 raw_eld[256] = {};
    u32 eld_len = 0u;
    auto read_r =
        CodecReadEld(g.controller, rec.codec_slot, rec.pin_node, raw_eld, static_cast<u32>(sizeof(raw_eld)), &eld_len);
    if (!read_r.has_value())
    {
        ClearHdmiPinEldCache(&rec);
        if (notify_hotplug && was_active)
            NotifyHdmiHotplug(hdmi_idx, false);
        return ::duetos::core::Err{read_r.error()};
    }

    HdaEldInfo parsed{};
    if (!HdaParseEld(raw_eld, eld_len, &parsed))
    {
        ClearHdmiPinEldCache(&rec);
        if (notify_hotplug && was_active)
            NotifyHdmiHotplug(hdmi_idx, false);
        return ::duetos::core::Err{::duetos::core::ErrorCode::Corrupt};
    }

    rec.eld = parsed;
    rec.eld_parsed = true;
    rec.max_lpcm_channels = HdaEldMaxLpcmChannels(parsed);
    rec.best_lpcm_rate_hz = HdaEldBestLpcmRate(parsed, 48000u);
    if (notify_hotplug && !was_active)
        NotifyHdmiHotplug(hdmi_idx, true);
    return {};
}

} // namespace

::duetos::core::Result<void> HdaRefreshHdmiPinEld(u32 hdmi_idx)
{
    return RefreshHdmiPinEldInternal(hdmi_idx, /*notify_hotplug=*/true);
}

namespace
{

// Set by an analog jack's unsolicited response, taken by the PCM layer's jack
// service (task context). Outside HdaState so Teardown never resets it with a
// plain store.
constinit u32 g_jack_event = 0u;

void AtomicStoreJackEvent(u32 v)
{
#if defined(_MSC_VER) && !defined(__clang__)
    *reinterpret_cast<volatile u32*>(&g_jack_event) = v;
#else
    __atomic_store_n(&g_jack_event, v, __ATOMIC_RELEASE);
#endif
}

u32 AtomicTakeJackEvent()
{
#if defined(_MSC_VER) && !defined(__clang__)
    const u32 v = *reinterpret_cast<volatile u32*>(&g_jack_event);
    *reinterpret_cast<volatile u32*>(&g_jack_event) = 0u;
    return v;
#else
    return __atomic_exchange_n(&g_jack_event, 0u, __ATOMIC_ACQ_REL);
#endif
}

// An analog output pin whose plug state can change the choice of output.
bool JackIsWatched(const HdaJackRecord& rec)
{
    const HdaDefaultDevice dev = rec.config.default_device;
    return rec.codec_slot < 15u && !g.codec_is_hdmi[rec.codec_slot] &&
           rec.config.port_connectivity != HdaPortConnectivity::NoPhysicalConn && !rec.config.jack_detect_override &&
           (rec.pin_caps & kHdaPinCapPresenceDetect) != 0u &&
           (dev == HdaDefaultDevice::HpOut || dev == HdaDefaultDevice::LineOut || dev == HdaDefaultDevice::Speaker);
}

// The tag is the pin's node id, as for HDMI pins. The event only says "look
// again": plug state is always read back with GET_PIN_SENSE.
bool LatchJackEvent(const HdaUnsolResponse& unsol)
{
    const u32 jack_count = JackInvCount();
    for (u32 idx = 0u; idx < jack_count; ++idx)
    {
        HdaJackRecord rec{};
        if (!JackInvRead(idx, &rec) || rec.codec_slot != unsol.codec_addr || !JackIsWatched(rec) ||
            static_cast<u8>(rec.pin_node & kHdaUnsolTagMask) != unsol.tag)
            continue;
        AtomicStoreJackEvent(1u);
        return true;
    }
    return false;
}

} // namespace

u32 HdaEnableJackEvents(const AudioControllerInfo& a)
{
    if (!LoadBroughtUp())
        return 0u;
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    u32 watched = 0u;
    const u32 jack_count = JackInvCount();
    for (u32 idx = 0u; idx < jack_count; ++idx)
    {
        HdaJackRecord rec{};
        if (!JackInvRead(idx, &rec) || !JackIsWatched(rec))
            continue;
        (void)CodecSetUnsolEnable(ctrl, rec.codec_slot, rec.pin_node, true,
                                  static_cast<u8>(rec.pin_node & kHdaUnsolTagMask));
        ++watched;
    }
    return watched;
}

bool HdaTakeJackEvent()
{
    return AtomicTakeJackEvent() != 0u;
}

void SilenceOutputPin(const AudioControllerInfo& a, u8 codec, u8 pin_node)
{
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    const u16 mute = HdaEncodeAmpGainMute(/*set_output=*/true, /*set_input=*/false, /*mute=*/true, 0x00u);
    (void)CodecSetAmpGainMute(ctrl, codec, pin_node, mute);
    (void)CodecSetPinWidgetControl(ctrl, codec, pin_node, 0u);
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
        return LatchJackEvent(unsol);

    if (!LoadLive() && g_verb_transport == nullptr)
    {
        HdaHdmiEndpointInfo& rec = g.hdmi_pins[matched_idx];
        const bool was_active = rec.presence_detect && rec.eld_valid;
        rec.presence_detect = unsol.pd_flag;
        rec.eld_valid = unsol.eldv_flag;
        if (!rec.presence_detect || !rec.eld_valid)
            ClearHdmiPinEldCache(&rec);
        const bool now_active = rec.presence_detect && rec.eld_valid;
        if (was_active != now_active)
            NotifyHdmiHotplug(matched_idx, now_active);
        return true;
    }

    auto r = RefreshHdmiPinEldInternal(matched_idx, /*notify_hotplug=*/true);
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

    if (!LoadLive() && g_verb_transport == nullptr)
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
void HdaHostTestEnableMockDma(bool enable)
{
    g_host_dma_enabled.store(enable, std::memory_order_release);
}

u32 HdaHostTestLiveDmaAllocs()
{
    return g_host_dma_live_allocs.load(std::memory_order_acquire);
}

bool HdaHostTestAllocDma(u64 bytes, void** out_virt, u64* out_phys)
{
    if (out_virt != nullptr)
        *out_virt = nullptr;
    if (out_phys != nullptr)
        *out_phys = 0ULL;
    if (!g_host_dma_enabled.load(std::memory_order_acquire) || bytes == 0ULL || out_virt == nullptr ||
        out_phys == nullptr)
        return false;
    void* mem = std::calloc(1u, static_cast<std::size_t>(bytes));
    if (mem == nullptr)
        return false;
    const u64 stride = (bytes + 4095ULL) & ~4095ULL;
    const u64 phys = g_host_dma_next_phys.fetch_add(stride + 4096ULL, std::memory_order_relaxed);
    g_host_dma_live_allocs.fetch_add(1u, std::memory_order_acq_rel);
    *out_virt = mem;
    *out_phys = phys;
    return true;
}

void HdaHostTestFreeDma(void* virt)
{
    if (virt == nullptr)
        return;
    std::free(virt);
    g_host_dma_live_allocs.fetch_sub(1u, std::memory_order_acq_rel);
}

void HdaHostTestSetCpuSyncHook(HdaHostTestCpuSyncFn hook)
{
    mm::g_cpu_sync_hook = hook;
}

void HdaHostTestReset()
{
    HdaLifecycleLockGuard lifecycle_guard;
    VerbLockGuard verb_guard;
    HdaDmaLockGuard dma_guard;
    if (g.dma.virt != nullptr)
        HdaHostTestFreeDma(g.dma.virt);
    StoreLive(false);
    StoreBroughtUp(false);
    g = {};
    ResetIrqCountersAtomic();
    g_verb_transport = nullptr;
    g_verb_transport_ctx = nullptr;
    g_hdmi_hotplug_fn = nullptr;
    g_hdmi_hotplug_ctx = nullptr;
    g_route_owner[0] = HdaRouteOwner::None;
    g_route_owner[1] = HdaRouteOwner::None;
    g_host_dma_enabled.store(false, std::memory_order_release);
    JackInvReset();
}

void HdaHostTestSetCodecGraph(u8 codec_slot, const HdaCodecGraph& graph)
{
    if (codec_slot >= 15u)
        return;
    u8 idx = g.graph_of_slot[codec_slot];
    if (idx == 0u)
    {
        if (g.graph_count >= kHdaMaxGraphs)
            return;
        idx = static_cast<u8>(++g.graph_count);
        g.graph_of_slot[codec_slot] = idx;
    }
    g.graphs[idx - 1u] = graph;
    g.graphs[idx - 1u].codec_addr = codec_slot;
    g.codec_vendor[codec_slot] = graph.vendor_id;
    StoreLive(true);
    StoreBroughtUp(true);
}

void HdaHostTestSeedCodecAndJack(u8 codec_slot, u32 vendor_id, u8 first_dac_node, u8 pin_node, u32 config_default_raw,
                                 bool presence_known, bool present, u32 pin_caps)
{
    if (codec_slot >= 15u || pin_node == 0u)
        return;
    StoreLive(true);
    StoreBroughtUp(true);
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
    if (!LoadBroughtUp())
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
    if (!LoadBroughtUp())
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
        bool sense_timed_out = false;
        const u32 sense = IssueVerbTimed(ctrl, rec.codec_slot, rec.pin_node, kHdaVerbGetPinSense, 0u, &sense_timed_out);
        if (!sense_timed_out && (sense != 0u || (rec.pin_caps & kHdaPinCapPresenceDetect) != 0u))
            JackInvStampPresence(rec.codec_slot, rec.pin_node, sense);
    }
}

::duetos::core::Result<void> ConfigureOutputPath(const AudioControllerInfo& a, u8 codec, u8 dac_node, u8 pin_node,
                                                 u8 stream_tag, u16 format)
{
    const AudioControllerInfo& ctrl = ActiveCtrl(a);
    if (g_verb_transport == nullptr && (ctrl.mmio_virt == nullptr || !LoadLive()))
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

    // Graph-backed codec: program the whole pin <- (mixer|selector)* <- DAC
    // route (connection selects, mixer input amps, EAPD, pin control).
    if (const HdaCodecGraph* cg = GraphForSlot(codec); cg != nullptr)
    {
        const HdaRoute route = HdaFindOutputRoute(*cg, pin_node);
        if (route.valid && HdaRouteConverter(route, HdaRouteKind::Playback) == dac_node)
        {
            HdaVerbPlan plan{};
            if (HdaPlanOutputRoute(*cg, route, stream_tag, format, /*dac_gain_percent=*/100u, &plan))
            {
                const PlanDispatchResult dr = DispatchPlan(ctrl, plan);
                arch::SerialWrite("[hda]   output route programmed: pin=");
                arch::SerialWriteHex(pin_node);
                for (u32 i = 1u; i < route.hop_count; ++i)
                {
                    arch::SerialWrite(" <- ");
                    arch::SerialWriteHex(route.hops[i].nid);
                }
                arch::SerialWrite(" verbs=");
                arch::SerialWriteHex(plan.count);
                arch::SerialWrite(" timeouts=");
                arch::SerialWriteHex(dr.timeouts);
                arch::SerialWrite(" req_timeouts=");
                arch::SerialWriteHex(dr.required_timeouts);
                arch::SerialWrite("\n");
                if (plan.count != 0u && (dr.required_timeouts > 0u || dr.timeouts == plan.count))
                    return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
                return {};
            }
        }
    }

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
    if (!LoadBroughtUp())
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
        u8 converter = 0u;
        if (const HdaCodecGraph* cg = GraphForSlot(rec.codec_slot); cg != nullptr)
        {
            const HdaWidget* w = HdaGraphWidget(*cg, rec.pin_node);
            if (w == nullptr || !HdaPinIsInputCapable(*w))
                continue;
            const HdaRoute route = HdaFindInputRoute(*cg, rec.pin_node);
            if (!route.valid)
                continue;
            converter = HdaRouteConverter(route, HdaRouteKind::Capture);
        }
        else
        {
            if (g.codec_adc_count[rec.codec_slot] == 0u || g.codec_first_adc_node[rec.codec_slot] == 0u)
                continue;
            converter = g.codec_first_adc_node[rec.codec_slot];
        }

        HdaPinCandidate& c = candidates[cand_count++];
        c.codec_slot = rec.codec_slot;
        c.pin_node = rec.pin_node;
        c.converter_node = converter;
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
    if (g_verb_transport == nullptr && (ctrl.mmio_virt == nullptr || !LoadLive()))
        return ::duetos::core::Err{::duetos::core::ErrorCode::NotReady};
    if (codec >= 15 || adc_node == 0 || pin_node == 0 || stream_tag == 0 || stream_tag >= 16)
        return ::duetos::core::Err{::duetos::core::ErrorCode::InvalidArgument};

    const u32 codec_vendor = g.codec_vendor[codec];
    const HdaCodecQuirkEntry quirk = HdaLookupCodecQuirk(codec_vendor);
    HdaJackRecord pin_rec{};
    const bool have_pin = JackInvFindByCodecPin(codec, pin_node, &pin_rec);
    const HdaDefaultDevice pin_dev = have_pin ? pin_rec.config.default_device : HdaDefaultDevice::MicIn;
    const u32 pin_caps = have_pin ? pin_rec.pin_caps : 0u;

    if (const HdaCodecGraph* cg = GraphForSlot(codec); cg != nullptr)
    {
        // Search from this specific ADC so the route matches the caller's
        // converter choice.
        const HdaRoute route = HdaFindRoute(*cg, adc_node, HdaRouteKind::Capture, pin_node);
        if (route.valid)
        {
            HdaVerbPlan plan{};
            if (HdaPlanInputRoute(*cg, route, stream_tag, format, &plan))
            {
                const PlanDispatchResult dr = DispatchPlan(ctrl, plan);
                arch::SerialWrite("[hda]   input route programmed: adc=");
                arch::SerialWriteHex(adc_node);
                for (u32 i = 1u; i < route.hop_count; ++i)
                {
                    arch::SerialWrite(" <- ");
                    arch::SerialWriteHex(route.hops[i].nid);
                }
                arch::SerialWrite(" verbs=");
                arch::SerialWriteHex(plan.count);
                arch::SerialWrite(" timeouts=");
                arch::SerialWriteHex(dr.timeouts);
                arch::SerialWrite(" req_timeouts=");
                arch::SerialWriteHex(dr.required_timeouts);
                arch::SerialWrite("\n");
                if (plan.count != 0u && (dr.required_timeouts > 0u || dr.timeouts == plan.count))
                    return ::duetos::core::Err{::duetos::core::ErrorCode::Timeout};
                return {};
            }
        }
    }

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

u16 StreamFormatWord(const StreamFormat& fmt)
{
    return EncodeFormat(fmt);
}

const HdaCodecGraph* CodecGraph(u8 slot)
{
    return GraphForSlot(slot);
}

::duetos::core::Result<void> StreamSetInterrupts(const AudioControllerInfo& a, u8 sd_idx, bool enable)
{
    HdaLifecycleLockGuard lifecycle_guard;
    return StreamSetInterruptsLocked(a, sd_idx, enable);
}

bool IrqActive()
{
    HdaDmaLockGuard dma_guard;
    return LoadBroughtUp() && g.msi_vector != 0u;
}

u64 IrqCount()
{
#if defined(_MSC_VER) && !defined(__clang__)
    return *reinterpret_cast<const volatile u64*>(&g_irq_count);
#else
    return __atomic_load_n(&g_irq_count, __ATOMIC_RELAXED);
#endif
}

u64 StreamIocCount(u8 sd_idx)
{
    if (sd_idx >= kHdaPosBufMaxStreams)
        return 0u;
#if defined(_MSC_VER) && !defined(__clang__)
    return *reinterpret_cast<const volatile u64*>(&g_sd_ioc_count[sd_idx]);
#else
    return __atomic_load_n(&g_sd_ioc_count[sd_idx], __ATOMIC_RELAXED);
#endif
}

u32 HdaDrainUnsolicited()
{
    u32 n = 0u;
    while (n < kHdaUnsolQueueCap)
    {
        // Pop under the verb lock (the producer is DispatchVerb, which holds
        // it), then handle with the lock dropped: the handler re-senses the
        // pin / re-reads the ELD through DispatchVerb itself.
        u64 entry = 0u;
        {
            VerbLockGuard guard;
            if (g.unsol_head == g.unsol_tail && g_verb_transport == nullptr && LoadLive() && !g.use_ici &&
                g.dma.virt != nullptr)
            {
                // Without verb traffic nobody reads the RIRB, so a jack
                // event would sit there until the next verb.
                const u16 wp = static_cast<u16>(Mmio16(g.controller, kHdaRegRirbwp) & 0xFFu);
                u32 stale = 0u;
                if (wp != g.rirb_rp)
                    (void)ConsumeRirbLocked(g.controller, wp, &stale);
            }
            if (g.unsol_head == g.unsol_tail)
                break;
            entry = g.unsol_queue[g.unsol_head];
            g.unsol_head = (g.unsol_head + 1u) % kHdaUnsolQueueCap;
        }
        (void)HdaHandleUnsolicitedResponse(static_cast<u32>(entry & 0xFFFFFFFFu), static_cast<u32>(entry >> 32));
        ++n;
    }
    return n;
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

    // The graph walker / route planner encoders must agree bit-for-bit with
    // the driver's own encoders.
    if (HdaEncodeVerb12(0, 0, 0xF00, 0x04) != v_12 || HdaEncodeVerb4(1, 5, 0x2, 0x4011) != v_16 ||
        HdaEncodeVerb4(0, 0x10, 0x3, 0xB040) != v_amp)
    {
        SelfTestFail("graph verb encoders disagree with driver encoders", HdaEncodeVerb4(1, 5, 0x2, 0x4011));
    }

    arch::SerialWrite("[hda] verb-encoding self-test OK\n");
}

} // namespace duetos::drivers::audio::hda
