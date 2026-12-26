#pragma once

#include "drivers/audio/audio.h"
#include "drivers/audio/hda_codec_graph.h"
#include "drivers/audio/hda_codec_quirks.h"
#include "drivers/audio/hda_hdmi.h"
#include "drivers/audio/hda_jack.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — Intel HDA driver: command/response rings + stream
 * descriptor scaffolding.
 *
 * Split out of `audio.cpp` (which kept growing past the 500-line
 * threshold) so the HDA-specific surface lives next to the audio
 * shell rather than inside it. The audio shell still owns PCI
 * discovery + classification; everything from "controller is
 * out of reset" to "codec walked + stream descriptor armed"
 * lives here.
 *
 * v0 surface:
 *   - `BringUp(controller)` — runs CRST, programs CORB+RIRB,
 *     walks every codec slot reported by STATESTS, records
 *     per-codec DAC / ADC / pin / amp / connection-list totals
 *     into the per-controller record. This was the old
 *     `HdaBringUp` static.
 *   - `IssueVerbAndPoll(controller, codec, node, verb, data)` —
 *     single-verb roundtrip via the CORB / RIRB rings. Public
 *     so a future codec configuration slice can issue
 *     SET_PIN_WIDGET_CONTROL etc. without re-implementing the
 *     ring marshaling.
 *   - `StreamArm(controller, dir, fmt, channels, bdl_phys,
 *     buffer_bytes, last_valid_index)` — programs an output
 *     (SD0..SDn) or input stream descriptor: BDLPL/BDLPU,
 *     CBL, LVI, FORMAT, STREAM_TAG. The ring is left armed but
 *     RUN is NOT set; flipping RUN requires a real BDL backed
 *     by guest memory the audio server has filled, which lives
 *     in the next slice. Returns the stream descriptor index
 *     the controller assigned (useful for tagging the codec
 *     converter that will pull from this stream).
 *   - `Teardown()` — frees the CORB / RIRB DMA region and
 *     clears the bring-up flag.
 *
 * Interrupts: BringUp binds a single MSI vector when the function
 * exposes the MSI capability; StreamSetInterrupts() then enables
 * per-stream IOC interrupts. Verb responses stay polled (RIRBWP /
 * Immediate Command). Legacy INTx is not wired: the kernel has no
 * _PRT resolution for PCI INTx yet, so a controller without MSI is
 * driven by DMA-position polling.
 *
 * Codec configuration: the bring-up walker records a full widget
 * graph per codec (hda_codec_graph.h); FindFirstOutputPath /
 * FindFirstInputPath pick pins that have a real DAC/ADC route and
 * ConfigureOutputPath / ConfigureInputPath program that route
 * (connection selects, mixer input amps, EAPD, pin control).
 *
 * Out of scope:
 *   - Multi-controller support — the static state is single-
 *     controller. A multi-HDA box logs the gap and skips bring
 *     up of the second controller.
 *
 * Thread-safety:
 *   - All public entry points run from boot context (single-
 *     CPU at the time HDA bring-up happens). After SMP brings
 *     APs online, callers must hold the audio server's mixer
 *     lock when calling StreamArm.
 */

namespace duetos::mm
{
struct DmaDevice;
} // namespace duetos::mm

namespace duetos::drivers::audio::hda
{

// Stream direction. The HDA spec puts input streams at SD index
// 0..ISS-1 and output streams at SD index ISS..ISS+OSS-1.
enum class StreamDirection : u8
{
    Input,
    Output,
};

// Stream-descriptor format register (SD_FORMAT) field encoding.
// Refer HDA spec §3.7.1 / §7.2.5. Most consumer setups use
// 16-bit / 48 kHz / 2-channel, which is the default we hard-
// code in the v0 ArmOutputStream() helper.
struct StreamFormat
{
    u8 channels;        // 1..16, encoded as (channels-1) into bits 3:0
    u8 bits_per_sample; // 8/16/20/24/32, encoded into bits 6:4
    u32 sample_rate;    // 48000/44100/96000/...
};

inline constexpr u32 kHdaCorbEntries = 256;
inline constexpr u32 kHdaRirbEntries = 256;
inline constexpr u32 kHdaCorbBytes = kHdaCorbEntries * 4;
inline constexpr u32 kHdaRirbBytes = kHdaRirbEntries * 8;

// 256 BDL entries × 16 bytes/entry = 4 KiB. The HDA spec caps
// LVI at 255 (8-bit field), so 256 is the maximum useful BDL
// size. v0 doesn't fill the BDL — StreamArm just programs the
// pointer. Future audio-server work allocates real audio buffer
// pages and writes BDL entries pointing at them.
inline constexpr u32 kHdaBdlEntries = 256;
inline constexpr u32 kHdaBdlBytes = kHdaBdlEntries * 16;

// DMA Position Buffer (HDA spec §3.3.26-27 / §3.6.4).
// Each stream descriptor has an 8-byte slot in a 128-byte-aligned host
// buffer: low 32 bits = DMA Position in Buffer (DPIB), high 32 bits = 0.
inline constexpr u64 kHdaRegDplbaseOffset = 0x70;
inline constexpr u64 kHdaRegDpubaseOffset = 0x74;
inline constexpr u32 kHdaDplbaseEnableBit = 1u << 0;
inline constexpr u32 kHdaDplbaseAddrMask = 0xFFFFFF80u;
inline constexpr u32 kHdaPosBufEntryBytes = 8;
inline constexpr u32 kHdaPosBufMaxStreams = 32;
inline constexpr u32 kHdaPosBufBytes = kHdaPosBufMaxStreams * kHdaPosBufEntryBytes;

/// Encode DPLBASE (0x70): 128-byte-aligned low 32 bits of the DMA Position
/// Buffer physical address plus optional bit 0 enable.
inline constexpr u32 EncodeDplbase(u64 phys_addr, bool enable)
{
    const u32 lo = static_cast<u32>(phys_addr & 0xFFFFFFFFu) & kHdaDplbaseAddrMask;
    return enable ? (lo | kHdaDplbaseEnableBit) : lo;
}

/// Encode DPUBASE (0x74): upper 32 bits of the DMA Position Buffer physical
/// address.
inline constexpr u32 EncodeDpubase(u64 phys_addr)
{
    return static_cast<u32>(phys_addr >> 32);
}

/// Read the 32-bit DPIB word for stream descriptor `sd_idx` from a DMA
/// Position Buffer array of 32-bit words (2 DWORDs per stream descriptor).
inline constexpr u32 DecodePosBufEntry(const u32* posbuf_dwords, u8 sd_idx, u8 total_streams)
{
    if (posbuf_dwords == nullptr || sd_idx >= total_streams || sd_idx >= kHdaPosBufMaxStreams)
        return 0;
    return posbuf_dwords[static_cast<u32>(sd_idx) * 2u];
}

/// Choose between a DMA Position Buffer reading and SD_LPIB. Uses the posbuf
/// value when enabled, non-zero, and strictly within `cbl_bytes` (when
/// `cbl_bytes != 0`); otherwise falls back cleanly to `lpib_val` (handling
/// emulators/controllers that do not update the position buffer or at wrap).
inline constexpr u32 SelectStreamPosition(u32 posbuf_val, bool posbuf_enabled, u32 lpib_val, u32 cbl_bytes = 0)
{
    if (posbuf_enabled && posbuf_val != 0 && (cbl_bytes == 0 || posbuf_val < cbl_bytes))
        return posbuf_val;
    return lpib_val;
}

inline constexpr u64 kHdaMmioMapCap = 256ULL * 1024ULL;
inline constexpr u64 kHdaMinMmioBytes = 0x80ULL; // Stream descriptors start at MMIO 0x80

/// Effective mapped BAR0 size capped at `kHdaMmioMapCap` (matches audio.cpp).
inline constexpr u64 HdaMappedMmioBytes(u64 mmio_size)
{
    return (mmio_size > kHdaMmioMapCap) ? kHdaMmioMapCap : mmio_size;
}

/// Overflow-safe bounds check for an HDA MMIO register access `[offset, offset + width)`.
inline constexpr bool HdaMmioRangeValid(u64 mmio_size, u64 offset, u64 width)
{
    const u64 mapped = HdaMappedMmioBytes(mmio_size);
    if (width == 0ULL || mapped < width)
        return false;
    return offset <= mapped - width;
}

/// True iff an encoded HDA codec route verb is required for a functional
/// playback or capture path (converter format, converter stream tag,
/// pin widget control, connection select, or unmuting an amplifier).
/// Power-state hints (0x705), EAPD enable (0x70C), and muting unused
/// mixer inputs are treated as optional unless every verb in the plan
/// times out.
inline constexpr bool HdaRouteVerbIsRequired(u32 encoded_verb)
{
    const u32 verb4 = (encoded_verb >> 16u) & 0xFu;
    if (verb4 == 0x2u) // SET_CONVERTER_FORMAT
        return true;
    if (verb4 == 0x3u) // SET_AMP_GAIN_MUTE: required when unmuting (bit 7 == 0)
        return (encoded_verb & 0x80u) == 0u;
    const u32 verb12 = (encoded_verb >> 8u) & 0xFFFu;
    return verb12 == kHdaVerbSetConverterStream || verb12 == kHdaVerbSetPinWidgetControl ||
           verb12 == kHdaVerbSetConnectionSelect;
}

inline constexpr bool HdaTeardownQuiesced(bool streams_halted, bool corb_rirb_halted, bool bus_master_disabled)
{
    return streams_halted && corb_rirb_halted && bus_master_disabled;
}

/// Bring up the controller's CORB / RIRB rings and walk every
/// codec slot the controller's STATESTS reports. Returns Ok on
/// success, Unsupported if a previous BringUp already ran.
::duetos::core::Result<void> BringUp(const AudioControllerInfo& a);

/// Pure-software verb roundtrip via CORB / RIRB. `verb12` is the
/// 12-bit verb id (e.g. 0xF00 = GET_PARAMETER); `data8` is the
/// 8-bit payload. Returns the 32-bit response, or 0 on timeout
/// (callers that care about the timeout-vs-zero ambiguity should
/// snapshot RIRBWP themselves; v0 callers just look for non-zero).
u32 IssueVerbAndPoll(const AudioControllerInfo& a, u8 codec, u8 node, u32 verb12, u8 data8);

/// Arm an HDA stream descriptor. Picks the lowest free SD slot
/// that matches `dir` and programs the BDLPL/BDLPU/CBL/LVI/
/// FORMAT registers. The RUN bit is NOT set — caller does that
/// once the BDL points at real buffer pages. Returns the stream
/// descriptor index (0..ISS+OSS-1) on success.
::duetos::core::Result<u8> StreamArm(const AudioControllerInfo& a, StreamDirection dir, const StreamFormat& fmt,
                                     u64 bdl_phys, u32 buffer_bytes, u8 last_valid_index);

/// Free CORB / RIRB / per-stream BDL DMA regions. Idempotent.
void Teardown();

/// Diagnostic accessors — used by audio shell logging.
bool IsBroughtUp();
bool IsPosBufEnabled();
/// Returns the active brought-up HDA controller (which may differ from PCI
/// index 0 when onboard analog PCH/FCH HDA was preferred over a discrete GPU
/// HDMI/DP controller), or nullptr before BringUp / after Teardown.
const AudioControllerInfo* ActiveController();
/// DMA identity of the active controller (DP-20), attached by BringUp before
/// bus mastering is enabled and detached by a complete Teardown. Every buffer
/// whose address is programmed into this controller (CORB/RIRB, BDLs, PCM
/// rings) must come from `mm::AllocDmaCoherent(*ControllerDmaDevice(), ...)`
/// so it is mapped in the controller's IOMMU domain. Non-owning; nullptr
/// before BringUp / after Teardown.
::duetos::mm::DmaDevice* ControllerDmaDevice();
u32 CodecVendorId(u8 slot);
u32 CodecDacCount(u8 slot);
u32 CodecAdcCount(u8 slot);
u32 CodecPinCount(u8 slot);
u32 CodecAmpWidgetCount(u8 slot);
u32 CodecConnTotal(u8 slot);
u32 CodecConnWidgetsRead(u8 slot);

/// Number of stream descriptors the controller reports (ISS+OSS).
/// Returns 0 if the controller hasn't been brought up.
u8 TotalStreamCount();

/// Number of stream descriptors `StreamArm` has armed since
/// bring-up. Bumped only on success.
u32 ArmedStreamCount();

/// Set / clear the RUN bit on stream descriptor `sd_idx`. The
/// caller must have armed the descriptor via StreamArm and
/// populated the BDL with real buffer pages first; setting RUN
/// against an empty BDL produces a stream of silence (or
/// whatever's in the un-initialised buffer). Returns Ok on
/// success.
::duetos::core::Result<void> StreamRun(const AudioControllerInfo& a, u8 sd_idx, bool run);

/// Halt stream descriptor `sd_idx` (clear RUN) and release its slot in the
/// controller's armed-stream bitmap so subsequent `StreamArm` calls can reuse
/// the descriptor cleanly (idempotent).
::duetos::core::Result<void> StreamDisarm(const AudioControllerInfo& a, u8 sd_idx);

/// Read stream descriptor `sd_idx`'s Link Position In Buffer
/// (SD_LPIB) — the byte offset the DMA engine has consumed within
/// the cyclic buffer, wrapping at CBL. A non-zero / advancing value
/// while RUN=1 is the proof that the controller's DMA engine is
/// actually pulling sample bytes (i.e. audio "lands at the codec"
/// at the byte level). Returns 0 if not brought up / bad index.
u32 StreamPosition(const AudioControllerInfo& a, u8 sd_idx);

/// One BDL entry — see HDA spec §3.6.2. Each entry is 16
/// bytes: 8-byte buffer phys address, 4-byte length, 4-byte
/// flags (only IOC = bit 0 in v0).
struct BdlEntry
{
    u64 phys;
    u32 length;
    u32 flags; // bit 0 = IOC (interrupt on completion)
};

/// Populate `count` entries of a BDL at the kernel-virtual
/// address `bdl_virt`. The BDL must be 128-byte aligned and at
/// least `count * 16` bytes; cap is `kHdaBdlEntries`. Returns
/// Ok on success.
::duetos::core::Result<void> StreamFillBdl(void* bdl_virt, const BdlEntry* entries, u32 count);

/// Verb wrappers for codec configuration. Each issues a single
/// verb via IssueVerbAndPoll. v0 callers are the audio server
/// (when it lands) and the per-stream "play a tone" path.
///
/// SET_CONVERTER_FORMAT — programs the codec converter (0x2F00)
/// with the matching SD format value the controller is running.
::duetos::core::Result<void> CodecSetConverterFormat(const AudioControllerInfo& a, u8 codec, u8 node, u16 format);

/// SET_AMP_GAIN_MUTE — verb 0x300. The 16-bit payload encodes
/// (set output amp / set input amp / set left / set right /
/// gain index / mute bit). For "unmute output amp at moderate
/// gain" pass payload = 0xB000 | (gain & 0x7F).
::duetos::core::Result<void> CodecSetAmpGainMute(const AudioControllerInfo& a, u8 codec, u8 node, u16 payload);

/// SET_CONVERTER_STREAM_CHANNEL — verb 0x706. payload = (stream
/// tag << 4) | channel; channel 0 is the right answer for a
/// stereo converter taking the lower channel of a 2-channel
/// stream tag.
::duetos::core::Result<void> CodecSetConverterStream(const AudioControllerInfo& a, u8 codec, u8 node, u8 stream_tag,
                                                     u8 channel);

/// SET_PIN_WIDGET_CONTROL — verb 0x707. payload bits: 6 = output
/// enabled, 5 = input enabled, 7 = headphone amp enabled, 2:0 = VREF.
::duetos::core::Result<void> CodecSetPinWidgetControl(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload);

/// SET_EAPD_BTLENABLE — verb 0x70C. Bit 1 (0x02) enables the external
/// amplifier (EAPD) required by Realtek ALC887/892/897/1150/1200/1220,
/// Conexant, and Cirrus speaker/headphone pins.
::duetos::core::Result<void> CodecSetEapdBtlEnable(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload);

/// SET_POWER_STATE — verb 0x705. Payload 0x00 brings an AFG or widget to D0.
::duetos::core::Result<void> CodecSetPowerState(const AudioControllerInfo& a, u8 codec, u8 node, u8 power_state);

/// GET_PIN_SENSE — verb 0xF09. Bit 31 (0x80000000) reports jack presence;
/// bit 30 (0x40000000) reports ELD Valid (ELDV) on HDMI/DP digital pins.
u32 CodecGetPinSense(const AudioControllerInfo& a, u8 codec, u8 node);

/// HDMI/DP Digital Converter & DIP InfoFrame verb wrappers (HDA 1.0a + ECN).
::duetos::core::Result<void> CodecSetDigiConvert1(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload);
::duetos::core::Result<void> CodecSetDigiConvert2(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload);
::duetos::core::Result<void> CodecSetDigiConvert3(const AudioControllerInfo& a, u8 codec, u8 node, u8 payload);
::duetos::core::Result<void> CodecSetConverterChanCount(const AudioControllerInfo& a, u8 codec, u8 node, u8 channels);
::duetos::core::Result<void> CodecSetHdmiChanSlot(const AudioControllerInfo& a, u8 codec, u8 pin_node, u8 payload);
::duetos::core::Result<void> CodecSetUnsolEnable(const AudioControllerInfo& a, u8 codec, u8 pin_node, bool enable,
                                                 u8 tag);

/// Read the raw ELD v2 buffer from an HDMI/DP pin widget via
/// `GET_HDMI_DIP_SIZE` (`0xF2E`, selector `0x08`) and `GET_HDMI_ELD_DATA`
/// (`0xF2F`). Fails closed on zero-length or truncated buffers.
::duetos::core::Result<void> CodecReadEld(const AudioControllerInfo& a, u8 codec, u8 pin_node, u8* out_buf, u32 max_len,
                                          u32* out_len);

/// Program an HDMI CEA-861 Audio InfoFrame into a pin widget's DIP buffer
/// (`SET_HDMI_DIP_XMIT` disable -> `DIP_INDEX=0` -> `DIP_DATA` -> `DIP_XMIT`
/// best-effort). Validates header and checksum before writing.
::duetos::core::Result<void> CodecWriteAudioInfoFrame(const AudioControllerInfo& a, u8 codec, u8 pin_node,
                                                      const u8* frame, u32 len);

/// Optional codec verb transport hook for host testing / software simulation.
/// Receives the full 32-bit encoded HDA verb (`codec[31:28] | node[27:20] |
/// verb/payload[19:0]`) and returns the 32-bit codec response (setting
/// `*out_timed_out = true` on timeout). When non-null, verb dispatch routes
/// through this hook without touching CORB/RIRB or ICI MMIO registers.
/// Every verb (CORB/RIRB, ICI, or this hook) is issued under one driver-wide
/// verb-transport mutex, so the hook is never entered concurrently. Task
/// context only; the hook must not issue verbs itself.
using HdaVerbTransportFn = u32 (*)(void* ctx, u32 encoded_verb, bool* out_timed_out);
void HdaSetVerbTransport(HdaVerbTransportFn fn, void* ctx);

/// Callback invoked (in task context, outside HDA lifecycle and verb locks)
/// whenever an HDMI/DP pin's active availability (PD && ELDV) transitions.
using HdaHdmiHotplugFn = void (*)(void* ctx, u32 hdmi_idx, bool active);
void HdaSetHdmiHotplugCallback(HdaHdmiHotplugFn fn, void* ctx);

/// Codec route arbitration. Two clients program the codec converter route
/// and bind it to their own stream descriptor + stream tag:
/// subsystems/audio/audio_backend (the system mixer path) and the HdaPcm*
/// layer (hda_pcm.h: boot tone, PCM sink). Each must hold the claim for the
/// direction it routes before arming a stream for it, and release it after
/// the stream is disarmed, so the two never re-point the same DAC / ADC at
/// different stream descriptors underneath each other. A claim is exclusive
/// and idempotent for the current owner; it fails (false) while the other
/// client owns that direction. Task context only.
enum class HdaRouteOwner : u8
{
    None = 0,
    AudioBackend = 1,
    PcmLayer = 2,
};
[[nodiscard]] bool HdaClaimRoute(StreamDirection dir, HdaRouteOwner who);
/// Releases only when `who` is the current owner (a stale release by the
/// other client is a no-op).
void HdaReleaseRoute(StreamDirection dir, HdaRouteOwner who);
HdaRouteOwner HdaRouteOwnerOf(StreamDirection dir);

inline constexpr u32 kHdaMaxHdmiPins = 16u;

/// Cached live state and parsed ELD v2 sink capabilities for one HDMI/DP pin.
struct HdaHdmiEndpointInfo
{
    bool live;
    u8 codec_slot;
    u8 pin_node;
    u8 dac_node;
    u8 unsol_tag;
    bool presence_detect; // GET_PIN_SENSE bit 31 (PD)
    bool eld_valid;       // GET_PIN_SENSE bit 30 (ELDV)
    bool eld_parsed;      // true iff ELD v2 read & validated via HdaParseEld
    HdaDefaultDevice device;
    u8 max_lpcm_channels;          // cached HdaEldMaxLpcmChannels(eld)
    u32 best_lpcm_rate_hz;         // cached HdaEldBestLpcmRate(eld, 48000u)
    u32 configured_rate_hz;        // last successfully configured LPCM rate
    u8 configured_channels;        // last successfully configured channel count
    u8 configured_bits_per_sample; // last successfully configured bit depth
    u8 configured_stream_tag;      // last successfully bound HDA stream tag
    HdaEldInfo eld;
};

/// Number of discovered/registered HDMI/DP pins in the live pin table.
u32 HdaHdmiPinCount();

/// Copy cached HDMI/DP pin state and ELD capabilities for `hdmi_idx`.
bool HdaGetHdmiPinInfo(u32 hdmi_idx, HdaHdmiEndpointInfo* out);

/// Index of the best connected HDMI/DP pin with valid PD+ELDV, or -1 if none.
i32 HdaFindActiveHdmiPinIndex();

/// True iff at least one HDMI/DP pin has valid PD+ELDV.
bool HdaHasActiveHdmiOutput();

/// Register or update an HDMI/DP pin entry in the live pin table.
/// Returns its index in `[0, kHdaMaxHdmiPins)`, or -1 on invalid args / full.
i32 HdaRegisterHdmiPin(u8 codec_slot, u8 pin_node, u8 dac_node,
                       HdaDefaultDevice device = HdaDefaultDevice::DigitalOtherOut, u8 unsol_tag = 0u);

/// Clear cached HDMI/DP pin table state (idempotent).
void HdaResetHdmiState();

/// Poll `GET_PIN_SENSE` (`0xF09`) on HDMI/DP pin `hdmi_idx`, decode PD+ELDV,
/// and when both are asserted read and parse ELD v2 via `CodecReadEld` +
/// `HdaParseEld`, caching monitor name, max LPCM channels, and best LPCM rate.
/// Clears cached ELD cleanly when PD or ELDV drops.
::duetos::core::Result<void> HdaRefreshHdmiPinEld(u32 hdmi_idx);

/// Handle a 64-bit RIRB unsolicited response (`resp`, `resp_ex`). Decodes
/// PD+ELDV hot-plug events for registered HDMI/DP pins and triggers
/// `HdaRefreshHdmiPinEld()` to refresh or clear cached ELD v2 capabilities.
/// Returns true iff the entry matched a registered HDMI/DP pin and refreshed.
bool HdaHandleUnsolicitedResponse(u32 resp, u32 resp_ex);

/// Validate sink ELD LPCM support via `HdaEldSupportsLpcm` and dispatch
/// converter format, `SET_CONVERTER_CHAN_COUNT`, `SET_DIGI_CONVERT_1/2/3`,
/// ASP channel-slot mapping (`SET_HDMI_CHAN_SLOT`), CEA-861 Audio InfoFrame
/// DIP verbs, pin unmute/`OUT_EN`, stream tag, and unsolicited enable through
/// the codec verb seam.
::duetos::core::Result<void> HdaConfigureHdmiOutput(u32 hdmi_idx, u32 sample_rate_hz, u8 channels, u8 bits_per_sample,
                                                    u8 stream_tag = 1u);

#if defined(DUETOS_HOST_TEST)
/// Reset host-test HDA state, verb transport, HDMI pin table, and mock jack
/// inventory cleanly between test cases.
void HdaHostTestReset();

/// Enable or disable the host-test mock DMA allocator backing `BringUp` and
/// `hda_pcm` allocations (default false; reset by `HdaHostTestReset`).
void HdaHostTestEnableMockDma(bool enable);

/// Current count of live host-test mock DMA allocations (for leak checks).
u32 HdaHostTestLiveDmaAllocs();

/// Called whenever the driver is about to read `bytes` of controller-written
/// DMA memory at `region` (RIRB, position buffer). Null removes the hook.
using HdaHostTestCpuSyncFn = void (*)(void* region, u64 bytes);
void HdaHostTestSetCpuSyncHook(HdaHostTestCpuSyncFn hook);

/// Allocate/free a host-test mock DMA buffer when mock DMA is enabled.
bool HdaHostTestAllocDma(u64 bytes, void** out_virt, u64* out_phys);
void HdaHostTestFreeDma(void* virt);

/// Seed a codec and pin widget into the host-test HDA inventory so
/// `FindFirstOutputPath()` / `FindFirstHdmiOutputPath()` can be exercised
/// without real PCI/MMIO hardware.
void HdaHostTestSeedCodecAndJack(u8 codec_slot, u32 vendor_id, u8 first_dac_node, u8 pin_node, u32 config_default_raw,
                                 bool presence_known, bool present, u32 pin_caps = 0u);

/// Install a synthetic `HdaCodecGraph` for `codec_slot` in host tests so
/// graph-backed `ConfigureOutputPath` / `ConfigureInputPath` can be tested.
void HdaHostTestSetCodecGraph(u8 codec_slot, const HdaCodecGraph& graph);
#endif

/// Discovered connected HDMI/DisplayPort output path (PD=1, optional ELDV=1).
struct HdmiOutputPath
{
    u8 codec;
    u8 dac_node;
    u8 pin_node;
    bool eld_valid;
    HdaDefaultDevice target;
};

/// Discover the best connected HDMI/DisplayPort digital output path without
/// altering analog Speaker/HpOut selection in `FindFirstOutputPath()`.
::duetos::core::Result<HdmiOutputPath> FindFirstHdmiOutputPath();

/// Bring up an HDMI/DP digital output path: D0 power state, converter format,
/// converter channel count, Digital Converter Control (DIG1/DIG2/DIG3),
/// `SET_HDMI_CHAN_SLOT` channel map, CEA-861 Audio InfoFrame DIP, pin unmute
/// and `OUT_EN`, stream tag binding, and unsolicited PD/ELDV notification.
::duetos::core::Result<void> ConfigureHdmiOutputPath(const AudioControllerInfo& a, u8 codec, u8 dac_node, u8 pin_node,
                                                     u8 stream_tag, u16 format,
                                                     HdaChannelLayout layout = HdaChannelLayout::Stereo2_0,
                                                     bool keep_alive = true);

/// Re-poll GET_PIN_SENSE across all wired analog jacks in the jack inventory
/// and refresh their cached presence bits. Safe to call after hot-plugging
/// headphones or speakers to drive headphone-vs-speaker auto-selection.
void RefreshJackSense(const AudioControllerInfo& a);

/// Best-effort output routing tuple selected from the codec
/// inventory. `codec`/`dac_node`/`pin_node` are suitable inputs
/// for ConfigureOutputPath once a stream descriptor has been
/// armed; `target` records whether the selector picked Speaker,
/// HpOut, or LineOut.
struct OutputPath
{
    u8 codec;
    u8 dac_node;
    u8 pin_node;
    HdaDefaultDevice target;
};

/// Find the first output path the v0 codec walker can justify:
/// prefer an internal speaker pin, then headphone-out, then
/// line-out, and pair it with the first DAC node recorded on the
/// same codec. This deliberately does not claim full topology
/// solving; it is a safe bootstrap heuristic for system-beep /
/// smoke playback until the codec graph walker parses mixer and
/// selector chains.
::duetos::core::Result<OutputPath> FindFirstOutputPath();

/// Stitched output-path bring-up — issues the five verbs the codec
/// needs to make a DAC drive a speaker pin in tandem with an HDA
/// stream descriptor:
///
///   1. SET_CONVERTER_FORMAT(dac_node, format)  — DAC pulls in the
///      same format the SD is configured for.
///   2. SET_AMP_GAIN_MUTE(dac_node, kAmpUnmuteOutMid) — un-mute the
///      DAC's output amp at moderate gain.
///   3. SET_AMP_GAIN_MUTE(pin_node, kAmpUnmuteOutMid) — un-mute the
///      pin complex's output amp (no-op on pins without one — the
///      codec acks but the verb has no effect; cheaper than walking
///      caps to skip).
///   4. SET_PIN_WIDGET_CONTROL(pin_node, kPinOutputEnable) — drive
///      the physical jack / speaker.
///   5. SET_CONVERTER_STREAM_CHANNEL(dac_node, stream_tag, 0) —
///      bind the DAC to the controller's stream descriptor.
///
/// Call FindFirstOutputPath() for the v0 bootstrap selector. A
/// future graph solver will replace that heuristic with real
/// DAC → mixer / selector → pin topology traversal; this helper
/// remains the verb-sequence facade so a future "play system
/// beep" driver doesn't have to know the order.
///
/// Returns Ok on success, NotReady when the HDA controller hasn't
/// been brought up, InvalidArgument on bad codec / node indices.
::duetos::core::Result<void> ConfigureOutputPath(const AudioControllerInfo& a, u8 codec, u8 dac_node, u8 pin_node,
                                                 u8 stream_tag, u16 format);

/// Common amplifier payload — set output amp, both channels,
/// un-muted, gain index 0x40 (≈ -32 dB on most codecs, audible
/// without being loud). `kAmpUnmuteOutMid` is 0xB040.
inline constexpr u16 kAmpPayloadSetOutBothMid = 0xB040;

/// Pin-widget control payload — output enable bit only.
inline constexpr u8 kPinPayloadOutputEnable = 0x40;

/// Pin-widget control payload — input enable bit only (HDA spec §7.3.3.13).
inline constexpr u8 kPinPayloadInputEnable = 0x20;

/// Common input-amplifier payload — set input amp, both channels, un-muted,
/// gain index 0x20.
inline constexpr u16 kAmpPayloadSetInBothMid = 0x7020;

/// Best-effort input/capture routing tuple selected from the codec inventory.
struct InputPath
{
    u8 codec;
    u8 adc_node;
    u8 pin_node;
    HdaDefaultDevice target;
};

/// Find the first input/capture path the codec walker discovered:
/// prefer MicIn, then LineIn, then Aux, paired with the first ADC node
/// recorded on the same codec.
::duetos::core::Result<InputPath> FindFirstInputPath();

/// Stitched input-path bring-up — programs the ADC converter format, un-mutes
/// the pin and ADC input amplifiers, enables pin input, and binds the ADC to
/// `stream_tag` channel 0.
::duetos::core::Result<void> ConfigureInputPath(const AudioControllerInfo& a, u8 codec, u8 adc_node, u8 pin_node,
                                                u8 stream_tag, u16 format);

/// Encoded SD_FORMAT / SET_CONVERTER_FORMAT word for `fmt` (HDA 1.0a
/// section 3.7.1). Unsupported rates fall back to 48 kHz.
u16 StreamFormatWord(const StreamFormat& fmt);

/// Stream tag StreamArm assigned to stream descriptor `sd_idx` (sd_idx + 1).
inline constexpr u8 StreamTagForSd(u8 sd_idx)
{
    return static_cast<u8>((sd_idx + 1u) & 0xFu);
}

/// Codec widget graph recorded by the bring-up walker for codec `slot`, or
/// nullptr when the codec has no Audio Function Group / was not walked.
/// Pointer is valid until Teardown().
const HdaCodecGraph* CodecGraph(u8 slot);

/// Enable / disable Interrupt-On-Completion (plus FIFO/descriptor error)
/// interrupts for stream descriptor `sd_idx` (SD_CTL IOCE|FEIE|DEIE and
/// INTCTL SIE + GIE). Returns Unsupported when no interrupt vector is bound
/// (the controller lacks MSI); callers then keep polling the DMA position.
::duetos::core::Result<void> StreamSetInterrupts(const AudioControllerInfo& a, u8 sd_idx, bool enable);

/// True iff an MSI vector is bound to the controller.
bool IrqActive();
/// Total HDA interrupts serviced / IOC events seen on `sd_idx`.
u64 IrqCount();
u64 StreamIocCount(u8 sd_idx);

/// Process unsolicited responses queued by the RIRB reader (HDMI/DP
/// hot-plug, jack sense), including those that arrived since the last verb.
/// Task context only. Returns the number processed.
u32 HdaDrainUnsolicited();

/// Ask every analog output pin with presence detect (headphone, line-out,
/// speaker jacks) to report plug changes. Returns how many pins are watched.
u32 HdaEnableJackEvents(const AudioControllerInfo& a);
/// True once per batch of jack events drained by HdaDrainUnsolicited.
bool HdaTakeJackEvent();
/// Mute a pin's output amplifier and switch the pin off.
void SilenceOutputPin(const AudioControllerInfo& a, u8 codec, u8 pin_node);

/// Verb-encoder self-test — exercises EncodeVerb (12+8 form) and
/// EncodeVerb16 (4+16 form) against canonical inputs and asserts
/// the bit layout matches HDA spec §7.3. Cheap and runs once at
/// boot. Catches future regressions in the verb-shape helpers.
void VerbEncodingSelfTest();

} // namespace duetos::drivers::audio::hda
