/*
 * DuetOS — Audio shell: PCI discovery + dispatch to per-kind drivers.
 *
 * Walks the PCI device cache for class 0x04 (multimedia) and
 * registers each controller. HDA (subclass 0x03) is the only kind
 * whose v0 driver actually does any bring-up work; AC'97 and
 * legacy controllers are logged as "present but no driver".
 *
 * The HDA driver itself lives in `drivers/audio/hda.cpp`. This
 * file used to host both shell + HDA code in a single 700-line
 * blob; the split keeps both files under the bloat threshold and
 * lets the HDA driver grow stream-routing / playback support
 * without crowding the shell.
 */

#include "drivers/audio/audio.h"

#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"
#include "core/init.h"
#include "core/panic.h"
#include "drivers/audio/hda.h"
#include "drivers/audio/hda_pcm.h"
#include "drivers/pci/pci.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "sched/sched.h"
#include "security/driver_domain.h"

namespace duetos::drivers::audio
{

namespace
{

constinit sched::Mutex g_audio_domain_mutex{};
AudioControllerInfo g_acs[kMaxAudioControllers] = {};
u64 g_ac_count = 0;
constinit bool g_init_done = false;

// The MMIO arena never reclaims VA and AudioInit re-runs on every
// drivers/audio restart, so the BAR goes through the kernel-owned shared
// table (one arena window per BAR for the whole boot). Never unmapped.
void* MapOrReuseAudioMmio(u64 phys, u64 map_bytes)
{
    return mm::MapMmioShared(phys, map_bytes);
}

AudioKind KindFromSubclass(u8 subclass)
{
    switch (subclass)
    {
    case kPciSubclassLegacyAudio:
        return AudioKind::Legacy;
    case kPciSubclassAc97:
        return AudioKind::Ac97;
    case kPciSubclassHda:
        return AudioKind::Hda;
    case kPciSubclassOther:
        return AudioKind::Other;
    default:
        return AudioKind::Unknown;
    }
}

void LogAc(const AudioControllerInfo& a)
{
    arch::SerialWrite("  audio ");
    arch::SerialWriteHex(a.bus);
    arch::SerialWrite(":");
    arch::SerialWriteHex(a.device);
    arch::SerialWrite(".");
    arch::SerialWriteHex(a.function);
    arch::SerialWrite("  vid=");
    arch::SerialWriteHex(a.vendor_id);
    arch::SerialWrite(" did=");
    arch::SerialWriteHex(a.device_id);
    arch::SerialWrite(" kind=");
    arch::SerialWrite(AudioKindName(a.kind));
    if (a.mmio_size != 0)
    {
        arch::SerialWrite(" bar0=");
        arch::SerialWriteHex(a.mmio_phys);
        arch::SerialWrite("/");
        arch::SerialWriteHex(a.mmio_size);
        if (a.mmio_virt != nullptr)
        {
            arch::SerialWrite(" -> ");
            arch::SerialWriteHex(reinterpret_cast<u64>(a.mmio_virt));
        }
    }
    arch::SerialWrite("\n");
}

u32 ParseDecimal(const char* s, u32 max_value)
{
    u32 v = 0;
    if (s == nullptr || *s == '\0')
        return 0;
    for (; *s != '\0'; ++s)
    {
        if (*s < '0' || *s > '9')
            return 0;
        v = v * 10u + static_cast<u32>(*s - '0');
        if (v > max_value)
            return 0;
    }
    return v;
}

// Boot-time audible-output proof: `hda.tone=<hz>` (optional
// `hda.tone_ms=<ms>`, default 1000) plays a sine through the HDA PCM layer
// right after controller bring-up. Used by tools/test/qemu-hda-audible-smoke.sh.
// Off unless the token is on the cmdline; blocks boot for the tone length.
constinit bool g_boot_tone_done = false;

void MaybePlayBootTone()
{
    // Once per boot: a driver-domain restart re-runs AudioInit.
    if (g_boot_tone_done)
        return;
    g_boot_tone_done = true;
    const char* cmdline = core::FindBootCmdline(0);
    char val[16] = {};
    if (!core::CmdlineValue(cmdline, "hda.tone", val, sizeof(val)))
        return;
    const u32 freq = ParseDecimal(val, 20000);
    u32 ms = 1000;
    char ms_val[16] = {};
    if (core::CmdlineValue(cmdline, "hda.tone_ms", ms_val, sizeof(ms_val)))
    {
        const u32 parsed = ParseDecimal(ms_val, 10000);
        if (parsed != 0)
            ms = parsed;
    }
    if (freq == 0)
    {
        arch::SerialWrite("[hda-tone] FAIL bad hda.tone value\n");
        return;
    }
    if (!hda::IsBroughtUp())
    {
        arch::SerialWrite("[hda-tone] FAIL no HDA controller brought up\n");
        return;
    }
    arch::SerialWrite("[hda-tone] start freq=");
    arch::SerialWriteHex(freq);
    arch::SerialWrite(" ms=");
    arch::SerialWriteHex(ms);
    arch::SerialWrite("\n");
    auto r = hda::HdaPlayTestTone(freq, ms, /*amplitude_pct=*/50);
    if (!r.has_value())
    {
        arch::SerialWrite("[hda-tone] FAIL err=");
        arch::SerialWriteHex(static_cast<u64>(r.error()));
        arch::SerialWrite("\n");
        return;
    }
    const hda::HdaToneReport& rep = r.value();
    arch::SerialWrite(rep.routed ? "[hda-tone] PASS" : "[hda-tone] FAIL unrouted");
    arch::SerialWrite(" frames=");
    arch::SerialWriteHex(rep.frames_written);
    arch::SerialWrite(" hw_bytes=");
    arch::SerialWriteHex(rep.hw_bytes);
    arch::SerialWrite(" ioc_irqs=");
    arch::SerialWriteHex(rep.ioc_irqs);
    arch::SerialWrite(" underruns=");
    arch::SerialWriteHex(rep.underruns);
    arch::SerialWrite(" sd=");
    arch::SerialWriteHex(rep.sd_idx);
    arch::SerialWrite(" codec=");
    arch::SerialWriteHex(rep.codec);
    arch::SerialWrite(" dac=");
    arch::SerialWriteHex(rep.dac_nid);
    arch::SerialWrite(" pin=");
    arch::SerialWriteHex(rep.pin_nid);
    arch::SerialWrite("\n");
}

} // namespace

const char* AudioKindName(AudioKind k)
{
    switch (k)
    {
    case AudioKind::Legacy:
        return "legacy";
    case AudioKind::Ac97:
        return "ac97";
    case AudioKind::Hda:
        return "hda";
    case AudioKind::Other:
        return "other";
    default:
        return "unknown";
    }
}

void AudioInit()
{
    KLOG_TRACE_SCOPE("drivers/audio", "AudioInit");
    sched::MutexLock(&g_audio_domain_mutex);
    if (g_init_done)
    {
        sched::MutexUnlock(&g_audio_domain_mutex);
        return;
    }
    g_init_done = true;

    const u64 n = pci::PciDeviceCount();
    for (u64 i = 0; i < n && g_ac_count < kMaxAudioControllers; ++i)
    {
        const pci::Device& d = pci::PciDevice(i);
        if (d.class_code != kPciClassMultimedia)
            continue;

        AudioControllerInfo a = {};
        a.vendor_id = d.vendor_id;
        a.device_id = d.device_id;
        a.bus = d.addr.bus;
        a.device = d.addr.device;
        a.function = d.addr.function;
        a.subclass = d.subclass;
        a.kind = KindFromSubclass(d.subclass);

        const pci::Bar bar0 = pci::PciReadBar(d.addr, 0);
        if (bar0.size != 0 && !bar0.is_io)
        {
            a.mmio_phys = bar0.address;
            a.mmio_size = bar0.size;
            // HDA register files are tiny (~64 KiB). Cap at 256 KiB.
            constexpr u64 kMmioCap = 256ULL * 1024;
            const u64 map_bytes = (bar0.size > kMmioCap) ? kMmioCap : bar0.size;
            a.mmio_virt = MapOrReuseAudioMmio(bar0.address, map_bytes);
        }

        g_acs[g_ac_count] = a;
        __atomic_store_n(&g_ac_count, g_ac_count + 1u, __ATOMIC_RELEASE);
    }

    core::LogWithValue(core::LogLevel::Info, "drivers/audio", "discovered audio controllers", g_ac_count);
    for (u64 i = 0; i < g_ac_count; ++i)
    {
        LogAc(g_acs[i]);
        if (g_acs[i].kind == AudioKind::Hda)
        {
            // Only the first HDA controller gets brought up — the
            // hda module's static state is single-controller.
            if (!hda::IsBroughtUp())
            {
                auto r = hda::BringUp(g_acs[i]);
                if (!r.has_value())
                    core::LogWithValue(core::LogLevel::Warn, "drivers/audio", "HdaBringUp failed",
                                       static_cast<u64>(r.error()));
            }
        }
    }
    if (g_ac_count == 0)
    {
        core::Log(core::LogLevel::Warn, "drivers/audio", "no PCI audio controllers found (QEMU default q35 is silent)");
    }
    MaybePlayBootTone();
    sched::MutexUnlock(&g_audio_domain_mutex);
}

::duetos::core::Result<void> AudioShutdown()
{
    KLOG_TRACE_SCOPE("drivers/audio", "AudioShutdown");
    sched::MutexLock(&g_audio_domain_mutex);
    hda::Teardown();
    const u64 dropped = g_ac_count;
    __atomic_store_n(&g_ac_count, 0u, __ATOMIC_RELEASE);
    g_init_done = false;
    sched::MutexUnlock(&g_audio_domain_mutex);
    arch::SerialWrite("[drivers/audio] shutdown: dropped ");
    arch::SerialWriteHex(dropped);
    arch::SerialWrite(" controller records (MMIO mappings retained)\n");
    return {};
}

u64 AudioControllerCount()
{
    return __atomic_load_n(&g_ac_count, __ATOMIC_ACQUIRE);
}

const AudioControllerInfo& AudioController(u64 index)
{
    KASSERT_WITH_VALUE(index < g_ac_count, "drivers/audio", "AudioController index out of range", index);
    return g_acs[index];
}

namespace
{

::duetos::core::Result<void> RegisterAudioModule()
{
    ::duetos::security::RegisterDriverDomain(
        "drivers/audio",
        []() -> ::duetos::core::Result<void>
        {
            ::duetos::drivers::audio::AudioInit();
            return {};
        },
        []() -> ::duetos::core::Result<void> { return ::duetos::drivers::audio::AudioShutdown(); });
    return {};
}

} // namespace

KERNEL_INITCALL(Drivers, "drivers/audio.module", RegisterAudioModule)

} // namespace duetos::drivers::audio
