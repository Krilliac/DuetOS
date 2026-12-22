// tests/host/test_svga2_display.cpp
//
// VMware SVGA II (PCI 15AD:0405: VMware Workstation / ESXi, VirtualBox with
// VMSVGA, QEMU -vga vmware) driven through the kernel's public entry points:
// GpuInit probes it, DisplaySetModeDetailed switches it, the compositor's
// present hook feeds its command FIFO, DPMS blanks it.
//
// The device model below follows VMware's published interface description
// (SVGA Device Developer Kit: svga_interface.txt, svga_reg.h) and spells the
// register numbers out itself, so a wrong constant in the driver fails here.
//
// Linked production kernel TUs: drivers/gpu/{gpu,modeset,svga2,display_power,
// dpms,gpu_domain,display_connector}.cpp

#include "host_test_helper.h"

#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/serial.h"
#include "core/init.h"
#include "crypto_host_shims.h"
#include "drivers/gpu/amd_gpu.h"
#include "drivers/gpu/bochs_vbe.h"
#include "drivers/gpu/display_power.h"
#include "drivers/gpu/dpms.h"
#include "drivers/gpu/gpu.h"
#include "drivers/gpu/gpu_domain.h"
#include "drivers/gpu/intel_gpu.h"
#include "drivers/gpu/modeset.h"
#include "drivers/gpu/nvidia_gpu.h"
#include "drivers/gpu/svga2.h"
#include "drivers/gpu/virtio_gpu.h"
#include "drivers/pci/pci.h"
#include "drivers/video/framebuffer.h"
#include "loader/firmware_loader.h"
#include "log/klog.h"
#include "mm/paging.h"

#include <array>
#include <string>
#include <utility>
#include <algorithm>
#include <vector>

using duetos::i32;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
namespace gpu = duetos::drivers::gpu;
namespace video = duetos::drivers::video;
namespace pci = duetos::drivers::pci;

namespace
{

constexpr u16 kPortBase = 0xC040;
constexpr u64 kVramPhys = 0xE8000000ull;
constexpr u64 kFifoPhys = 0xFE000000ull;
constexpr u32 kIdMagic = 0x90000000u;
constexpr u32 kCapPitchLock = 0x00020000u;

enum Reg : u32
{
    kId = 0,
    kEnable = 1,
    kWidth = 2,
    kHeight = 3,
    kMaxWidth = 4,
    kMaxHeight = 5,
    kDepth = 6,
    kBpp = 7,
    kRedMask = 9,
    kGreenMask = 10,
    kBlueMask = 11,
    kPitch = 12,
    kFbOffset = 14,
    kVramSize = 15,
    kFbSize = 16,
    kCaps = 17,
    kMemSize = 19,
    kConfigDone = 20,
    kSync = 21,
    kBusy = 22,
    kMemRegs = 30,
    kPitchLock = 32,
};

struct Update
{
    u32 x, y, w, h;
    bool operator==(const Update&) const = default;
};

struct FakeSvga
{
    // Knobs.
    bool ports_dead = false; // I/O decode off: every read floats high
    u32 newest_id = kIdMagic | 2u;
    u32 max_w = 2368u, max_h = 1770u;
    u32 vram = 16u * 1024u * 1024u;
    u32 fifo_bytes = 64u * 1024u;
    u32 mem_regs = 291u;
    u32 caps = 0u;
    u32 pitch_pad = 0u;  // extra bytes per scanline
    u32 pitch_lock = 0u; // SVGA_CAP_PITCHLOCK: a scanline length kept across modes
    u32 fb_offset = 0u;
    u32 red_mask = 0x00FF0000u;
    bool host_stuck = false; // SYNC / BUSY process nothing
    i32 stuck_width = -1;    // the device answers this width whatever was written

    // State.
    u32 index = 0u;
    u32 id = kIdMagic; // power-on: version 0, which has no FIFO
    u32 width = 1280u, height = 800u, bpp = 32u;
    u32 enable = 0u, config = 0u;
    std::vector<u32> fifo = std::vector<u32>(16u * 1024u, 0xA5A5A5A5u);
    std::vector<Update> updates;
    std::vector<std::pair<u32, u32>> writes;
    u32 syncs = 0u;
    bool bad_fifo = false;
    bool bad_command = false;

    // Video memory, and whether the host's window shows anything but black.
    // The window follows the updates, not the memory. With ENABLE at 0 it
    // shows the VGA half, which decodes the same memory as nonsense unless
    // its palette is black. The attribute controller can blank it too, but
    // QEMU paints that only when the bit changes between two of the VGA
    // half's own refreshes, so a second blank left the desktop on screen.
    std::vector<u32> memory = std::vector<u32>(4u * 1024u * 1024u, 0x00336699u);
    bool window_lit = true;
    u32 window_w = 1280u, window_h = 800u;
    std::vector<Update> read; // since the last refresh
    bool invalidated = false; // a mode register was written since then
    bool vga_on = true;
    bool vga_on_seen = true;
    bool attribute_index = false; // the next write to 0x3C0 is an index
    std::vector<u8> dac = std::vector<u8>(768u, 0x3Fu);
    u32 dac_at = 0u;
    bool refuse_disable = false;
    u32 refresh_in = 0u;            // the host refreshes its window at this ENABLE read
    bool forgets_on_enable = false; // the VGA half keeps the memory it was given

    u32 PitchBytes() const
    {
        return (caps & kCapPitchLock) != 0u && pitch_lock != 0u ? pitch_lock : width * 4u + pitch_pad;
    }

    // One refresh of the host's window.
    void Refresh()
    {
        if (enable == 0u)
        {
            if (vga_on)
                window_lit = std::any_of(dac.begin(), dac.end(), [](u8 v) { return v != 0u; });
            else if (vga_on_seen)
                window_lit = false;
            vga_on_seen = vga_on;
            return;
        }
        Process();
        if (window_w != width || window_h != height)
        {
            window_w = width;
            window_h = height;
            Show(Update{0u, 0u, width, height}); // a new window starts from the memory
        }
        else if (!invalidated)
        {
            for (const Update& u : read)
                Show(u);
        }
        read.clear();
        invalidated = false;
    }
    void Show(const Update& u)
    {
        const u64 pitch_px = PitchBytes() / 4u;
        bool lit = false;
        for (u64 y = u.y; y < u64{u.y} + u.h; ++y)
            for (u64 x = u.x; x < u64{u.x} + u.w; ++x)
            {
                const u64 at = fb_offset / 4u + y * pitch_px + x;
                lit = lit || (at < memory.size() && memory[at] != 0u);
            }
        const bool whole = u.x == 0u && u.y == 0u && u.w == width && u.h == height;
        window_lit = lit || (window_lit && !whole);
    }

    void Process()
    {
        if (host_stuck || enable == 0u || config == 0u)
            return;
        const u32 min = fifo[0], max = fifo[1], next = fifo[2];
        if (min < 16u || (min | max | next | fifo[3]) % 4u != 0u || max > fifo_bytes || max < min + 10u * 1024u ||
            next < min || next >= max || fifo[3] < min || fifo[3] >= max)
        {
            bad_fifo = true;
            return;
        }
        u32 stop = fifo[3];
        const auto pending = [&] { return ((next >= stop) ? next - stop : (max - min) - (stop - next)) / 4u; };
        const auto take = [&]
        {
            const u32 v = fifo[stop / 4u];
            stop += 4u;
            if (stop == max)
                stop = min;
            return v;
        };
        while (pending() != 0u)
        {
            if (fifo[stop / 4u] != 1u) // SVGA_CMD_UPDATE is the only command this driver has
            {
                bad_command = true;
                return;
            }
            if (pending() < 5u)
                return; // not complete yet
            (void)take();
            Update u{};
            u.x = take();
            u.y = take();
            u.w = take();
            u.h = take();
            updates.push_back(u);
            read.push_back(u);
            fifo[3] = stop;
        }
    }

    u32 Read()
    {
        if (ports_dead)
            return 0xFFFFFFFFu;
        switch (index)
        {
        case kId:
            return id;
        case kEnable:
            if (refresh_in != 0u && --refresh_in == 0u)
                Refresh();
            return enable;
        case kWidth:
            return stuck_width >= 0 ? static_cast<u32>(stuck_width) : width;
        case kHeight:
            return height;
        case kMaxWidth:
            return max_w;
        case kMaxHeight:
            return max_h;
        case kDepth:
            return 24u;
        case kBpp:
            return bpp;
        case kRedMask:
            return red_mask;
        case kGreenMask:
            return 0x0000FF00u;
        case kBlueMask:
            return 0x000000FFu;
        case kPitch:
            return PitchBytes();
        case kFbOffset:
            return fb_offset;
        case kVramSize:
            return vram;
        case kFbSize:
            return vram;
        case kCaps:
            return caps;
        case kMemSize:
            return id >= (kIdMagic | 1u) ? fifo_bytes : 0u;
        case kConfigDone:
            return config;
        case kBusy:
            Process();
            return host_stuck ? 1u : 0u;
        case kMemRegs:
            return mem_regs;
        case kPitchLock:
            return pitch_lock;
        default:
            return 0u;
        }
    }

    void Write(u32 v)
    {
        writes.emplace_back(index, v);
        invalidated = invalidated || index == kEnable || index == kWidth || index == kHeight;
        switch (index)
        {
        case kId:
            if (v >= kIdMagic && v <= newest_id)
                id = v;
            break;
        case kEnable:
            if (forgets_on_enable && enable == 0u && v != 0u)
                std::fill(memory.begin(), memory.end(), 0u);
            if (v != 0u || !refuse_disable)
                enable = v;
            break;
        case kWidth:
            if (v <= max_w)
                width = v;
            break;
        case kHeight:
            if (v <= max_h)
                height = v;
            break;
        case kBpp:
            bpp = v;
            break;
        case kConfigDone:
            config = v;
            break;
        case kPitchLock:
            pitch_lock = v;
            break;
        case kSync:
            ++syncs;
            Process();
            break;
        default:
            break;
        }
    }

    // Last value written to `reg` since the log was cleared, or -1.
    long long Last(u32 reg) const
    {
        long long v = -1;
        for (const auto& w : writes)
            if (w.first == reg)
                v = w.second;
        return v;
    }
};

struct World
{
    FakeSvga dev;
    u16 vendor = 0x15ADu;
    u16 device = 0x0405u;
    u64 vram_bar = 16ull * 1024ull * 1024ull;
    u64 fifo_bar = 64ull * 1024ull;
    bool io_bar0 = true;
    u16 pci_command = 0x0007u;

    video::FramebufferInfo fb{};
    bool fb_available = true;
    video::FramebufferPresentFn hook = nullptr;
    u32 rebinds = 0u;
    u32 fail_rebinds = 0u; // the next N rebinds fail
    u32 drops = 0u;
    bool vbe_present = false; // the other two backends, off unless a case asks
    bool virtio_present = false;
    u32 vbe_wakes = 0u;
    u32 virtio_wakes = 0u;
    u32 lost = 0; // told that the live pixels are gone
    bool lost_while_dark = false;
    std::vector<Update> invalidated; // snapshot rects the next compose must blit
    std::vector<u32> port_ios;       // every port touched
};

World g_w;
u32 g_svga_warns = 0u;

void Reset()
{
    // The previous case's driver state goes through the real shutdown path.
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::On));
    EXPECT_TRUE(gpu::GpuShutdown().has_value());
    gpu::DisplayResetTopology();
    gpu::SetSafeMode(false);
    g_w = World{};
    g_w.fb.phys = kVramPhys;
    g_w.fb.width = 1280u;
    g_w.fb.height = 800u;
    g_w.fb.pitch = 1280u * 4u;
    g_w.fb.bpp = 32u;
    g_crypto_serial.clear();
}

void Present(u32 x, u32 y, u32 w, u32 h)
{
    EXPECT_TRUE(g_w.hook != nullptr);
    if (g_w.hook == nullptr)
        return;
    video::DamageRect r{};
    r.x = x;
    r.y = y;
    r.w = w;
    r.h = h;
    r.valid = true;
    g_w.hook(r);
}

// Bring the device up and let the host drain what bring-up queued.
void Boot()
{
    gpu::GpuInit();
    // Two ticks, each followed by a refresh, finish the takeover.
    for (u32 i = 0u; i < 2u; ++i)
    {
        gpu::Svga2Poll();
        g_w.dev.Refresh();
    }
    g_w.dev.updates.clear();
    g_w.dev.writes.clear();
    g_w.dev.syncs = 0u;
}

void TestProbeNegotiatesAndTakesTheDisplay()
{
    Reset();
    EXPECT_FALSE(gpu::DisplayModesetAvailable());
    gpu::GpuInit();
    EXPECT_EQ(g_w.dev.id, kIdMagic | 2u);
    EXPECT_TRUE(gpu::DisplayModesetAvailable());
    // The live geometry stays: the compositor's buffers have its size.
    EXPECT_EQ(g_w.dev.width, 1280u);
    EXPECT_EQ(g_w.dev.height, 800u);
    EXPECT_EQ(g_w.dev.bpp, 32u);
    EXPECT_EQ(g_w.dev.enable, 1u);
    EXPECT_EQ(g_w.dev.config, 1u);
    EXPECT_EQ(g_w.fb.width, 1280u);
    EXPECT_EQ(g_w.fb.height, 800u);
    EXPECT_TRUE(g_w.hook != nullptr);
    EXPECT_FALSE(g_w.dev.bad_fifo);
    // The desktop drawn before the switch is on screen.
    EXPECT_FALSE(g_w.dev.updates.empty());
    if (!g_w.dev.updates.empty())
        EXPECT_TRUE((g_w.dev.updates.back() == Update{0u, 0u, 1280u, 800u}));
}

void TestSetModeProgramsAndRebinds()
{
    Reset();
    g_w.dev.pitch_pad = 256u;
    Boot();
    // Bring-up already follows the pitch the device reports.
    EXPECT_EQ(g_w.fb.pitch, 1280u * 4u + 256u);

    EXPECT_TRUE(gpu::DisplaySetModeDetailed(1280u, 720u) == gpu::DisplaySetModeResult::kApplied);
    EXPECT_EQ(g_w.dev.Last(kWidth), 1280);
    EXPECT_EQ(g_w.dev.Last(kHeight), 720);
    EXPECT_EQ(g_w.dev.Last(kBpp), 32);
    EXPECT_EQ(g_w.dev.Last(kEnable), 1);
    EXPECT_EQ(g_w.fb.phys, kVramPhys);
    EXPECT_EQ(g_w.fb.width, 1280u);
    EXPECT_EQ(g_w.fb.height, 720u);
    EXPECT_EQ(g_w.fb.pitch, 1280u * 4u + 256u);
    EXPECT_EQ(g_w.fb.bpp, 32u);
    EXPECT_EQ(g_w.drops, 1u); // compose buffers had the old size

    // The connector the UI lists shows the new mode.
    gpu::DisplayConnectorTiming active{};
    EXPECT_TRUE(gpu::DisplayConnectorModeInfo(gpu::DisplayPrimaryConnectorIndex(), &active, nullptr));
    EXPECT_EQ(static_cast<u32>(active.width), 1280u);
    EXPECT_EQ(static_cast<u32>(active.height), 720u);

    // Asking for the live mode programs nothing.
    g_w.dev.writes.clear();
    EXPECT_TRUE(gpu::DisplaySetModeDetailed(1280u, 720u) == gpu::DisplaySetModeResult::kApplied);
    EXPECT_EQ(g_w.dev.Last(kWidth), -1);
}

void TestFramebufferOffsetIsFollowed()
{
    Reset();
    g_w.dev.fb_offset = 4096u;
    Boot();
    EXPECT_EQ(g_w.fb.phys, kVramPhys + 4096u);
}

void TestPresentQueuesOneUpdatePerRect()
{
    Reset();
    Boot();
    Present(0u, 0u, 100u, 20u);
    Present(300u, 40u, 8u, 8u);
    Present(1200u, 780u, 80u, 20u);
    // A clean frame has no damage and queues nothing.
    if (g_w.hook != nullptr)
        g_w.hook(video::DamageRect{});
    // Read what lies in the FIFO, before the host has taken any of it.
    EXPECT_TRUE(g_w.dev.updates.empty());
    g_w.dev.Process();
    EXPECT_EQ(g_w.dev.updates.size(), size_t(3));
    if (g_w.dev.updates.size() == 3u)
    {
        EXPECT_TRUE((g_w.dev.updates[0] == Update{0u, 0u, 100u, 20u}));
        EXPECT_TRUE((g_w.dev.updates[1] == Update{300u, 40u, 8u, 8u}));
        EXPECT_TRUE((g_w.dev.updates[2] == Update{1200u, 780u, 80u, 20u}));
    }
    // A host without the extended FIFO polls it; no register access needed.
    EXPECT_EQ(g_w.dev.syncs, 0u);
    EXPECT_FALSE(g_w.dev.bad_command);

    // A rect past the edge never reaches the device as such.
    g_w.dev.updates.clear();
    Present(1270u, 790u, 50u, 50u);
    Present(1280u, 0u, 5u, 5u);
    g_w.dev.Process();
    EXPECT_EQ(g_w.dev.updates.size(), size_t(1));
    if (!g_w.dev.updates.empty())
        EXPECT_TRUE((g_w.dev.updates[0] == Update{1270u, 790u, 10u, 10u}));
}

// SVGA_CAP_EXTENDED_FIFO: the host sleeps until SYNC, and SVGA_FIFO_BUSY
// (FIFO register 290) says whether it is awake already.
void TestExtendedFifoRingsTheHostOnce()
{
    Reset();
    g_w.dev.caps = 0x00008000u;
    Boot();
    g_w.dev.host_stuck = true; // awake but slow: takes nothing while we queue
    g_w.dev.fifo[290] = 0u;
    Present(0u, 0u, 10u, 10u);
    EXPECT_EQ(g_w.dev.syncs, 1u);
    Present(20u, 0u, 10u, 10u);
    Present(40u, 0u, 10u, 10u);
    EXPECT_EQ(g_w.dev.syncs, 1u); // still busy: it will see them
    g_w.dev.fifo[290] = 0u;       // the host went back to sleep
    Present(60u, 0u, 10u, 10u);
    EXPECT_EQ(g_w.dev.syncs, 2u);
}

void TestFifoWrapsAndFillsWithoutLoss()
{
    Reset();
    Boot();
    // Far more than the FIFO holds, with a host that only works when asked.
    constexpr u32 kPresents = 20000u;
    for (u32 i = 0u; i < kPresents; ++i)
        Present(i % 1280u, i % 800u, 1u, 1u);
    g_w.dev.Process();
    EXPECT_FALSE(g_w.dev.bad_fifo);
    EXPECT_FALSE(g_w.dev.bad_command);
    EXPECT_EQ(g_w.dev.updates.size(), size_t(kPresents));
    bool in_order = true;
    for (u32 i = 0u; i < g_w.dev.updates.size() && i < kPresents; ++i)
        in_order = in_order && g_w.dev.updates[i] == Update{i % 1280u, i % 800u, 1u, 1u};
    EXPECT_TRUE(in_order);
}

// A host that stops reading: presents return, and once it reads again the
// whole screen is sent, so nothing that was dropped stays stale.
void TestStuckHostIsBoundedAndRepaired()
{
    Reset();
    Boot();
    g_w.dev.host_stuck = true;
    for (u32 i = 0u; i < 5000u; ++i)
        Present(i % 1000u, 0u, 1u, 1u);
    g_w.dev.host_stuck = false;
    g_w.dev.Process();
    EXPECT_TRUE(g_w.dev.updates.size() < 5000u); // some were dropped
    g_w.dev.updates.clear();
    Present(5u, 5u, 1u, 1u);
    g_w.dev.Process();
    bool full = false;
    for (const Update& u : g_w.dev.updates)
        full = full || u == Update{0u, 0u, 1280u, 800u};
    EXPECT_TRUE(full);
    EXPECT_FALSE(g_w.dev.bad_command);
}

// STOP is written by the device. A value outside the FIFO must not steer
// where the driver writes.
void TestCorruptStopIsRepaired()
{
    for (const u32 bad : {0u, 3u, 0x00010000u, 0xFFFFFFFCu, 1165u})
    {
        Reset();
        Boot();
        g_w.dev.fifo[3] = bad;
        Present(1u, 2u, 3u, 4u);
        EXPECT_TRUE(g_w.dev.config == 1u);
        g_w.dev.Process();
        EXPECT_FALSE(g_w.dev.bad_fifo);
        EXPECT_FALSE(g_w.dev.updates.empty());
    }
}

void TestRefusedDevicesKeepTheFirmwareFramebuffer()
{
    const auto refused = [](const char* what)
    {
        gpu::GpuInit();
        const bool ok = !gpu::DisplayModesetAvailable() && g_w.hook == nullptr && g_w.rebinds == 0u &&
                        g_w.dev.config == 0u && g_w.fb.phys != 0u &&
                        gpu::DisplaySetModeDetailed(1024u, 768u) == gpu::DisplaySetModeResult::kFailed &&
                        g_w.fb.width == 1280u;
        if (!ok)
            std::fprintf(stderr, "not refused cleanly: %s\n", what);
        EXPECT_TRUE(ok);
    };

    Reset();
    g_w.dev.ports_dead = true;
    refused("ports read all ones");

    Reset();
    g_w.dev.newest_id = kIdMagic | 1u;
    refused("no SVGA_ID_2");

    Reset();
    g_w.io_bar0 = false;
    refused("BAR0 is not an I/O BAR");
    EXPECT_TRUE(g_w.port_ios.empty());

    Reset();
    g_w.fb.phys = 0xD0000000ull;
    refused("the framebuffer is on another card");
    EXPECT_EQ(g_w.dev.enable, 0u);

    Reset();
    g_w.dev.fifo_bytes = 8u * 1024u;
    refused("FIFO below the 10 KiB minimum");

    Reset();
    g_w.fifo_bar = 0u;
    refused("no FIFO BAR");

    Reset();
    g_w.dev.fb_offset = 15u * 1024u * 1024u;
    refused("mode leaves the VRAM BAR");
    EXPECT_EQ(g_w.dev.enable, 0u); // back to what the firmware had

    Reset();
    g_w.dev.red_mask = 0x000000FFu;
    refused("RGB order the framebuffer driver does not have");

    Reset();
    g_w.dev.stuck_width = 640;
    refused("width did not take");

    Reset();
    gpu::SetSafeMode(true);
    refused("nomodeset");
    EXPECT_TRUE(g_w.port_ios.empty());
}

// Firmware may have locked the scanline length of its own mode. The driver
// drops the lock for its modes, and puts it back when it leaves the screen to
// the firmware's framebuffer, which is still drawn with that length.
void TestFirmwarePitchLock()
{
    constexpr u32 kLocked = 1280u * 4u + 256u;
    Reset();
    g_w.dev.caps = kCapPitchLock;
    g_w.dev.pitch_lock = kLocked;
    g_w.fb.pitch = kLocked;
    Boot();
    EXPECT_TRUE(gpu::DisplayModesetAvailable());
    EXPECT_EQ(g_w.dev.pitch_lock, 0u);
    EXPECT_EQ(g_w.fb.pitch, 1280u * 4u);

    Reset();
    g_w.dev.caps = kCapPitchLock;
    g_w.dev.pitch_lock = kLocked;
    g_w.fb.pitch = kLocked;
    g_w.dev.red_mask = 0x000000FFu;
    gpu::GpuInit();
    EXPECT_FALSE(gpu::DisplayModesetAvailable());
    EXPECT_EQ(g_w.dev.pitch_lock, kLocked);
    EXPECT_EQ(g_w.dev.PitchBytes(), g_w.fb.pitch);

    // Without the capability the register does not exist.
    Reset();
    g_w.dev.red_mask = 0x000000FFu;
    gpu::GpuInit();
    EXPECT_EQ(g_w.dev.Last(kPitchLock), -1);
}

void TestOtherAdaptersNeverSeeThePorts()
{
    Reset();
    g_w.vendor = 0x1234u;
    g_w.device = 0x1111u;
    gpu::GpuInit();
    EXPECT_TRUE(g_w.port_ios.empty());
    EXPECT_FALSE(gpu::DisplayModesetAvailable());

    Reset();
    g_w.device = 0x0406u; // SVGA3: no I/O ports
    gpu::GpuInit();
    EXPECT_TRUE(g_w.port_ios.empty());
}

void TestIoDecodeIsTurnedOn()
{
    Reset();
    g_w.pci_command = 0x0002u;
    Boot();
    EXPECT_TRUE((g_w.pci_command & 0x0003u) == 0x0003u);
    EXPECT_TRUE(gpu::DisplayModesetAvailable());
}

void TestSetModeRefusalsAndRollback()
{
    Reset();
    Boot();
    // Beyond the limits the device reported: nothing is programmed.
    EXPECT_TRUE(gpu::DisplaySetModeDetailed(4096u, 768u) == gpu::DisplaySetModeResult::kFailed);
    EXPECT_TRUE(gpu::DisplaySetModeDetailed(0u, 768u) == gpu::DisplaySetModeResult::kFailed);
    EXPECT_EQ(g_w.dev.Last(kWidth), -1);

    // The width register does not take the new value.
    g_w.dev.stuck_width = 1280;
    EXPECT_TRUE(gpu::DisplaySetModeDetailed(1024u, 768u) == gpu::DisplaySetModeResult::kRecoveredPrior);
    EXPECT_EQ(g_w.dev.width, 1280u);
    EXPECT_EQ(g_w.dev.height, 800u);
    EXPECT_EQ(g_w.fb.width, 1280u);
    EXPECT_EQ(g_w.fb.height, 800u);
    g_w.dev.stuck_width = -1;

    // The framebuffer cannot be re-bound: back to the old mode.
    g_w.fail_rebinds = 1u;
    EXPECT_TRUE(gpu::DisplaySetModeDetailed(1024u, 768u) == gpu::DisplaySetModeResult::kRecoveredPrior);
    EXPECT_EQ(g_w.dev.width, 1280u);
    EXPECT_EQ(g_w.dev.height, 800u);
    EXPECT_EQ(g_w.fb.width, 1280u);

    // Presents still work afterwards.
    g_w.dev.updates.clear();
    Present(1u, 1u, 2u, 2u);
    g_w.dev.Process();
    EXPECT_FALSE(g_w.dev.updates.empty());

    // Too large for the memory behind the BAR.
    Reset();
    g_w.vram_bar = 8ull * 1024ull * 1024ull;
    Boot();
    EXPECT_TRUE(gpu::DisplaySetModeDetailed(1920u, 1080u) == gpu::DisplaySetModeResult::kApplied);
    Reset();
    g_w.vram_bar = 8ull * 1000ull * 1000ull;
    Boot();
    EXPECT_TRUE(gpu::DisplaySetModeDetailed(1920u, 1080u) == gpu::DisplaySetModeResult::kFailed);
    EXPECT_EQ(g_w.fb.width, 1280u);
}

void TestDpms()
{
    Reset();
    Boot();
    EXPECT_TRUE(g_w.dev.window_lit);
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::Off));
    g_w.dev.Refresh();
    EXPECT_FALSE(g_w.dev.window_lit);
    Present(0u, 0u, 10u, 10u); // drawn while dark
    gpu::Svga2Poll();
    g_w.dev.Refresh();
    EXPECT_FALSE(g_w.dev.window_lit);

    // A mode switch in the dark must not light the screen, applied or not.
    EXPECT_TRUE(gpu::DisplaySetModeDetailed(1024u, 768u) == gpu::DisplaySetModeResult::kApplied);
    g_w.dev.Refresh();
    EXPECT_FALSE(g_w.dev.window_lit);
    g_w.fail_rebinds = 1u;
    EXPECT_TRUE(gpu::DisplaySetModeDetailed(800u, 600u) == gpu::DisplaySetModeResult::kRecoveredPrior);
    g_w.dev.Refresh();
    EXPECT_FALSE(g_w.dev.window_lit);
    EXPECT_TRUE(gpu::DpmsGet() == gpu::DpmsState::Off);

    g_w.dev.updates.clear();
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::On));
    EXPECT_EQ(g_w.dev.enable, 1u);
    EXPECT_EQ(g_w.dev.width, 1024u);
    g_w.dev.Refresh();
    EXPECT_FALSE(g_w.dev.updates.empty()); // sent without waiting for damage
    if (!g_w.dev.updates.empty())
        EXPECT_TRUE((g_w.dev.updates.back() == Update{0u, 0u, 1024u, 768u}));
}

// The device refuses the new mode and the previous one as well. Programming
// them switched the output on, which must not light a screen DPMS holds dark.
void TestDoubleModeFailureKeepsTheScreenState()
{
    Reset();
    Boot();
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::Off));
    g_w.dev.Refresh();
    g_w.dev.red_mask = 0x000000FFu;
    EXPECT_TRUE(gpu::DisplaySetModeDetailed(1024u, 768u) == gpu::DisplaySetModeResult::kFailedFrameLost);
    EXPECT_EQ(g_w.dev.enable, 0u);
    EXPECT_TRUE(gpu::DpmsGet() == gpu::DpmsState::Off);
    g_w.dev.Refresh();
    EXPECT_FALSE(g_w.dev.window_lit);

    // The device recovers: the wake brings the old mode back.
    g_w.dev.red_mask = 0x00FF0000u;
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::On));
    EXPECT_EQ(g_w.dev.enable, 1u);
    EXPECT_EQ(g_w.dev.width, 1280u);
    EXPECT_EQ(g_w.dev.height, 800u);

    // A screen that was on is not switched off by the same failure. The
    // refused modes went over the shared memory, so the caller is told that
    // the picture is gone (m-display r4-3), and the next compose cannot skip
    // what it believes is still there.
    g_w.dev.red_mask = 0x000000FFu;
    const u32 drops = g_w.drops;
    const gpu::DisplaySetModeResult res = gpu::DisplaySetModeDetailed(1024u, 768u);
    EXPECT_TRUE(res == gpu::DisplaySetModeResult::kFailedFrameLost);
    EXPECT_EQ(g_w.drops, drops + 1u);
    EXPECT_EQ(g_w.dev.enable, 1u);
}

// The window keeps its size across a blank, so the first refresh after the
// wake loses the update. The picture comes back all the same, idle or not.
void TestWakeSurvivesTheDroppedUpdate()
{
    for (const bool idle : {true, false})
    {
        Reset();
        Boot();
        EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::Off));
        g_w.dev.Refresh();
        EXPECT_FALSE(g_w.dev.window_lit);
        EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::On));
        gpu::Svga2Poll(); // before any refresh: the queued update is still there
        g_w.dev.Refresh();
        EXPECT_FALSE(g_w.dev.window_lit); // the model does lose it
        g_w.dev.updates.clear();
        if (idle)
            gpu::Svga2Poll();
        else
            Present(3u, 3u, 4u, 4u);
        g_w.dev.Refresh();
        EXPECT_TRUE(g_w.dev.window_lit);
        EXPECT_EQ(g_w.dev.updates.size(), std::size_t{1});
        if (!g_w.dev.updates.empty())
            EXPECT_TRUE((g_w.dev.updates.back() == Update{0u, 0u, 1280u, 800u}));

        // Settled: from here on only damage is sent.
        g_w.dev.updates.clear();
        gpu::Svga2Poll();
        g_w.dev.Refresh();
        EXPECT_TRUE(g_w.dev.updates.empty());
    }

    // Blanking works every time, not only the first.
    for (u32 i = 0u; i < 3u; ++i)
    {
        EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::Off));
        g_w.dev.Refresh();
        EXPECT_FALSE(g_w.dev.window_lit);
        EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::On));
        g_w.dev.Refresh();
        gpu::Svga2Poll();
        g_w.dev.Refresh();
        EXPECT_TRUE(g_w.dev.window_lit);
    }

    // A device that will not switch off keeps showing the desktop, and the
    // bookkeeper says so.
    g_w.dev.refuse_disable = true;
    EXPECT_FALSE(gpu::DpmsSetState(gpu::DpmsState::Off));
    EXPECT_TRUE(gpu::DpmsGet() == gpu::DpmsState::On);
}

// The VGA half owns the video memory while the screen is dark, and the
// desktop need not be in it after the wake. The compositor blits only what
// changed, so an idle desktop would stay black: it must be told.
void TestWakeRepaintsLostMemory()
{
    Reset();
    g_w.dev.forgets_on_enable = true;
    Boot();
    (void)gpu::Svga2Poll();
    g_w.invalidated.clear();
    g_w.lost = 0;
    EXPECT_FALSE(gpu::Svga2Poll()); // nothing to repaint while it stays on

    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::Off));
    g_w.dev.Refresh();
    EXPECT_FALSE(gpu::Svga2Poll()); // no compose for a dark screen
    EXPECT_TRUE(g_w.invalidated.empty());
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::On));
    EXPECT_TRUE(g_w.invalidated.empty()); // the list needs CompositorLock, which only the poll has

    // The ui-ticker composes when the poll says so, and that compose blits
    // the invalidated rectangles whatever the content diff says.
    // A guard prompt that holds the screen cannot wait for the poll: its
    // pixels are gone before DPMS says On.
    EXPECT_EQ(g_w.lost, 1u);
    EXPECT_TRUE(g_w.lost_while_dark);
    EXPECT_TRUE(gpu::Svga2Poll());
    EXPECT_EQ(g_w.lost, 2u);
    EXPECT_EQ(g_w.invalidated.size(), std::size_t{1});
    for (const Update& u : g_w.invalidated)
    {
        EXPECT_TRUE((u == Update{0u, 0u, 1280u, 800u}));
        std::fill(g_w.dev.memory.begin(), g_w.dev.memory.end(), 0x00336699u);
        Present(u.x, u.y, u.w, u.h);
    }
    g_w.dev.Refresh();
    EXPECT_FALSE(gpu::Svga2Poll()); // once per wake
    g_w.dev.Refresh();
    EXPECT_TRUE(g_w.dev.window_lit);
    EXPECT_EQ(g_w.invalidated.size(), std::size_t{1});

    // A drivers/gpu restart between the wake and the next poll keeps the
    // request.
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::Off));
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::On));
    g_w.invalidated.clear();
    EXPECT_TRUE(gpu::GpuShutdown().has_value());
    gpu::GpuInit();
    EXPECT_TRUE(gpu::Svga2Poll());
    EXPECT_EQ(g_w.invalidated.size(), std::size_t{1});

    // So does a restart that the device refuses, followed by one that works.
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::Off));
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::On));
    g_w.invalidated.clear();
    EXPECT_TRUE(gpu::GpuShutdown().has_value());
    g_w.dev.ports_dead = true;
    gpu::GpuInit();
    EXPECT_FALSE(gpu::DisplayModesetAvailable());
    EXPECT_TRUE(gpu::GpuShutdown().has_value());
    g_w.dev.ports_dead = false;
    gpu::GpuInit();
    EXPECT_TRUE(gpu::DisplayModesetAvailable());
    EXPECT_TRUE(gpu::Svga2Poll());
    EXPECT_EQ(g_w.invalidated.size(), std::size_t{1});

    // A restart in the dark switches the output on, and the device then
    // refuses to go dark again: that is a wake too.
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::Off));
    g_w.invalidated.clear();
    EXPECT_TRUE(gpu::GpuShutdown().has_value());
    g_w.dev.refuse_disable = true;
    gpu::GpuInit();
    (void)gpu::DpmsReapply();
    EXPECT_TRUE(gpu::DpmsGet() == gpu::DpmsState::On);
    EXPECT_TRUE(gpu::Svga2Poll());
    EXPECT_EQ(g_w.invalidated.size(), std::size_t{1});
    g_w.dev.refuse_disable = false;

    // A restart with the screen on asks for nothing: no memory was lost.
    g_w.invalidated.clear();
    EXPECT_TRUE(gpu::GpuShutdown().has_value());
    gpu::GpuInit();
    EXPECT_FALSE(gpu::Svga2Poll());
    EXPECT_TRUE(g_w.invalidated.empty());
}

void TestDriverRestarts()
{
    Reset();
    Boot();
    EXPECT_TRUE(gpu::DisplaySetModeDetailed(1024u, 768u) == gpu::DisplaySetModeResult::kApplied);

    // drivers/gpu domain: between shutdown and init nothing drives the device.
    EXPECT_TRUE(gpu::GpuShutdown().has_value());
    EXPECT_FALSE(gpu::DisplayModesetAvailable());
    g_w.dev.updates.clear();
    if (g_w.hook != nullptr)
        Present(0u, 0u, 4u, 4u);
    g_w.dev.Process();
    EXPECT_TRUE(g_w.dev.updates.empty());
    const u32 rebinds = g_w.rebinds;
    gpu::GpuInit();
    EXPECT_TRUE(gpu::DisplayModesetAvailable());
    EXPECT_EQ(g_w.dev.width, 1024u);
    EXPECT_EQ(g_w.fb.width, 1024u);
    EXPECT_EQ(g_w.rebinds, rebinds); // same surface: a live compose is not disturbed

    // framebuffer domain: teardown drops the hook and the boot geometry comes
    // back, while the device still shows 1024 x 768.
    g_w.hook = nullptr;
    g_w.fb.width = 1280u;
    g_w.fb.height = 800u;
    g_w.fb.pitch = 1280u * 4u;
    EXPECT_TRUE(gpu::DisplayResyncFramebufferAfterRestart());
    EXPECT_EQ(g_w.fb.width, 1024u);
    EXPECT_EQ(g_w.fb.height, 768u);
    EXPECT_EQ(g_w.fb.pitch, 1024u * 4u);
    EXPECT_TRUE(g_w.hook != nullptr);
}

// A present that cannot have the drivers/gpu domain within its budget is lost.
// The compositor has already counted that damage as shown, so the driver must
// send the whole screen as soon as it gets the domain again, idle or not.
void TestBusyDomainDropIsRepaired()
{
    constexpr u64 kForeign = 0x5A5Au;
    for (const bool idle : {true, false})
    {
        Reset();
        Boot();
        gpu::GpuDomainTestSetBudgetCap(1000000ull);
        const u32 warns = g_svga_warns;
        EXPECT_TRUE(gpu::GpuDomainLockForTest().TryAcquireNoRecurse(kForeign));
        Present(10u, 20u, 30u, 40u);
        Present(100u, 20u, 30u, 40u);
        gpu::Svga2Poll();
        EXPECT_TRUE(gpu::GpuDomainLockForTest().Release(kForeign));
        gpu::GpuDomainTestSetBudgetCap(0u);
        g_w.dev.Refresh();
        EXPECT_TRUE(g_w.dev.updates.empty());
        EXPECT_EQ(g_svga_warns, warns + 1u); // said once, not once per rectangle

        if (idle)
            gpu::Svga2Poll();
        else
            Present(500u, 500u, 5u, 5u);
        g_w.dev.Refresh();
        EXPECT_EQ(g_w.dev.updates.size(), size_t(1));
        if (!g_w.dev.updates.empty())
            EXPECT_TRUE((g_w.dev.updates[0] == Update{0u, 0u, 1280u, 800u}));

        // Repaired once: nothing more is owed.
        g_w.dev.updates.clear();
        gpu::Svga2Poll();
        Present(1u, 2u, 3u, 4u);
        g_w.dev.Refresh();
        EXPECT_EQ(g_w.dev.updates.size(), size_t(1));
        if (!g_w.dev.updates.empty())
            EXPECT_TRUE((g_w.dev.updates[0] == Update{1u, 2u, 3u, 4u}));
    }
}

// A panic while DPMS holds the screen dark: what BsodRender draws must show.
// The panic path lights every backend without the recursive domain lock, and
// no ui-ticker runs afterwards to repair a dropped update.
void TestPanicLightsADarkScreen()
{
    Reset();
    Boot();
    g_w.vbe_present = true;
    g_w.virtio_present = true;

    // A lit screen is left alone.
    gpu::GpuDomainTestSetPanic(true);
    gpu::DisplayLightForPanic();
    EXPECT_TRUE(g_w.dev.writes.empty());
    EXPECT_EQ(g_w.vbe_wakes + g_w.virtio_wakes, 0u);
    gpu::GpuDomainTestSetPanic(false);

    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::Off));
    g_w.dev.Refresh();
    EXPECT_FALSE(g_w.dev.window_lit);

    // Another owner holds the device: give up on it at once.
    constexpr u64 kForeign = 0x5A5Au;
    gpu::GpuDomainTestSetPanic(true);
    EXPECT_TRUE(gpu::GpuDomainLockForTest().TryAcquireNoRecurse(kForeign));
    gpu::DisplayLightForPanic();
    EXPECT_TRUE(gpu::GpuDomainLockForTest().Release(kForeign));
    EXPECT_EQ(g_w.dev.enable, 0u);
    g_w.vbe_wakes = 0u; // these two stubs do not model the lock
    g_w.virtio_wakes = 0u;

    // The host refreshes while the driver waits for it.
    g_w.dev.refresh_in = 5u;
    gpu::DisplayLightForPanic();
    EXPECT_EQ(g_w.dev.enable, 1u);
    EXPECT_EQ(g_w.vbe_wakes, 1u);
    EXPECT_EQ(g_w.virtio_wakes, 1u);
    Present(0u, 0u, 1280u, 800u); // BsodRender's present
    g_w.dev.Refresh();
    EXPECT_TRUE(g_w.dev.window_lit);
    gpu::GpuDomainTestSetPanic(false);

    // A host that never refreshes does not hang the panic path.
    Reset();
    Boot();
    EXPECT_TRUE(gpu::DpmsSetState(gpu::DpmsState::Off));
    gpu::GpuDomainTestSetPanic(true);
    gpu::DisplayLightForPanic();
    Present(0u, 0u, 1280u, 800u);
    Present(0u, 0u, 10u, 10u);
    EXPECT_EQ(g_w.dev.enable, 1u);
    gpu::GpuDomainTestSetPanic(false);
    g_w.dev.Process();
    EXPECT_FALSE(g_w.dev.updates.empty());
    EXPECT_FALSE(g_w.dev.bad_command);
}

} // namespace

// ---- Kernel services the linked TUs reference -------------------------------

namespace duetos::arch
{
bool IsEmulator()
{
    return true;
}
SerialLineGuard::SerialLineGuard() : m_flags(0) {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel level, const char* subsystem, const char*, const char*, u32)
{
    if (level == LogLevel::Warn && std::string(subsystem) == "drivers/gpu/svga2")
        ++g_svga_warns;
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void InitcallAutoRegister(Phase, const char*, InitcallFn) {}
Result<FwBlob> FwLoad(const FwLoadRequest&)
{
    return Err{ErrorCode::NotFound};
}
void FwRelease(const FwBlob&) {}
} // namespace duetos::core

namespace duetos::mm
{
void* MapMmioShared(PhysAddr phys, u64 bytes)
{
    if (phys == kFifoPhys && bytes <= g_w.dev.fifo.size() * 4u)
        return g_w.dev.fifo.data();
    return nullptr;
}
} // namespace duetos::mm

namespace duetos::drivers::pci
{
u64 PciDeviceCount()
{
    return 1u;
}
const Device& PciDevice(u64)
{
    static Device d{};
    d = Device{};
    d.addr.bus = 0;
    d.addr.device = 2;
    d.vendor_id = g_w.vendor;
    d.device_id = g_w.device;
    d.class_code = 0x03;
    return d;
}
Bar PciReadBar(DeviceAddress, u8 index)
{
    Bar b{};
    if (index == 0u)
    {
        b.address = g_w.io_bar0 ? u64{kPortBase} : 0xFD000000ull;
        b.size = 16u;
        b.is_io = g_w.io_bar0;
    }
    else if (index == 1u)
    {
        b.address = kVramPhys;
        b.size = g_w.vram_bar;
    }
    else if (index == 2u && g_w.fifo_bar != 0u)
    {
        b.address = kFifoPhys;
        b.size = g_w.fifo_bar;
    }
    return b;
}
u16 PciConfigRead16(DeviceAddress, u8 offset)
{
    return offset == 0x04u ? g_w.pci_command : u16{0};
}
void PciConfigWrite32(DeviceAddress, u8 offset, u32 value)
{
    if (offset == 0x04u)
        g_w.pci_command = static_cast<u16>(value);
}
} // namespace duetos::drivers::pci

namespace duetos::drivers::video
{
FramebufferInfo FramebufferGet()
{
    return g_w.fb;
}
bool FramebufferAvailable()
{
    return g_w.fb_available;
}
bool FramebufferComposeActive()
{
    return false;
}
bool FramebufferRebind(u64 phys, u32 width, u32 height, u32 pitch, u8 bpp)
{
    ++g_w.rebinds;
    if (g_w.fail_rebinds != 0u)
    {
        --g_w.fail_rebinds;
        return false;
    }
    g_w.fb.phys = phys;
    g_w.fb.width = width;
    g_w.fb.height = height;
    g_w.fb.pitch = pitch;
    g_w.fb.bpp = bpp;
    return true;
}
bool FramebufferRebindExternal(void*, u64, u32, u32, u32, u8)
{
    return false;
}
bool FramebufferEnableWriteCombining()
{
    return true;
}
void FramebufferDropComposeBuffers()
{
    ++g_w.drops;
}
void FramebufferPixelsLost()
{
    ++g_w.lost;
    g_w.lost_while_dark = gpu::DpmsGet() != gpu::DpmsState::On;
}
void FramebufferInvalidateSnapshot(u32 x, u32 y, u32 w, u32 h)
{
    g_w.invalidated.push_back(Update{x, y, w, h});
}
void FramebufferSetPresentHook(FramebufferPresentFn fn)
{
    g_w.hook = fn;
}
} // namespace duetos::drivers::video

namespace duetos::drivers::gpu
{
// The driver's port I/O seam (svga2.cpp, DUETOS_HOST_TEST).
u32 Svga2HostIn32(u16 port);
void Svga2HostOut32(u16 port, u32 value);
u8 Svga2HostIn8(u16 port);
void Svga2HostOut8(u16 port, u8 value);
u8 Svga2HostIn8(u16 port)
{
    EXPECT_EQ(static_cast<u32>(port), 0x3DAu);
    g_w.dev.attribute_index = true;
    return 0u;
}
void Svga2HostOut8(u16 port, u8 value)
{
    if (port == 0x3C0u)
    {
        if (g_w.dev.attribute_index)
            g_w.dev.vga_on = (value & 0x20u) != 0u;
        g_w.dev.attribute_index = !g_w.dev.attribute_index;
        return;
    }
    if (port == 0x3C8u)
    {
        g_w.dev.dac_at = value * 3u;
        return;
    }
    EXPECT_EQ(static_cast<u32>(port), 0x3C9u);
    g_w.dev.dac[g_w.dev.dac_at] = value;
    g_w.dev.dac_at = (g_w.dev.dac_at + 1u) % 768u;
}

u32 Svga2HostIn32(u16 port)
{
    g_w.port_ios.push_back(port);
    return port == kPortBase + 1u ? g_w.dev.Read() : 0xFFFFFFFFu;
}
void Svga2HostOut32(u16 port, u32 value)
{
    g_w.port_ios.push_back(port);
    if (port == kPortBase)
        g_w.dev.index = value;
    else if (port == kPortBase + 1u)
        g_w.dev.Write(value);
}

void VbeSelfTest() {}
VbeCaps VbeQuery()
{
    VbeCaps caps{};
    caps.present = g_w.vbe_present;
    return caps;
}
bool VbeSetEnabled(bool enable)
{
    g_w.vbe_wakes += enable && g_w.vbe_present ? 1u : 0u;
    return g_w.vbe_present;
}

VirtioGpuLayout VirtioGpuProbe(u8, u8, u8)
{
    return VirtioGpuLayout{};
}
bool VirtioGpuBringUp()
{
    return false;
}
const VirtioDisplayInfo& VirtioGpuGetDisplayInfo()
{
    static const VirtioDisplayInfo kNone{};
    return kNone;
}
bool VirtioGpuSetupScanout(u32, u32, bool)
{
    return false;
}
VirtioGpuRestoreResult VirtioGpuRestoreScanout(bool)
{
    return VirtioGpuRestoreResult::kNothingPreserved;
}
bool VirtioGpuResetScanout(u32, u32)
{
    return false;
}
const VirtioScanoutInfo& VirtioGpuScanoutInfo()
{
    static const VirtioScanoutInfo kNone{};
    return kNone;
}
bool VirtioGpuScanoutSnapshot(VirtioScanoutInfo* out)
{
    *out = VirtioScanoutInfo{};
    out->ready = g_w.virtio_present;
    return true;
}
bool VirtioGpuFlushScanout(u32, u32, u32, u32)
{
    return false;
}
bool VirtioGpuShutdown()
{
    return true;
}
u32 VirtioGpuBoundMirrorMask()
{
    return 0u;
}
bool VirtioGpuScanoutUncertain()
{
    return false;
}
bool VirtioGpuSetScanoutEnabled(bool enable)
{
    g_w.virtio_wakes += enable && g_w.virtio_present ? 1u : 0u;
    return g_w.virtio_present;
}
bool VirtioGpuScanoutEnabled()
{
    return false;
}

namespace intel
{
void Probe(GpuInfo&) {}
::duetos::core::Result<void> Bringup(GpuInfo&)
{
    return {};
}
} // namespace intel
namespace nvidia
{
void Probe(GpuInfo&) {}
::duetos::core::Result<void> Bringup(GpuInfo&)
{
    return {};
}
} // namespace nvidia
namespace amd
{
void Probe(GpuInfo&) {}
::duetos::core::Result<void> Bringup(GpuInfo&, const MmioOps*)
{
    return {};
}
} // namespace amd
} // namespace duetos::drivers::gpu

int main()
{
    gpu::DpmsInit();
    gpu::DpmsRegisterBackendHook();
    TestProbeNegotiatesAndTakesTheDisplay();
    TestSetModeProgramsAndRebinds();
    TestFramebufferOffsetIsFollowed();
    TestPresentQueuesOneUpdatePerRect();
    TestExtendedFifoRingsTheHostOnce();
    TestFifoWrapsAndFillsWithoutLoss();
    TestStuckHostIsBoundedAndRepaired();
    TestCorruptStopIsRepaired();
    TestRefusedDevicesKeepTheFirmwareFramebuffer();
    TestFirmwarePitchLock();
    TestOtherAdaptersNeverSeeThePorts();
    TestIoDecodeIsTurnedOn();
    TestSetModeRefusalsAndRollback();
    TestDpms();
    TestDoubleModeFailureKeepsTheScreenState();
    TestWakeSurvivesTheDroppedUpdate();
    TestWakeRepaintsLostMemory();
    TestDriverRestarts();
    TestBusyDomainDropIsRepaired();
    TestPanicLightsADarkScreen();
    return ::duetos_host_test::finish_main("svga2_display");
}
