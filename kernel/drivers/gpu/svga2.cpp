/*
 * DuetOS -- VMware SVGA II display driver: implementation.
 *
 * Companion to svga2.h. Register and command numbers are from VMware's
 * public SVGA Device Developer Kit (svga_reg.h); the comments below quote
 * its rules where the order of accesses matters.
 */

#include "drivers/gpu/svga2.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "drivers/gpu/gpu_domain.h"
#include "drivers/video/framebuffer.h"
#include "log/klog.h"
#include "mm/paging.h"

namespace duetos::drivers::gpu
{

#if defined(DUETOS_HOST_TEST)
// The host test supplies the ports; the instructions fault in ring 3.
u32 Svga2HostIn32(u16 port);
void Svga2HostOut32(u16 port, u32 value);
void Svga2HostOut8(u16 port, u8 value);
#endif

namespace
{

// Ports, relative to BAR0. Both are 32 bits wide although they are one byte
// apart: the device decodes the address, not byte lanes.
constexpr u16 kIndexPort = 0;
constexpr u16 kValuePort = 1;
constexpr u64 kPortBytes = 5;

// Registers.
constexpr u32 kRegId = 0;
constexpr u32 kRegEnable = 1;
constexpr u32 kRegWidth = 2;
constexpr u32 kRegHeight = 3;
constexpr u32 kRegMaxWidth = 4;
constexpr u32 kRegMaxHeight = 5;
constexpr u32 kRegBitsPerPixel = 7;
constexpr u32 kRegRedMask = 9;
constexpr u32 kRegGreenMask = 10;
constexpr u32 kRegBlueMask = 11;
constexpr u32 kRegBytesPerLine = 12;
constexpr u32 kRegFbOffset = 14;
constexpr u32 kRegVramSize = 15;
constexpr u32 kRegFbSize = 16;
constexpr u32 kRegCapabilities = 17;
constexpr u32 kRegMemSize = 19; // FIFO bytes
constexpr u32 kRegConfigDone = 20;
constexpr u32 kRegSync = 21;
constexpr u32 kRegBusy = 22;
constexpr u32 kRegMemRegs = 30; // dwords the device wants kept for FIFO registers
constexpr u32 kRegPitchLock = 32;

constexpr u32 kSvgaId2 = 0x90000002; // SVGA_ID_2: first version with everything used here

constexpr u32 kCapExtendedFifo = 0x00008000;
constexpr u32 kCapPitchLock = 0x00020000;

// FIFO registers: dword indices into BAR2. MIN..STOP hold byte offsets.
constexpr u32 kFifoMin = 0;
constexpr u32 kFifoMax = 1;
constexpr u32 kFifoNextCmd = 2; // written by the driver
constexpr u32 kFifoStop = 3;    // written by the device
constexpr u32 kFifoBusy = 290;
constexpr u32 kFifoNumRegs = 291;

constexpr u32 kCmdUpdate = 1; // followed by x, y, width, height
constexpr u32 kUpdateDwords = 5;

// "The distance from MIN to MAX must be at least 10K."
constexpr u32 kFifoMinDataBytes = 10 * 1024;
// Update commands are 20 bytes, so a larger FIFO only costs MMIO arena.
constexpr u32 kFifoMaxBytes = 256 * 1024;

// Each BUSY read makes the host process commands, so a working device
// drains a full FIFO in a handful. Bounds a present under CompositorLock.
constexpr u32 kDrainReads = 2000;

// Panic only: register reads spent waiting for a refresh of the host's window.
// Each is a port access, which makes this a fraction of a second or more.
constexpr u32 kPanicSettleReads = 200000;

struct Svga2State
{
    u16 io_base;
    u64 bar1_phys;
    u64 vram_bytes; // framebuffer memory usable behind BAR1
    u32 capabilities;
    u32 max_width;
    u32 max_height;

    volatile u32* fifo;
    u32 fifo_min;
    u32 fifo_max;
    // The driver's own copy: only STOP is read back from the shared page.
    u32 fifo_next;
    bool host_stalled; // the last drain gave up; do not wait again until there is room
    bool owe_full;     // presents were lost: the next one sends the whole screen
    bool unsettled;    // the mode registers were written: see SettleAfterModeSet
    bool probe_queued; // an update went in since, and no SYNC pulled it out
    bool repaint;      // switched back on: the video memory may have lost the desktop

    u32 width;
    u32 height;
    u32 pitch;
    u32 fb_offset;
    bool enabled;

    u64 updates;
    u64 dropped;
};

// Guarded by the drivers/gpu domain lock.
constinit Svga2State g_svga{};
// Set last in bring-up, cleared first in shutdown; read without the lock.
constinit bool g_ready = false;

u32 In32(u16 port)
{
#if defined(DUETOS_HOST_TEST)
    return Svga2HostIn32(port);
#else
    return ::duetos::arch::Inl(port);
#endif
}

void Out32(u16 port, u32 value)
{
#if defined(DUETOS_HOST_TEST)
    Svga2HostOut32(port, value);
#else
    ::duetos::arch::Outl(port, value);
#endif
}

u32 ReadReg(u32 index)
{
    Out32(static_cast<u16>(g_svga.io_base + kIndexPort), index);
    return In32(static_cast<u16>(g_svga.io_base + kValuePort));
}

void WriteReg(u32 index, u32 value)
{
    Out32(static_cast<u16>(g_svga.io_base + kIndexPort), index);
    Out32(static_cast<u16>(g_svga.io_base + kValuePort), value);
}

// Make the adapter's VGA half show black whatever it decodes: all 256
// palette entries to 0. The attribute controller's blank bit is no use here,
// because QEMU does not always repaint for it.
void BlackenVgaPalette()
{
    constexpr u16 kVgaDacWriteIndex = 0x3C8;
    constexpr u16 kVgaDacData = 0x3C9;
#if defined(DUETOS_HOST_TEST)
    const auto out8 = Svga2HostOut8;
#else
    const auto out8 = ::duetos::arch::Outb;
#endif
    out8(kVgaDacWriteIndex, 0);
    for (u32 i = 0; i < 256u * 3u; ++i)
        out8(kVgaDacData, 0);
}

// ---- Command FIFO -----------------------------------------------------

// (Re)start an empty FIFO. "Setting SVGA_REG_CONFIG_DONE to 0 will stop the
// device from reading the FIFO until it is reinitialized."
void FifoReset()
{
    WriteReg(kRegConfigDone, 0);
    g_svga.fifo[kFifoMin] = g_svga.fifo_min;
    g_svga.fifo[kFifoMax] = g_svga.fifo_max;
    g_svga.fifo[kFifoNextCmd] = g_svga.fifo_min;
    g_svga.fifo[kFifoStop] = g_svga.fifo_min;
    g_svga.fifo[kFifoBusy] = 0;
    g_svga.fifo_next = g_svga.fifo_min;
    g_svga.host_stalled = false;
    WriteReg(kRegConfigDone, 1);
}

// Queued bytes the device has not read. False when STOP, the one value the
// device writes, points outside the FIFO.
bool FifoPending(u32* out)
{
    const u32 stop = g_svga.fifo[kFifoStop];
    if (stop < g_svga.fifo_min || stop >= g_svga.fifo_max || (stop & 3u) != 0)
        return false;
    const u32 next = g_svga.fifo_next;
    *out = (next >= stop) ? next - stop : (g_svga.fifo_max - g_svga.fifo_min) - (stop - next);
    return true;
}

// Ask the host to look at the FIFO. With the extended FIFO it sleeps until
// told, and SVGA_FIFO_BUSY says whether it is awake already; without it the
// host polls, and a register write per rectangle would be wasted exits.
void FifoRing()
{
    if ((g_svga.capabilities & kCapExtendedFifo) == 0 || g_svga.fifo[kFifoBusy] != 0)
        return;
    g_svga.fifo[kFifoBusy] = 1;
    WriteReg(kRegSync, 1);
}

// Have the host process everything queued. False when it did not finish
// within kDrainReads.
bool FifoDrain()
{
    g_svga.probe_queued = false; // read because of the SYNC, not by a refresh
    WriteReg(kRegSync, 1);
    for (u32 i = 0; i < kDrainReads; ++i)
    {
        if (ReadReg(kRegBusy) == 0)
        {
            g_svga.host_stalled = false;
            return true;
        }
    }
    g_svga.host_stalled = true;
    return false;
}

// Room for `bytes` more, draining once if there is none. One dword stays
// free, otherwise a full FIFO would look empty.
bool FifoHasRoom(u32 bytes)
{
    const u32 capacity = g_svga.fifo_max - g_svga.fifo_min - 4u;
    u32 pending = 0;
    if (!FifoPending(&pending))
    {
        KLOG_WARN("drivers/gpu/svga2", "FIFO read pointer out of range; FIFO restarted");
        FifoReset();
        g_svga.owe_full = true;
        return true;
    }
    if (pending + bytes <= capacity)
    {
        g_svga.host_stalled = false;
        return true;
    }
    if (g_svga.host_stalled)
        return false;
    if (!FifoDrain())
        KLOG_WARN("drivers/gpu/svga2", "host does not read the FIFO; dropping updates until it does");
    return FifoPending(&pending) && pending + bytes <= capacity;
}

// One dword, published at once. The device may see part of a command and
// waits for the rest; nothing unpublished ever sits in the FIFO, so this
// needs neither SVGA_FIFO_CAP_RESERVE nor a bounce buffer for the wrap.
void FifoPut(u32 value)
{
    g_svga.fifo[g_svga.fifo_next / 4u] = value;
    g_svga.fifo_next += 4u;
    if (g_svga.fifo_next == g_svga.fifo_max)
        g_svga.fifo_next = g_svga.fifo_min;
    g_svga.fifo[kFifoNextCmd] = g_svga.fifo_next;
}

// The caller holds the domain and passes a rectangle inside the mode.
bool QueueUpdate(u32 x, u32 y, u32 w, u32 h)
{
    if (!FifoHasRoom(kUpdateDwords * 4u))
    {
        g_svga.owe_full = true;
        ++g_svga.dropped;
        return false;
    }
    if (g_svga.owe_full)
    {
        // Covers this rectangle and everything lost before it.
        g_svga.owe_full = false;
        x = 0;
        y = 0;
        w = g_svga.width;
        h = g_svga.height;
    }
    FifoPut(kCmdUpdate);
    FifoPut(x);
    FifoPut(y);
    FifoPut(w);
    FifoPut(h);
    ++g_svga.updates;
    g_svga.probe_queued = true;
    FifoRing();
    return true;
}

// QEMU throws away the updates it has read when it first refreshes its
// window after a write to a mode register, and keeps the window's old pixels
// if the size did not change (seen live: a wake from DPMS stayed wrong until
// something moved). It reads the FIFO on each refresh, so once an update
// queued after the write is gone, a refresh has happened: send the whole
// screen again. On a device without the habit that is one extra command.
void SettleAfterModeSet()
{
    u32 pending = 0;
    if (!g_svga.unsettled || !g_svga.probe_queued || !FifoPending(&pending) || pending != 0)
        return;
    g_svga.unsettled = false;
    g_svga.owe_full = true;
}

// In a panic no ui-ticker runs SettleAfterModeSet, so a mode write (the wake
// by DisplayLightForPanic) would cost the crash screen its only update: wait
// for the host to take what is queued, then send the screen again. Bounded;
// waits once, whether or not the host answered. The caller holds the domain.
void SettleInPanic()
{
    u32 pending = 0;
    for (u32 i = 0; i < kPanicSettleReads && FifoPending(&pending) && pending != 0; ++i)
        (void)ReadReg(kRegEnable);
    g_svga.unsettled = false;
    (void)QueueUpdate(0, 0, g_svga.width, g_svga.height);
}

// A present dropped because the domain was busy. Written without the domain,
// so both live outside g_svga and are accessed atomically. The compositor has
// counted that damage as shown: the next holder sends the whole screen.
constinit bool g_present_lost = false;
constinit bool g_present_busy_logged = false;

// Turn a lost present into an owed full update. The caller holds the domain.
bool TakeLostPresent()
{
    if (!__atomic_exchange_n(&g_present_lost, false, __ATOMIC_ACQ_REL))
        return false;
    __atomic_store_n(&g_present_busy_logged, false, __ATOMIC_RELEASE);
    g_svga.owe_full = true;
    return true;
}

// Present hook: runs once per damage rectangle under CompositorLock.
void PresentHook(const ::duetos::drivers::video::DamageRect& damage)
{
    if (!damage.valid)
        return;
    GpuDomainScope domain;
    if (!domain.Held())
    {
        __atomic_store_n(&g_present_lost, true, __ATOMIC_RELEASE);
        if (!GpuDomainInPanic() && !__atomic_exchange_n(&g_present_busy_logged, true, __ATOMIC_ACQ_REL))
            KLOG_WARN("drivers/gpu/svga2", "present dropped: GPU domain busy past budget; full redraw queued");
        return;
    }
    if (!Svga2Ready())
        return;
    if (!g_svga.enabled)
    {
        g_svga.owe_full = true; // drawn while DPMS holds the screen dark
        return;
    }
    if (damage.x >= g_svga.width || damage.y >= g_svga.height || damage.w == 0 || damage.h == 0)
        return;
    SettleAfterModeSet();
    (void)TakeLostPresent();
    const u32 room_w = g_svga.width - damage.x;
    const u32 room_h = g_svga.height - damage.y;
    (void)QueueUpdate(damage.x, damage.y, damage.w < room_w ? damage.w : room_w, damage.h < room_h ? damage.h : room_h);
    if (g_svga.unsettled && GpuDomainInPanic())
        SettleInPanic();
}

// ---- Mode setting -----------------------------------------------------

// Could the mode fit at all? Checked before the device is touched, so a
// refusal does not blink the screen.
bool ModeWithinLimits(u32 width, u32 height)
{
    return width != 0 && height != 0 && width <= g_svga.max_width && height <= g_svga.max_height &&
           static_cast<u64>(width) * 4u * height <= g_svga.vram_bytes;
}

// Program width x height x 32, switch the output on and take over the
// layout the device answers with. False when it is not one the framebuffer
// driver can draw into; the caller then puts a known mode back.
bool ProgramMode(u32 width, u32 height)
{
    // A pitch the firmware locked for its own mode would be kept for ours.
    if ((g_svga.capabilities & kCapPitchLock) != 0)
        WriteReg(kRegPitchLock, 0);
    WriteReg(kRegWidth, width);
    WriteReg(kRegHeight, height);
    WriteReg(kRegBitsPerPixel, 32);
    WriteReg(kRegEnable, 1);
    g_svga.unsettled = true;
    g_svga.probe_queued = false;

    if (ReadReg(kRegWidth) != width || ReadReg(kRegHeight) != height || ReadReg(kRegBitsPerPixel) != 32)
        return false;
    if (ReadReg(kRegRedMask) != 0x00FF0000u || ReadReg(kRegGreenMask) != 0x0000FF00u ||
        ReadReg(kRegBlueMask) != 0x000000FFu)
        return false;
    const u32 pitch = ReadReg(kRegBytesPerLine);
    const u32 offset = ReadReg(kRegFbOffset);
    const u64 fb_bytes = ReadReg(kRegFbSize); // may follow the mode, so read now
    const u64 bytes = static_cast<u64>(pitch) * height;
    if (pitch < static_cast<u64>(width) * 4u || (pitch & 3u) != 0 || (offset & 3u) != 0)
        return false;
    if (offset >= g_svga.vram_bytes || bytes > g_svga.vram_bytes - offset || bytes > fb_bytes)
        return false;

    g_svga.width = width;
    g_svga.height = height;
    g_svga.pitch = pitch;
    g_svga.fb_offset = offset;
    g_svga.enabled = true;
    g_svga.owe_full = true;
    return true;
}

// Is the CPU framebuffer mapped over exactly the programmed mode?
bool FramebufferMatchesMode(const ::duetos::drivers::video::FramebufferInfo& fb)
{
    return fb.phys == g_svga.bar1_phys + g_svga.fb_offset && fb.width == g_svga.width && fb.height == g_svga.height &&
           fb.pitch == g_svga.pitch && fb.bpp == 32;
}

// Point the CPU framebuffer at the programmed mode. Leaves a framebuffer
// alone that is there already.
bool BindFramebuffer()
{
    const u64 phys = g_svga.bar1_phys + g_svga.fb_offset;
    const auto fb = ::duetos::drivers::video::FramebufferGet();
    if (FramebufferMatchesMode(fb))
        return true;
    if (!::duetos::drivers::video::FramebufferRebind(phys, g_svga.width, g_svga.height, g_svga.pitch, 32))
        return false;
    (void)::duetos::drivers::video::FramebufferEnableWriteCombining();
    return true;
}

bool FramebufferIsOurs(u64 fb_phys)
{
    return fb_phys >= g_svga.bar1_phys && fb_phys - g_svga.bar1_phys < g_svga.vram_bytes;
}

// Read and check everything the device reports, and map the FIFO.
bool DiscoverDevice(pci::DeviceAddress addr)
{
    const pci::Bar ports = pci::PciReadBar(addr, 0);
    const pci::Bar vram = pci::PciReadBar(addr, 1);
    const pci::Bar fifo = pci::PciReadBar(addr, 2);
    if (!ports.is_io || ports.size < kPortBytes || ports.address == 0 || ports.address > 0x10000u - kPortBytes ||
        vram.is_io || vram.address == 0 || vram.size == 0 || fifo.is_io || fifo.address == 0 || fifo.size == 0)
    {
        KLOG_WARN("drivers/gpu/svga2", "unexpected BAR layout; firmware framebuffer kept");
        return false;
    }
    g_svga.io_base = static_cast<u16>(ports.address);
    g_svga.bar1_phys = vram.address;
    g_svga.vram_bytes = vram.size;

    // The ports reprogram this card only. A framebuffer on another card
    // must not be re-bound to a mode that card never set.
    if (!::duetos::drivers::video::FramebufferAvailable() ||
        !FramebufferIsOurs(::duetos::drivers::video::FramebufferGet().phys))
    {
        arch::SerialWrite("[svga2] the live framebuffer is not this adapter's; not taking the display\n");
        return false;
    }

    // Firmware that only needed the framebuffer may have left I/O decode
    // off. The upper half of this dword is write-1-to-clear status.
    constexpr u8 kPciCommand = 0x04;
    constexpr u16 kDecodeIoAndMemory = 0x0003;
    const u16 command = pci::PciConfigRead16(addr, kPciCommand);
    if ((command & kDecodeIoAndMemory) != kDecodeIoAndMemory)
        pci::PciConfigWrite32(addr, kPciCommand, static_cast<u32>(command | kDecodeIoAndMemory));

    // "Write into SVGA_REG_ID the maximum SVGA_ID_* the driver supports."
    // Older versions lack the capabilities or the FIFO, and no product that
    // still runs reports one. Dead ports read all ones and fail here too.
    WriteReg(kRegId, kSvgaId2);
    if (ReadReg(kRegId) != kSvgaId2)
    {
        KLOG_WARN("drivers/gpu/svga2", "SVGA_ID_2 not accepted; firmware framebuffer kept");
        return false;
    }

    g_svga.capabilities = ReadReg(kRegCapabilities);
    g_svga.max_width = ReadReg(kRegMaxWidth);
    g_svga.max_height = ReadReg(kRegMaxHeight);
    const u32 vram_reg = ReadReg(kRegVramSize);
    if (vram_reg < g_svga.vram_bytes)
        g_svga.vram_bytes = vram_reg;

    u64 fifo_bytes = ReadReg(kRegMemSize);
    if (fifo_bytes > fifo.size)
        fifo_bytes = fifo.size;
    if (fifo_bytes > kFifoMaxBytes)
        fifo_bytes = kFifoMaxBytes;
    g_svga.fifo_max = static_cast<u32>(fifo_bytes) & ~3u;
    // Room for the registers the device knows about; at least the ones used
    // here. A count that leaves no FIFO is not believed.
    const u32 mem_regs = ReadReg(kRegMemRegs);
    g_svga.fifo_min = kFifoNumRegs * 4u;
    if (mem_regs > kFifoNumRegs && static_cast<u64>(mem_regs) * 4u + kFifoMinDataBytes <= g_svga.fifo_max)
        g_svga.fifo_min = mem_regs * 4u;
    if (g_svga.fifo_max < g_svga.fifo_min + kFifoMinDataBytes)
    {
        KLOG_WARN_V("drivers/gpu/svga2", "FIFO too small; firmware framebuffer kept (bytes)", fifo_bytes);
        return false;
    }
    // Shared window: a driver-domain restart gets the same mapping back.
    g_svga.fifo = static_cast<volatile u32*>(mm::MapMmioShared(fifo.address, g_svga.fifo_max));
    if (g_svga.fifo == nullptr)
    {
        KLOG_WARN("drivers/gpu/svga2", "FIFO mapping failed; firmware framebuffer kept");
        return false;
    }
    return true;
}

void LogOnline(bool drained)
{
    arch::SerialLineGuard line;
    arch::SerialWrite("[svga2] online mode=");
    arch::SerialWriteHex(g_svga.width);
    arch::SerialWrite("x");
    arch::SerialWriteHex(g_svga.height);
    arch::SerialWrite(" pitch=");
    arch::SerialWriteHex(g_svga.pitch);
    arch::SerialWrite(" max=");
    arch::SerialWriteHex(g_svga.max_width);
    arch::SerialWrite("x");
    arch::SerialWriteHex(g_svga.max_height);
    arch::SerialWrite(" vram=");
    arch::SerialWriteHex(g_svga.vram_bytes);
    arch::SerialWrite(" caps=");
    arch::SerialWriteHex(g_svga.capabilities);
    arch::SerialWrite(" fifo=");
    arch::SerialWriteHex(g_svga.fifo_max);
    arch::SerialWrite(drained ? " first-update=done\n" : " first-update=not-read-by-host\n");
}

} // namespace

bool Svga2Ready()
{
    return __atomic_load_n(&g_ready, __ATOMIC_ACQUIRE);
}

bool Svga2BringUp(pci::DeviceAddress addr)
{
    GpuDomainScope domain;
    if (!domain.Held() || Svga2Ready()) // one adapter per driver, like virtio-gpu
        return false;
    // After a restart: a repaint nobody has done yet is still due, and a screen
    // that was dark is switched on below, which is a wake like any other. The
    // request outlives a restart that fails before it maps the FIFO.
    const bool repaint = g_svga.repaint || (g_svga.fifo != nullptr && !g_svga.enabled);
    g_svga = Svga2State{};
    g_svga.repaint = repaint;
    if (!DiscoverDevice(addr))
        return false;

    const auto fb = ::duetos::drivers::video::FramebufferGet();
    if (!ModeWithinLimits(fb.width, fb.height))
    {
        KLOG_WARN("drivers/gpu/svga2", "live mode is beyond the device's limits; firmware framebuffer kept");
        return false;
    }

    // What the firmware left, to go back to if the device misbehaves. Its
    // own driver may use these registers too (ENABLE already 1).
    const u32 old_enable = ReadReg(kRegEnable);
    const u32 old_width = ReadReg(kRegWidth);
    const u32 old_height = ReadReg(kRegHeight);
    const u32 old_bpp = ReadReg(kRegBitsPerPixel);
    const bool has_pitch_lock = (g_svga.capabilities & kCapPitchLock) != 0;
    const u32 old_pitch_lock = has_pitch_lock ? ReadReg(kRegPitchLock) : 0;
    WriteReg(kRegConfigDone, 0);
    if (!ProgramMode(fb.width, fb.height) || !BindFramebuffer())
    {
        if (has_pitch_lock)
            WriteReg(kRegPitchLock, old_pitch_lock);
        WriteReg(kRegWidth, old_width);
        WriteReg(kRegHeight, old_height);
        WriteReg(kRegBitsPerPixel, old_bpp);
        WriteReg(kRegEnable, old_enable);
        KLOG_WARN("drivers/gpu/svga2", "device did not take the live mode; firmware framebuffer kept");
        return false;
    }
    FifoReset();

    // Show the desktop that is in the framebuffer already, and see at boot
    // rather than at the first complaint whether the host reads the FIFO.
    (void)QueueUpdate(0, 0, g_svga.width, g_svga.height);
    const bool drained = FifoDrain();
    __atomic_store_n(&g_ready, true, __ATOMIC_RELEASE);
    ::duetos::drivers::video::FramebufferSetPresentHook(PresentHook);
    LogOnline(drained);
    return true;
}

void Svga2Shutdown()
{
    GpuDomainScope domain;
    // Cleared even without the lock: a caller that gave up waiting must not
    // leave the display advertised.
    __atomic_store_n(&g_ready, false, __ATOMIC_RELEASE);
}

bool Svga2Snapshot(Svga2Info* out)
{
    if (out == nullptr)
        return false;
    *out = Svga2Info{};
    GpuDomainScope domain;
    if (!domain.Held())
        return false;
    if (!Svga2Ready())
        return true;
    out->ready = true;
    out->enabled = g_svga.enabled;
    out->width = g_svga.width;
    out->height = g_svga.height;
    out->pitch = g_svga.pitch;
    out->max_width = g_svga.max_width;
    out->max_height = g_svga.max_height;
    out->capabilities = g_svga.capabilities;
    out->vram_bytes = g_svga.vram_bytes;
    out->fifo_bytes = g_svga.fifo_max - g_svga.fifo_min;
    (void)FifoPending(&out->fifo_pending);
    out->updates = g_svga.updates;
    out->dropped = g_svga.dropped;
    return true;
}

DisplaySetModeResult Svga2ApplyMode(u32 width, u32 height, bool* out_changed)
{
    if (out_changed != nullptr)
        *out_changed = false;
    GpuDomainScope domain;
    if (!domain.Held() || !Svga2Ready())
        return DisplaySetModeResult::kFailed;
    const auto prev = ::duetos::drivers::video::FramebufferGet();
    if (!FramebufferIsOurs(prev.phys))
    {
        arch::SerialWrite("[svga2] live framebuffer is not in the adapter's memory; mode refused\n");
        return DisplaySetModeResult::kFailed;
    }
    if (!ModeWithinLimits(width, height))
    {
        arch::SerialWrite("[svga2] requested mode is beyond the device's limits\n");
        return DisplaySetModeResult::kFailed;
    }
    if (prev.width == width && prev.height == height)
        return DisplaySetModeResult::kApplied;

    // Queued rectangles belong to the old geometry.
    const bool was_dark = !g_svga.enabled;
    if (!was_dark)
        (void)FifoDrain();
    if (ProgramMode(width, height) && BindFramebuffer())
    {
        ::duetos::drivers::video::FramebufferDropComposeBuffers();
        if (out_changed != nullptr)
            *out_changed = true;
        return DisplaySetModeResult::kApplied;
    }

    arch::SerialWrite("[svga2] mode switch failed; restoring the previous mode\n");
    if (ProgramMode(prev.width, prev.height) && BindFramebuffer())
    {
        // The refused mode may have scribbled over the shared memory: repaint.
        ::duetos::drivers::video::FramebufferDropComposeBuffers();
        return DisplaySetModeResult::kRecoveredPrior;
    }
    if (was_dark)
    {
        // ProgramMode switched the output on, and nobody replays the DPMS
        // state for a plain failure.
        WriteReg(kRegEnable, 0);
        g_svga.enabled = false;
    }
    // The refused modes may have scribbled over the shared memory: repaint.
    ::duetos::drivers::video::FramebufferDropComposeBuffers();
    return DisplaySetModeResult::kFailedFrameLost;
}

bool Svga2ResyncFramebuffer()
{
    GpuDomainScope domain;
    if (!domain.Held() || !Svga2Ready())
        return false;
    if (!BindFramebuffer())
    {
        KLOG_WARN("drivers/gpu/svga2", "framebuffer could not be bound back to the live mode");
        return false;
    }
    g_svga.owe_full = true;
    ::duetos::drivers::video::FramebufferSetPresentHook(PresentHook);
    return true;
}

bool Svga2SetEnabled(bool enable)
{
    GpuDomainScope domain;
    if (!domain.Held() || !Svga2Ready())
        return false;
    if (enable == g_svga.enabled)
        return true;
    if (!enable)
    {
        // "To disable SVGA, set SVGA_REG_ENABLE to 0." That hands the screen
        // to the VGA half, which would decode the desktop as VGA memory. Its
        // palette stays black: this driver never shows that half again, and
        // firmware loads its own at the next boot.
        BlackenVgaPalette();
        WriteReg(kRegEnable, 0);
        if (ReadReg(kRegEnable) != 0)
            return false;
        g_svga.enabled = false;
        g_svga.owe_full = true;
        return true;
    }
    const u32 pitch = g_svga.pitch;
    const u32 offset = g_svga.fb_offset;
    if (!ProgramMode(g_svga.width, g_svga.height) || g_svga.pitch != pitch || g_svga.fb_offset != offset)
    {
        // Stay dark. A new layout needs a re-bind, which needs
        // CompositorLock; a mode switch does that.
        KLOG_WARN("drivers/gpu/svga2", "the mode did not come back after DPMS; screen stays off");
        WriteReg(kRegEnable, 0);
        g_svga.enabled = false;
        g_svga.pitch = pitch;
        g_svga.fb_offset = offset;
        return false;
    }
    g_svga.repaint = true;
    // A guard prompt that holds the screen must not count as shown from the
    // moment DPMS says On until the next poll.
    ::duetos::drivers::video::FramebufferPixelsLost();
    (void)QueueUpdate(0, 0, g_svga.width, g_svga.height);
    return true;
}

bool Svga2Poll()
{
    if (!Svga2Ready())
        return false;
    GpuDomainScope domain;
    if (!domain.Held() || !Svga2Ready() || !g_svga.enabled)
        return false;
    if (g_svga.unsettled)
    {
        SettleAfterModeSet();
        if (!g_svga.unsettled || !g_svga.probe_queued)
            (void)QueueUpdate(0, 0, g_svga.width, g_svga.height);
    }
    // An idle desktop presents nothing more, so the tick repairs a lost frame.
    if (TakeLostPresent())
        (void)QueueUpdate(0, 0, g_svga.width, g_svga.height);
    if (!g_svga.repaint)
        return false;
    // The VGA half owned the memory while the screen was dark. A compose
    // copies only what changed since the last one, so an idle desktop would
    // never be put back.
    g_svga.repaint = false;
    ::duetos::drivers::video::FramebufferPixelsLost();
    ::duetos::drivers::video::FramebufferInvalidateSnapshot(0, 0, g_svga.width, g_svga.height);
    return true;
}

} // namespace duetos::drivers::gpu
