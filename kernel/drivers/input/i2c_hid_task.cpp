#include "drivers/input/i2c_hid_task.h"

#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "core/boot_cmdline.h"
#include "core/boot_safety_policy.h"
#include "drivers/input/i2c_hid.h"
#include "drivers/input/i2c_hid_acpi.h"
#include "drivers/input/ps2mouse.h"
#include "drivers/pci/pci.h"
#include "drivers/pci/smbus_i2c.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "power/suspend.h"
#include "sched/sched.h"
#include "time/tick.h"
#include "time/timekeeper.h"

namespace duetos::drivers::input
{

namespace
{

constexpr u32 kScratchBytes = 4096u; // the longest report descriptor accepted
constexpr u64 kRegisterBytes = 0x1000u;
constexpr u32 kShortWaitUs = 5u;
constexpr u32 kTickUs = 1'000'000u / static_cast<u32>(time::kTickHz);
constexpr u64 kActiveTicks = time::kTickHz; // keep polling every tick for 1 s after a report
constexpr u64 kIdlePollTicks = 4u;          // then every 40 ms
constexpr u32 kStartAttempts = 3u;

// Intel LPSS private registers: RESETS at 0x204, bits 0-1 the I2C block and
// its bus interface, bit 2 the DMA engine; 1 = running.
constexpr u32 kLpssResets = 0x204u;
constexpr u32 kLpssResetsRunning = 0x7u;

constexpr u8 kPciCapPowerManagement = 0x01u;
constexpr u8 kPciCommand = 0x04u;
constexpr u32 kPciCommandMemory = 1u << 1u;

struct Bus
{
    volatile u8* regs = nullptr;
    u64 waited_us = 0u; // time spent in Pause: advances even if the clock does not
    u16 address = 0u;
    pci::DwI2cMaster master{};
};

// Only the task below touches these.
constinit Bus g_bus{};
constinit u8 g_scratch[kScratchBytes] = {};

// Written by I2cHidTouchpadInit before the task starts, read-only after.
constinit I2cHidAcpiDevice g_devices[kMaxI2cHidAcpiDevices] = {};
constinit u32 g_device_count = 0u;

// Shared with the suspend hooks.
constinit bool g_task_alive = false;
constinit bool g_park_wanted = false;
constinit bool g_parked = false;

bool Flag(const bool& f)
{
    return __atomic_load_n(&f, __ATOMIC_ACQUIRE);
}
void SetFlag(bool& f, bool v)
{
    __atomic_store_n(&f, v, __ATOMIC_RELEASE);
}

u32 RegRead(void* ctx, u32 offset)
{
    return *reinterpret_cast<volatile u32*>(static_cast<Bus*>(ctx)->regs + offset);
}
void RegWrite(void* ctx, u32 offset, u32 value)
{
    *reinterpret_cast<volatile u32*>(static_cast<Bus*>(ctx)->regs + offset) = value;
}
u64 NowUs(void* ctx)
{
    return static_cast<Bus*>(ctx)->waited_us;
}
void Pause(void* ctx, bool may_sleep)
{
    auto* bus = static_cast<Bus*>(ctx);
    if (may_sleep)
    {
        sched::SchedSleepTicks(1);
        bus->waited_us += kTickUs;
        return;
    }
    const time::SpinDeadline end = time::SpinDeadlineAfterNs(kShortWaitUs * 1000u);
    while (!time::SpinDeadlineExpired(end))
        asm volatile("pause" ::: "memory");
    bus->waited_us += kShortWaitUs;
}

// While a suspend waits for the task, every transfer fails at once, so even a
// bring-up in progress ends quickly.
bool BusTransfer(void* ctx, const u8* wr, u32 wr_len, u8* rd, u32 rd_len)
{
    auto* bus = static_cast<Bus*>(ctx);
    return !Flag(g_park_wanted) && bus->master.Transfer(bus->address, wr, wr_len, rd, rd_len).has_value();
}
void BusSleepMs(void*, u32 ms)
{
    if (!Flag(g_park_wanted))
        sched::SchedSleepTicks((static_cast<u64>(ms) * time::kTickHz + 999u) / 1000u);
}

bool IsDesignWare(Bus* bus)
{
    return RegRead(bus, pci::dw_i2c_reg::kIcCompType) == pci::dw_i2c_reg::kCompTypeExpected;
}

bool MapRegisters(Bus* bus, u64 phys)
{
    // Shared: a restart maps the same window again. The mapping refuses the
    // fenced management-engine ranges.
    bus->regs = static_cast<volatile u8*>(mm::MapMmioShared(phys, kRegisterBytes));
    return bus->regs != nullptr;
}

// A function the firmware left in D3 decodes nothing. Writes only the power
// state field: PME_Status (write 1 to clear) is written as 0.
bool PowerUpFunction(pci::DeviceAddress addr)
{
    const u8 cap = pci::PciFindCapability(addr, kPciCapPowerManagement);
    if (cap == 0u)
        return true;
    const u8 pmcsr = static_cast<u8>(cap + 4u);
    const u32 v = pci::PciConfigRead32(addr, pmcsr);
    if ((v & 0x3u) == 0u)
        return true;
    pci::PciConfigWrite32(addr, pmcsr, v & ~0x8003u);
    sched::SchedSleepTicks(2); // D3hot to D0 takes up to 10 ms
    return (pci::PciConfigRead32(addr, pmcsr) & 0x3u) == 0u;
}

bool OpenPciController(const I2cControllerRef& ref, Bus* bus)
{
    pci::Device dev{};
    bool found = false;
    const u64 count = pci::PciDeviceCount();
    for (u64 i = 0; i < count && !found; ++i)
    {
        found = pci::PciDeviceSnapshot(i, &dev) && dev.addr.bus == ref.pci_bus && dev.addr.device == ref.pci_device &&
                dev.addr.function == ref.pci_function;
    }
    // Serial I/O controllers report class 0C/80, and 11/80 on Skylake and Kaby
    // Lake. The same classes hold other devices, so this alone proves nothing;
    // IsDesignWare below does.
    const bool serial_io = (dev.class_code == 0x0Cu || dev.class_code == 0x11u) && dev.subclass == 0x80u;
    if (!found || !serial_io || (dev.header_type & 0x7Fu) != 0u ||
        (dev.vendor_id != pci::kSmbusVendorIntel && dev.vendor_id != pci::kSmbusVendorAmd))
        return false;

    if (!PowerUpFunction(dev.addr))
        return false;
    const pci::Bar bar = pci::PciReadBar(dev.addr, 0u);
    if (bar.is_io || bar.address == 0u || bar.size < kRegisterBytes)
        return false;
    const u32 command = pci::PciConfigRead32(dev.addr, kPciCommand) & 0xFFFFu; // status bits are write-1-to-clear
    if ((command & kPciCommandMemory) == 0u)
        pci::PciConfigWrite32(dev.addr, kPciCommand, command | kPciCommandMemory);
    if (!MapRegisters(bus, bar.address))
        return false;
    if (IsDesignWare(bus))
        return true;

    // Intel firmware may hand the block over in reset, where its type register
    // reads as nothing. Release it, but only at the slots these controllers
    // occupy: the write cannot be checked first.
    const bool lpss_slot = ref.pci_bus == 0u && (ref.pci_device == 0x15u || ref.pci_device == 0x16u ||
                                                 ref.pci_device == 0x17u || ref.pci_device == 0x19u);
    if (dev.vendor_id != pci::kSmbusVendorIntel || !lpss_slot || RegRead(bus, kLpssResets) == 0xFFFFFFFFu)
        return false;
    RegWrite(bus, kLpssResets, kLpssResetsRunning);
    sched::SchedSleepTicks(1);
    return IsDesignWare(bus);
}

bool OpenMemoryController(const I2cControllerRef& ref, Bus* bus)
{
    // Page-aligned on every listed part; the register block must not straddle.
    if ((ref.mmio_base & 0xFFFu) != 0u || !MapRegisters(bus, ref.mmio_base))
        return false;
    if (IsDesignWare(bus))
        return true;
    // Powered down: the firmware's own method turns the block on.
    char path[sizeof(ref.path) + 5u] = {};
    u32 n = 0;
    for (; ref.path[n] != '\0'; ++n)
        path[n] = ref.path[n];
    constexpr char kPs0[] = "._PS0";
    for (u32 i = 0; i + 1u < sizeof(kPs0) && n + 1u < sizeof(path); ++i)
        path[n++] = kPs0[i];
    acpi::AmlValue ignored{};
    if (acpi::AmlNamespaceFind(path) == nullptr || !acpi::AmlEvaluate(path, nullptr, 0u, &ignored).has_value())
        return false;
    sched::SchedSleepTicks(1);
    return IsDesignWare(bus);
}

pci::DwI2cTiming TimingFor(const I2cHidAcpiDevice& dev)
{
    const bool fast = dev.speed_hz >= 400'000u;
    const I2cControllerCounts& c = fast ? dev.controller.fast : dev.controller.standard;
    const pci::DwI2cSpeed speed = fast ? pci::DwI2cSpeed::Fast400k : pci::DwI2cSpeed::Standard100k;
    if (!c.valid)
        return pci::DwI2cTimingForUnknownClock(speed);
    pci::DwI2cTiming t{};
    t.speed = speed;
    t.hcnt = c.hcnt;
    t.lcnt = c.lcnt;
    t.sda_hold = c.sda_hold;
    return t;
}

bool OpenBus(const I2cHidAcpiDevice& dev, Bus* bus)
{
    bus->regs = nullptr;
    bus->address = dev.address;
    const bool open = dev.controller.site == I2cControllerSite::Pci ? OpenPciController(dev.controller, bus)
                                                                    : OpenMemoryController(dev.controller, bus);
    if (!open)
        return false;
    pci::DwI2cMasterOps ops{};
    ops.ctx = bus;
    ops.read32 = &RegRead;
    ops.write32 = &RegWrite;
    ops.now_us = &NowUs;
    ops.pause = &Pause;
    // The allow-list holds this one ACPI-named address and nothing else.
    return bus->master.Init(ops, TimingFor(dev)).has_value() && bus->master.AllowTarget(dev.address).has_value();
}

// Poll until the device is lost or a suspend wants the bus.
void RunTouchpad(I2cHidTouchpad& pad)
{
    u64 last_report = sched::SchedNowTicks();
    while (!Flag(g_park_wanted))
    {
        const u64 now = sched::SchedNowTicks();
        MousePacket packets[touchpad::TouchpadPointer::kMaxPackets] = {};
        u32 count = 0;
        const I2cHidPollResult r = pad.Poll(packets, &count);
        if (r == I2cHidPollResult::Lost)
        {
            KLOG_WARN("drivers/i2c-hid", "touchpad stopped answering");
            break;
        }
        for (u32 i = 0; i < count; ++i)
            MouseInjectPacket(packets[i]);
        if (r == I2cHidPollResult::Report)
            last_report = now;
        // A transfer that slept has used up this tick already; SleepUntil then
        // only yields.
        sched::SchedSleepUntil(now + (now - last_report < kActiveTicks ? 1u : kIdlePollTicks));
    }
    MousePacket release{};
    if (pad.Stop(&release))
        MouseInjectPacket(release);
}

// Bring up the first ACPI device that turns out to be a touchpad (others are
// touch screens and pens). True when one ran.
bool FindAndRun(I2cHidTouchpad& pad)
{
    for (u32 i = 0; i < g_device_count && !Flag(g_park_wanted); ++i)
    {
        const I2cHidAcpiDevice& dev = g_devices[i];
        if (!OpenBus(dev, &g_bus))
        {
            KLOG_WARN_S("drivers/i2c-hid", "I2C controller did not open", "controller", dev.controller.path);
            continue;
        }
        I2cHidTransport t{};
        t.ctx = &g_bus;
        t.transfer = &BusTransfer;
        t.sleep_ms = &BusSleepMs;
        const I2cHidStartResult r = pad.Start(t, dev.hid_descriptor_register, g_scratch, sizeof(g_scratch));
        KLOG_INFO_S("drivers/i2c-hid", "device brought up", "result", I2cHidStartResultName(r));
        if (r != I2cHidStartResult::Ok)
            continue;
        KLOG_INFO_2V("drivers/i2c-hid", "touchpad ready", "vendor", pad.Descriptor().vendor_id, "product",
                     pad.Descriptor().product_id);
        RunTouchpad(pad);
        return true;
    }
    return false;
}

void TouchpadTask(void*)
{
    I2cHidTouchpad pad; // no constant initializer, so not a global
    u32 failures = 0;
    while (failures < kStartAttempts)
    {
        const bool ran = FindAndRun(pad);
        if (Flag(g_park_wanted))
        {
            SetFlag(g_parked, true);
            while (Flag(g_park_wanted))
                sched::SchedSleepTicks(2);
            SetFlag(g_parked, false);
            failures = 0; // the device lost its state: start over
            continue;
        }
        failures = ran ? 0u : failures + 1u;
        // One second, in short steps: a suspend waits only half a second for
        // this task to park.
        for (u32 waited = 0; waited < time::kTickHz && !Flag(g_park_wanted); waited += 10u)
            sched::SchedSleepTicks(10);
    }
    KLOG_WARN("drivers/i2c-hid", "no touchpad could be started; giving up");
    SetFlag(g_task_alive, false);
}

power::SuspendVerdict SuspendPrepare()
{
    SetFlag(g_park_wanted, true);
    for (u32 i = 0; i < 50u; ++i)
    {
        if (!Flag(g_task_alive) || Flag(g_parked))
            return power::SuspendVerdict::Ready;
        sched::SchedSleepTicks(1);
    }
    SetFlag(g_park_wanted, false);
    return power::SuspendVerdict::Refuse;
}

void SuspendResume()
{
    SetFlag(g_park_wanted, false);
}

} // namespace

void I2cHidTouchpadInit(const char* cmdline)
{
    if (core::CmdlineMatches(cmdline, "i2ctouchpad", "off") || core::BootIsSafeMode())
    {
        KLOG_INFO("drivers/i2c-hid", "I2C touchpads are switched off on the boot command line");
        return;
    }
    u32 named = 0;
    g_device_count = I2cHidFindAcpiDevices(g_devices, kMaxI2cHidAcpiDevices, &named);
    if (g_device_count == 0u)
    {
        KLOG_INFO_V("drivers/i2c-hid", "no usable HID-over-I2C device; no I2C bus touched. Named by ACPI", named);
        return;
    }
    KLOG_INFO_V("drivers/i2c-hid", "HID-over-I2C devices named by ACPI", g_device_count);
    SetFlag(g_task_alive, true);
    if (!sched::SchedCreate(&TouchpadTask, nullptr, "i2c-touchpad").created)
    {
        SetFlag(g_task_alive, false);
        KLOG_WARN("drivers/i2c-hid", "touchpad task could not be created");
        return;
    }
    if (!power::PowerSuspendRegister("i2c-touchpad", &SuspendPrepare, &SuspendResume))
        power::PowerSuspendVeto("i2c-touchpad", "suspend table full: the touchpad could not be parked");
}

} // namespace duetos::drivers::input
