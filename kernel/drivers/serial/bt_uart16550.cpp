#include "drivers/serial/bt_uart16550.h"

#if defined(__x86_64__) && !defined(DUETOS_HOST_TEST)

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/timer.h"
#include "log/klog.h"
#include "net/bluetooth/bt_host.h"
#include "net/bluetooth/btuart_link.h"
#include "sched/sched.h"

namespace duetos::drivers::serial
{

namespace
{

namespace bt = ::duetos::net::bluetooth;
namespace btu = ::duetos::net::bluetooth::uart;

constexpr const char* kSubsys = "drivers/serial/bt-uart";

// 16550 register offsets from the I/O base, and the bits used here.
constexpr u16 kRegData = 0; // RBR / THR; divisor low with DLAB
constexpr u16 kRegIer = 1;  // divisor high with DLAB
constexpr u16 kRegFcr = 2;
constexpr u16 kRegLcr = 3;
constexpr u16 kRegMcr = 4;
constexpr u16 kRegLsr = 5;
constexpr u16 kRegMsr = 6;
constexpr u16 kRegScratch = 7;
constexpr u8 kLcr8N1 = 0x03;
constexpr u8 kLcrDlab = 0x80;
constexpr u8 kFcrEnableClear14 = 0xC7;
constexpr u8 kLsrDataReady = 0x01;
constexpr u8 kLsrThrEmpty = 0x20;
constexpr u8 kMsrCts = 0x10;
constexpr u8 kMcrDtr = 0x01;
constexpr u8 kMcrRts = 0x02;
constexpr u8 kMcrOut2 = 0x08;

// GAP: legacy 1.8432 MHz 16550 only (<= 115200 baud) -- high-speed LPSS /
// DesignWare UARTs come with the ACPI serdev slice (Roadmap).
constexpr u32 kUartMaxBaud = 115200u;
constexpr u32 kTxSpinLimit = 100000u;
constexpr u32 kRxQuietSpins = 256u; // ~2 byte times at 115200 after RTS is raised
constexpr usize kRxBurstBytes = 256u;
constexpr u64 kBringUpTimeoutTicks = 2u * arch::kTickFrequencyHz; // Reset+Version+baud must finish in 2 s
constexpr u64 kParkTicks = 60u * arch::kTickFrequencyHz;

constinit u16 g_io_base = 0;
constinit bool g_bound = false;
constinit bool g_host_attached = false;
constinit btu::BtUartHciLink g_link{};
constinit u8 g_rx_buf[kRxBurstBytes] = {};

u16 Reg(u16 off)
{
    return static_cast<u16>(g_io_base + off);
}

bool HostSupportsBaud(u32 baud)
{
    return baud != 0u && baud <= kUartMaxBaud && kUartMaxBaud % baud == 0u;
}

bool LegacyComBase(u16 io_base)
{
#if defined(DUETOS_GDB_SERVER)
    // COM2 (0x2F8) is owned by the in-kernel GDB RSP stub when compiled in.
    return io_base == 0x3E8u || io_base == 0x2E8u; // COM3..COM4
#else
    return io_base == 0x2F8u || io_base == 0x3E8u || io_base == 0x2E8u; // COM2..COM4
#endif
}

bool ProgramBaud(u32 baud)
{
    if (!HostSupportsBaud(baud))
        return false;
    const u16 divisor = static_cast<u16>(kUartMaxBaud / baud);
    arch::Outb(Reg(kRegLcr), static_cast<u8>(kLcr8N1 | kLcrDlab));
    arch::Outb(Reg(kRegData), static_cast<u8>(divisor & 0xFFu));
    arch::Outb(Reg(kRegIer), static_cast<u8>(divisor >> 8u));
    arch::Outb(Reg(kRegLcr), kLcr8N1);
    return true;
}

// H:4 requires hardware flow control: wait for CTS and an empty THR.
usize PortWrite(void*, const u8* data, usize len)
{
    for (usize i = 0; i < len; ++i)
    {
        u32 spins = 0;
        while ((arch::Inb(Reg(kRegMsr)) & kMsrCts) == 0u || (arch::Inb(Reg(kRegLsr)) & kLsrThrEmpty) == 0u)
        {
            if (++spins > kTxSpinLimit)
                return i; // short write -> BtUartSendH4 reports failure
        }
        arch::Outb(Reg(kRegData), data[i]);
    }
    return len;
}

bool PortSetBaud(void*, u32 baud)
{
    return ProgramBaud(baud);
}

// GAP: polled RX, no IRQ -- RTS is asserted only inside this burst so the
// controller buffers while we sleep; revisit with an IRQ-driven UART driver.
usize DrainBurst()
{
    usize n = 0;
    u32 quiet = 0;
    arch::Outb(Reg(kRegMcr), static_cast<u8>(kMcrDtr | kMcrRts | kMcrOut2));
    while (n < kRxBurstBytes && quiet < kRxQuietSpins)
    {
        const u8 lsr = arch::Inb(Reg(kRegLsr));
        if (lsr != 0xFFu && (lsr & kLsrDataReady) != 0u)
        {
            g_rx_buf[n++] = arch::Inb(Reg(kRegData));
            quiet = 0;
        }
        else
        {
            ++quiet;
        }
    }
    arch::Outb(Reg(kRegMcr), static_cast<u8>(kMcrDtr | kMcrOut2));
    return n;
}

[[noreturn]] void Park()
{
    for (;;)
        sched::SchedSleepTicks(kParkTicks);
}

// Returns false when the task should park (failed / refused).
bool AfterRx()
{
    const btu::BtUartLinkPhase phase = g_link.Phase();
    if (phase == btu::BtUartLinkPhase::Failed)
    {
        KLOG_WARN_V(kSubsys, "controller bring-up failed; opcode", g_link.FailOpcode());
        KLOG_DEBUG_V(kSubsys, "controller bring-up failure status", g_link.FailStatus());
        return false;
    }
    if (phase != btu::BtUartLinkPhase::Ready || g_host_attached)
        return true;
    KLOG_INFO_2V(kSubsys, "controller ready", "manufacturer", g_link.Manufacturer(), "baud", g_link.ActiveBaud());
    if (!bt::BtHostAttach(g_link.Transport()))
    {
        bt::BtHostDetach(g_link.Transport());
        KLOG_WARN(kSubsys, "host stack refused or failed the UART transport");
        return false;
    }
    g_host_attached = true;
    return true;
}

void RxEntry(void*)
{
    const u64 deadline = arch::TimerTicks() + kBringUpTimeoutTicks;
    for (;;)
    {
        const usize n = DrainBurst();
        if (n != 0u)
        {
            g_link.RxBytes(g_rx_buf, n);
            if (!AfterRx())
                Park();
        }
        if (!g_host_attached && arch::TimerTicks() > deadline)
        {
            KLOG_WARN_V(kSubsys, "controller did not answer bring-up in time; phase", static_cast<u64>(g_link.Phase()));
            Park();
        }
        if (n != 0u)
            continue;
        sched::SchedSleepTicks(1);
    }
}

} // namespace

bool BtUart16550Attach(u16 io_base, u32 initial_baud, u32 target_baud)
{
    if (g_bound || !LegacyComBase(io_base) || !HostSupportsBaud(initial_baud) ||
        (target_baud != 0u && !HostSupportsBaud(target_baud)))
    {
        KLOG_WARN_V(kSubsys, "attach refused (bound, reserved/non-COM base, or unsupported baud); io_base", io_base);
        return false;
    }
    g_io_base = io_base;
    arch::Outb(Reg(kRegScratch), 0xA5u);
    if (arch::Inb(Reg(kRegScratch)) != 0xA5u)
    {
        KLOG_WARN_V(kSubsys, "no 16550 at io_base", io_base);
        return false;
    }
    arch::Outb(Reg(kRegIer), 0u); // polled
    (void)ProgramBaud(initial_baud);
    arch::Outb(Reg(kRegFcr), kFcrEnableClear14);
    arch::Outb(Reg(kRegMcr), static_cast<u8>(kMcrDtr | kMcrOut2)); // RTS off until the RX task drains

    const btu::BtUartTransportOps ops{nullptr, &PortWrite, &PortSetBaud};
    if (!g_link.Bind(ops, initial_baud, target_baud))
    {
        KLOG_WARN_V(kSubsys, "HCI_Reset could not be sent; io_base", io_base);
        return false;
    }
    g_bound = true; // the link is consumed even if the task fails below
    if (!sched::SchedCreate(RxEntry, nullptr, "bt-uart-rx").created)
    {
        KLOG_WARN(kSubsys, "bt-uart-rx task not started; controller left unbound");
        return false;
    }
    KLOG_INFO_V(kSubsys, "H:4 controller bring-up started; io_base", io_base);
    return true;
}

} // namespace duetos::drivers::serial

#else

namespace duetos::drivers::serial
{

bool BtUart16550Attach(u16, u32, u32)
{
    return false;
}

} // namespace duetos::drivers::serial

#endif
