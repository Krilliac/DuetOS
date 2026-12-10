#include "arch/aarch64/hw/console.h"

#include "arch/aarch64/hw/hw.h"
#include "arch/aarch64/hw/spinlock.h"
#include "arch/aarch64/pl011_uart.h"
#include "arch/arch_serial.h"

/*
 * DuetOS - AArch64 PL011 console (see console.h).
 *
 * The serial API is declared through the arch seam `arch/arch_serial.h`
 * (today a forward to arch/x86_64/serial.h, whose declarations are
 * arch-neutral in shape: bytes in, no port I/O in the signatures). The
 * arch-neutral call sites still including the x86 path directly are
 * counted in kernel/arch/aarch64/README.md.
 */

namespace duetos::arch::aarch64::hw
{

namespace
{

Pl011Uart g_uart;
u64 g_uart_pa = 0;
bool g_ready = false;
bool g_panic_mode = false;
u64 g_bytes_written = 0;
u64 g_bytes_dropped = 0;
// Console ownership: one ticket lock, recursive per CPU (owner = MPIDR
// affinity, valid from the first instruction, unlike TPIDR_EL1). The
// owner's nesting depth lets SerialLineGuard wrap ConsoleWrite calls.
SpinLock g_console_lock;
u64 g_owner = ~0ULL; // written only by the holder; read racily by others
u32 g_line_depth = 0;

u64 MyCpuTag()
{
    return DUETOS_A64_READ_SYSREG(mpidr_el1) & 0xFF00FFFFFFULL;
}

/// Mask IRQs and own the console (re-entrantly). Returns the DAIF to
/// restore. In panic mode the lock is bypassed: the panicking CPU writes
/// regardless of who held it.
u64 ConsoleAcquire()
{
    const u64 daif = IrqSaveDisable();
    if (g_panic_mode)
    {
        return daif;
    }
    const u64 me = MyCpuTag();
    if (__atomic_load_n(&g_owner, __ATOMIC_RELAXED) == me)
    {
        ++g_line_depth;
        return daif;
    }
    g_console_lock.Lock();
    __atomic_store_n(&g_owner, me, __ATOMIC_RELAXED);
    g_line_depth = 1;
    return daif;
}

void ConsoleRelease(u64 daif)
{
    if (!g_panic_mode && g_line_depth != 0 && --g_line_depth == 0)
    {
        __atomic_store_n(&g_owner, ~0ULL, __ATOMIC_RELAXED);
        g_console_lock.Unlock();
    }
    IrqRestore(daif);
}

u32 MmioOpRead32(void* /*ctx*/, u64 base, u32 offset)
{
    return MmioRead32(base + offset);
}

void MmioOpWrite32(void* /*ctx*/, u64 base, u32 offset, u32 value)
{
    MmioWrite32(base + offset, value);
}

void PutRaw(u8 byte)
{
    if (!g_ready)
    {
        ++g_bytes_dropped;
        return;
    }
    if (g_uart.WriteByte(byte) == Pl011Status::kOk)
    {
        ++g_bytes_written;
    }
    else
    {
        ++g_bytes_dropped;
    }
}

void PutTranslated(char c)
{
    if (c == '\n')
    {
        PutRaw('\r');
    }
    PutRaw(static_cast<u8>(c));
}

void HexRaw(u64 value)
{
    static constexpr char kDigits[] = "0123456789abcdef";
    PutRaw('0');
    PutRaw('x');
    for (int shift = 60; shift >= 0; shift -= 4)
    {
        PutRaw(static_cast<u8>(kDigits[(value >> shift) & 0xFu]));
    }
}

void DecRaw(u64 value)
{
    char buf[20];
    u32 n = 0;
    do
    {
        buf[n++] = static_cast<char>('0' + (value % 10u));
        value /= 10u;
    } while (value != 0u);
    while (n > 0u)
    {
        PutRaw(static_cast<u8>(buf[--n]));
    }
}

// RAII console critical section: IRQs masked, console owned by this CPU.
class ConsoleScope
{
  public:
    ConsoleScope() : m_daif(ConsoleAcquire()) {}
    ~ConsoleScope() { ConsoleRelease(m_daif); }
    ConsoleScope(const ConsoleScope&) = delete;
    ConsoleScope& operator=(const ConsoleScope&) = delete;
    ConsoleScope(ConsoleScope&&) = delete;
    ConsoleScope& operator=(ConsoleScope&&) = delete;

  private:
    u64 m_daif;
};

} // namespace

bool ConsoleInit(u64 uart_pa)
{
    const Pl011RegOps ops{nullptr, &MmioOpRead32, &MmioOpWrite32};
    const u64 va = reinterpret_cast<u64>(PhysToVirt(uart_pa));
    const Pl011Status st = g_uart.Init(ops, va, kQemuVirtPl011ClockHz, kPl011DefaultBaud);
    g_ready = (st == Pl011Status::kOk);
    if (g_ready)
    {
        g_uart_pa = uart_pa;
    }
    return g_ready;
}

bool ConsoleReady()
{
    return g_ready;
}

u64 ConsolePhysBase()
{
    return g_uart_pa;
}

void ConsolePutc(char c)
{
    ConsoleScope scope;
    PutTranslated(c);
}

void ConsoleWrite(const char* s)
{
    if (s == nullptr)
    {
        return;
    }
    ConsoleScope scope;
    for (; *s != '\0'; ++s)
    {
        PutTranslated(*s);
    }
}

void ConsoleWriteHex(u64 value)
{
    ConsoleScope scope;
    HexRaw(value);
}

void ConsoleWriteDec(u64 value)
{
    ConsoleScope scope;
    DecRaw(value);
}

} // namespace duetos::arch::aarch64::hw

// ---------------------------------------------------------------------------
// Arch-neutral serial API (declared in arch/x86_64/serial.h). COM2 (the x86
// GDB-stub port) has no QEMU `virt` counterpart and is intentionally not
// defined: a TU that needs it fails to link instead of silently losing the
// stub channel.
// ---------------------------------------------------------------------------
namespace duetos::arch
{

namespace hw = ::duetos::arch::aarch64::hw;

void SerialInit()
{
    if (!hw::ConsoleReady())
    {
        (void)hw::ConsoleInit(aarch64::kQemuVirtPl011Base);
    }
}

void SerialWriteByte(u8 byte)
{
    hw::ConsolePutc(static_cast<char>(byte));
}

void SerialWrite(const char* str)
{
    hw::ConsoleWrite(str);
}

void SerialWriteN(const char* data, u64 len)
{
    if (data == nullptr)
    {
        return;
    }
    for (u64 i = 0; i < len; ++i)
    {
        hw::ConsolePutc(data[i]);
    }
}

void SerialWriteHex(u64 value)
{
    hw::ConsoleWriteHex(value);
}

u64 SerialBytesWritten()
{
    return hw::g_bytes_written;
}

u64 SerialBytesDropped()
{
    return hw::g_bytes_dropped;
}

i32 SerialReadByteNonblocking()
{
    if (!hw::g_ready)
    {
        return -1;
    }
    const u64 daif = hw::ConsoleAcquire();
    (void)hw::g_uart.PollRx(nullptr);
    u8 byte = 0;
    const aarch64::Pl011Status st = hw::g_uart.ReadByteNonblocking(&byte);
    hw::ConsoleRelease(daif);
    return (st == aarch64::Pl011Status::kOk) ? static_cast<i32>(byte) : -1;
}

void SerialEnterPanicMode()
{
    // From here this CPU writes without the console lock (another CPU may
    // hold it forever); other CPUs keep using the lock and may interleave.
    (void)hw::IrqSaveDisable();
    hw::g_panic_mode = true;
    hw::g_line_depth = 0;
}

void SerialWriteNRecursiveFault(const char* data, u64 len)
{
    // Raw path: no scope bookkeeping, usable from a fault taken while a
    // console scope was already open.
    if (data == nullptr)
    {
        return;
    }
    for (u64 i = 0; i < len; ++i)
    {
        hw::PutTranslated(data[i]);
    }
}

SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false)
{
    if (hw::g_panic_mode)
    {
        return;
    }
    m_flags = hw::ConsoleAcquire();
    m_owned = true;
}

SerialLineGuard::~SerialLineGuard()
{
    if (!m_owned)
    {
        return;
    }
    hw::ConsoleRelease(m_flags);
}

} // namespace duetos::arch
