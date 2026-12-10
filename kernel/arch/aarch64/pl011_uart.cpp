#include "arch/aarch64/pl011_uart.h"

namespace duetos::arch::aarch64
{

namespace
{

bool HasValidPl011Ops(const Pl011RegOps& ops)
{
    return ops.read32 != nullptr && ops.write32 != nullptr;
}

u32 SynthPl011Read32(void* ctx, u64 base, u32 offset)
{
    return static_cast<SyntheticPl011Uart*>(ctx)->Read32(base, offset);
}

void SynthPl011Write32(void* ctx, u64 base, u32 offset, u32 value)
{
    static_cast<SyntheticPl011Uart*>(ctx)->Write32(base, offset, value);
}

Pl011Status WaitNotBusy(const Pl011RegOps& ops, u64 base_addr, u32 poll_limit)
{
    const u32 budget = (poll_limit == 0u) ? 1u : poll_limit;
    for (u32 i = 0u; i < budget; ++i)
    {
        const u32 fr = ops.read32(ops.ctx, base_addr, pl011::kUartFr);
        if (fr == kPl011MmioAbsent)
        {
            return Pl011Status::kHardwareAbsent;
        }
        if ((fr & pl011::kFrBusy) == 0u)
        {
            return Pl011Status::kOk;
        }
    }
    return Pl011Status::kBusyTimeout;
}

} // namespace

Pl011Status ComputePl011BaudDivisor(u32 uart_clk_hz, u32 baud_rate, Pl011BaudDivisor* out_div)
{
    if (out_div == nullptr || uart_clk_hz == 0u || baud_rate == 0u)
    {
        return Pl011Status::kInvalidArg;
    }

    // ARM PL011 TRM 3.3.6:
    //   BAUDDIV = UARTCLK / (16 * baud)
    //   64 * BAUDDIV = (4 * UARTCLK) / baud
    // Round to nearest 1/64th using exact integer arithmetic:
    //   div64 = floor((8 * UARTCLK + baud) / (2 * baud))
    const u64 num = (8ULL * static_cast<u64>(uart_clk_hz)) + static_cast<u64>(baud_rate);
    const u64 den = 2ULL * static_cast<u64>(baud_rate);
    const u64 div64 = num / den;

    const u64 ibrd_val = div64 >> 6u;
    const u64 fbrd_val = div64 & 0x3FULL;

    // Hardware requires 1 <= IBRD <= 65535; if IBRD == 65535 then FBRD must be 0.
    if (ibrd_val == 0ULL || ibrd_val > 65535ULL || (ibrd_val == 65535ULL && fbrd_val != 0ULL))
    {
        out_div->ibrd = 0u;
        out_div->fbrd = 0u;
        return Pl011Status::kBaudOutOfRange;
    }

    out_div->ibrd = static_cast<u16>(ibrd_val);
    out_div->fbrd = static_cast<u8>(fbrd_val);
    return Pl011Status::kOk;
}

Pl011Status ProbePl011(const Pl011RegOps& reg_ops, u64 mmio_base, u8 out_periph_id[4])
{
    if (!HasValidPl011Ops(reg_ops))
    {
        return Pl011Status::kInvalidArg;
    }

    const u32 fr = reg_ops.read32(reg_ops.ctx, mmio_base, pl011::kUartFr);
    if (fr == kPl011MmioAbsent)
    {
        return Pl011Status::kHardwareAbsent;
    }

    const u32 id0 = reg_ops.read32(reg_ops.ctx, mmio_base, pl011::kUartPeriphId0);
    const u32 id1 = reg_ops.read32(reg_ops.ctx, mmio_base, pl011::kUartPeriphId1);
    const u32 id2 = reg_ops.read32(reg_ops.ctx, mmio_base, pl011::kUartPeriphId2);
    const u32 id3 = reg_ops.read32(reg_ops.ctx, mmio_base, pl011::kUartPeriphId3);

    if (id0 == kPl011MmioAbsent || id1 == kPl011MmioAbsent || id2 == kPl011MmioAbsent || id3 == kPl011MmioAbsent)
    {
        return Pl011Status::kHardwareAbsent;
    }

    const u8 b0 = static_cast<u8>(id0 & 0xFFu);
    const u8 b1 = static_cast<u8>(id1 & 0xFFu);
    const u8 b2 = static_cast<u8>(id2 & 0xFFu);
    const u8 b3 = static_cast<u8>(id3 & 0xFFu);

    if (out_periph_id != nullptr)
    {
        out_periph_id[0] = b0;
        out_periph_id[1] = b1;
        out_periph_id[2] = b2;
        out_periph_id[3] = b3;
    }

    const bool valid_sig = (b0 == pl011::kPeriphId0Expected) && (b1 == pl011::kPeriphId1Expected) &&
                           ((b2 & pl011::kPeriphId2DesignerMask) == pl011::kPeriphId2DesignerArm) &&
                           (b3 == pl011::kPeriphId3Expected);
    return valid_sig ? Pl011Status::kOk : Pl011Status::kInvalidPeriphId;
}

void SyntheticPl011Uart::Reset(u64 mmio_base)
{
    base_addr = mmio_base;
    rsr = 0u;
    ibrd = 0u;
    fbrd = 0u;
    lcr_h = 0u;
    cr = pl011::kCrTxe | pl011::kCrRxe;
    ifls = 0x12u;
    imsc = 0u;
    ris = 0u;
    periph_id[0] = pl011::kPeriphId0Expected;
    periph_id[1] = pl011::kPeriphId1Expected;
    periph_id[2] = pl011::kPeriphId2DefaultRev;
    periph_id[3] = pl011::kPeriphId3Expected;

    tx_head = 0u;
    tx_tail = 0u;
    tx_count = 0u;
    tx_total_written = 0u;

    rx_head = 0u;
    rx_tail = 0u;
    rx_count = 0u;

    tx_stall_polls = 0u;
    busy_stall_polls = 0u;
    tx_full_stuck = false;
    busy_stuck = false;
    absent_hardware = false;
}

void SyntheticPl011Uart::SetAbsent(bool absent)
{
    absent_hardware = absent;
}

void SyntheticPl011Uart::SetTxFullStallPolls(u32 polls)
{
    tx_stall_polls = polls;
}

void SyntheticPl011Uart::SetTxFullStuck(bool stuck)
{
    tx_full_stuck = stuck;
}

void SyntheticPl011Uart::SetBusyStallPolls(u32 polls)
{
    busy_stall_polls = polls;
}

void SyntheticPl011Uart::SetBusyStuck(bool stuck)
{
    busy_stuck = stuck;
}

bool SyntheticPl011Uart::InjectRxByte(u8 byte, u32 dr_err_bits)
{
    if (rx_count >= kRxBufCap)
    {
        rsr |= pl011::kRsrOe;
        ris |= pl011::kIntOe;
        return false;
    }
    const u16 entry = static_cast<u16>(static_cast<u32>(byte) | (dr_err_bits & pl011::kDrErrMask));
    rx_buf[rx_tail] = entry;
    rx_tail = (rx_tail + 1u) % kRxBufCap;
    ++rx_count;
    ris |= pl011::kIntRx;
    return true;
}

u32 SyntheticPl011Uart::InjectRxBytes(const u8* data, u32 len)
{
    if (data == nullptr)
    {
        return 0u;
    }
    u32 injected = 0u;
    for (u32 i = 0u; i < len; ++i)
    {
        if (!InjectRxByte(data[i]))
        {
            break;
        }
        ++injected;
    }
    return injected;
}

bool SyntheticPl011Uart::PopTxByte(u8* out_byte)
{
    if (out_byte == nullptr || tx_count == 0u)
    {
        return false;
    }
    *out_byte = tx_buf[tx_head];
    tx_head = (tx_head + 1u) % kTxBufCap;
    --tx_count;
    if (tx_count == 0u)
    {
        ris |= pl011::kIntTx;
    }
    return true;
}

u32 SyntheticPl011Uart::TxCount() const
{
    return tx_count;
}

u32 SyntheticPl011Uart::RxCount() const
{
    return rx_count;
}

u32 SyntheticPl011Uart::Read32(u64 base, u32 offset)
{
    if (absent_hardware || base != base_addr)
    {
        return kPl011MmioAbsent;
    }

    switch (offset)
    {
    case pl011::kUartDr:
    {
        if (rx_count == 0u)
        {
            return 0u;
        }
        const u16 entry = rx_buf[rx_head];
        rx_head = (rx_head + 1u) % kRxBufCap;
        --rx_count;
        const u32 dr_err = static_cast<u32>(entry) & pl011::kDrErrMask;
        rsr = (rsr & ~pl011::kRsrErrMask) | (dr_err >> 8u);
        if (rx_count == 0u)
        {
            ris &= ~(pl011::kIntRx | pl011::kIntRt);
        }
        return static_cast<u32>(entry);
    }
    case pl011::kUartRsr:
        return rsr & pl011::kRsrErrMask;
    case pl011::kUartFr:
    {
        u32 fr = 0u;
        if (rx_count == 0u)
        {
            fr |= pl011::kFrRxfe;
        }
        if (rx_count >= kRxBufCap)
        {
            fr |= pl011::kFrRxff;
        }
        if (tx_count == 0u)
        {
            fr |= pl011::kFrTxfe;
        }
        bool tx_full = tx_full_stuck || (tx_count >= kTxBufCap);
        if (!tx_full && tx_stall_polls > 0u)
        {
            --tx_stall_polls;
            tx_full = true;
        }
        if (tx_full)
        {
            fr |= pl011::kFrTxff;
        }
        bool busy = busy_stuck;
        if (!busy && busy_stall_polls > 0u)
        {
            --busy_stall_polls;
            busy = true;
        }
        if (busy)
        {
            fr |= pl011::kFrBusy;
        }
        return fr;
    }
    case pl011::kUartIbrd:
        return ibrd & 0xFFFFu;
    case pl011::kUartFbrd:
        return fbrd & 0x3Fu;
    case pl011::kUartLcrH:
        return lcr_h & 0xFFu;
    case pl011::kUartCr:
        return cr & 0xFFFFu;
    case pl011::kUartIfls:
        return ifls & 0x3Fu;
    case pl011::kUartImsc:
        return imsc & pl011::kIntAllMask;
    case pl011::kUartRis:
        return ris & pl011::kIntAllMask;
    case pl011::kUartMis:
        return (ris & imsc) & pl011::kIntAllMask;
    case pl011::kUartPeriphId0:
        return static_cast<u32>(periph_id[0]);
    case pl011::kUartPeriphId1:
        return static_cast<u32>(periph_id[1]);
    case pl011::kUartPeriphId2:
        return static_cast<u32>(periph_id[2]);
    case pl011::kUartPeriphId3:
        return static_cast<u32>(periph_id[3]);
    case pl011::kUartPCellId0:
        return 0x0Du;
    case pl011::kUartPCellId1:
        return 0xF0u;
    case pl011::kUartPCellId2:
        return 0x05u;
    case pl011::kUartPCellId3:
        return 0xB1u;
    default:
        return 0u;
    }
}

void SyntheticPl011Uart::Write32(u64 base, u32 offset, u32 value)
{
    if (absent_hardware || base != base_addr)
    {
        return;
    }

    switch (offset)
    {
    case pl011::kUartDr:
    {
        if ((cr & (pl011::kCrUarten | pl011::kCrTxe)) != (pl011::kCrUarten | pl011::kCrTxe))
        {
            return;
        }
        const u8 ch = static_cast<u8>(value & pl011::kDrDataMask);
        if ((cr & pl011::kCrLbe) != 0u)
        {
            // Loopback mode routes TX directly into RX FIFO.
            (void)InjectRxByte(ch);
        }
        if (tx_count < kTxBufCap)
        {
            tx_buf[tx_tail] = ch;
            tx_tail = (tx_tail + 1u) % kTxBufCap;
            ++tx_count;
        }
        ++tx_total_written;
        break;
    }
    case pl011::kUartEcr:
        // Any write to UARTECR clears all latched RX error bits.
        rsr = 0u;
        break;
    case pl011::kUartIbrd:
        ibrd = value & 0xFFFFu;
        break;
    case pl011::kUartFbrd:
        fbrd = value & 0x3Fu;
        break;
    case pl011::kUartLcrH:
        lcr_h = value & 0xFFu;
        break;
    case pl011::kUartCr:
        cr = value & 0xFFFFu;
        break;
    case pl011::kUartIfls:
        ifls = value & 0x3Fu;
        break;
    case pl011::kUartImsc:
        imsc = value & pl011::kIntAllMask;
        break;
    case pl011::kUartIcr:
        ris &= ~(value & pl011::kIntAllMask);
        break;
    default:
        break;
    }
}

Pl011RegOps MakeSyntheticPl011Ops(SyntheticPl011Uart* uart)
{
    Pl011RegOps ops{};
    if (uart == nullptr)
    {
        return ops;
    }
    ops.ctx = uart;
    ops.read32 = &SynthPl011Read32;
    ops.write32 = &SynthPl011Write32;
    return ops;
}

Pl011Status Pl011Uart::Init(const Pl011RegOps& reg_ops, u64 mmio_base, u32 clk_hz, u32 target_baud, u32 max_polls)
{
    initialized = false;
    if (!HasValidPl011Ops(reg_ops) || max_polls == 0u)
    {
        return Pl011Status::kInvalidArg;
    }

    Pl011BaudDivisor div{};
    const Pl011Status baud_st = ComputePl011BaudDivisor(clk_hz, target_baud, &div);
    if (baud_st != Pl011Status::kOk)
    {
        return baud_st;
    }

    const Pl011Status probe_st = ProbePl011(reg_ops, mmio_base, nullptr);
    if (probe_st != Pl011Status::kOk)
    {
        return probe_st;
    }

    // 1. Disable UART and wait for any in-flight shift register transfer to finish.
    reg_ops.write32(reg_ops.ctx, mmio_base, pl011::kUartCr, 0u);
    const Pl011Status busy_st = WaitNotBusy(reg_ops, mmio_base, max_polls);
    if (busy_st != Pl011Status::kOk)
    {
        return busy_st;
    }

    // 2. Flush FIFOs, clear error flags, mask and clear all pending interrupts.
    reg_ops.write32(reg_ops.ctx, mmio_base, pl011::kUartLcrH, 0u);
    reg_ops.write32(reg_ops.ctx, mmio_base, pl011::kUartEcr, 0u);
    reg_ops.write32(reg_ops.ctx, mmio_base, pl011::kUartImsc, 0u);
    reg_ops.write32(reg_ops.ctx, mmio_base, pl011::kUartIcr, pl011::kIntAllMask);

    // 3. Program baud rate divisors and 8N1 with FIFOs enabled (LCR_H write latches divisors).
    reg_ops.write32(reg_ops.ctx, mmio_base, pl011::kUartIbrd, static_cast<u32>(div.ibrd));
    reg_ops.write32(reg_ops.ctx, mmio_base, pl011::kUartFbrd, static_cast<u32>(div.fbrd));
    reg_ops.write32(reg_ops.ctx, mmio_base, pl011::kUartLcrH, pl011::kLcrHWlen8 | pl011::kLcrHFen);

    // 4. Enable UART, TX, and RX.
    reg_ops.write32(reg_ops.ctx, mmio_base, pl011::kUartCr, pl011::kCrUarten | pl011::kCrTxe | pl011::kCrRxe);

    ops = reg_ops;
    base_addr = mmio_base;
    uart_clk_hz = clk_hz;
    baud_rate = target_baud;
    poll_limit = max_polls;
    ibrd = div.ibrd;
    fbrd = div.fbrd;

    rx_head = 0u;
    rx_tail = 0u;
    rx_count = 0u;
    tx_bytes = 0u;
    rx_bytes = 0u;
    rx_dropped = 0u;
    rx_errors = 0u;
    initialized = true;
    return Pl011Status::kOk;
}

Pl011Status Pl011Uart::WriteByte(u8 byte)
{
    if (!initialized)
    {
        return Pl011Status::kNotInitialized;
    }

    const u32 budget = (poll_limit == 0u) ? 1u : poll_limit;
    for (u32 i = 0u; i < budget; ++i)
    {
        const u32 fr = ops.read32(ops.ctx, base_addr, pl011::kUartFr);
        if (fr == kPl011MmioAbsent)
        {
            return Pl011Status::kHardwareAbsent;
        }
        if ((fr & pl011::kFrTxff) == 0u)
        {
            ops.write32(ops.ctx, base_addr, pl011::kUartDr, static_cast<u32>(byte));
            ++tx_bytes;
            return Pl011Status::kOk;
        }
    }
    return Pl011Status::kTxTimeout;
}

Pl011Status Pl011Uart::WriteBuffer(const u8* data, u32 len, u32* out_written)
{
    if (out_written != nullptr)
    {
        *out_written = 0u;
    }
    if (!initialized)
    {
        return Pl011Status::kNotInitialized;
    }
    if (len > 0u && data == nullptr)
    {
        return Pl011Status::kInvalidArg;
    }

    u32 written = 0u;
    for (u32 i = 0u; i < len; ++i)
    {
        const Pl011Status st = WriteByte(data[i]);
        if (st != Pl011Status::kOk)
        {
            if (out_written != nullptr)
            {
                *out_written = written;
            }
            return st;
        }
        ++written;
    }

    if (out_written != nullptr)
    {
        *out_written = written;
    }
    return Pl011Status::kOk;
}

Pl011Status Pl011Uart::WriteString(const char* str, u32* out_written)
{
    if (out_written != nullptr)
    {
        *out_written = 0u;
    }
    if (!initialized)
    {
        return Pl011Status::kNotInitialized;
    }
    if (str == nullptr)
    {
        return Pl011Status::kInvalidArg;
    }

    u32 written = 0u;
    while (str[written] != '\0')
    {
        const Pl011Status st = WriteByte(static_cast<u8>(str[written]));
        if (st != Pl011Status::kOk)
        {
            if (out_written != nullptr)
            {
                *out_written = written;
            }
            return st;
        }
        ++written;
    }

    if (out_written != nullptr)
    {
        *out_written = written;
    }
    return Pl011Status::kOk;
}

Pl011Status Pl011Uart::Flush() const
{
    if (!initialized)
    {
        return Pl011Status::kNotInitialized;
    }
    return WaitNotBusy(ops, base_addr, poll_limit);
}

Pl011Status Pl011Uart::PollRx(u32* out_drained)
{
    if (out_drained != nullptr)
    {
        *out_drained = 0u;
    }
    if (!initialized)
    {
        return Pl011Status::kNotInitialized;
    }

    u32 drained = 0u;
    // Bounded drain loop prevents infinite looping on malformed hardware.
    for (u32 i = 0u; i < kPl011RxRingSize; ++i)
    {
        const u32 fr = ops.read32(ops.ctx, base_addr, pl011::kUartFr);
        if (fr == kPl011MmioAbsent)
        {
            if (out_drained != nullptr)
            {
                *out_drained = drained;
            }
            return Pl011Status::kHardwareAbsent;
        }
        if ((fr & pl011::kFrRxfe) != 0u)
        {
            break;
        }

        const u32 dr = ops.read32(ops.ctx, base_addr, pl011::kUartDr);
        if (dr == kPl011MmioAbsent)
        {
            if (out_drained != nullptr)
            {
                *out_drained = drained;
            }
            return Pl011Status::kHardwareAbsent;
        }

        if ((dr & pl011::kDrErrMask) != 0u)
        {
            ++rx_errors;
            ops.write32(ops.ctx, base_addr, pl011::kUartEcr, 0u);
        }

        if (rx_count < kPl011RxRingSize)
        {
            rx_ring[rx_tail] = static_cast<u8>(dr & pl011::kDrDataMask);
            rx_tail = (rx_tail + 1u) % kPl011RxRingSize;
            ++rx_count;
            ++rx_bytes;
        }
        else
        {
            ++rx_dropped;
        }
        ++drained;
    }

    if (out_drained != nullptr)
    {
        *out_drained = drained;
    }
    return Pl011Status::kOk;
}

Pl011Status Pl011Uart::ReadByteNonblocking(u8* out_byte)
{
    if (out_byte == nullptr)
    {
        return Pl011Status::kInvalidArg;
    }
    if (!initialized)
    {
        return Pl011Status::kNotInitialized;
    }

    if (rx_count == 0u)
    {
        const Pl011Status poll_st = PollRx(nullptr);
        if (poll_st != Pl011Status::kOk)
        {
            return poll_st;
        }
    }

    if (rx_count == 0u)
    {
        return Pl011Status::kRxEmpty;
    }

    *out_byte = rx_ring[rx_head];
    rx_head = (rx_head + 1u) % kPl011RxRingSize;
    --rx_count;
    return Pl011Status::kOk;
}

Pl011Status Pl011Uart::HandleIrq(u32* out_mis)
{
    if (out_mis != nullptr)
    {
        *out_mis = 0u;
    }
    if (!initialized)
    {
        return Pl011Status::kNotInitialized;
    }

    const u32 mis = ops.read32(ops.ctx, base_addr, pl011::kUartMis);
    if (mis == kPl011MmioAbsent)
    {
        return Pl011Status::kHardwareAbsent;
    }
    if (out_mis != nullptr)
    {
        *out_mis = mis;
    }

    if ((mis & (pl011::kIntRx | pl011::kIntRt)) != 0u)
    {
        const Pl011Status poll_st = PollRx(nullptr);
        if (poll_st != Pl011Status::kOk)
        {
            return poll_st;
        }
    }

    if ((mis & pl011::kIntAllMask) != 0u)
    {
        ops.write32(ops.ctx, base_addr, pl011::kUartIcr, mis & pl011::kIntAllMask);
    }
    return Pl011Status::kOk;
}

Pl011Status Pl011Uart::SetIrqMask(u32 mask)
{
    if (!initialized)
    {
        return Pl011Status::kNotInitialized;
    }
    const u32 fr = ops.read32(ops.ctx, base_addr, pl011::kUartFr);
    if (fr == kPl011MmioAbsent)
    {
        return Pl011Status::kHardwareAbsent;
    }
    ops.write32(ops.ctx, base_addr, pl011::kUartImsc, mask & pl011::kIntAllMask);
    return Pl011Status::kOk;
}

Pl011Status Pl011Uart::ClearIrq(u32 mask)
{
    if (!initialized)
    {
        return Pl011Status::kNotInitialized;
    }
    const u32 fr = ops.read32(ops.ctx, base_addr, pl011::kUartFr);
    if (fr == kPl011MmioAbsent)
    {
        return Pl011Status::kHardwareAbsent;
    }
    ops.write32(ops.ctx, base_addr, pl011::kUartIcr, mask & pl011::kIntAllMask);
    return Pl011Status::kOk;
}

u32 Pl011Uart::RxAvailable() const
{
    return rx_count;
}

u32 Pl011Uart::TxBytes() const
{
    return tx_bytes;
}

u32 Pl011Uart::RxBytes() const
{
    return rx_bytes;
}

u32 Pl011Uart::RxDropped() const
{
    return rx_dropped;
}

u32 Pl011Uart::RxErrors() const
{
    return rx_errors;
}

} // namespace duetos::arch::aarch64
