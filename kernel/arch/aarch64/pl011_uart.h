#pragma once

#include "util/types.h"

/*
 * DuetOS — ARM PrimeCell PL011 UART (portable freestanding contract & model).
 *
 * Models the ARM PrimeCell UART (PL011, DDI 0183) used by QEMU `virt`
 * (MMIO base 0x09000000, default UARTCLK 24 MHz, SPI 33) with integer-only
 * (IBRD, FBRD) baud divisor computation, bounded TX FIFO polling, 0xFFFFFFFF
 * absent-hardware guards, software RX ring buffering, and a pure-software
 * synthetic register model so the TU compiles cleanly on x86_64 kernel Clang,
 * Windows MSVC, Linux Clang, and AArch64 targets with zero inline assembly.
 */

namespace duetos::arch::aarch64
{

// Standard QEMU `virt` PL011 MMIO base, clock, and GIC SPI INTID.
inline constexpr u64 kQemuVirtPl011Base = 0x09000000ULL;
inline constexpr u32 kQemuVirtPl011ClockHz = 24000000u;
inline constexpr u32 kQemuVirtPl011IntId = 33u;

inline constexpr u32 kPl011DefaultBaud = 115200u;
inline constexpr u32 kPl011DefaultPollLimit = 1024u;
inline constexpr u32 kPl011RxRingSize = 64u;
inline constexpr u32 kPl011HwFifoDepth = 16u;
inline constexpr u32 kPl011MmioAbsent = 0xFFFFFFFFu;

namespace pl011
{

// Register offsets (ARM DDI 0183 Table 3-1).
inline constexpr u32 kUartDr = 0x000u;
inline constexpr u32 kUartRsr = 0x004u;
inline constexpr u32 kUartEcr = 0x004u;
inline constexpr u32 kUartFr = 0x018u;
inline constexpr u32 kUartIlpr = 0x020u;
inline constexpr u32 kUartIbrd = 0x024u;
inline constexpr u32 kUartFbrd = 0x028u;
inline constexpr u32 kUartLcrH = 0x02Cu;
inline constexpr u32 kUartCr = 0x030u;
inline constexpr u32 kUartIfls = 0x034u;
inline constexpr u32 kUartImsc = 0x038u;
inline constexpr u32 kUartRis = 0x03Cu;
inline constexpr u32 kUartMis = 0x040u;
inline constexpr u32 kUartIcr = 0x044u;
inline constexpr u32 kUartPeriphId0 = 0xFE0u;
inline constexpr u32 kUartPeriphId1 = 0xFE4u;
inline constexpr u32 kUartPeriphId2 = 0xFE8u;
inline constexpr u32 kUartPeriphId3 = 0xFECu;
inline constexpr u32 kUartPCellId0 = 0xFF0u;
inline constexpr u32 kUartPCellId1 = 0xFF4u;
inline constexpr u32 kUartPCellId2 = 0xFF8u;
inline constexpr u32 kUartPCellId3 = 0xFFCu;

// Expected PrimeCell PL011 Peripheral ID bytes (0x11, 0x10, x4, 0x00).
inline constexpr u8 kPeriphId0Expected = 0x11u;
inline constexpr u8 kPeriphId1Expected = 0x10u;
inline constexpr u8 kPeriphId2DesignerMask = 0x0Fu;
inline constexpr u8 kPeriphId2DesignerArm = 0x04u;
inline constexpr u8 kPeriphId2DefaultRev = 0x14u;
inline constexpr u8 kPeriphId3Expected = 0x00u;

// UARTDR data & error bits.
inline constexpr u32 kDrDataMask = 0x00FFu;
inline constexpr u32 kDrFe = 1u << 8u;
inline constexpr u32 kDrPe = 1u << 9u;
inline constexpr u32 kDrBe = 1u << 10u;
inline constexpr u32 kDrOe = 1u << 11u;
inline constexpr u32 kDrErrMask = kDrFe | kDrPe | kDrBe | kDrOe;

// UARTRSR error bits.
inline constexpr u32 kRsrFe = 1u << 0u;
inline constexpr u32 kRsrPe = 1u << 1u;
inline constexpr u32 kRsrBe = 1u << 2u;
inline constexpr u32 kRsrOe = 1u << 3u;
inline constexpr u32 kRsrErrMask = kRsrFe | kRsrPe | kRsrBe | kRsrOe;

// UARTFR flag bits.
inline constexpr u32 kFrCts = 1u << 0u;
inline constexpr u32 kFrDsr = 1u << 1u;
inline constexpr u32 kFrDcd = 1u << 2u;
inline constexpr u32 kFrBusy = 1u << 3u;
inline constexpr u32 kFrRxfe = 1u << 4u;
inline constexpr u32 kFrTxff = 1u << 5u;
inline constexpr u32 kFrRxff = 1u << 6u;
inline constexpr u32 kFrTxfe = 1u << 7u;
inline constexpr u32 kFrRi = 1u << 8u;

// UARTLCR_H line control bits.
inline constexpr u32 kLcrHBrk = 1u << 0u;
inline constexpr u32 kLcrHPen = 1u << 1u;
inline constexpr u32 kLcrHEps = 1u << 2u;
inline constexpr u32 kLcrHStp2 = 1u << 3u;
inline constexpr u32 kLcrHFen = 1u << 4u;
inline constexpr u32 kLcrHWlen5 = 0u << 5u;
inline constexpr u32 kLcrHWlen6 = 1u << 5u;
inline constexpr u32 kLcrHWlen7 = 2u << 5u;
inline constexpr u32 kLcrHWlen8 = 3u << 5u;
inline constexpr u32 kLcrHSps = 1u << 7u;

// UARTCR control bits.
inline constexpr u32 kCrUarten = 1u << 0u;
inline constexpr u32 kCrLbe = 1u << 7u;
inline constexpr u32 kCrTxe = 1u << 8u;
inline constexpr u32 kCrRxe = 1u << 9u;
inline constexpr u32 kCrRts = 1u << 11u;
inline constexpr u32 kCrRtsen = 1u << 14u;
inline constexpr u32 kCrCtsen = 1u << 15u;

// Interrupt mask / raw / masked / clear bits (UARTIMSC, UARTRIS, UARTMIS, UARTICR).
inline constexpr u32 kIntRx = 1u << 4u;
inline constexpr u32 kIntTx = 1u << 5u;
inline constexpr u32 kIntRt = 1u << 6u;
inline constexpr u32 kIntFe = 1u << 7u;
inline constexpr u32 kIntPe = 1u << 8u;
inline constexpr u32 kIntBe = 1u << 9u;
inline constexpr u32 kIntOe = 1u << 10u;
inline constexpr u32 kIntAllMask = 0x7FFu;

} // namespace pl011

enum class Pl011Status : u8
{
    kOk = 0,
    kInvalidArg = 1,
    kNotInitialized = 2,
    kHardwareAbsent = 3,
    kInvalidPeriphId = 4,
    kBaudOutOfRange = 5,
    kTxTimeout = 6,
    kBusyTimeout = 7,
    kRxEmpty = 8,
};

struct Pl011BaudDivisor
{
    u16 ibrd = 0u;
    u8 fbrd = 0u;
};

struct Pl011RegOps
{
    void* ctx = nullptr;
    u32 (*read32)(void* ctx, u64 base, u32 offset) = nullptr;
    void (*write32)(void* ctx, u64 base, u32 offset, u32 value) = nullptr;
};

// Pure-integer PL011 baud divisor computation per ARM DDI 0183 Section 3.3.6.
// Validates 1 <= IBRD <= 65535 (and FBRD == 0 when IBRD == 65535).
Pl011Status ComputePl011BaudDivisor(u32 uart_clk_hz, u32 baud_rate, Pl011BaudDivisor* out_div);

// Probe peripheral ID registers at `mmio_base`, guarding against 0xFFFFFFFF
// absent-hardware reads and checking the PL011 signature (0x11, 0x10, x4, 0x00).
Pl011Status ProbePl011(const Pl011RegOps& reg_ops, u64 mmio_base, u8 out_periph_id[4] = nullptr);

// Pure-software PL011 register model for hosted tests and kernel boot selftest.
struct SyntheticPl011Uart
{
    static constexpr u32 kTxBufCap = 256u;
    static constexpr u32 kRxBufCap = 64u;

    u64 base_addr = kQemuVirtPl011Base;
    u32 rsr = 0u;
    u32 ibrd = 0u;
    u32 fbrd = 0u;
    u32 lcr_h = 0u;
    u32 cr = 0u;
    u32 ifls = 0u;
    u32 imsc = 0u;
    u32 ris = 0u;
    u8 periph_id[4] = {
        pl011::kPeriphId0Expected,
        pl011::kPeriphId1Expected,
        pl011::kPeriphId2DefaultRev,
        pl011::kPeriphId3Expected,
    };

    u8 tx_buf[kTxBufCap]{};
    u32 tx_head = 0u;
    u32 tx_tail = 0u;
    u32 tx_count = 0u;
    u32 tx_total_written = 0u;

    u16 rx_buf[kRxBufCap]{}; // low 8 bits = byte, bits [11:8] = DR error flags
    u32 rx_head = 0u;
    u32 rx_tail = 0u;
    u32 rx_count = 0u;

    u32 tx_stall_polls = 0u;
    u32 busy_stall_polls = 0u;
    bool tx_full_stuck = false;
    bool busy_stuck = false;
    bool absent_hardware = false;

    void Reset(u64 mmio_base = kQemuVirtPl011Base);
    void SetAbsent(bool absent);
    void SetTxFullStallPolls(u32 polls);
    void SetTxFullStuck(bool stuck);
    void SetBusyStallPolls(u32 polls);
    void SetBusyStuck(bool stuck);

    bool InjectRxByte(u8 byte, u32 dr_err_bits = 0u);
    u32 InjectRxBytes(const u8* data, u32 len);
    bool PopTxByte(u8* out_byte);
    u32 TxCount() const;
    u32 RxCount() const;

    u32 Read32(u64 base, u32 offset);
    void Write32(u64 base, u32 offset, u32 value);
};

Pl011RegOps MakeSyntheticPl011Ops(SyntheticPl011Uart* uart);

// Freestanding PL011 UART driver with bounded TX polling and software RX ring.
struct Pl011Uart
{
    Pl011RegOps ops{};
    u64 base_addr = 0u;
    u32 uart_clk_hz = 0u;
    u32 baud_rate = 0u;
    u32 poll_limit = kPl011DefaultPollLimit;
    u16 ibrd = 0u;
    u8 fbrd = 0u;
    bool initialized = false;

    u8 rx_ring[kPl011RxRingSize]{};
    u32 rx_head = 0u;
    u32 rx_tail = 0u;
    u32 rx_count = 0u;

    u32 tx_bytes = 0u;
    u32 rx_bytes = 0u;
    u32 rx_dropped = 0u;
    u32 rx_errors = 0u;

    Pl011Status Init(const Pl011RegOps& reg_ops, u64 mmio_base = kQemuVirtPl011Base, u32 clk_hz = kQemuVirtPl011ClockHz,
                     u32 target_baud = kPl011DefaultBaud, u32 max_polls = kPl011DefaultPollLimit);

    Pl011Status WriteByte(u8 byte);
    Pl011Status WriteBuffer(const u8* data, u32 len, u32* out_written = nullptr);
    Pl011Status WriteString(const char* str, u32* out_written = nullptr);
    Pl011Status Flush() const;

    Pl011Status PollRx(u32* out_drained = nullptr);
    Pl011Status ReadByteNonblocking(u8* out_byte);
    Pl011Status HandleIrq(u32* out_mis = nullptr);

    Pl011Status SetIrqMask(u32 mask);
    Pl011Status ClearIrq(u32 mask);

    u32 RxAvailable() const;
    u32 TxBytes() const;
    u32 RxBytes() const;
    u32 RxDropped() const;
    u32 RxErrors() const;
};

void Aarch64PlatformSelfTest();

} // namespace duetos::arch::aarch64
