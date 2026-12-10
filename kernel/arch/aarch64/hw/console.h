#pragma once

#include "util/types.h"

/*
 * DuetOS - AArch64 PL011 console.
 *
 * Drives the portable `Pl011Uart` contract (kernel/arch/aarch64/
 * pl011_uart.h) with real MMIO ops against the direct-map alias of the
 * UART's physical address. Also provides the arch-neutral serial API
 * declared in arch/x86_64/serial.h (SerialWrite, SerialWriteHex, ...) so
 * arch-neutral TUs that log through it link unchanged on aarch64.
 *
 * Ownership: one global console instance (BSS), initialised once by
 * KernelMainAArch64 on the boot CPU. Before ConsoleInit succeeds every
 * write is dropped and counted in SerialBytesDropped().
 *
 * Thread/IRQ affinity: each call masks IRQs and takes the console ticket
 * lock (recursive per CPU, so SerialLineGuard can wrap whole lines); safe
 * from any CPU, IRQ and trap context. After SerialEnterPanicMode the lock
 * is bypassed. Hot path: one FR poll + one DR store per byte, no
 * allocation.
 */

namespace duetos::arch::aarch64::hw
{

/// Initialise the PL011 at physical address `uart_pa` (must be covered by
/// the direct map as device memory). Returns false if the peripheral-ID
/// probe or divisor programming fails; the console stays silent then.
bool ConsoleInit(u64 uart_pa);
bool ConsoleReady();
u64 ConsolePhysBase();

void ConsolePutc(char c);
void ConsoleWrite(const char* s);
void ConsoleWriteHex(u64 value); // "0x" + 16 lowercase hex digits
void ConsoleWriteDec(u64 value);

} // namespace duetos::arch::aarch64::hw
