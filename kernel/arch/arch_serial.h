#pragma once

/*
 * DuetOS — arch seam: kernel serial console API.
 *
 * The serial API (SerialWrite, SerialWriteHex, SerialLineGuard, ...) is
 * declared in arch/x86_64/serial.h but its signatures are arch-neutral
 * (bytes and integers only; port numbers appear only as x86 constants).
 * Each architecture implements it:
 *
 *   x86_64   arch/x86_64/serial.cpp       (16550 UART, COM1/COM2)
 *   aarch64  arch/aarch64/hw/console.cpp  (PL011; COM2 intentionally absent)
 *
 * Arch-neutral code should include this header instead of the x86 path
 * (474 arch-neutral files include arch/x86_64/serial.h today); switching
 * an include is a no-op on x86_64. When the declarations move out of
 * arch/x86_64/, only this header changes.
 */

#include "arch/x86_64/serial.h"
