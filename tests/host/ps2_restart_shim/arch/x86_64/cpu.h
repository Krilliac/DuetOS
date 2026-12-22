#pragma once

// Host shim (m-usb-input): replaces kernel/arch/x86_64/cpu.h for
// test_ps2_restart, so that the port I/O and the interrupt flag of
// ps2kbd.cpp / ps2mouse.cpp land on the fake 8042 of the test.

#include "util/types.h"

namespace duetos::arch
{
void Outb(u16 port, u8 value);
u8 Inb(u16 port);
void Cli();
void Sti();
u64 ReadRflags();
} // namespace duetos::arch
