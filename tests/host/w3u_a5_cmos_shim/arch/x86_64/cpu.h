#pragma once

// Host shim (w3u-a5): replaces kernel/arch/x86_64/cpu.h for
// test_rtc_cmos_lock_w3u_a5 so rtc.cpp's port I/O lands on a fake CMOS
// the test defines. Only the two helpers rtc.cpp uses are provided.

#include "util/types.h"

namespace duetos::arch
{
void Outb(u16 port, u8 value);
u8 Inb(u16 port);
} // namespace duetos::arch
