#pragma once

#include "util/types.h"

/*
 * DuetOS -- Bluetooth H:4 controller on a legacy 16550 COM port
 * (COM2..COM4; COM1 is the kernel log console and is refused; COM2 is also
 * refused when DUETOS_GDB_SERVER is compiled in because the GDB RSP stub
 * owns 0x2F8). Binds net/bluetooth/btuart_link to the port, runs Reset /
 * Read Local Version / vendor baud switch on the "bt-uart-rx" task with a
 * 2 s bring-up deadline, then attaches the host stack (BtHostAttach). One
 * controller per boot. Process context only.
 * Callers: shell `bt uart`, and the DUETOS_BTUART_COM2_AUTOSTART fixture.
 */

namespace duetos::drivers::serial
{

/// `target_baud` 0 = stay at `initial_baud`. Both must divide 115200
/// (legacy 1.8432 MHz clock). Returns false if the port is absent, not a
/// free COM2..COM4 base, already bound, or the RX task could not start.
bool BtUart16550Attach(u16 io_base, u32 initial_baud, u32 target_baud);

} // namespace duetos::drivers::serial
