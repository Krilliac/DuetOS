#pragma once

/*
 * DuetOS -- SYS_PTY_IOCTL (244): terminal control on a native pseudo-terminal
 * handle. The handle is a Win32-band file handle of kind DevPts, opened with
 * SYS_FILE_OPEN on `/dev/ptmx` or `/dev/pts/<N>` or inherited as stdio. See
 * kernel/syscall/syscall.h for the register contract and
 * drivers/tty/devpts_native.h for the requests.
 */

namespace duetos::arch
{
struct TrapFrame;
}

namespace duetos::drivers::tty
{

void DoPtyIoctl(arch::TrapFrame* frame);

} // namespace duetos::drivers::tty
