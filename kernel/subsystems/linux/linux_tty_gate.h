#pragma once

/*
 * DuetOS - Linux ABI: serial-console gate for guest tty output.
 *
 * Every Linux path that writes guest bytes to COM1 (reserved-tty fd 1/2,
 * sendfile to a reserved-tty fd 1/2, and the /dev/tty virtual device) must
 * pass this gate first. COM1 is the kernel log and audit channel, so the
 * policy is the native SYS_WRITE one: the caller needs kCapSerialConsole.
 * A denial is counted toward the sandbox-denial threshold and logged at the
 * shared rate limit. Defined in syscall_io.cpp.
 *
 * Thread affinity: called on the calling task's own syscall path; reads the
 * caller's cap set only and takes no lock of its own.
 */

#include "proc/process.h"

namespace duetos::subsystems::linux::internal
{

/// True when `p` may write to COM1. False (after recording the denial)
/// when `p` is null or lacks kCapSerialConsole.
bool LinuxTtySerialWriteAllowed(const core::Process* p);

} // namespace duetos::subsystems::linux::internal
