#pragma once

#include "arch/x86_64/traps.h"
#include "ipc/named_pipes.h"
#include "util/types.h"

namespace duetos::core
{
struct Process;
}

/*
 * SYS_NAMED_PIPE_CREATE / SYS_NAMED_PIPE_OPEN — Win32 named-pipe
 * server + client paths. Backs kernel32!CreateNamedPipeA/W and
 * the "\\.\pipe\NAME" prefix branch of kernel32!CreateFileW.
 *
 * See ipc/named_pipes.h for the registry contract and the
 * syscall.h ABI block for the argument layout.
 */

namespace duetos::subsystems::win32
{

void DoNamedPipeCreate(arch::TrapFrame* frame);
void DoNamedPipeOpen(arch::TrapFrame* frame);

/// What an open of this name in the caller's scope would find. The name is a
/// user pointer; the check does not connect.
ipc::NamedPipeAvailability NamedPipeQueryForProcess(core::Process* proc, u64 user_name, u64 name_len);

} // namespace duetos::subsystems::win32
