#include "diag/panic_wait.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"

namespace duetos::diag
{

namespace
{

// Latched once at boot. Read on every panic. No locking — the
// boot-time write happens before any other CPU is online, and
// readers only see false→true transitions (the boot value is
// false, set-from-cmdline never clears it).
constinit bool g_panic_wait_armed = false;

} // namespace

void PanicWaitInitFromCmdline(const char* cmdline)
{
    if (cmdline == nullptr)
        return;
    // CmdlineMatches looks for "panic_wait=gdb" as a whitespace-
    // delimited token. Any other value (`panic_wait=none`,
    // `panic_wait=halt`) leaves the gate disarmed.
    if (::duetos::core::CmdlineMatches(cmdline, "panic_wait", "gdb"))
        g_panic_wait_armed = true;
}

bool PanicWaitArmed()
{
    return g_panic_wait_armed;
}

void PanicWaitForDebugger()
{
    // Already in panic-mode serial by the time we get here, but
    // ensure it — if a caller routed straight to us bypassing
    // the standard Panic body, the serial port is still in its
    // normal IRQ-driven mode and we'd deadlock on the first
    // write.
    ::duetos::arch::SerialEnterPanicMode();
    ::duetos::arch::SerialWrite("[panic-wait] armed; halted for GDB stub attach (default :1234)\n");
    ::duetos::arch::SerialWrite("[panic-wait] connect: gdb -ex 'target remote :1234' build/.../duetos-kernel.elf\n");

    // INT3 once so an attached GDB sees a clean break. The
    // kernel's own stub (DUETOS_GDB_SERVER) waits in there for a
    // debugger. Without a stub the kernel's #BP handler logs
    // one "[trap] ... (recoverable)" line and returns. Either way
    // the caller ends the panic: it waits for the key that the
    // panic screen asks for, with interrupts off, and a debugger
    // can still attach there.
    asm volatile("int3");
}

} // namespace duetos::diag
