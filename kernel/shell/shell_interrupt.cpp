/*
 * DuetOS - Ctrl+C for shell commands: see shell_interrupt.h.
 */

#include "shell/shell_interrupt.h"

#include "drivers/video/console.h"
#include "sched/sched.h"
#include "shell/shell.h"
#include "shell/shell_depth.h"
#include "shell/shell_internal.h"

namespace duetos::core
{

namespace
{

using shell::internal::g_interrupt;

struct Reader
{
    u64 task_id;
    ShellInterruptPollFn poll; // stored last: once it is set, task_id is valid
    bool in_line;              // this and `stopped`: the registered task only
    bool stopped;
};

constexpr u32 kMaxReaders = 2; // the keyboard reader and the COM1 pump
constinit Reader g_readers[kMaxReaders] = {};
constinit u32 g_reader_count = 0;

Reader* ReaderOfThisTask()
{
    const u32 count = __atomic_load_n(&g_reader_count, __ATOMIC_ACQUIRE);
    if (count == 0)
        return nullptr;
    const u64 self = sched::CurrentTaskId();
    for (u32 i = 0; i < count && i < kMaxReaders; ++i)
    {
        Reader& r = g_readers[i];
        if (__atomic_load_n(&r.poll, __ATOMIC_ACQUIRE) != nullptr && r.task_id == self)
            return &r;
    }
    return nullptr;
}

} // namespace

bool ShellInterruptRegisterReader(ShellInterruptPollFn poll)
{
    const u32 slot = __atomic_fetch_add(&g_reader_count, 1u, __ATOMIC_ACQ_REL);
    if (slot >= kMaxReaders)
        return false;
    g_readers[slot].task_id = sched::CurrentTaskId();
    __atomic_store_n(&g_readers[slot].poll, poll, __ATOMIC_RELEASE);
    return true;
}

void ShellInterruptLineBegin()
{
    __atomic_store_n(&g_interrupt, false, __ATOMIC_RELAXED);
    if (Reader* r = ReaderOfThisTask(); r != nullptr)
    {
        r->in_line = true;
        r->stopped = false;
    }
}

void ShellInterruptLineEnd()
{
    if (Reader* r = ReaderOfThisTask(); r != nullptr)
    {
        r->in_line = false;
        r->stopped = false;
    }
}

void ShellInterruptTaken()
{
    if (Reader* r = ReaderOfThisTask(); r != nullptr)
        r->stopped = false;
}

void ShellInterrupt()
{
    __atomic_store_n(&g_interrupt, true, __ATOMIC_RELAXED);
}

bool ShellInterruptRequested()
{
    // A remote session that stopped or lost its peer ends every polling loop.
    if (shell::internal::ShellChainStopRequested())
        return true;
    Reader* const r = ReaderOfThisTask();
    if (r != nullptr && r->stopped)
        return true;
    // The load first: this runs once per loop pass of every command.
    const bool hit = (__atomic_load_n(&g_interrupt, __ATOMIC_RELAXED) &&
                      __atomic_exchange_n(&g_interrupt, false, __ATOMIC_RELAXED)) ||
                     (r != nullptr && r->poll());
    if (hit && r != nullptr && r->in_line)
        r->stopped = true;
    return hit;
}

namespace shell::internal
{

bool ShellStopRequested()
{
    // A remote session that stopped or closed: nothing to print "^C" to.
    if (ShellChainStopRequested())
    {
        ShellSetExit(130);
        return true;
    }
    if (!ShellInterruptRequested())
        return false;
    drivers::video::ConsoleWriteln("^C");
    ShellSetExit(130); // 128 + SIGINT, as for an interrupted program
    return true;
}

} // namespace shell::internal

} // namespace duetos::core
