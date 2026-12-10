#include "arch/arch_serial.h"
#include "log/klog.h"
#include "util/build_config.h"

/*
 * DuetOS - AArch64 klog backend (bring-up tier).
 *
 * Implements the emit half of the arch-neutral klog API (log/klog.h:
 * Log / LogWithValue / LogWithString / LogWith2Values and the runtime
 * threshold) straight onto the PL011 console, in the same
 * "[I] subsys : message" shape as the x86_64 backend so serial-log greps
 * are shared. Not provided yet (x86_64 log/klog.cpp depends on HPET/RTC
 * time stamps, the scheduler and the kernel heap): the log ring, tee/line
 * sinks, per-area masks, wall-clock prefixes and metrics. Arch-neutral TUs
 * that use those fail to link on aarch64 rather than silently dropping
 * output.
 *
 * Context: safe from any context (each record is one SerialLineGuard:
 * IRQs masked for the line). No allocation.
 */

namespace duetos::core
{

namespace
{

LogLevel g_threshold = static_cast<LogLevel>(kKlogDefaultLevel);

const char* LevelTag(LogLevel level)
{
    switch (level)
    {
    case LogLevel::Trace:
        return "[T] ";
    case LogLevel::Debug:
        return "[D] ";
    case LogLevel::Info:
        return "[I] ";
    case LogLevel::Warn:
        return "[W] ";
    case LogLevel::Error:
        return "[E] ";
    case LogLevel::Critical:
        return "[C] ";
    default:
        return "[?] ";
    }
}

bool Enabled(LogLevel level)
{
    return static_cast<u8>(level) >= static_cast<u8>(g_threshold) &&
           static_cast<u8>(level) >= static_cast<u8>(kKlogMinLevel);
}

void Head(LogLevel level, const char* subsystem, const char* message)
{
    arch::SerialWrite(LevelTag(level));
    arch::SerialWrite(subsystem != nullptr ? subsystem : "<null-subsys>");
    arch::SerialWrite(" : ");
    arch::SerialWrite(message != nullptr ? message : "<null-msg>");
}

void Tail(const char* file, u32 line)
{
    if (file != nullptr)
    {
        arch::SerialWrite("   at ");
        arch::SerialWrite(file);
        arch::SerialWrite(":");
        char buf[10];
        u32 n = 0;
        do
        {
            buf[n++] = static_cast<char>('0' + (line % 10u));
            line /= 10u;
        } while (line != 0u && n < sizeof(buf));
        while (n > 0u)
        {
            arch::SerialWriteByte(static_cast<u8>(buf[--n]));
        }
    }
    arch::SerialWrite("\n");
}

} // namespace

void SetLogThreshold(LogLevel level)
{
    g_threshold = level;
}

LogLevel GetLogThreshold()
{
    return g_threshold;
}

void Log(LogLevel level, const char* subsystem, const char* message, const char* file, u32 line)
{
    if (!Enabled(level))
    {
        return;
    }
    arch::SerialLineGuard guard;
    Head(level, subsystem, message);
    Tail(file, line);
}

void LogWithValue(LogLevel level, const char* subsystem, const char* message, u64 value, const char* file, u32 line)
{
    if (!Enabled(level))
    {
        return;
    }
    arch::SerialLineGuard guard;
    Head(level, subsystem, message);
    arch::SerialWrite("   val=");
    arch::SerialWriteHex(value);
    Tail(file, line);
}

void LogWithString(LogLevel level, const char* subsystem, const char* message, const char* label, const char* value_str,
                   const char* file, u32 line)
{
    if (!Enabled(level))
    {
        return;
    }
    arch::SerialLineGuard guard;
    Head(level, subsystem, message);
    arch::SerialWrite("   ");
    arch::SerialWrite(label != nullptr ? label : "str");
    arch::SerialWrite("=\"");
    arch::SerialWrite(value_str != nullptr ? value_str : "<null>");
    arch::SerialWrite("\"");
    Tail(file, line);
}

void LogWith2Values(LogLevel level, const char* subsystem, const char* message, const char* a_label, u64 a_value,
                    const char* b_label, u64 b_value, const char* file, u32 line)
{
    if (!Enabled(level))
    {
        return;
    }
    arch::SerialLineGuard guard;
    Head(level, subsystem, message);
    arch::SerialWrite("   ");
    arch::SerialWrite(a_label != nullptr ? a_label : "a");
    arch::SerialWrite("=");
    arch::SerialWriteHex(a_value);
    arch::SerialWrite("   ");
    arch::SerialWrite(b_label != nullptr ? b_label : "b");
    arch::SerialWrite("=");
    arch::SerialWriteHex(b_value);
    Tail(file, line);
}

} // namespace duetos::core
