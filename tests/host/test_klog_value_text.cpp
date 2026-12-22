// test_klog_value_text.cpp - hosted test of the text value in klog's records
// (kernel/log/klog.cpp LogWithString, LogAWithString and EmitTeeLine, the real
// bodies).
//
// Many callers pass a name that a program or a disk chose: a DLL name from an
// import table, a file name, a task name. Written raw, a line break in it ends
// the record and starts a forged one, a double quote ends its field, and an
// escape byte reaches the terminal. The value must come out sanitized on the
// serial port and on every secondary sink; the record's own parts must not
// change.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"

#include <string>

namespace
{
std::string g_serial;
std::string g_mirrored;
unsigned g_mirror_calls = 0;
} // namespace

namespace duetos::arch
{
void SerialWrite(const char* str)
{
    g_serial += str;
}
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::core
{
namespace
{
LogTee g_tee = nullptr;
LogLineSink g_line_sink = nullptr;
u8 g_line_sink_min_level = static_cast<u8>(LogLevel::Info);
LogMirror g_log_mirror = nullptr;

bool LevelAndAreaEnabled(LogLevel, LogArea)
{
    return true;
}
LogArea AreaFromSubsystemImpl(const char*)
{
    return LogArea::General;
}
const char* LevelTag(LogLevel)
{
    return "[W] ";
}
void WriteTimestampPrefix() {}
void OpenColor(LogLevel) {}
void CloseColor(LogLevel) {}
void WriteAtLocation(const char*, u32) {}
void PushEntry(LogLevel, const char*, const char*, u64, bool, const char*, u32) {}
void PostEmit() {}

#include "kvt_emit_tee_line.inc"
#include "kvt_emit_tee_line_n.inc"
} // namespace

#include "kvt_log_with_string.inc"
#include "kvt_log_a_with_string.inc"

void Mirror(const char* line, u32 len)
{
    ++g_mirror_calls;
    g_mirrored.append(line, len);
}
void Capture(bool on)
{
    g_log_mirror = on ? &Mirror : nullptr;
    g_serial.clear();
    g_mirrored.clear();
    g_mirror_calls = 0;
}
} // namespace duetos::core

namespace
{
using duetos::core::LogArea;
using duetos::core::LogLevel;

constexpr const char* kHostile = "a\"\n[E] mm : forged\r\x1b[0m\x7f\xc3\xa9";
constexpr const char* kCleaned = "a'?[E] mm : forged??[0m???";

void TestHostileValueOnSerial()
{
    duetos::core::Capture(true);
    duetos::core::LogWithString(LogLevel::Warn, "pe", "missing DLL", "name", kHostile);
    EXPECT_TRUE(g_serial == std::string("[W] pe : missing DLL   name=\"") + kCleaned + "\"\n");

    duetos::core::Capture(true);
    duetos::core::LogAWithString(LogLevel::Warn, LogArea::General, "pe", "missing DLL", "name", kHostile);
    EXPECT_TRUE(g_serial == std::string("[W] pe : missing DLL   name=\"") + kCleaned + "\"\n");
}

void TestHostileValueOnTheOtherSinks()
{
    duetos::core::Capture(true);
    duetos::core::LogWithString(LogLevel::Warn, "pe", "missing DLL", "name", kHostile);
    EXPECT_EQ(g_mirror_calls, 1u);
    EXPECT_TRUE(g_mirrored == std::string("[W] pe : missing DLL name=") + kCleaned + "\n");
}

// A value longer than the 384-byte record still ends the record with one line
// break, and none of its own bytes can be another.
void TestLongHostileValueKeepsOneLine()
{
    duetos::core::Capture(true);
    const std::string longValue(1000, '\n');
    duetos::core::LogWithString(LogLevel::Warn, "pe", "missing DLL", "name", longValue.c_str());
    EXPECT_EQ(g_mirrored.size(), 383u);
    EXPECT_EQ(g_mirrored.find('\n'), g_mirrored.size() - 1);
    EXPECT_EQ(g_serial.find('\n'), g_serial.size() - 1);
    EXPECT_TRUE(g_serial.find(std::string(1000, '?') + "\"\n") != std::string::npos);
}

// Plain values and the record's own parts, which may hold UTF-8, stay as they are.
void TestPlainTextIsUntouched()
{
    duetos::core::Capture(true);
    duetos::core::LogWithString(LogLevel::Warn, "fs", "mount \xe2\x80\x94 ready", "path", "/disk/0/My File~1.txt");
    EXPECT_TRUE(g_serial == "[W] fs : mount \xe2\x80\x94 ready   path=\"/disk/0/My File~1.txt\"\n");
    EXPECT_TRUE(g_mirrored == "[W] fs : mount \xe2\x80\x94 ready path=/disk/0/My File~1.txt\n");

    duetos::core::Capture(true);
    duetos::core::LogWithString(LogLevel::Warn, "fs", "mount", "path", nullptr);
    EXPECT_TRUE(g_serial == "[W] fs : mount   path=\"<null-value>\"\n");
}
} // namespace

int main()
{
    TestHostileValueOnSerial();
    TestHostileValueOnTheOtherSinks();
    TestLongHostileValueKeepsOneLine();
    TestPlainTextIsUntouched();
    return ::duetos_host_test::finish_main("klog_value_text");
}
