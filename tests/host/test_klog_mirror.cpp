// test_klog_mirror.cpp -- hosted regression test for the klog text mirror
// and its virtio-console wiring (drivers-misc:virtio-console-klog).
//
// virtio-console had a working TX path but nothing fed it: VirtioConsoleWrite
// carried a GAP ("no in-kernel caller yet"). The fix adds core::SetLogMirror
// (one non-blocking hook klog calls with every assembled line) and has the
// console queue lines into a FIFO its RX worker drains to port 0.
//
//   1. klog's real EmitTeeLine (extracted verbatim from kernel/log/klog.cpp)
//      hands the mirror exactly one assembled line per record, even when no
//      tee and no line sink are installed, and with no level floor of its
//      own (the runtime level filter runs before EmitTeeLine).
//   2. A null mirror is never called.
//   3. Source pins for paths that need a live device: Quiesce unhooks klog
//      before the worker is retired, the RX worker drains the mirror, the
//      probe installs it only once the worker runs, and `virtcon=off` keeps
//      it off.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"

#include <fstream>
#include <sstream>
#include <string>
#include <vector>

using namespace duetos_host_test;
using duetos::u32;
using duetos::u8;

namespace duetos::core
{
namespace
{
// The statics EmitTeeLine reads (klog.cpp's anonymous namespace). The mirror
// type is spelled locally so this target also builds against a klog.h that
// predates SetLogMirror (the RED proof).
using LogMirror = void (*)(const char* line, u32 line_len);
LogTee g_tee = nullptr;
LogLineSink g_line_sink = nullptr;
u8 g_line_sink_min_level = static_cast<u8>(LogLevel::Info);
LogMirror g_log_mirror = nullptr;

#include "klm_emit_tee_line.inc"

void TestEmit(LogLevel level, const char* const* parts, u32 n)
{
    EmitTeeLine(level, LogArea::General, parts, n);
}
void TestSetMirror(LogMirror m)
{
    g_log_mirror = m;
}
void TestSetLineSink(LogLineSink s, LogLevel min_level)
{
    g_line_sink = s;
    g_line_sink_min_level = static_cast<u8>(min_level);
}
} // namespace
} // namespace duetos::core

namespace
{

std::vector<std::string> g_mirrored;
std::vector<std::string> g_sunk;

void CaptureMirror(const char* line, u32 len)
{
    g_mirrored.emplace_back(line, len);
}

void CaptureSink(duetos::core::LogLevel, duetos::core::LogArea, const char* line, u32 len)
{
    g_sunk.emplace_back(line, len);
}

std::string ReadKernel(const char* rel)
{
    std::ifstream in(std::string(DUETOS_KERNEL_DIR) + "/" + rel, std::ios::binary);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Body of the function whose signature line starts with `signature`, up to
// the first closing brace in column 0.
std::string FunctionBody(const std::string& src, const std::string& signature)
{
    const size_t start = src.find("\n" + signature);
    if (start == std::string::npos)
        return std::string();
    const size_t end = src.find("\n}\n", start);
    if (end == std::string::npos)
        return std::string();
    return src.substr(start, end - start);
}

void TestMirrorGetsOneAssembledLine()
{
    using duetos::core::LogLevel;
    g_mirrored.clear();
    duetos::core::TestSetMirror(&CaptureMirror);
    duetos::core::TestSetLineSink(nullptr, LogLevel::Info);
    const char* parts[] = {"[I] ", "drivers/virtio/console", " : ", "klog mirror active on port 0", "\n"};
    duetos::core::TestEmit(LogLevel::Info, parts, 5u);
    EXPECT_EQ(g_mirrored.size(), static_cast<size_t>(1));
    if (!g_mirrored.empty())
        EXPECT_TRUE(g_mirrored[0] == "[I] drivers/virtio/console : klog mirror active on port 0\n");
    duetos::core::TestSetMirror(nullptr);
}

void TestMirrorHasNoLevelFloorOfItsOwn()
{
    using duetos::core::LogLevel;
    g_mirrored.clear();
    g_sunk.clear();
    duetos::core::TestSetMirror(&CaptureMirror);
    duetos::core::TestSetLineSink(&CaptureSink, LogLevel::Info);
    const char* parts[] = {"[D] ", "sched", " : ", "tick", "\n"};
    duetos::core::TestEmit(LogLevel::Debug, parts, 5u);
    EXPECT_EQ(g_sunk.size(), static_cast<size_t>(0));     // below the line sink's floor
    EXPECT_EQ(g_mirrored.size(), static_cast<size_t>(1)); // the mirror follows the runtime filter only
    duetos::core::TestSetLineSink(nullptr, LogLevel::Info);
    duetos::core::TestSetMirror(nullptr);
}

void TestNullMirrorIsNotCalled()
{
    using duetos::core::LogLevel;
    g_mirrored.clear();
    duetos::core::TestSetMirror(nullptr);
    const char* parts[] = {"[W] ", "x", " : ", "y", "\n"};
    duetos::core::TestEmit(LogLevel::Warn, parts, 5u);
    EXPECT_EQ(g_mirrored.size(), static_cast<size_t>(0));
}

void TestKlogDeclaresMirrorApi()
{
    const std::string h = ReadKernel("log/klog.h");
    EXPECT_TRUE(h.find("using LogMirror = void (*)(const char* line, u32 line_len);") != std::string::npos);
    EXPECT_TRUE(h.find("void SetLogMirror(LogMirror mirror);") != std::string::npos);
}

void TestConsoleWiringPins()
{
    const std::string src = ReadKernel("drivers/virtio/virtio_console.cpp");

    // Quiesce unhooks klog before it retires the worker or frees anything.
    const std::string quiesce = FunctionBody(src, "void VirtioConsoleQuiesce(");
    const size_t unhook = quiesce.find("KlogMirrorUninstall();");
    EXPECT_TRUE(unhook != std::string::npos && unhook < quiesce.find("DriverWorkerLeaseRequestRetire") &&
                unhook < quiesce.find("VirtioPciParkUnclaimed"));

    // The RX worker is the drainer.
    const std::string worker = FunctionBody(src, "void VirtioConsoleRxEntry(");
    EXPECT_TRUE(worker.find("KlogMirrorDrain();") != std::string::npos);

    // The probe installs the mirror only once the worker runs.
    const std::string probe = FunctionBody(src, "bool VirtioConsoleProbe(");
    const size_t spawn = probe.find("SchedCreate(VirtioConsoleRxEntry");
    const size_t install = probe.find("KlogMirrorInstall();");
    EXPECT_TRUE(spawn != std::string::npos && install != std::string::npos && spawn < install);
    EXPECT_TRUE(probe.find("if (worker_running)\n        KlogMirrorInstall();") != std::string::npos);

    // virtcon=off keeps it off; the hook only copies into the FIFO.
    const std::string inst = FunctionBody(src, "void KlogMirrorInstall(");
    EXPECT_TRUE(inst.find("\"virtcon\", \"off\"") != std::string::npos);
    EXPECT_TRUE(inst.find("SetLogMirror(&KlogMirrorPush)") != std::string::npos);
    const std::string push = FunctionBody(src, "void KlogMirrorPush(");
    EXPECT_TRUE(push.find("mirror::TryPush(g_klog_mirror, line, len)") != std::string::npos);
    EXPECT_TRUE(push.find("SpinLock") == std::string::npos && push.find("VirtioConsoleWrite") == std::string::npos);

    // The old "no in-kernel caller" GAP is gone.
    EXPECT_TRUE(src.find("GAP: no in-kernel caller yet") == std::string::npos);
}

} // namespace

int main()
{
    TestMirrorGetsOneAssembledLine();
    TestMirrorHasNoLevelFloorOfItsOwn();
    TestNullMirrorIsNotCalled();
    TestKlogDeclaresMirrorApi();
    TestConsoleWiringPins();
    return finish_main("klog_mirror");
}
