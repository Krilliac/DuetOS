// Hosted contract for kernel32 CreateProcess executable-token extraction.
// The production helper is header-only so these tests exercise the exact code
// compiled into kernel32.dll rather than a restated parser.

#include "host_test_helper.h"

#include "../../userland/libs/kernel32/createprocess_cmdline.h"
#include "subsystems/win32/proc_env.h"
#include "time/tick.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <vector>

// proc_env.cpp also contains the KUSER_SHARED_DATA clock initializer.
namespace duetos::time
{
u64 TickCount()
{
    return 0;
}
u64 BoottimeOffsetNs() // the KUSD tick count includes S3 sleep (L21a)
{
    return 0;
}
} // namespace duetos::time

namespace
{

using namespace duetos_host_test;

void ExpectA(const char* application, const char* command_line, const char* expected)
{
    char path[128] = {};
    EXPECT_TRUE(Win32ExtractCreateProcessExecutableA(application, command_line, path, sizeof(path)));
    EXPECT_STREQ(path, expected);
}

void ExpectW(const unsigned short* application, const unsigned short* command_line, const char* expected)
{
    char path[128] = {};
    EXPECT_TRUE(Win32ExtractCreateProcessExecutableW(application, command_line, path, sizeof(path)));
    EXPECT_STREQ(path, expected);
}

using namespace duetos;
using namespace duetos::win32;

struct GuardedPage
{
    alignas(4096) std::array<u8, 4096> before, page, after;

    u64 Read(u64 offset, unsigned bytes = 8) const
    {
        u64 result = 0;
        for (unsigned i = 0; i < bytes; ++i)
            result |= u64(page[offset + i]) << (8 * i);
        return result;
    }

    // Translate guest VAs only after checking the entire expected extent,
    // including the terminator. Never follow an unchecked pointer on the host.
    bool Fits(u64 va, size_t bytes) const
    {
        return va >= kProcEnvVa && bytes <= page.size() && va - kProcEnvVa <= page.size() - bytes;
    }

    void ExpectString(u64 va, const std::string& want, unsigned width) const
    {
        const bool fits = Fits(va, (want.size() + 1) * width);
        EXPECT_TRUE(fits);
        if (!fits)
            return;
        for (size_t i = 0; i <= want.size(); ++i)
            EXPECT_EQ(Read(va - kProcEnvVa + i * width, width), static_cast<u8>(want.c_str()[i]));
    }

    void ExpectArgs(u64 slot, const std::vector<std::string>& args, unsigned width) const
    {
        const u64 va = Read(slot);
        const bool fits = Fits(va, 8 * (args.size() + 1));
        EXPECT_TRUE(fits);
        if (!fits)
            return;
        const auto off = va - kProcEnvVa;
        for (size_t i = 0; i < args.size(); ++i)
            ExpectString(Read(off + 8 * i), args[i], width);
        EXPECT_EQ(Read(off + 8 * args.size()), 0u);
    }
};

void CheckProcessEnv(const char* cmd, const std::vector<std::string>& args)
{
    GuardedPage frame{};
    frame.before.fill(0xa5);
    frame.after.fill(0x5a);
    std::fill(frame.page.begin() + kProcEnvPoolOff, frame.page.end(), u8{0xcc});
    constexpr u64 module = 0x0000000140000000ull;
    const char* program = "prog.exe";
    const std::string line = cmd == nullptr ? program : cmd;
    Win32ProcEnvPopulate(frame.page.data(), program, module, cmd);
    EXPECT_EQ(frame.Read(kProcEnvModuleBaseOff), module);
    EXPECT_EQ(frame.Read(kProcEnvArgcOff, 4), args.size());
    frame.ExpectArgs(kProcEnvArgvPtrOff, args, 1);
    frame.ExpectArgs(kProcEnvWargvPtrOff, args, 2);
    frame.ExpectString(frame.Read(kProcEnvAcmdlnPtrOff), line, 1);
    frame.ExpectString(frame.Read(kProcEnvWcmdlnPtrOff), line, 2);
    if (line.size() <= 63)
    {
        EXPECT_EQ(frame.Read(kProcEnvWcmdlnPtrOff), kProcEnvVa + kProcEnvCmdlineWOff);
        EXPECT_EQ(frame.Read(kProcEnvAcmdlnPtrOff), kProcEnvVa + kProcEnvCmdlineAOff);
    }
    frame.ExpectString(kProcEnvVa + kProcEnvStringOff, program, 1);
    frame.ExpectString(kProcEnvVa + kProcEnvCmdlineWOff, line.substr(0, 63), 2);
    frame.ExpectString(kProcEnvVa + kProcEnvCmdlineAOff, line.substr(0, 127), 1);
    EXPECT_EQ(frame.Read(kProcEnvEnvBlockWOff, 4), 0u);
    EXPECT_TRUE(std::all_of(frame.before.begin(), frame.before.end(), [](u8 b) { return b == 0xa5; }));
    EXPECT_TRUE(std::all_of(frame.after.begin(), frame.after.end(), [](u8 b) { return b == 0x5a; }));
}

void TestProcessEnv()
{
    CheckProcessEnv(nullptr, {"prog.exe"});
    CheckProcessEnv(R"("C:\Program Files\app.exe" /x "say \"hello\"" "" tail)",
                    {R"(C:\Program Files\app.exe)", "/x", "say \"hello\"", "", "tail"});
    for (const size_t length : {63u, 64u, 127u, 128u})
    {
        const std::string arg(length - 9, 'q');
        CheckProcessEnv(("prog.exe " + arg).c_str(), {"prog.exe", arg});
    }

    // Both full command lines fit. Only the first two 50-character
    // arguments fit beside them as narrow/wide pairs in the shared pool.
    const std::string a(50, 'a'), b(50, 'b'), c(50, 'c');
    const std::string long_line = "prog.exe " + a + " " + b + " " + c + " " + c + " " + c;
    CheckProcessEnv(long_line.c_str(), {"prog.exe", a, b});

    std::vector<std::string> capped_args{"prog.exe"};
    std::string many = "prog.exe";
    for (size_t i = 1; i < kProcEnvMaxArgs + 2; ++i)
    {
        many += " x";
        if (i < kProcEnvMaxArgs)
            capped_args.emplace_back("x");
    }
    CheckProcessEnv(many.c_str(), capped_args);
}

} // namespace

int main()
{
    using namespace duetos_host_test;

    ExpectA("explicit.exe", nullptr, "explicit.exe");
    ExpectA("explicit.exe", "other.exe --flag", "explicit.exe");
    ExpectA(nullptr, "prog.exe --flag", "prog.exe");
    ExpectA(nullptr, " \t\r\n\v\fprog.exe --flag", "prog.exe");
    ExpectA(nullptr, "\"C:\\Program Files\\app.exe\" /x", "C:\\Program Files\\app.exe");
    ExpectA(nullptr, "/disk/0/app.exe arg-one arg-two", "/disk/0/app.exe");

    static const unsigned short kWideExplicit[] = {'C', ':', '\\', 'a', 'p', 'p', '.', 'e', 'x', 'e', 0};
    static const unsigned short kWideOther[] = {'o', 't', 'h', 'e', 'r', '.', 'e', 'x', 'e', ' ', 'x', 0};
    static const unsigned short kWideQuoted[] = {' ', '\"', 'C', ':', '\\', 'P', 'r', 'o',  'g', 'r', 'a',
                                                 'm', ' ',  'F', 'i', 'l',  'e', 's', '\\', 'a', 'p', 'p',
                                                 '.', 'e',  'x', 'e', '\"', ' ', '/', 'x',  0};
    ExpectW(kWideExplicit, kWideOther, "C:\\app.exe");
    ExpectW(nullptr, kWideQuoted, "C:\\Program Files\\app.exe");

    char path[128] = {'X', 0};
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableA(nullptr, nullptr, path, sizeof(path)));
    EXPECT_STREQ(path, "");
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableA(nullptr, "", path, sizeof(path)));
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableA(nullptr, "   \t", path, sizeof(path)));
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableA(nullptr, "\"unterminated path", path, sizeof(path)));
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableA(nullptr, "\"\" argument", path, sizeof(path)));
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableA("", "other.exe", path, sizeof(path)));
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableA("app.exe", nullptr, nullptr, sizeof(path)));
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableA("app.exe", nullptr, path, 0));

    std::string max_path(127, 'a');
    ExpectA(max_path.c_str(), nullptr, max_path.c_str());
    std::string oversized(128, 'b');
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableA(oversized.c_str(), nullptr, path, sizeof(path)));
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableA(nullptr, (oversized + " arg").c_str(), path, sizeof(path)));

    unsigned short wide_max[128] = {};
    for (unsigned i = 0; i < 127; ++i)
        wide_max[i] = 'w';
    EXPECT_TRUE(Win32ExtractCreateProcessExecutableW(wide_max, nullptr, path, sizeof(path)));
    EXPECT_EQ(std::strlen(path), static_cast<size_t>(127));

    unsigned short wide_oversized[129] = {};
    for (unsigned i = 0; i < 128; ++i)
        wide_oversized[i] = 'z';
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableW(wide_oversized, nullptr, path, sizeof(path)));

    static const unsigned short kWideNonAscii[] = {'C', ':', '\\', 0x00E9, '.', 'e', 'x', 'e', 0};
    static const unsigned short kWideSurrogate[] = {'C', ':', '\\', 0xD800, 0};
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableW(kWideNonAscii, nullptr, path, sizeof(path)));
    EXPECT_FALSE(Win32ExtractCreateProcessExecutableW(kWideSurrogate, nullptr, path, sizeof(path)));

    TestProcessEnv();
    return finish_main("test_createprocess_cmdline");
}
