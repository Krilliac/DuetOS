// w2p: one RFLAGS allow-list (arch/x86_64/user_rflags.h) for every path that
// hands a user- or operator-chosen RFLAGS value to iretq: the Linux
// rt_sigreturn restore, SYS_THREAD_SET_CONTEXT and the debugger's register
// write. SYS_THREAD_SET_CONTEXT and the debugger used a clear-list (IF on;
// IOPL, NT, TF off) that let AC, VM and ID through. RF is allowed (Linux's
// FIX_EFLAGS keeps it): the debugger sets it on an execute-breakpoint stop so
// the resume does not re-fire the breakpoint, and its register write carries
// the stopped frame's RF over an operator edit.
//
// (1) The helper's semantics bit by bit. (2) A source check that each of the
// three sites calls the shared helper and that no hand-rolled clear-list or
// private mask survives there.
#include "host_test_helper.h"

#include "arch/x86_64/user_rflags.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>

namespace
{
using duetos::u64;
using duetos::arch::SanitizeUserRflags;

constexpr u64 kCf = 1ULL << 0;
constexpr u64 kReserved1 = 1ULL << 1;
constexpr u64 kPf = 1ULL << 2;
constexpr u64 kAf = 1ULL << 4;
constexpr u64 kZf = 1ULL << 6;
constexpr u64 kSf = 1ULL << 7;
constexpr u64 kTf = 1ULL << 8;
constexpr u64 kIf = 1ULL << 9;
constexpr u64 kDf = 1ULL << 10;
constexpr u64 kOf = 1ULL << 11;
constexpr u64 kIopl = 3ULL << 12;
constexpr u64 kNt = 1ULL << 14;
constexpr u64 kRf = 1ULL << 16;
constexpr u64 kVm = 1ULL << 17;
constexpr u64 kAc = 1ULL << 18;
constexpr u64 kVif = 1ULL << 19;
constexpr u64 kVip = 1ULL << 20;
constexpr u64 kId = 1ULL << 21;

static_assert(SanitizeUserRflags(0) == (kReserved1 | kIf));
static_assert(SanitizeUserRflags(~0ULL) == (kCf | kReserved1 | kPf | kAf | kZf | kSf | kIf | kDf | kOf | kRf));
static_assert(duetos::arch::kRflagsRf == kRf);

void CheckSemantics()
{
    const u64 arithmetic = kCf | kPf | kAf | kZf | kSf | kDf | kOf;
    EXPECT_EQ(SanitizeUserRflags(arithmetic), arithmetic | kReserved1 | kIf);

    // RF survives (one-shot instruction-breakpoint suppression).
    EXPECT_EQ(SanitizeUserRflags(kRf | kZf), kRf | kZf | kReserved1 | kIf);

    const u64 forbidden[] = {kTf, kIopl, kNt, kVm, kAc, kVif, kVip, kId, 1ULL << 63, 1ULL << 22};
    for (const u64 bit : forbidden)
    {
        EXPECT_EQ(SanitizeUserRflags(bit) & bit, 0u);
        EXPECT_EQ(SanitizeUserRflags(bit | kZf), kZf | kReserved1 | kIf);
    }
    // IF is forced on even when the caller cleared it.
    EXPECT_TRUE((SanitizeUserRflags(kCf) & kIf) != 0);
}

std::string ReadKernelFile(const char* rel)
{
    const std::string path = std::string(W2P_KERNEL_DIR) + "/" + rel;
    std::ifstream in(path, std::ios::binary);
    EXPECT_TRUE(in.good());
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// The text between `start` and the first `end` after it (the site's scope).
std::string Between(const std::string& src, const char* start, const char* end)
{
    const auto a = src.find(start);
    EXPECT_TRUE(a != std::string::npos);
    if (a == std::string::npos)
    {
        return {};
    }
    const auto b = src.find(end, a);
    EXPECT_TRUE(b != std::string::npos);
    return src.substr(a, (b == std::string::npos ? src.size() : b) - a);
}

void CheckSite(const char* file, const char* start, const char* end, const char* call)
{
    const std::string src = ReadKernelFile(file);
    EXPECT_TRUE(src.find("#include \"arch/x86_64/user_rflags.h\"") != std::string::npos);
    const std::string site = Between(src, start, end);
    if (site.find(call) == std::string::npos)
    {
        std::fprintf(stderr, "%s: shared allow-list call missing\n", file);
        EXPECT_TRUE(false);
    }
    const char* banned[] = {"kRflagsIoplMask", "kRflagsTf", "kRflagsNt", "0x0CD5", "kUserFlagsMask"};
    for (const char* b : banned)
    {
        if (site.find(b) != std::string::npos)
        {
            std::fprintf(stderr, "%s: private RFLAGS mask '%s' survives\n", file, b);
            EXPECT_TRUE(false);
        }
    }
}

void CheckSites()
{
    CheckSite("syscall/syscall.cpp", "if (want_control)", "SchedWriteUserTrapFrameByTid",
              "task_frame.rflags = arch::SanitizeUserRflags(");
    CheckSite("debug/breakpoints.cpp", "tf->rsp = in->rsp;",
              "tf->cs =", "tf->rflags = arch::SanitizeUserRflags(requested | carried_rf)");
    // The stopped frame's RF is carried only while the operator leaves RIP
    // where the stop happened; a moved RIP clears RF (and drops any RF the
    // operator passed) so an execute breakpoint at the new RIP fires.
    {
        const std::string site = Between(ReadKernelFile("debug/breakpoints.cpp"), "tf->rsp = in->rsp;", "tf->cs =");
        EXPECT_TRUE(site.find("(tf->rip == stopped_rip) ? (tf->rflags & arch::kRflagsRf) : 0") != std::string::npos);
        EXPECT_TRUE(site.find("(tf->rip == stopped_rip) ? in->rflags : (in->rflags & ~arch::kRflagsRf)") !=
                    std::string::npos);
    }
    CheckSite("subsystems/linux/signal_deliver.cpp", "saved_rflags is fully attacker-controlled",
              "frame->rsp = stage.saved_rsp;", "frame->rflags = arch::SanitizeUserRflags(stage.saved_rflags)");
}
} // namespace

int main()
{
    CheckSemantics();
    CheckSites();
    return duetos_host_test::finish_main("user_rflags_w2p");
}
