// Security guard: one load of a streamed PE, from the first question to the
// names its import tables were bound with (kernel/security/guard.cpp).
//
// The guard is asked before the image is mapped, with the names in the file,
// and once more when the loader bound an injection-family name that the file
// did not show. "Allow always" answers the question on the screen: given to
// the first one it must not answer the second, nor be stored for the next
// start when the second is refused. A program with a stored exception, or a
// guard that is off, needs no look at the import tables.
//
// The gate, the import check, the digest and the prompt's bookkeeping are the
// real functions; the prompt itself, the event ring and the store are doubles.
#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "mm/kheap.h"
#include "security/event_ring.h"
#include "security/guard.h"
#include "security/guard_boot_policy.h"
#include "security/guard_image_digest.h"
#include "security/guard_pe_imports.h"
#include "security/guard_preauth.h"
#include "security/ir_runbook.h"
#include "sync/spinlock.h"
#include "util/string.h"

#include <cstdlib>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
std::string g_out; // the serial log
} // namespace

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    g_out += s;
}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::security
{
namespace
{
enum class PromptChoice : u8
{
    Deny,
    AllowOnce,
    AllowAlways,
};
std::deque<PromptChoice> g_answers;
std::vector<Report> g_prompts; // what the admin was shown, in order
std::vector<EventKind> g_events;
std::vector<std::string> g_stored; // digests written to the exception store

u8 g_mode_raw = static_cast<u8>(Mode::Enforce);
u64 g_scan_count = 0;
u64 g_allow_count = 0;
u64 g_warn_count = 0;
u64 g_deny_count = 0;
Report g_last_report{};
GuardAllowlist g_allowlist{};
sync::SpinLock g_allowlist_lock{};
const u8 _rodata_start[1] = {};
const u8* const _rodata_end = _rodata_start + 1;
constexpr DeniedDigest kDeniedHashes[] = {{{0}, nullptr}};

void HashImage(const u8*, u64, u8*)
{
    std::abort(); // a streamed image is known by the digest of the whole file
}
void CopyReport(Report& dst, const Report& src)
{
    dst = src;
}
void LogReport(const ImageDescriptor&, const Report&) {}
PromptChoice PromptUser(const ImageDescriptor&, const Report& r, u64)
{
    g_prompts.push_back(r);
    if (g_answers.empty())
        return PromptChoice::Deny; // nobody answers
    const PromptChoice c = g_answers.front();
    g_answers.pop_front();
    return c;
}
} // namespace

void EventRingPublishKind(EventKind kind, u32, u64, u64, const char*)
{
    g_events.push_back(kind);
}
void IrRunbookEmit(EventKind, u32) {}
void GuardRememberAllow(const u8 hash[32])
{
    if (g_allowlist.Contains(hash))
        return;
    (void)g_allowlist.Append(hash);
    g_stored.emplace_back(reinterpret_cast<const char*>(hash), 32);
}

using duetos::core::StrLen;
namespace
{
#include "gsp_append_finding.inc"
#include "gsp_apis.inc"
#include "gsp_bytes_contain.inc"
#include "gsp_check_pe_imports.inc"
#include "gsp_digest.inc"
#include "gsp_gate_options.inc"
} // namespace
Report Inspect(const ImageDescriptor& desc)
{
    Report r{};
    r.verdict = CheckPeImports(desc, r);
    return r;
}
namespace
{
#include "gsp_prompt_and_apply.inc"
#include "gsp_admitted_unseen.inc"
#include "gsp_judge_image.inc"
#include "gsp_gate_with_options.inc"
} // namespace
#include "gsp_gate.inc"
#include "gsp_summarize.inc"
#include "gsp_gate_streamed.inc"
#include "gsp_gate_bound.inc"
#include "gsp_loader_admits_bound.inc"
} // namespace duetos::security

namespace
{
using namespace duetos::security;

constexpr u64 kPrefix = 1024;
constexpr u32 kImportRva = 0x1000;
constexpr u64 kImportOff = 0x4000; // behind the prefix
constexpr u32 kRemoteThread = 1u << 0;
constexpr u32 kWriteMemory = 1u << 3;

u64 g_file_reads = 0;

bool ReadFile(void* ctx, u64 offset, void* dst, u64 len)
{
    const auto& f = *static_cast<const std::vector<u8>*>(ctx);
    if (offset > f.size() || len > f.size() - offset)
        return false;
    ++g_file_reads;
    std::memcpy(dst, f.data() + offset, len);
    return true;
}

void Put(std::vector<u8>& f, u64 off, u64 v, u32 bytes)
{
    for (u32 i = 0; i < bytes; ++i)
        f[off + i] = static_cast<u8>(v >> (8 * i));
}

// A PE32+ with one section that holds an import of KERNEL32.dll ExitProcess.
// `readable` false: the import directory points outside every section.
std::vector<u8> Program(bool readable)
{
    std::vector<u8> f(0x5000, 0);
    f[0] = 'M';
    f[1] = 'Z';
    Put(f, 0x3C, 0x80, 4);
    Put(f, 0x80, 0x4550, 4);
    Put(f, 0x84, 0x8664, 2);
    Put(f, 0x86, 1, 2);   // sections
    Put(f, 0x94, 240, 2); // optional header size
    const u64 opt = 0x98;
    Put(f, opt, 0x20B, 2);
    Put(f, opt + 24, 0x140000000, 8);
    Put(f, opt + 32, 0x1000, 4);
    Put(f, opt + 36, 0x200, 4);
    Put(f, opt + 56, 0x2000, 4); // SizeOfImage
    Put(f, opt + 60, 0x400, 4);  // SizeOfHeaders
    Put(f, opt + 108, 16, 4);
    Put(f, opt + 112 + 8, readable ? kImportRva : 0x9000, 4);
    Put(f, opt + 112 + 12, 40, 4);
    const u64 sec = opt + 240;
    Put(f, sec + 8, 0x1000, 4);
    Put(f, sec + 12, kImportRva, 4);
    Put(f, sec + 16, 0x1000, 4);
    Put(f, sec + 20, kImportOff, 4);
    Put(f, kImportOff, kImportRva + 0x40, 4); // names
    Put(f, kImportOff + 12, kImportRva + 0x80, 4);
    Put(f, kImportOff + 16, kImportRva + 0x60, 4);
    Put(f, kImportOff + 0x40, kImportRva + 0xA0, 8);
    Put(f, kImportOff + 0x60, kImportRva + 0xA0, 8);
    std::memcpy(f.data() + kImportOff + 0x80, "KERNEL32.dll", 13);
    std::memcpy(f.data() + kImportOff + 0xA2, "ExitProcess", 12);
    return f;
}

void Reset()
{
    g_answers.clear();
    g_prompts.clear();
    g_events.clear();
    g_stored.clear();
    g_allowlist = GuardAllowlist{};
    g_mode_raw = static_cast<u8>(Mode::Enforce);
    g_file_reads = 0;
    g_out.clear();
}

// One start of the program, as PeLoadInternal asks the guard. `bound_apis`:
// the injection-family names the loader bound; `binds` false: the load fails
// for another reason before it gets there.
bool Start(std::vector<u8> file, u32 bound_apis, bool binds = true)
{
    const std::vector<u8> prefix(file.begin(), file.begin() + kPrefix);
    const u8 sha[32] = {1, 2, 3};
    ImageDescriptor desc{ImageKind::WindowsPE, "big.exe", prefix.data(), prefix.size(), sha};
    PeImportSummary summary{};
    GuardSummarizePeImports(prefix.data(), prefix.size(), file.size(), &ReadFile, &file, &summary);
    desc.pe_imports = &summary;
    if (!Gate(desc) || !binds)
        return false;
    return GuardAdmitsBoundImports(desc, summary, bound_apis);
}

bool Published(EventKind kind)
{
    for (const EventKind k : g_events)
        if (k == kind)
            return true;
    return false;
}

// "Always" was the answer to "import directory unreadable". The names the
// program really got are a new question, and the refusal is not undone by the
// earlier answer: not now and not at the next start.
void TestAlwaysDoesNotAnswerTheSecondQuestion()
{
    Reset();
    g_answers = {PromptChoice::AllowAlways, PromptChoice::Deny};
    EXPECT_FALSE(Start(Program(false), kRemoteThread | kWriteMemory));
    EXPECT_EQ(g_prompts.size(), std::size_t{2});
    if (g_prompts.size() == 2)
    {
        EXPECT_TRUE(g_prompts[0].verdict == Verdict::Warn);
        EXPECT_TRUE(g_prompts[1].verdict == Verdict::Deny);
        EXPECT_EQ(g_prompts[1].findings[0].code, u32{kFindingPeInjection});
    }
    EXPECT_TRUE(Published(EventKind::ImageRejected));
    EXPECT_EQ(g_stored.size(), std::size_t{0});

    g_prompts.clear();
    EXPECT_FALSE(Start(Program(false), kRemoteThread | kWriteMemory));
    EXPECT_EQ(g_prompts.size(), std::size_t{1});
}

// The answer to the last, better informed question is the one that is kept.
void TestTheLastAnswerIsKept()
{
    Reset();
    g_answers = {PromptChoice::AllowAlways, PromptChoice::AllowOnce};
    EXPECT_TRUE(Start(Program(false), kRemoteThread | kWriteMemory));
    EXPECT_EQ(g_prompts.size(), std::size_t{2});
    EXPECT_EQ(g_stored.size(), std::size_t{0});

    for (const PromptChoice first : {PromptChoice::AllowOnce, PromptChoice::AllowAlways})
    {
        Reset();
        g_answers = {first, PromptChoice::AllowAlways};
        EXPECT_TRUE(Start(Program(false), kRemoteThread | kWriteMemory));
        EXPECT_EQ(g_prompts.size(), std::size_t{2});
        EXPECT_EQ(g_stored.size(), std::size_t{1});

        // The exception covers the whole program: no question at the next start.
        EXPECT_TRUE(Start(Program(false), kRemoteThread | kWriteMemory));
        EXPECT_EQ(g_prompts.size(), std::size_t{2});
    }
}

// The usual case: the names bound are the ones in the file, one question.
void TestAlwaysIsStoredWhenNothingNewWasBound()
{
    Reset();
    g_answers = {PromptChoice::AllowAlways};
    EXPECT_TRUE(Start(Program(false), 0));
    EXPECT_EQ(g_prompts.size(), std::size_t{1});
    EXPECT_EQ(g_stored.size(), std::size_t{1});
    if (g_stored.size() == 1)
        EXPECT_EQ(g_stored[0], std::string("\1\2\3", 3) + std::string(29, '\0'));

    Reset();
    g_answers = {PromptChoice::AllowOnce};
    EXPECT_TRUE(Start(Program(false), 0));
    EXPECT_EQ(g_stored.size(), std::size_t{0});
}

// A load that ends before the names were bound was not judged to the end.
void TestAnUnfinishedLoadStoresNothing()
{
    Reset();
    g_answers = {PromptChoice::AllowAlways};
    EXPECT_FALSE(Start(Program(false), 0, false));
    EXPECT_EQ(g_prompts.size(), std::size_t{1});
    EXPECT_EQ(g_stored.size(), std::size_t{0});
}

// The walk through the import tables is only made for a guard that uses it.
void TestTablesAreReadOnlyWhenNeeded()
{
    Reset();
    EXPECT_TRUE(Start(Program(true), 0));
    EXPECT_EQ(g_prompts.size(), std::size_t{0});
    EXPECT_TRUE(g_file_reads > 0);

    Reset();
    g_mode_raw = static_cast<u8>(Mode::Off);
    EXPECT_TRUE(Start(Program(true), kRemoteThread | kWriteMemory));
    EXPECT_EQ(g_prompts.size(), std::size_t{0});
    EXPECT_EQ(g_file_reads, u64{0});

    Reset();
    const u8 sha[32] = {1, 2, 3};
    (void)g_allowlist.Append(sha);
    EXPECT_TRUE(Start(Program(true), kRemoteThread | kWriteMemory));
    EXPECT_EQ(g_prompts.size(), std::size_t{0});
    EXPECT_EQ(g_file_reads, u64{0});
}

// Advisory logs both answers and refuses nothing.
void TestAdvisoryReportsTheBoundNames()
{
    Reset();
    g_mode_raw = static_cast<u8>(Mode::Advisory);
    EXPECT_TRUE(Start(Program(true), kRemoteThread | kWriteMemory));
    EXPECT_EQ(g_prompts.size(), std::size_t{0});
    EXPECT_TRUE(Published(EventKind::ImageRejected));
    EXPECT_EQ(g_stored.size(), std::size_t{0});
}

} // namespace

int main()
{
    TestAlwaysDoesNotAnswerTheSecondQuestion();
    TestTheLastAnswerIsKept();
    TestAlwaysIsStoredWhenNothingNewWasBound();
    TestAnUnfinishedLoadStoresNothing();
    TestTablesAreReadOnlyWhenNeeded();
    TestAdvisoryReportsTheBoundNames();
    return ::duetos_host_test::finish_main("guard_streamed_pe");
}
