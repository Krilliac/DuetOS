// Hosted regressions for kernel/acpi/aml_eval.cpp: work and stack bounds of
// one evaluation. The methods come from the firmware's DSDT / SSDT, and the
// battery, thermal, EC, backlight and sleep code evaluates them on a 128 KiB
// kernel stack, so no table may recurse or loop without an end.
//
// Every counter read goes through the \CNTR field, whose region handler counts
// the calls; a test that would run for hours stops there with a failure.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/acpi_notify.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/page.h"
#include "time/timekeeper.h"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

using namespace duetos;
using namespace duetos::acpi;

namespace
{
using Bytes = std::vector<u8>;

struct Object
{
    AmlNamespaceEntry entry;
    Bytes body;
};
std::map<std::string, Object> g_objects;
u64 g_counter_reads = 0;
u64 g_counter_writes = 0;
constexpr u64 kRunawayReads = 3'000'000;
Bytes g_region_bounds; // offset and length of the region behind \\CMPF

void Define(const char* path, AmlObjectKind kind, Bytes body)
{
    Object o{};
    std::snprintf(o.entry.path, sizeof(o.entry.path), "%s", path);
    o.entry.kind = kind;
    o.body = std::move(body);
    g_objects[path] = std::move(o);
}

bool CountingRegion(void*, bool write, u64, u32, u64* value)
{
    if (write)
    {
        ++g_counter_writes;
        return true;
    }
    if (++g_counter_reads > kRunawayReads)
    {
        std::fprintf(stderr, "FAIL: the evaluation does not stop (%llu counter reads)\n",
                     static_cast<unsigned long long>(g_counter_reads));
        std::_Exit(1);
    }
    *value = 1;
    return true;
}

Bytes Name(const char* seg4)
{
    return {'\\', u8(seg4[0]), u8(seg4[1]), u8(seg4[2]), u8(seg4[3])};
}

Bytes operator+(Bytes a, const Bytes& b)
{
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

// Opcode with a two-byte PkgLength around `body`.
Bytes Block(u8 op, const Bytes& body)
{
    const u32 len = static_cast<u32>(body.size()) + 2u;
    return Bytes{op, u8(0x40u | (len & 0x0Fu)), u8(len >> 4)} + body;
}

const Bytes kOne{0x01};
const Bytes kReadCounter = Bytes{0x70} + Name("CNTR") + Bytes{0x60}; // Store(\CNTR, Local0)

Bytes While(const Bytes& body)
{
    return Block(0xA2, kOne + body);
}

void Reset()
{
    g_objects.clear();
    g_counter_reads = 0;
    g_counter_writes = 0;
    g_acpi_notify_ring = AcpiNotifyRing{};
    AmlResetHostNameOverlay();
}
} // namespace

namespace duetos::acpi
{
const void* AcpiMapTable(u64, u64)
{
    return nullptr;
}
const AmlNamespaceEntry* AmlNamespaceFind(const char* path)
{
    const auto it = g_objects.find(path);
    return it == g_objects.end() ? nullptr : &it->second.entry;
}
u32 AmlNamespaceCountByKind(AmlObjectKind)
{
    return 0;
}
const AmlRegionInfo* AmlRegionFind(const char* path)
{
    static AmlRegionInfo region = []
    {
        AmlRegionInfo r{};
        std::snprintf(r.path, sizeof(r.path), "\\ECOR");
        r.space = AmlRegionSpace::EmbeddedControl;
        r.length = 256;
        return r;
    }();
    static AmlRegionInfo computed = []
    {
        AmlRegionInfo r = region;
        std::snprintf(r.path, sizeof(r.path), "\\COMP");
        r.computed = 1; // its bounds are g_region_bounds
        return r;
    }();
    if (std::strcmp(path, computed.path) == 0)
        return &computed;
    return std::strcmp(path, region.path) == 0 ? &region : nullptr;
}
const AmlFieldInfo* AmlFieldFind(const char* path)
{
    static AmlFieldInfo field = []
    {
        AmlFieldInfo f{};
        std::snprintf(f.path, sizeof(f.path), "\\CNTR");
        std::snprintf(f.region, sizeof(f.region), "\\ECOR");
        f.bit_width = 8;
        f.access_bytes = 1;
        return f;
    }();
    static AmlFieldInfo in_computed = []
    {
        AmlFieldInfo f = field;
        std::snprintf(f.path, sizeof(f.path), "\\CMPF");
        std::snprintf(f.region, sizeof(f.region), "\\COMP");
        return f;
    }();
    if (std::strcmp(path, in_computed.path) == 0)
        return &in_computed;
    return std::strcmp(path, field.path) == 0 ? &field : nullptr;
}
bool AmlMethodBody(const AmlNamespaceEntry* e, const u8** body, u32* len, u8* argc)
{
    const Object& o = g_objects.at(e->path);
    *body = o.body.data();
    *len = static_cast<u32>(o.body.size());
    *argc = 0;
    return e->kind == AmlObjectKind::Method;
}
bool AmlNameValue(const AmlNamespaceEntry* e, const u8** data, u32* len)
{
    const Object& o = g_objects.at(e->path);
    *data = o.body.data();
    *len = static_cast<u32>(o.body.size());
    return e->kind == AmlObjectKind::Name;
}
} // namespace duetos::acpi

namespace duetos::mm
{
void* PhysToVirt(PhysAddr)
{
    return nullptr;
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::time
{
u64 MonotonicNs()
{
    return 1'000'000ULL;
}
} // namespace duetos::time

namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
} // namespace duetos::core

namespace
{
AmlValue g_out;

// Real tables: a wait loop, a short call chain, sums a few levels deep.
void TestOrdinaryMethodsStillRun()
{
    Reset();
    // Local0 = 0; While (Local0 < 200) { Read; Local0 = Add(Local0, 1) }; Return(Local0)
    const Bytes loop =
        Bytes{0x70, 0x00, 0x60} +
        Block(0xA2, Bytes{0x95, 0x60, 0x0A, 200, 0x70} + Name("CNTR") + Bytes{0x61, 0x72, 0x60, 0x01, 0x60}) +
        Bytes{0xA4, 0x60};
    Define("\\LOOP", AmlObjectKind::Method, loop);
    EXPECT_TRUE(AmlEvaluate("\\LOOP", nullptr, 0, &g_out).has_value());
    EXPECT_EQ(g_out.integer, 200u);
    EXPECT_EQ(g_counter_reads, 200u);

    // CAL0 returns Add(Add(Add(CAL1, 1), 1), 1), ... CAL7 returns 5.
    for (char i = '0'; i < '7'; ++i)
    {
        const char next[5] = {'C', 'A', 'L', char(i + 1), 0};
        const char self[6] = {'\\', 'C', 'A', 'L', i, 0};
        Define(self, AmlObjectKind::Method,
               Bytes{0xA4, 0x72, 0x72, 0x72} + Name(next) + Bytes{0x01, 0x00, 0x01, 0x00, 0x01, 0x00});
    }
    Define("\\CAL7", AmlObjectKind::Method, {0xA4, 0x0A, 5});
    EXPECT_TRUE(AmlEvaluate("\\CAL0", nullptr, 0, &g_out).has_value());
    EXPECT_EQ(g_out.integer, 26u);

    Define("\\NAM0", AmlObjectKind::Name, Name("NAM1"));
    Define("\\NAM1", AmlObjectKind::Name, {0x0A, 7});
    EXPECT_TRUE(AmlEvaluate("\\NAM0", nullptr, 0, &g_out).has_value());
    EXPECT_EQ(g_out.integer, 7u);
}

// 100000 passes of a loop inside 100000 passes of another.
void TestNestedLoopsEnd()
{
    Reset();
    Define("\\SPIN", AmlObjectKind::Method, While(While(kReadCounter)));
    EXPECT_FALSE(AmlEvaluate("\\SPIN", nullptr, 0, &g_out).has_value());
    // A loop without a single operand evaluation in its body.
    Define("\\NOOP", AmlObjectKind::Method, While(While(Bytes(200, 0xA3))));
    EXPECT_FALSE(AmlEvaluate("\\NOOP", nullptr, 0, &g_out).has_value());
}

// Ten levels, each calling the next one eight times: 8^9 calls of the last.
void TestCallFanOutEnds()
{
    Reset();
    for (char i = '0'; i < '9'; ++i)
    {
        const char next[5] = {'F', 'A', 'N', char(i + 1), 0};
        const char self[6] = {'\\', 'F', 'A', 'N', i, 0};
        Bytes body;
        for (int n = 0; n < 8; ++n)
            body = body + Name(next);
        Define(self, AmlObjectKind::Method, body);
    }
    Define("\\FAN9", AmlObjectKind::Method, kReadCounter);
    EXPECT_FALSE(AmlEvaluate("\\FAN0", nullptr, 0, &g_out).has_value());
}

// Sleep(65535) in a loop: the total is bounded, not only each call.
void TestTotalSleepIsBounded()
{
    Reset();
    Define("\\NAPS", AmlObjectKind::Method, While(kReadCounter + Bytes{0x5B, 0x22, 0x0B, 0xFF, 0xFF}));
    EXPECT_FALSE(AmlEvaluate("\\NAPS", nullptr, 0, &g_out).has_value());
    EXPECT_TRUE(g_counter_reads <= 8u);
}

// The operand depth is a limit for the evaluation, not one per called method:
// twelve methods with sixty nested sums each do not fit a kernel stack.
void TestOperandDepthIsSharedAcrossCalls()
{
    Reset();
    for (char i = 'A'; i < 'L'; ++i)
    {
        const char next[5] = {'D', 'E', 'P', char(i + 1), 0};
        const char self[6] = {'\\', 'D', 'E', 'P', i, 0};
        Bytes body{0xA4};
        for (int n = 0; n < 55; ++n)
            body.push_back(0x72);
        body = body + Name(next);
        for (int n = 0; n < 55; ++n)
            body = body + Bytes{0x01, 0x00};
        Define(self, AmlObjectKind::Method, body);
    }
    Define("\\DEPL", AmlObjectKind::Method, {0xA4, 0x01});
    EXPECT_FALSE(AmlEvaluate("\\DEPA", nullptr, 0, &g_out).has_value());
}

// Name(SELF, SELF) and two names that refer to each other.
void TestSelfReferringNameEnds()
{
    Reset();
    Define("\\SELF", AmlObjectKind::Name, Name("SELF"));
    EXPECT_FALSE(AmlEvaluate("\\SELF", nullptr, 0, &g_out).has_value());
    Define("\\PING", AmlObjectKind::Name, Name("PONG"));
    Define("\\PONG", AmlObjectKind::Name, Name("PING"));
    u64 v = 0;
    EXPECT_FALSE(AmlEvaluateInteger("\\PING", &v));
}

// Local0 = 0; If (Local0 == 1) {} ElseIf (Local0 == 2) {} ... Else { last }.
// iasl nests every ElseIf and Case one block deeper: Else { If {} Else {..} }.
Bytes Ladder(int arms, const Bytes& last)
{
    Bytes b = last;
    for (int arm = arms; arm > 0; --arm)
        b = Block(0xA0, Bytes{0x93, 0x60, 0x0A, u8(arm), 0xA3}) + Block(0xA1, b);
    return Bytes{0x70, 0x00, 0x60} + b;
}

// `methods` methods with such a ladder each; the last arm of one calls the next.
bool LadderChainRuns(int methods, int arms)
{
    Reset();
    char seg[5] = "LADA";
    for (int i = 0; i < methods; ++i)
    {
        const std::string self = std::string("\\") + seg;
        ++seg[3];
        const Bytes last = i + 1 < methods ? Bytes{0xA4} + Name(seg) : Bytes{0xA4, 0x0A, 7};
        Define(self.c_str(), AmlObjectKind::Method, Ladder(arms, last));
    }
    return AmlEvaluate("\\LADA", nullptr, 0, &g_out).has_value() && g_out.integer == 7u;
}

void TestElseIfLaddersRunAcrossCalls()
{
    EXPECT_TRUE(LadderChainRuns(1, 31));
    EXPECT_TRUE(LadderChainRuns(2, 20));
    EXPECT_TRUE(LadderChainRuns(3, 10));
    EXPECT_TRUE(LadderChainRuns(8, 4));
    EXPECT_TRUE(LadderChainRuns(13, 31)); // the longest call chain there is

    // The blocks of a whole evaluation still have an end.
    Reset();
    Bytes nested{0xA4, 0x0A, 7};
    for (int i = 0; i < 500; ++i)
        nested = Block(0xA0, kOne + nested);
    Define("\\DEEP", AmlObjectKind::Method, nested);
    EXPECT_FALSE(AmlEvaluate("\\DEEP", nullptr, 0, &g_out).has_value());
}

// Local0 = Local1 = 0; While (Local0 < 100000) { Local0 += 1; Local1 += 1 }:
// one loop that uses all the passes the interpreter grants it.
void TestOneLongLoopCompletes()
{
    Reset();
    const Bytes loop = Bytes{0x70, 0x00, 0x60, 0x70, 0x00, 0x61} +
                       Block(0xA2, Bytes{0x95, 0x60, 0x0C, 0xA0, 0x86, 0x01, 0x00} + Bytes{0x72, 0x60, 0x01, 0x60} +
                                       Bytes{0x72, 0x61, 0x01, 0x61}) +
                       Bytes{0xA4, 0x61};
    Define("\\LONG", AmlObjectKind::Method, loop);
    EXPECT_TRUE(AmlEvaluate("\\LONG", nullptr, 0, &g_out).has_value());
    EXPECT_EQ(g_out.integer, 100000u);
}

// Acquire, Release, Stall and Sleep do not look at whether their operand could
// be evaluated. A bound hit in there must not end as a success with value 0.
void TestStoppedOperandIsNotASuccess()
{
    const Bytes ops[] = {Bytes{0x5B, 0x23} + Name("SPIN") + Bytes{0xFF, 0xFF}, // Acquire
                         Bytes{0x5B, 0x27} + Name("SPIN"),                     // Release
                         Bytes{0x5B, 0x21} + Name("SPIN"),                     // Stall
                         Bytes{0x5B, 0x22} + Name("SPIN")};                    // Sleep
    u64 ints[4] = {};
    u32 count = 0;
    for (const Bytes& op : ops)
    {
        Reset();
        Define("\\SPIN", AmlObjectKind::Method, While(Bytes{0x5B, 0x22, 0x0B, 0xFF, 0xFF})); // over the Sleep limit
        Define("\\LAST", AmlObjectKind::Method, op);
        EXPECT_FALSE(AmlEvaluate("\\LAST", nullptr, 0, &g_out).has_value());
        Define("\\RETN", AmlObjectKind::Method, Bytes{0xA4} + op);
        EXPECT_FALSE(AmlEvaluate("\\RETN", nullptr, 0, &g_out).has_value());
        const Bytes package = Block(0x12, kOne + op);
        Define("\\PKGM", AmlObjectKind::Method, Bytes{0xA4} + package);
        EXPECT_FALSE(AmlEvaluatePackageInts("\\PKGM", ints, 4, &count));
        Define("\\PKGN", AmlObjectKind::Name, package);
        EXPECT_FALSE(AmlEvaluatePackageInts("\\PKGN", ints, 4, &count));
        EXPECT_FALSE(AmlEvaluate("\\PKGN", nullptr, 0, &g_out).has_value());
        EXPECT_FALSE(AmlEvaluateRaw(op.data(), static_cast<u32>(op.size()), nullptr, 0, &g_out).has_value());
        u64 base = 0;
        u64 length = 0;
        const Bytes bounds = op + kOne; // region offset, region length
        EXPECT_FALSE(
            AmlEvaluateComputedRegionBounds(bounds.data(), static_cast<u32>(bounds.size()), "\\", &base, &length));
    }

    // The same for an operand that is nested too deep.
    Reset();
    Bytes sum = kOne;
    for (int i = 0; i < 80; ++i)
        sum = Bytes{0x72} + sum + Bytes{0x01, 0x00};
    Define("\\DEEP", AmlObjectKind::Method, Bytes{0x5B, 0x27} + sum);
    EXPECT_FALSE(AmlEvaluate("\\DEEP", nullptr, 0, &g_out).has_value());
}

// The value 0 of such an operand must not reach the hardware, a Name (it keeps
// its value until the next boot) or the Notify queue either.
void TestStoppedOperandHasNoEffect()
{
    Reset();
    Define("\\SPIN", AmlObjectKind::Method, While(Bytes{0x5B, 0x22, 0x0B, 0xFF, 0xFF})); // over the Sleep limit
    Define("\\KEEP", AmlObjectKind::Name, {0x0A, 7});
    const Bytes acquire = Bytes{0x5B, 0x23} + Name("SPIN") + Bytes{0xFF, 0xFF};
    const Bytes release = Bytes{0x5B, 0x27} + Name("SPIN");
    const Bytes stall = Bytes{0x5B, 0x21} + Name("SPIN");
    const Bytes sleep = Bytes{0x5B, 0x22} + Name("SPIN");
    for (const Bytes& op : {acquire, release, stall, sleep, Block(0x12, kOne + release)})
    {
        const Bytes programs[] = {Bytes{0x70} + op + Name("CNTR"),  // Store(op, \CNTR)
                                  Bytes{0x70} + op + Name("KEEP"),  // Store(op, \KEEP)
                                  Bytes{0x80} + op + Name("CNTR"),  // Not(op, \CNTR)
                                  Bytes{0x86} + Name("KEEP") + op}; // Notify(\KEEP, op)
        for (const Bytes& program : programs)
        {
            Define("\\LAST", AmlObjectKind::Method, program);
            EXPECT_FALSE(AmlEvaluate("\\LAST", nullptr, 0, &g_out).has_value());
        }
    }
    EXPECT_EQ(g_counter_writes, 0u);
    EXPECT_EQ(g_acpi_notify_ring.enqueued, 0u);
    EXPECT_TRUE(AmlEvaluate("\\KEEP", nullptr, 0, &g_out).has_value());
    EXPECT_EQ(g_out.integer, 7u);

    // Nor a region whose length comes from such an operand: length 0x10 + Release(\\SPIN).
    g_region_bounds = Bytes{0x0A, 0x10, 0x72, 0x0A, 0x10} + release + Bytes{0x00};
    AmlSetHostRegionExprHook(
        [](void*, const AmlRegionInfo*, const u8** expr, u32* len)
        {
            *expr = g_region_bounds.data();
            *len = static_cast<u32>(g_region_bounds.size());
            return true;
        },
        nullptr);
    const u64 reads = g_counter_reads;
    for (const Bytes& program : {Bytes{0x70, 0x01} + Name("CMPF"), Bytes{0x70} + Name("CMPF") + Bytes{0x60}})
    {
        Define("\\LAST", AmlObjectKind::Method, program);
        EXPECT_FALSE(AmlEvaluate("\\LAST", nullptr, 0, &g_out).has_value());
    }
    EXPECT_EQ(g_counter_writes, 0u);
    EXPECT_EQ(g_counter_reads, reads);

    // The same three do have an effect when nothing stopped the evaluation.
    Define("\\SPIN", AmlObjectKind::Method, {0xA4, 0x01});
    Define("\\GOOD", AmlObjectKind::Method,
           Bytes{0x70} + release + Name("CNTR") + Bytes{0x70} + release + Name("KEEP") + Bytes{0x86} + Name("KEEP") +
               release);
    EXPECT_TRUE(AmlEvaluate("\\GOOD", nullptr, 0, &g_out).has_value());
    EXPECT_EQ(g_counter_writes, 1u);
    EXPECT_EQ(g_acpi_notify_ring.enqueued, 1u);
    EXPECT_TRUE(AmlEvaluate("\\KEEP", nullptr, 0, &g_out).has_value());
    EXPECT_EQ(g_out.integer, 0u);

    // The value a Name was given lasts until the overlay is reset.
    AmlResetHostNameOverlay();
    EXPECT_TRUE(AmlEvaluate("\\KEEP", nullptr, 0, &g_out).has_value());
    EXPECT_EQ(g_out.integer, 7u);
}

// A method that is cut off anywhere is read up to its last byte, no further:
// each piece sits in a heap block of its own size, for AddressSanitizer.
void TestTruncatedMethodsStayInBounds()
{
    Reset();
    Define("\\KEEP", AmlObjectKind::Name, {0x0A, 7});
    const Bytes programs[] = {
        Bytes{0x5B, 0x12} + Name("KEEP") + Bytes{0x60},                                // CondRefOf(\KEEP, Local0)
        Bytes{0x86} + Name("KEEP") + Bytes{0x0A, 0x80},                                // Notify(\KEEP, 0x80)
        Bytes{0x5B, 0x23} + Name("KEEP") + Bytes{0xFF, 0xFF},                          // Acquire(\KEEP, 0xFFFF)
        Block(0xA0, Bytes{0x00, 0xA3}) + Block(0xA1, Bytes{0xA4, 0x01}),               // If (0) {} Else { Return(1) }
        Bytes{0x70} + Block(0x11, Bytes{0x0A, 4, 1, 2, 3, 4}) + Bytes{0x60},           // Store(Buffer(4), Local0)
        Bytes{0x70} + Block(0x13, Bytes{0x0A, 2, 0x0B, 1, 2, 0x01}) + Bytes{0x60},     // Store(VarPackage(2), Local0)
        Bytes{0x70, 0x0D, 'a', 'b', 0x00, 0x60, 0x70, 0x0C, 1, 2, 3, 4, 0x61},         // String, DWord
        Bytes{0x78, 0x0E, 1, 2, 3, 4, 5, 6, 7, 8, 0x01, 0x60, 0x61, 0x92, 0x93, 0, 0}, // Divide(QWord), LNotEqual
        Bytes{0xA4, 0x2F, 2, 'K', 'E', 'E', 'P', 'K', 'E', 'E', 'P'},                  // Return(KEEP.KEEP)
    };
    for (const Bytes& program : programs)
    {
        for (size_t size = 1; size <= program.size(); ++size)
        {
            const Bytes piece(program.begin(), program.begin() + static_cast<std::ptrdiff_t>(size));
            const bool ran = AmlEvaluateRaw(piece.data(), static_cast<u32>(size), nullptr, 0, &g_out).has_value();
            EXPECT_TRUE(ran || size < program.size());
        }
    }
    const Bytes cond_ref_of{0x5B, 0x12};
    EXPECT_FALSE(AmlEvaluateRaw(cond_ref_of.data(), 2, nullptr, 0, &g_out).has_value());
}
} // namespace

int main(int argc, char** argv)
{
    AmlRegisterRegionHandler(AmlRegionSpace::EmbeddedControl, &CountingRegion, nullptr);
    // One case by number, so that a hang or a stack overflow in one does not
    // hide the others.
    const int only = argc > 1 ? std::atoi(argv[1]) : 0;
    void (*const cases[])() = {TestOrdinaryMethodsStillRun,
                               TestOperandDepthIsSharedAcrossCalls,
                               TestTotalSleepIsBounded,
                               TestNestedLoopsEnd,
                               TestCallFanOutEnds,
                               TestSelfReferringNameEnds,
                               TestElseIfLaddersRunAcrossCalls,
                               TestOneLongLoopCompletes,
                               TestStoppedOperandIsNotASuccess,
                               TestStoppedOperandHasNoEffect,
                               TestTruncatedMethodsStayInBounds};
    constexpr int kCases = static_cast<int>(sizeof(cases) / sizeof(cases[0]));
    for (int i = 0; i < kCases; ++i)
    {
        if (only == 0 || only == i + 1)
            cases[i]();
    }
    return ::duetos_host_test::finish_main("aml_eval_bounds");
}
