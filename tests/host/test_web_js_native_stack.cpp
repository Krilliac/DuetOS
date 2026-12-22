/*
 * The JavaScript engine on a real 128 KiB kernel stack slot.
 *
 * Every other host test runs the engine on the host's 8 MiB stack, where the
 * stack checks of web/stack_guard.h are always "enough room". Here the engine
 * runs on a thread whose stack is laid out like a kernel stack slot
 * (kstack_shim/mm/kstack.h), at a chosen depth. Below the slot there is
 * writable memory instead of an unmapped guard page, so a run that goes past
 * the end is measured, not killed: SpareBytes() < 0 is a dead kernel.
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

#include <alloca.h>
#include <pthread.h>
#include <sys/mman.h>

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "host_test_helper.h"
#include "web/js/engine.h"
#include "web/js/regexp.h"
#include "web/js/value.h"
#include "web/stack_guard.h"

namespace duetos::mm
{
u64 kKernelStackArenaBase = 0;
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::core
{
[[noreturn]] void BoundsCheckedFailed(const char*, usize, usize)
{
    std::abort();
}
u64 RandomU64()
{
    return 0x123456789ABCDEF0ULL;
}
} // namespace duetos::core

namespace duetos::time
{
u64 RealtimeFiletime()
{
    return 116444736000000000ULL + 17000000000000000ULL;
}
} // namespace duetos::time

namespace
{

using namespace duetos;
using duetos::core::ErrorCode;
using duetos::core::Result;
using namespace duetos::web::js;

constexpr u64 kSpill = 16u << 20; // room below the slot for a run that goes too far
constexpr u64 kSlot = mm::kKernelStackSlotBytes;
constexpr u64 kGuard = mm::kKernelStackGuardPages * mm::kPageSize;
constexpr u64 kUsable = mm::kKernelStackUsableBytes;

struct Run
{
    u64 top;        // one past the highest stack byte
    u64 startDepth; // stack bytes already in use when `body` starts
    const std::function<void()>* body;
};

[[gnu::noinline]] void CallBody(const Run& r)
{
    (*r.body)();
}

void* RunThread(void* arg)
{
    const Run& r = *static_cast<Run*>(arg);
    const u64 used = r.top - web::CurrentStackFrameAddr();
    if (r.startDepth > used)
    {
        // Not written to: the scan for the deepest byte starts from below.
        volatile char* pad = static_cast<char*>(alloca(r.startDepth - used));
        pad[r.startDepth - used - 1] = 1;
    }
    CallBody(r);
    return nullptr;
}

// Runs `body` on a kernel-sized stack of which `startDepth` bytes are in use,
// and returns how many bytes stayed free above the guard page at the deepest
// point. Negative: the kernel would have hit the guard page. The stack is
// filled with a pattern first, so a frame that holds only zeros counts too;
// one mapping serves every run, and only what a run used is filled again.
i64 SpareBytes(u64 startDepth, const std::function<void()>& body)
{
    constexpr int kFill = 0xA5;
    constexpr u64 kFillWord = 0xA5A5A5A5A5A5A5A5ULL;
    const u64 bytes = kSpill + kSlot;
    static void* const map = []
    {
        void* p = mmap(nullptr, kSpill + kSlot, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED)
            std::abort();
        std::memset(p, kFill, kSpill + kSlot);
        return p;
    }();
    const u64 base = reinterpret_cast<uptr>(map);
    mm::kKernelStackArenaBase = base + kSpill;

    Run run{base + bytes, startDepth, &body};
    pthread_attr_t attr;
    pthread_t thread;
    if (pthread_attr_init(&attr) != 0 || pthread_attr_setstack(&attr, map, bytes) != 0 ||
        pthread_create(&thread, &attr, RunThread, &run) != 0 || pthread_join(thread, nullptr) != 0)
        std::abort();
    pthread_attr_destroy(&attr);

    const u64* words = static_cast<const u64*>(map);
    u64 lowest = 0;
    while (lowest < bytes / 8 && words[lowest] == kFillWord)
        ++lowest;
    std::memset(static_cast<char*>(map) + lowest * 8, kFill, bytes - lowest * 8);
    return static_cast<i64>(lowest * 8) - static_cast<i64>(kSpill + kGuard);
}

struct EvalOutcome
{
    bool ok = false;
    ErrorCode err = ErrorCode::Ok;
    std::string text; // a string result
    i64 number = -1;  // an integer result
    i64 spare = 0;
};

// Evaluates `src` on a kernel stack with `startDepth` bytes in use.
EvalOutcome EvalAt(u64 startDepth, const std::string& src, u64 arenaBytes = 1u << 20)
{
    EvalOutcome out;
    std::vector<u8> arena(arenaBytes);
    out.spare = SpareBytes(startDepth,
                           [&]
                           {
                               JsValue v = JsValue::Undefined();
                               char console[64] = {};
                               Result<void> r = JsEval(src.c_str(), static_cast<u32>(src.size()), &v, console,
                                                       sizeof(console), EvalConfig{}, arena.data(), arena.size());
                               out.ok = r.has_value();
                               if (!r)
                                   out.err = r.error();
                               else if (v.type == JsType::String && v.as.str)
                                   out.text.assign(v.as.str->data, v.as.str->len);
                               else if (v.IsNumber() && v.as.num.isInt)
                                   out.number = v.as.num.ival;
                           });
    return out;
}

std::string Repeat(const char* s, u32 n)
{
    std::string out;
    for (u32 i = 0; i < n; ++i)
        out += s;
    return out;
}

struct CompileOutcome
{
    bool ok = false;
    ErrorCode err = ErrorCode::Ok;
    i64 spare = 0;
};

CompileOutcome CompileAt(u64 startDepth, const std::string& pattern)
{
    CompileOutcome out;
    std::vector<u8> buf(1u << 20);
    out.spare = SpareBytes(startDepth,
                           [&]
                           {
                               Arena arena(buf.data(), buf.size());
                               auto r = ReCompile(arena, pattern.c_str(), static_cast<u32>(pattern.size()), "", 0);
                               out.ok = r.has_value();
                               if (!r)
                                   out.err = r.error();
                           });
    return out;
}

// The harness itself: a check that cannot see an overrun proves nothing.
[[gnu::noinline]] void TouchStack(u64 bytes, char value)
{
    char* p = static_cast<char*>(alloca(bytes));
    asm volatile("" : : "r"(p) : "memory"); // or only the one byte is reserved
    *static_cast<volatile char*>(p) = value;
}

void TestHarnessMeasures()
{
    bool lowAtTop = true;
    bool lowAtEnd = false;
    const i64 roomy = SpareBytes(8u << 10, [&] { lowAtTop = web::WebStackExhausted(kJsStackGuardMargin); });
    EXPECT_TRUE(!lowAtTop);
    EXPECT_TRUE(roomy > static_cast<i64>(100u << 10));
    const i64 tight =
        SpareBytes(kUsable - (16u << 10), [&] { lowAtEnd = web::WebStackExhausted(kJsStackGuardMargin); });
    EXPECT_TRUE(lowAtEnd);
    EXPECT_TRUE(tight > 0 && tight < static_cast<i64>(16u << 10));
    EXPECT_TRUE(SpareBytes(8u << 10, [] { TouchStack(kUsable, 1); }) < 0);
    EXPECT_TRUE(SpareBytes(8u << 10, [] { TouchStack(kUsable, 0); }) < 0); // a frame that holds only zeros
}

// ---- regular expressions ----

void TestRegExpGroupsStayOnTheStack()
{
    const u32 depth = kReMaxParseDepth;
    const std::string patterns[] = {
        Repeat("(?:", depth) + "a" + Repeat(")", depth),
        Repeat("(?=", depth) + "a" + Repeat(")", depth),
        Repeat("(?<=", depth) + "a" + Repeat(")", depth),
        Repeat("(?:b|", depth) + "a" + Repeat(")*", depth),
    };
    for (const std::string& p : patterns)
        for (u64 used = 8u << 10; used < kUsable; used += 4u << 10)
        {
            const CompileOutcome c = CompileAt(used, p);
            if (c.spare < 0)
                std::fprintf(stderr, "  %.6s... with %llu KiB in use: %lld bytes past the end\n", p.c_str(),
                             static_cast<unsigned long long>(used >> 10), static_cast<long long>(-c.spare));
            EXPECT_TRUE(c.spare >= 0);
            EXPECT_TRUE(c.ok || c.err == ErrorCode::Overflow);
        }
}

// The way a page gets there: callbacks use up the stack, then the innermost
// one compiles the pattern.
void TestRegExpInsideCallbacksStaysOnTheStack()
{
    for (u32 depth = 0; depth <= 32; ++depth)
        for (u64 used = 16u << 10; used <= 24u << 10; used += 2u << 10)
        {
            const EvalOutcome e =
                EvalAt(used, "var p='(?:'.repeat(64)+'a'+')'.repeat(64);"
                             "function f(n){ [n].map(function(){ if(n) f(n-1); else new RegExp(p); }); } f(" +
                                 std::to_string(depth) + "); 1;");
            if (e.spare < 0)
                std::fprintf(stderr, "  pattern under %u callbacks, %llu KiB in use: %lld bytes past the end\n", depth,
                             static_cast<unsigned long long>(used >> 10), static_cast<long long>(-e.spare));
            EXPECT_TRUE(e.spare >= 0);
            if (depth <= 2)
                EXPECT_EQ(e.number, 1);
        }
}

void TestRegExpRefusesOnlyWhenLow()
{
    const std::string six = Repeat("(?:", 6) + "a" + Repeat(")", 6);
    EXPECT_TRUE(CompileAt(16u << 10, six).ok);
    EXPECT_TRUE(CompileAt(64u << 10, six).ok);
    const CompileOutcome low = CompileAt(kUsable - kJsStackGuardMargin + 1024u, six);
    EXPECT_TRUE(!low.ok);
    EXPECT_TRUE(low.err == ErrorCode::Overflow);
    // No group, no recursion: nothing to refuse.
    EXPECT_TRUE(CompileAt(kUsable - kJsStackGuardMargin + 1024u, "a+b[c-e]").ok);
}

// ---- callbacks re-entered from native code ----

// Each snippet nests one kind of native -> script -> native call. However deep
// the page goes and however much stack was in use before, the engine must stop
// it (an error or a caught RangeError), not run off the end.
void TestNativeReentryStaysOnTheStack()
{
    const std::string snippets[] = {
        "function f(n){ return n ? [n].map(function(){ return f(n-1); })[0] : 0; } f(40);",
        "function f(n){ return n ? [2,1].sort(function(){ return f(n-1); })[0] : 0; } f(40);",
        "function f(n){ return n ? 'a'.replace(/a/, function(){ return f(n-1); }) : ''; } f(40);",
        "function f(n){ return n ? ('' + {toString:function(){ return '' + f(n-1); }}) : ''; } f(40);",
        "function f(n){ var o={}; Object.defineProperty(o,'x',{get:function(){ return n ? f(n-1) : 0; }});"
        " return o.x; } f(40);",
        "function f(n){ return n ? JSON.stringify({toJSON:function(){ return f(n-1); }}) : 0; } f(40);",
        "var g=function(){ return 0; }; for(var i=0;i<60;i++) g=g.bind(null); [1].map(g)[0];",
    };
    for (const std::string& src : snippets)
        for (u64 used = 8u << 10; used < kUsable - (8u << 10); used += 4u << 10)
        {
            const EvalOutcome e = EvalAt(used, src);
            if (e.spare < 0)
                std::fprintf(stderr, "  %.60s with %llu KiB in use: %lld bytes past the end\n", src.c_str(),
                             static_cast<unsigned long long>(used >> 10), static_cast<long long>(-e.spare));
            EXPECT_TRUE(e.spare >= 0);
        }
    // An ordinary amount of nesting works where a page script starts.
    const EvalOutcome ok =
        EvalAt(24u << 10, "function f(n){ return n ? [n].map(function(){ return f(n-1) + 1; })[0] : 0; } f(8);");
    EXPECT_TRUE(ok.ok);
    EXPECT_EQ(ok.number, 8);
}

// ---- bound functions ----

std::string BindChain(u32 levels, const char* expr)
{
    return "var f=function abc(a,b){}; for(var i=0;i<" + std::to_string(levels) + ";i++) f=f.bind(); " + expr;
}

void TestBoundChainLengthAndName()
{
    constexpr u32 kLevels = 1500;
    const EvalOutcome len = EvalAt(24u << 10, BindChain(kLevels, "f.length;"));
    EXPECT_TRUE(len.spare >= 0);
    EXPECT_TRUE(len.ok);
    EXPECT_EQ(len.number, 2);
    const EvalOutcome name = EvalAt(24u << 10, BindChain(kLevels, "f.name.length;"));
    EXPECT_TRUE(name.spare >= 0);
    EXPECT_TRUE(name.ok);
    EXPECT_EQ(name.number, static_cast<i64>(kLevels) * 6 + 3);
    // A property on every level must not bring the nesting back.
    const EvalOutcome props =
        EvalAt(24u << 10, "var f=function abc(a,b){}; for(var i=0;i<600;i++){ f=f.bind(); f.p=1; }"
                          " f.length * 10000 + f.name.length;");
    EXPECT_TRUE(props.spare >= 0);
    EXPECT_TRUE(props.ok);
    EXPECT_EQ(props.number, 20000 + 600 * 6 + 3);
}

} // namespace

int main()
{
    TestHarnessMeasures();
    TestRegExpGroupsStayOnTheStack();
    TestRegExpInsideCallbacksStaysOnTheStack();
    TestRegExpRefusesOnlyWhenLow();
    TestNativeReentryStaysOnTheStack();
    TestBoundChainLengthAndName();
    return duetos_host_test::finish_main("test_web_js_native_stack");
}
