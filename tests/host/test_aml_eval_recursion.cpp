// Hosted test for the limits of the AML evaluator (kernel/acpi/aml_eval.cpp).
// ACPI tables are firmware (or hypervisor) bytes: every way an object can lead
// the evaluator back into itself must end in a refusal, on a bounded
// stack and in bounded time. The shipped evaluator runs over hand-assembled
// AML; only the namespace tables are a fake.
//   test_aml_eval_recursion [case]    one case, or all of them

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/kstack.h"
#include "mm/page.h"
#include "time/timekeeper.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <pthread.h>
#include <string>
#include <sys/mman.h>
#include <vector>

using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::acpi;

namespace
{

using Bytes = std::vector<u8>;

struct Object
{
    AmlNamespaceEntry entry;
    Bytes aml; // Name: the value. Method: the body.
};
struct Region
{
    AmlRegionInfo info;
    Bytes expr; // RegionOffset + RegionLen
};
std::deque<Object> g_objects;
std::deque<Region> g_regions;
std::deque<AmlFieldInfo> g_fields;

void Add(const char* path, AmlObjectKind kind, Bytes aml = {}, u8 argc = 0)
{
    Object o{};
    std::snprintf(o.entry.path, sizeof(o.entry.path), "%s", path);
    o.entry.kind = kind;
    o.entry.method_args = argc;
    o.aml = std::move(aml);
    g_objects.push_back(std::move(o));
}

// A computed SystemMemory region with one 8-bit field at its start.
void AddField(const char* region, const char* field, Bytes expr)
{
    Region r{};
    std::snprintf(r.info.path, sizeof(r.info.path), "%s", region);
    r.info.computed = 1;
    r.expr = std::move(expr);
    g_regions.push_back(std::move(r));
    AmlFieldInfo f{};
    std::snprintf(f.path, sizeof(f.path), "%s", field);
    std::snprintf(f.region, sizeof(f.region), "%s", region);
    f.bit_width = 8;
    f.access_bytes = 1;
    g_fields.push_back(f);
}

bool RegionExpr(void*, const AmlRegionInfo* ri, const u8** bytes, u32* len)
{
    const auto* r = reinterpret_cast<const Region*>(ri); // info is the first member
    *bytes = r->expr.data();
    *len = static_cast<u32>(r->expr.size());
    return true;
}

Bytes Seg(const char* s)
{
    return Bytes(s, s + std::strlen(s));
}
Bytes Cat(std::initializer_list<Bytes> parts)
{
    Bytes out;
    for (const Bytes& p : parts)
    {
        out.insert(out.end(), p.begin(), p.end());
    }
    return out;
}
// op + three-byte PkgLength + body.
Bytes Packaged(u8 op, const Bytes& body)
{
    const u32 len = static_cast<u32>(body.size()) + 3u;
    return Cat({{op, static_cast<u8>(0x80u | (len & 0x0Fu)), static_cast<u8>(len >> 4), static_cast<u8>(len >> 12)}, body});
}
Bytes Return(const Bytes& value)
{
    return Cat({{0xA4}, value});
}
// Add(value, Add(value, ... inner)), `n` levels.
Bytes Adds(u32 n, const Bytes& value, Bytes inner)
{
    for (u32 i = 0; i < n; ++i)
    {
        inner = Cat({{0x72}, value, inner, {0x00}});
    }
    return inner;
}
// If(One) { If(One) { ... inner } }, `n` levels.
Bytes Ifs(u32 n, Bytes inner)
{
    for (u32 i = 0; i < n; ++i)
    {
        inner = Packaged(0xA0, Cat({{0x01}, inner}));
    }
    return inner;
}
// "LK00" .. for objects that lead to one another.
std::string Link(u32 i)
{
    char b[16];
    std::snprintf(b, sizeof(b), "LK%02u", i);
    return b;
}

// Every public entry point refuses the object.
void ExpectRefused(const char* path)
{
    AmlValue v;
    EXPECT_FALSE(AmlEvaluate(path, nullptr, 0, &v).has_value());
    u64 n = 0;
    EXPECT_FALSE(AmlEvaluateInteger(path, &n));
    u64 out[4] = {};
    u32 count = 0;
    EXPECT_FALSE(AmlEvaluatePackageInts(path, out, 4, &count));
    EXPECT_FALSE(AmlPackageAnyElement(path, [](const AmlValue&) { return true; }));
}

u64 IntegerAt(const char* path)
{
    u64 n = 0xDEADu;
    EXPECT_TRUE(AmlEvaluateInteger(path, &n));
    return n;
}

} // namespace

// --- Kernel symbols aml_eval.cpp needs --------------------------------------

namespace duetos::acpi
{
const void* AcpiMapTable(u64, u64)
{
    return nullptr;
}
const AmlNamespaceEntry* AmlNamespaceFind(const char* path)
{
    for (const Object& o : g_objects)
    {
        if (std::strcmp(o.entry.path, path) == 0)
        {
            return &o.entry;
        }
    }
    return nullptr;
}
u32 AmlNamespaceCountByKind(AmlObjectKind)
{
    return 0;
}
const AmlRegionInfo* AmlRegionFind(const char* path)
{
    for (const Region& r : g_regions)
    {
        if (std::strcmp(r.info.path, path) == 0)
        {
            return &r.info;
        }
    }
    return nullptr;
}
const AmlFieldInfo* AmlFieldFind(const char* path)
{
    for (const AmlFieldInfo& f : g_fields)
    {
        if (std::strcmp(f.path, path) == 0)
        {
            return &f;
        }
    }
    return nullptr;
}
bool AmlMethodBody(const AmlNamespaceEntry* e, const u8** body, u32* len, u8* argc)
{
    if (e == nullptr || e->kind != AmlObjectKind::Method)
    {
        return false;
    }
    const auto* o = reinterpret_cast<const Object*>(e); // entry is the first member
    *body = o->aml.data();
    *len = static_cast<u32>(o->aml.size());
    *argc = e->method_args;
    return true;
}
bool AmlNameValue(const AmlNamespaceEntry* e, const u8** data, u32* len)
{
    if (e == nullptr || e->kind != AmlObjectKind::Name)
    {
        return false;
    }
    const auto* o = reinterpret_cast<const Object*>(e);
    *data = o->aml.data();
    *len = static_cast<u32>(o->aml.size());
    return true;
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

// The evaluator has no stack floor of its own yet; an exact overload declared
// by aml_eval.h wins over this one.
namespace duetos::acpi
{
template <typename T> void AmlSetHostStackFloor(T) {}
} // namespace duetos::acpi

namespace
{

// Name(_HID, _HID).
void NameSelf()
{
    Add("\\_SB.PCI0", AmlObjectKind::Device);
    Add("\\_SB.PCI0._HID", AmlObjectKind::Name, Seg("_HID"));
    ExpectRefused("\\_SB.PCI0._HID");
}

// Two names, in two devices, whose values are each other.
void NamePair()
{
    Add("\\DEVA.NAMA", AmlObjectKind::Name, Cat({{'\\', 0x2E}, Seg("DEVBNAMB")}));
    Add("\\DEVB.NAMB", AmlObjectKind::Name, Cat({{'\\', 0x2E}, Seg("DEVANAMA")}));
    ExpectRefused("\\DEVA.NAMA");
    ExpectRefused("\\DEVB.NAMB");
}

// A package that holds itself: one element, and as many as fill the arena at
// once (then the inner packages come out empty, but the loop is still there).
void PackageSelf()
{
    Add("\\_SB.PKG1", AmlObjectKind::Name, Packaged(0x12, Cat({{0x01}, Seg("PKG1")})));
    ExpectRefused("\\_SB.PKG1");
    Bytes many{96};
    for (u32 i = 0; i < 96u; ++i)
    {
        many = Cat({many, Seg("PKGN")});
    }
    Add("\\_SB.PKGN", AmlObjectKind::Name, Packaged(0x12, many));
    ExpectRefused("\\_SB.PKGN");
}

// A method that returns itself, one that passes itself as its argument, and
// one that calls itself as a statement under If.
void MethodSelf()
{
    Add("\\_SB.RETM", AmlObjectKind::Method, Return(Seg("RETM")));
    ExpectRefused("\\_SB.RETM");
    Add("\\_SB.ARGM", AmlObjectKind::Method, Return(Cat({Seg("ARGM"), Seg("ARGM"), {0x68}})), 1);
    ExpectRefused("\\_SB.ARGM");
    Add("\\_SB.STMT", AmlObjectKind::Method, Ifs(8, Seg("STMT")));
    ExpectRefused("\\_SB.STMT");
}

// A name whose value is a method that returns the name.
void NameMethod()
{
    Add("\\_SB.NAMX", AmlObjectKind::Name, Seg("MTHX"));
    Add("\\_SB.MTHX", AmlObjectKind::Method, Return(Seg("NAMX")));
    ExpectRefused("\\_SB.NAMX");
    ExpectRefused("\\_SB.MTHX");
}

// An alias is never followed: evaluating it is refused, reading
// it through a method gives no value.
void AliasSelf()
{
    Add("\\_SB.ALIA", AmlObjectKind::Alias, Seg("ALIAALIA"));
    ExpectRefused("\\_SB.ALIA");
    Add("\\_SB.USES", AmlObjectKind::Method, Return(Seg("ALIA")));
    AmlValue v;
    EXPECT_TRUE(AmlEvaluate("\\_SB.USES", nullptr, 0, &v).has_value());
    EXPECT_TRUE(v.type == AmlType::Uninit);
}

// A region whose offset is one of its own fields, straight, through a method,
// and with the read inside a method that the offset calls again.
void RegionSelf()
{
    AddField("\\_SB.REG1", "\\_SB.FLD1", Cat({Seg("FLD1"), {0x01}}));
    ExpectRefused("\\_SB.FLD1");
    Add("\\_SB.RDFL", AmlObjectKind::Method, Return(Seg("FLD2")));
    AddField("\\_SB.REG2", "\\_SB.FLD2", Cat({Seg("RDFL"), {0x01}}));
    ExpectRefused("\\_SB.FLD2");
    u64 n = 0;
    if (AmlEvaluateInteger("\\_SB.RDFL", &n))
    {
        EXPECT_EQ(n, ~0ULL); // a region that cannot be reached reads as ones
    }
}

// Names that lead on from one to the next without a loop: few work, many are refused.
void NameChain()
{
    for (u32 i = 0; i < 100u; ++i)
    {
        Add(("\\_SB." + Link(i)).c_str(), AmlObjectKind::Name, i == 99u ? Bytes{0x0A, 0x2A} : Seg(Link(i + 1u).c_str()));
    }
    EXPECT_EQ(IntegerAt("\\_SB.LK99"), 0x2Au);
    EXPECT_EQ(IntegerAt("\\_SB.LK95"), 0x2Au);
    ExpectRefused("\\_SB.LK00");
}

// Methods that call the next one, 12 below the first: as deep as before.
void MethodChain()
{
    for (u32 i = 0; i < 14u; ++i)
    {
        Add(("\\_SB." + Link(i)).c_str(), AmlObjectKind::Method,
            Return(i == 13u ? Bytes{0x0A, 0x2A} : Seg(Link(i + 1u).c_str())));
    }
    EXPECT_EQ(IntegerAt("\\_SB.LK01"), 0x2Au);
    ExpectRefused("\\_SB.LK00");
}

// No object is entered twice, but each names the next one 32 times: 32^12.
void FanOut()
{
    for (u32 i = 0; i < 12u; ++i)
    {
        const Bytes next = Seg(Link(i + 1u).c_str());
        Add(("\\_SB." + Link(i)).c_str(), AmlObjectKind::Name, Adds(31, next, next));
    }
    Add("\\_SB.LK12", AmlObjectKind::Name, {0x01});
    ExpectRefused("\\_SB.LK00");
    EXPECT_EQ(IntegerAt("\\_SB.LK11"), 32u);
}

// While in While in While: each loop is bounded, their product was not.
void NestedLoops()
{
    Bytes body{0xA3}; // Noop
    for (u32 i = 0; i < 6u; ++i)
    {
        body = Packaged(0xA2, Cat({{0x01}, body}));
    }
    Add("\\_SB.LOOP", AmlObjectKind::Method, body);
    ExpectRefused("\\_SB.LOOP");
    // One loop that never ends still ends at its own bound, and the method goes on.
    Add("\\_SB.ONCE", AmlObjectKind::Method, Cat({Packaged(0xA2, {0x01}), Return({0x0A, 0x2A})}));
    EXPECT_EQ(IntegerAt("\\_SB.ONCE"), 0x2Au);
}

// The deepest nesting each separate limit allows, all at once, without a loop.
void Deepest()
{
    for (u32 i = 0; i < 13u; ++i)
    {
        const Bytes inner = i == 12u ? Bytes{0x01} : Seg(Link(i + 1u).c_str());
        Add(("\\_SB." + Link(i)).c_str(), AmlObjectKind::Method, Ifs(30, Return(Adds(60, {0x01}, inner))));
    }
    AmlValue v;
    (void)AmlEvaluate("\\_SB.LK00", nullptr, 0, &v); // refused or not, but on this stack
    // What real tables come nowhere near still works.
    EXPECT_EQ(IntegerAt("\\_SB.LK12"), 61u);
}

struct Case
{
    const char* name;
    void (*run)();
};
constexpr Case kCases[] = {
    {"name_self", NameSelf},     {"name_pair", NamePair},       {"package_self", PackageSelf},
    {"method_self", MethodSelf}, {"name_method", NameMethod},   {"alias_self", AliasSelf},
    {"region_self", RegionSelf}, {"name_chain", NameChain},     {"method_chain", MethodChain},
    {"fan_out", FanOut},         {"nested_loops", NestedLoops}, {"deepest", Deepest},
};

void* RunCase(void* p)
{
    static_cast<const Case*>(p)->run();
    return nullptr;
}

// On a stack of its own, with a guard no frame can step over. A sanitizer build
// has frames up to 30 times as large as the kernel's (EvalTermArg: 20 KiB), so
// a kernel task's 128 KiB is scaled up to match.
bool RunOnOwnStack(const Case& c)
{
    constexpr size_t kStack = duetos::mm::kKernelStackUsableBytes * 32u;
    constexpr size_t kGuard = 1u << 20;
    void* mem = mmap(nullptr, kGuard + kStack, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED || mprotect(mem, kGuard, PROT_NONE) != 0)
    {
        return false;
    }
    u8* const stack = static_cast<u8*>(mem) + kGuard;
    AmlSetHostStackFloor(static_cast<u64>(reinterpret_cast<duetos::uptr>(stack)));
    AmlSetHostRegionExprHook(&RegionExpr, nullptr);
    pthread_attr_t at;
    pthread_t t;
    bool ok = pthread_attr_init(&at) == 0 && pthread_attr_setstack(&at, stack, kStack) == 0 &&
              pthread_create(&t, &at, &RunCase, const_cast<Case*>(&c)) == 0;
    ok = ok && pthread_join(t, nullptr) == 0;
    munmap(mem, kGuard + kStack);
    g_objects.clear();
    g_regions.clear();
    g_fields.clear();
    return ok;
}

} // namespace

int main(int argc, char** argv)
{
    u32 ran = 0;
    for (const Case& c : kCases)
    {
        if (argc > 1 && std::strcmp(argv[1], c.name) != 0)
        {
            continue;
        }
        std::printf("case %s\n", c.name);
        std::fflush(stdout);
        EXPECT_TRUE(RunOnOwnStack(c));
        ++ran;
    }
    EXPECT_TRUE(ran != 0u);
    return ::duetos_host_test::finish_main("test_aml_eval_recursion");
}
