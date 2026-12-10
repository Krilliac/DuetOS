// Hosted ASan + UBSan tests for the ACPI Notify queue and the virtio-blk
// capacity-resize plumbing:
//   - kernel/acpi/acpi_notify.h (bounded lock-free Notify ring: FIFO, full /
//     drop accounting, multi-lap wraparound, truncation, bounded drain)
//   - kernel/acpi/aml_eval.cpp (Notify op 0x86: SuperName resolution with
//     upward scope search, no evaluation of a Method target, Local/Arg
//     operands keep the parser in sync, computed values, full-queue drop)
//   - kernel/drivers/storage/block.h (BlockSlotTable::UpdateCapacity)
//   - kernel/drivers/virtio/virtio_pci.h (virtio_irq_contract::
//     ReadConfigU64Stable / EvaluateCapacityChange)

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/acpi_notify.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/storage/block.h"
#include "drivers/virtio/virtio_pci.h"
#include "log/klog.h"
#include "mm/page.h"
#include "time/timekeeper.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace duetos;
using namespace duetos::acpi;

// ASSERT_TRUE returns an int (main only); helpers return void.
#define REQUIRE_OR_RETURN(cond)                                                                                            do                                                                                                                     {                                                                                                                          const bool require_ok_ = static_cast<bool>(cond);                                                                      EXPECT_TRUE(require_ok_);                                                                                              if (!require_ok_)                                                                                                          return;                                                                                                        } while (0)

namespace
{

// ---------------------------------------------------------------------------
// Synthetic namespace served to aml_eval.cpp through the stubs below.
// ---------------------------------------------------------------------------

struct FakeMethod
{
    AmlNamespaceEntry entry;
    std::vector<u8> body;
};

std::vector<AmlNamespaceEntry> g_objects;
std::vector<FakeMethod> g_methods;

AmlNamespaceEntry MakeEntry(const char* path, AmlObjectKind kind)
{
    AmlNamespaceEntry e{};
    std::snprintf(e.path, sizeof(e.path), "%s", path);
    e.kind = kind;
    return e;
}

void ResetNamespace()
{
    g_objects.clear();
    g_methods.clear();
    g_objects.push_back(MakeEntry("\\_SB_", AmlObjectKind::Scope));
    g_objects.push_back(MakeEntry("\\_SB_.PCI0", AmlObjectKind::Device));
    g_objects.push_back(MakeEntry("\\_SB_.PCI0.GFX0", AmlObjectKind::Device));
    g_objects.push_back(MakeEntry("\\_SB_.PCI0.GFX0.LCD0", AmlObjectKind::Device));
    g_objects.push_back(MakeEntry("\\_SB_.PCI0.EC0_", AmlObjectKind::Device));
}

void AddMethod(const char* path, std::vector<u8> body)
{
    FakeMethod m{};
    m.entry = MakeEntry(path, AmlObjectKind::Method);
    m.body = std::move(body);
    g_methods.push_back(std::move(m));
}

void PushSeg(std::vector<u8>& v, const char* seg4)
{
    for (u32 i = 0; i < 4u; ++i)
        v.push_back(static_cast<u8>(seg4[i]));
}

// `\_SB_.PCI0.GFX0.LCD0` as a rooted MultiNamePath.
void PushLcdPath(std::vector<u8>& v)
{
    v.push_back('\\');
    v.push_back(0x2F);
    v.push_back(4);
    PushSeg(v, "_SB_");
    PushSeg(v, "PCI0");
    PushSeg(v, "GFX0");
    PushSeg(v, "LCD0");
}

void ResetRing()
{
    g_acpi_notify_ring = AcpiNotifyRing{};
}

std::vector<AcpiNotifyEvent> PopAll()
{
    std::vector<AcpiNotifyEvent> out;
    AcpiNotifyEvent ev{};
    while (AcpiNotifyRingPop(&g_acpi_notify_ring, &ev))
        out.push_back(ev);
    return out;
}

} // namespace

// ---------------------------------------------------------------------------
// Kernel-symbol stubs required by kernel/acpi/aml_eval.cpp under DUETOS_HOST_TEST.
// ---------------------------------------------------------------------------

namespace duetos::acpi
{

const void* AcpiMapTable(u64, u64)
{
    return nullptr;
}

const AmlNamespaceEntry* AmlNamespaceFind(const char* path)
{
    if (path == nullptr)
        return nullptr;
    for (const auto& o : g_objects)
    {
        if (std::strcmp(o.path, path) == 0)
            return &o;
    }
    for (const auto& m : g_methods)
    {
        if (std::strcmp(m.entry.path, path) == 0)
            return &m.entry;
    }
    return nullptr;
}

u32 AmlNamespaceCountByKind(AmlObjectKind)
{
    return 0;
}

const AmlRegionInfo* AmlRegionFind(const char*)
{
    return nullptr;
}

const AmlFieldInfo* AmlFieldFind(const char*)
{
    return nullptr;
}

bool AmlMethodBody(const AmlNamespaceEntry* e, const u8** body, u32* len, u8* argc)
{
    for (const auto& m : g_methods)
    {
        if (&m.entry == e)
        {
            *body = m.body.data();
            *len = static_cast<u32>(m.body.size());
            *argc = 0;
            return true;
        }
    }
    return false;
}

bool AmlNameValue(const AmlNamespaceEntry*, const u8**, u32*)
{
    return false;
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
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 val)
{
    std::fprintf(stderr, "PanicWithValue(%s): %s val=0x%llx\n", sub ? sub : "", msg ? msg : "",
                 static_cast<unsigned long long>(val));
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
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

namespace
{

// ---------------------------------------------------------------------------
// Ring semantics.
// ---------------------------------------------------------------------------

void TestRingFifoFullAndWrap()
{
    static_assert(AcpiNotifyIsVideoRange(0x80u) && AcpiNotifyIsVideoRange(0x89u));
    static_assert(!AcpiNotifyIsVideoRange(0x7Fu) && !AcpiNotifyIsVideoRange(0x8Au));

    ResetRing();
    AcpiNotifyEvent ev{};
    EXPECT_FALSE(AcpiNotifyRingPop(&g_acpi_notify_ring, &ev)); // empty

    // Fill to capacity; the next push is a counted drop.
    for (u32 i = 0; i < kAcpiNotifyQueueCapacity; ++i)
    {
        char path[16];
        std::snprintf(path, sizeof(path), "\\DEV%u", i);
        EXPECT_TRUE(AcpiNotifyEnqueue(path, 0x80u + i));
    }
    EXPECT_FALSE(AcpiNotifyEnqueue("\\OVER", 0x81u));
    EXPECT_EQ(g_acpi_notify_ring.dropped, 1u);
    EXPECT_EQ(g_acpi_notify_ring.enqueued, static_cast<u64>(kAcpiNotifyQueueCapacity));

    // FIFO order, exact payloads.
    for (u32 i = 0; i < kAcpiNotifyQueueCapacity; ++i)
    {
        REQUIRE_OR_RETURN(AcpiNotifyRingPop(&g_acpi_notify_ring, &ev));
        char expect[16];
        std::snprintf(expect, sizeof(expect), "\\DEV%u", i);
        EXPECT_STREQ(ev.path, expect);
        EXPECT_EQ(ev.value, 0x80u + i);
    }
    EXPECT_FALSE(AcpiNotifyRingPop(&g_acpi_notify_ring, &ev));

    // Many laps of interleaved push/pop: every slot is reused ~16 times.
    for (u32 lap = 0; lap < kAcpiNotifyQueueCapacity * 16u; ++lap)
    {
        EXPECT_TRUE(AcpiNotifyEnqueue("\\LAP_", lap));
        EXPECT_TRUE(AcpiNotifyEnqueue("\\LAP2", lap + 1u));
        REQUIRE_OR_RETURN(AcpiNotifyRingPop(&g_acpi_notify_ring, &ev));
        EXPECT_EQ(ev.value, lap);
        REQUIRE_OR_RETURN(AcpiNotifyRingPop(&g_acpi_notify_ring, &ev));
        EXPECT_EQ(ev.value, lap + 1u);
    }
    EXPECT_FALSE(AcpiNotifyRingPop(&g_acpi_notify_ring, &ev));
    EXPECT_EQ(g_acpi_notify_ring.dropped, 1u);

    // Invalid input: counted drops, nothing published.
    EXPECT_FALSE(AcpiNotifyEnqueue(nullptr, 0x80u));
    EXPECT_FALSE(AcpiNotifyEnqueue("", 0x80u));
    EXPECT_EQ(g_acpi_notify_ring.dropped, 3u);
    EXPECT_FALSE(AcpiNotifyRingPop(&g_acpi_notify_ring, &ev));
    EXPECT_FALSE(AcpiNotifyRingPop(nullptr, &ev));
    EXPECT_FALSE(AcpiNotifyRingPush(nullptr, "\\X", 1u));

    // Over-long paths are truncated to 63 chars + NUL (ASan checks bounds).
    char longp[200];
    std::memset(longp, 'A', sizeof(longp) - 1u);
    longp[sizeof(longp) - 1u] = '\0';
    EXPECT_TRUE(AcpiNotifyEnqueue(longp, 0x85u));
    REQUIRE_OR_RETURN(AcpiNotifyRingPop(&g_acpi_notify_ring, &ev));
    EXPECT_EQ(std::strlen(ev.path), static_cast<size_t>(kAcpiNotifyPathCap - 1u));
}

struct DrainSink
{
    std::vector<AcpiNotifyEvent> seen;
};

void SinkFn(const AcpiNotifyEvent& ev, void* ctx)
{
    static_cast<DrainSink*>(ctx)->seen.push_back(ev);
}

void TestDrainBounded()
{
    ResetRing();
    for (u32 i = 0; i < 10u; ++i)
        EXPECT_TRUE(AcpiNotifyEnqueue("\\_SB_.LID0", 0x80u));
    DrainSink sink;
    EXPECT_EQ(AcpiNotifyRingDrain(&g_acpi_notify_ring, 4u, &SinkFn, &sink), 4u);
    EXPECT_EQ(sink.seen.size(), static_cast<size_t>(4u));
    EXPECT_EQ(AcpiNotifyRingDrain(&g_acpi_notify_ring, 100u, &SinkFn, &sink), 6u);
    EXPECT_EQ(AcpiNotifyRingDrain(&g_acpi_notify_ring, 100u, &SinkFn, &sink), 0u);
    EXPECT_STREQ(sink.seen[9].path, "\\_SB_.LID0");
}

// ---------------------------------------------------------------------------
// AML Notify op -> queue.
// ---------------------------------------------------------------------------

void TestAmlNotifyAbsoluteAndRelative()
{
    ResetNamespace();
    ResetRing();
    std::vector<u8> body;
    // Notify(\_SB_.PCI0.GFX0.LCD0, 0x86)
    body.push_back(0x86);
    PushLcdPath(body);
    body.push_back(0x0A);
    body.push_back(0x86);
    // Notify(GFX0, 0x80): relative single NameSeg, found by upward search
    // from "\_SB_.PCI0.EC0_._Q11" at "\_SB_.PCI0.GFX0".
    body.push_back(0x86);
    PushSeg(body, "GFX0");
    body.push_back(0x0A);
    body.push_back(0x80);
    // Notify(\_SB_.PCI0.GFX0.LCD0, Add(0x80, 0x07, Zero-target)) -> 0x87
    body.push_back(0x86);
    PushLcdPath(body);
    body.push_back(0x72);
    body.push_back(0x0A);
    body.push_back(0x80);
    body.push_back(0x0A);
    body.push_back(0x07);
    body.push_back(0x00);
    // Return(0x55)
    body.push_back(0xA4);
    body.push_back(0x0A);
    body.push_back(0x55);
    AddMethod("\\_SB_.PCI0.EC0_._Q11", body);

    u64 ret = 0;
    EXPECT_TRUE(AmlEvaluateInteger("\\_SB_.PCI0.EC0_._Q11", &ret));
    EXPECT_EQ(ret, 0x55u);
    const auto evs = PopAll();
    REQUIRE_OR_RETURN(evs.size() == 3u);
    EXPECT_STREQ(evs[0].path, "\\_SB_.PCI0.GFX0.LCD0");
    EXPECT_EQ(evs[0].value, 0x86u);
    EXPECT_STREQ(evs[1].path, "\\_SB_.PCI0.GFX0");
    EXPECT_EQ(evs[1].value, 0x80u);
    EXPECT_STREQ(evs[2].path, "\\_SB_.PCI0.GFX0.LCD0");
    EXPECT_EQ(evs[2].value, 0x87u);
}

void TestAmlNotifyUnresolvedAndLocalKeepParserInSync()
{
    ResetNamespace();
    ResetRing();
    std::vector<u8> body;
    // Notify(\NONE, 0x80) -> unresolved, dropped silently.
    body.push_back(0x86);
    body.push_back('\\');
    PushSeg(body, "NONE");
    body.push_back(0x0A);
    body.push_back(0x80);
    // Notify(Local0, 0x81) -> object refs are not modelled: no event.
    body.push_back(0x86);
    body.push_back(0x60);
    body.push_back(0x0A);
    body.push_back(0x81);
    // Notify(\_SB_.PCI0.GFX0.LCD0, 0x89) must still be parsed correctly.
    body.push_back(0x86);
    PushLcdPath(body);
    body.push_back(0x0A);
    body.push_back(0x89);
    body.push_back(0xA4);
    body.push_back(0x0A);
    body.push_back(0x66);
    AddMethod("\\_SB_.PCI0.EC0_._Q12", body);

    u64 ret = 0;
    EXPECT_TRUE(AmlEvaluateInteger("\\_SB_.PCI0.EC0_._Q12", &ret));
    EXPECT_EQ(ret, 0x66u);
    const auto evs = PopAll();
    REQUIRE_OR_RETURN(evs.size() == 1u);
    EXPECT_STREQ(evs[0].path, "\\_SB_.PCI0.GFX0.LCD0");
    EXPECT_EQ(evs[0].value, 0x89u);
    EXPECT_EQ(g_acpi_notify_ring.dropped, 0u);
}

void TestAmlNotifyMethodTargetNotInvoked()
{
    ResetNamespace();
    ResetRing();
    // \_SB_.PCI0.EC0_.SIDE: Notify(\_SB_.PCI0.GFX0.LCD0, 0x99); Return(1)
    std::vector<u8> side;
    side.push_back(0x86);
    PushLcdPath(side);
    side.push_back(0x0A);
    side.push_back(0x99);
    side.push_back(0xA4);
    side.push_back(0x01);
    AddMethod("\\_SB_.PCI0.EC0_.SIDE", side);
    // Caller: Notify(\_SB_.PCI0.EC0_.SIDE, 0x80) -- names the method object
    // itself; Notify must not run it.
    std::vector<u8> body;
    body.push_back(0x86);
    body.push_back('\\');
    body.push_back(0x2F);
    body.push_back(4);
    PushSeg(body, "_SB_");
    PushSeg(body, "PCI0");
    PushSeg(body, "EC0_");
    PushSeg(body, "SIDE");
    body.push_back(0x0A);
    body.push_back(0x80);
    AddMethod("\\_SB_.PCI0.EC0_._Q13", body);

    AmlValue out;
    EXPECT_TRUE(AmlEvaluate("\\_SB_.PCI0.EC0_._Q13", nullptr, 0, &out).has_value());
    const auto evs = PopAll();
    REQUIRE_OR_RETURN(evs.size() == 1u);
    EXPECT_STREQ(evs[0].path, "\\_SB_.PCI0.EC0_.SIDE");
    EXPECT_EQ(evs[0].value, 0x80u);
}

void TestAmlNotifyFullQueueDoesNotFailMethod()
{
    ResetNamespace();
    ResetRing();
    for (u32 i = 0; i < kAcpiNotifyQueueCapacity; ++i)
        EXPECT_TRUE(AcpiNotifyEnqueue("\\FILL", i));
    std::vector<u8> body;
    body.push_back(0x86);
    PushLcdPath(body);
    body.push_back(0x0A);
    body.push_back(0x86);
    body.push_back(0xA4);
    body.push_back(0x0A);
    body.push_back(0x77);
    AddMethod("\\_SB_.PCI0.EC0_._Q14", body);
    u64 ret = 0;
    EXPECT_TRUE(AmlEvaluateInteger("\\_SB_.PCI0.EC0_._Q14", &ret));
    EXPECT_EQ(ret, 0x77u);
    EXPECT_EQ(g_acpi_notify_ring.dropped, 1u);
    EXPECT_EQ(PopAll().size(), static_cast<size_t>(kAcpiNotifyQueueCapacity));
}

void TestAmlNotifyTruncatedBytecodeFails()
{
    ResetNamespace();
    ResetRing();
    // Notify with the value operand missing: the method must fail rather
    // than run off the end of the body.
    std::vector<u8> body;
    body.push_back(0x86);
    PushLcdPath(body);
    AddMethod("\\_SB_.PCI0.EC0_._Q15", body);
    AmlValue out;
    EXPECT_FALSE(AmlEvaluate("\\_SB_.PCI0.EC0_._Q15", nullptr, 0, &out).has_value());
    EXPECT_EQ(PopAll().size(), static_cast<size_t>(0u));
}

// ---------------------------------------------------------------------------
// Block-layer capacity update + virtio config contract.
// ---------------------------------------------------------------------------

i32 DummyRead(void*, u64, u32, void*)
{
    return 0;
}

void TestBlockUpdateCapacity()
{
    using namespace duetos::drivers::storage;
    static const BlockOps ops{&DummyRead, nullptr, nullptr, nullptr};
    BlockSlotTable t{};
    BlockDesc d{};
    d.name = "vblk0";
    d.ops = &ops;
    d.sector_size = 512u;
    d.sector_count = 2048u;
    const u32 h = t.Register(d);
    REQUIRE_OR_RETURN(h != kBlockHandleInvalid);
    const u32 gen = t.Generation(h);
    EXPECT_TRUE(t.UpdateCapacity(h, 4096u));
    EXPECT_EQ(t.entries[h].desc.sector_count, 4096u);
    EXPECT_TRUE(t.UpdateCapacity(h, 1024u)); // shrink
    EXPECT_EQ(t.entries[h].desc.sector_count, 1024u);
    EXPECT_EQ(t.Generation(h), gen); // same device, same generation
    EXPECT_FALSE(t.UpdateCapacity(h, 0u));
    EXPECT_EQ(t.entries[h].desc.sector_count, 1024u);
    EXPECT_FALSE(t.UpdateCapacity(h + 1u, 4096u)); // never registered
    EXPECT_FALSE(t.UpdateCapacity(kBlockHandleInvalid, 4096u));
    EXPECT_TRUE(t.Unregister(h));
    EXPECT_FALSE(t.UpdateCapacity(h, 8192u)); // dead slot
    EXPECT_EQ(t.entries[h].desc.sector_count, 1024u);
}

struct FakeCfg
{
    u32 words[4];
    u8 gen;
    u32 bump_reads_left; // bump the generation on this many lo-word reads
};

u8 FakeGen(void* c)
{
    return static_cast<FakeCfg*>(c)->gen;
}

u32 FakeRead32(void* c, u32 off)
{
    auto* f = static_cast<FakeCfg*>(c);
    if (off == 0u && f->bump_reads_left > 0u)
    {
        --f->bump_reads_left;
        ++f->gen; // device changed config mid-read
    }
    return f->words[off / 4u];
}

void TestVirtioConfigStableRead()
{
    using namespace duetos::drivers::virtio::virtio_irq_contract;
    FakeCfg f{{0x89ABCDEFu, 0x01234567u, 0u, 0u}, 7u, 0u};
    const ConfigReadOps ops{&FakeGen, &FakeRead32, &f};
    u64 v = 0;
    EXPECT_TRUE(ReadConfigU64Stable(ops, 0u, kConfigGenerationMaxAttempts, &v));
    EXPECT_EQ(v, 0x0123456789ABCDEFull);

    f.bump_reads_left = 3u; // settles on the 4th attempt
    v = 0;
    EXPECT_TRUE(ReadConfigU64Stable(ops, 0u, kConfigGenerationMaxAttempts, &v));
    EXPECT_EQ(v, 0x0123456789ABCDEFull);

    f.bump_reads_left = 100u; // never settles -> bounded failure
    v = 0x5Au;
    EXPECT_FALSE(ReadConfigU64Stable(ops, 0u, kConfigGenerationMaxAttempts, &v));
    EXPECT_EQ(v, 0x5Au);

    const ConfigReadOps bad{nullptr, &FakeRead32, &f};
    EXPECT_FALSE(ReadConfigU64Stable(bad, 0u, 4u, &v));

    static_assert(EvaluateCapacityChange(100u, 100u) == CapacityChange::Unchanged);
    static_assert(EvaluateCapacityChange(100u, 200u) == CapacityChange::Grew);
    static_assert(EvaluateCapacityChange(200u, 100u) == CapacityChange::Shrank);
    static_assert(EvaluateCapacityChange(100u, 0u) == CapacityChange::Invalid);
    static_assert(EvaluateCapacityChange(100u, ~0ull) == CapacityChange::Invalid);
    EXPECT_EQ(EvaluateCapacityChange(2048u, 4096u), CapacityChange::Grew);
    EXPECT_EQ(kConfigMsixEntry, 1u);
}

} // namespace

int main()
{
    TestRingFifoFullAndWrap();
    TestDrainBounded();
    TestAmlNotifyAbsoluteAndRelative();
    TestAmlNotifyUnresolvedAndLocalKeepParserInSync();
    TestAmlNotifyMethodTargetNotInvoked();
    TestAmlNotifyFullQueueDoesNotFailMethod();
    TestAmlNotifyTruncatedBytecodeFails();
    TestBlockUpdateCapacity();
    TestVirtioConfigStableRead();
    return duetos_host_test::finish_main("acpi_notify_queue");
}
