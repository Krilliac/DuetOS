#pragma once

// aml_eval_host_stubs.h -- a synthetic ACPI namespace plus the kernel symbols
// kernel/acpi/aml_eval.cpp needs under DUETOS_HOST_TEST. Include it from ONE
// translation unit per test: it defines the symbols.

#include "acpi/acpi.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "aml_bytecode_builder.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/page.h"
#include "time/timekeeper.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>

namespace duetos::aml_test
{

struct FakeObject
{
    acpi::AmlNamespaceEntry entry;
    Bytes body;
    u8 argc;
};

// A deque: entries keep their address while more are added.
inline std::deque<FakeObject> g_objects;

// Lowest stack address seen at a method call, and the number of calls.
inline u64 g_lowest_stack = ~0ull;
inline u32 g_method_calls = 0;

inline void Add(const char* path, acpi::AmlObjectKind kind, Bytes body = {}, u8 argc = 0)
{
    FakeObject o{};
    std::snprintf(o.entry.path, sizeof(o.entry.path), "%s", path);
    o.entry.kind = kind;
    o.entry.method_args = argc;
    o.body = std::move(body);
    o.argc = argc;
    g_objects.push_back(std::move(o));
}
inline void AddDevice(const char* path)
{
    Add(path, acpi::AmlObjectKind::Device);
}
inline void AddMethod(const char* path, u8 argc, Bytes body)
{
    Add(path, acpi::AmlObjectKind::Method, std::move(body), argc);
}
inline void AddName(const char* path, Bytes value)
{
    Add(path, acpi::AmlObjectKind::Name, std::move(value));
}

} // namespace duetos::aml_test

namespace duetos::acpi
{

const void* AcpiMapTable(u64, u64)
{
    return nullptr;
}
u32 AmlNamespaceCount()
{
    return static_cast<u32>(aml_test::g_objects.size());
}
const AmlNamespaceEntry* AmlNamespaceEntryAt(u32 i)
{
    return i < aml_test::g_objects.size() ? &aml_test::g_objects[i].entry : nullptr;
}
const AmlNamespaceEntry* AmlNamespaceFind(const char* path)
{
    if (path == nullptr)
        return nullptr;
    for (const auto& o : aml_test::g_objects)
        if (std::strcmp(o.entry.path, path) == 0)
            return &o.entry;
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
#if !defined(_MSC_VER)
    const u64 here = reinterpret_cast<u64>(__builtin_frame_address(0));
    aml_test::g_lowest_stack = here < aml_test::g_lowest_stack ? here : aml_test::g_lowest_stack;
#endif
    ++aml_test::g_method_calls;
    for (const auto& o : aml_test::g_objects)
    {
        if (&o.entry == e && e->kind == AmlObjectKind::Method)
        {
            *body = o.body.data();
            *len = static_cast<u32>(o.body.size());
            *argc = o.argc;
            return true;
        }
    }
    return false;
}
bool AmlNameValue(const AmlNamespaceEntry* e, const u8** data, u32* len)
{
    for (const auto& o : aml_test::g_objects)
    {
        if (&o.entry == e && e->kind == AmlObjectKind::Name)
        {
            *data = o.body.data();
            *len = static_cast<u32>(o.body.size());
            return true;
        }
    }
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
} // namespace duetos::core
