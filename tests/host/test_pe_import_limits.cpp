// PE loader: how many functions one program may import.
//
// Large Qt programs import more than 2048 functions from one DLL
// (Wireshark: 2054 from Qt6Widgets.dll). Every one of them must be bound: a
// slot that is left alone holds a name's address, and the first call through
// it jumps there. A file whose descriptors share one long table is refused
// after a bounded amount of work.
//
// And which functions it really got: the image guard judges a streamed file
// before it is mapped, the binder reads the names after relocation. What was
// bound is reported, and the guard is asked again when it had not seen it.
//
// Real kernel code under test, taken verbatim from kernel/loader/pe_loader.cpp
// by host_kernel_function(): the four import resolvers (import and
// delay-import table, whole file and mapped image), the thunk decoder and the
// mapped image's relocation pass; from security/guard.cpp the name match
// and the second question. The address space is one flat buffer that is the
// file and the mapped image at once; symbol lookup, logging, the page-table
// write and the guard's judgement are doubles.
#include "host_test_helper.h"

#include "loader/loader_trace.h"
#include "loader/pe_delay_import.h"
#if __has_include("loader/pe_import_limits.h")
#include "loader/pe_import_limits.h"
#endif
#include "loader/pe_reloc_block.h"
#include "security/exception_id.h"
#include "security/guard.h"
#include "util/types.h"

#include <cstring>
#include <string>
#include <vector>

#define KPATH(...)
#define KLOG_TRACE_SCOPE(...)
#define KDBG(...)
#define KDBG_V(...)
#define KDBG_2V(...)
#define KLOG_ERROR_2V(...)

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
constexpr u64 kBase = 0x140000000;
std::vector<u8> g_image;
std::vector<bool> g_written; // one per image byte
u64 g_binds = 0;
} // namespace

namespace duetos::mm
{
struct AddressSpace
{
};
} // namespace duetos::mm

namespace duetos::arch
{
struct SerialLineGuard
{
    SerialLineGuard() {}
};
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::diag
{
enum class FixDetector : u8
{
    UnmappedThunk
};
bool FixJournalRecord(FixDetector, const char*, const char*, u64, u64)
{
    return true;
}
} // namespace duetos::diag

namespace duetos::win32
{
constexpr u64 kWin32ThunksVa = 0x60000000;
} // namespace duetos::win32

namespace duetos::loader
{
bool ImageRangeInBounds(u64 off, u64 span, u64 image_size)
{
    return off <= image_size && span <= image_size - off;
}
bool ImageDirectWriteLe(mm::AddressSpace*, u64 va, u64 n, u64 v)
{
    for (u64 i = 0; i < n; ++i)
    {
        g_written[va - kBase + i] = true;
        g_image[va - kBase + i] = static_cast<u8>(v >> (8 * i));
    }
    return true;
}
bool ImageDirectReadLe(mm::AddressSpace*, u64 va, u64 n, u64& v)
{
    v = 0;
    for (u64 i = 0; i < n; ++i)
        v |= u64(g_image[va - kBase + i]) << (8 * i);
    return true;
}
} // namespace duetos::loader

namespace duetos::security
{
int g_gate_calls = 0;
u32 g_gate_apis = 0; // the mask the guard was asked about last
bool g_gate_answer = false;
void GuardRememberAllow(const u8*) {}
namespace
{
u64 g_scan_count = 0;
struct GateOptions
{
    bool* always_out = nullptr;
};
Mode EffectiveMode(const GateOptions&)
{
    return Mode::Enforce;
}
bool JudgeImage(const ImageDescriptor& desc, const GateOptions&, Mode)
{
    ++g_gate_calls;
    g_gate_apis = desc.pe_imports->api_mask;
    return g_gate_answer;
}
bool DescriptorDigest(const ImageDescriptor&, u8 (&)[32])
{
    return false;
}
#include "pil_guard_apis.inc"
} // namespace
#include "pil_gate_bound.inc"
#include "pil_guard_api_mask.inc"
} // namespace duetos::security

namespace duetos::core
{
enum class LogLevel : u8
{
    Info,
    Warn
};
void LogWithValue(LogLevel, const char*, const char*, u64) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*) {}
void CleanroomTraceRecord(const char*, const char*, u64, u64, u64) {}

struct DllImage
{
};

namespace
{
constexpr u64 kDirEntryImport = 1;
constexpr u64 kDirEntryBaseReloc = 5;
constexpr u64 kDirEntryDelayImport = 13;
constexpr u32 kImportDescriptorSize = 20;
constexpr u32 kMaxImportDescriptors = 128;

struct PeHeaders
{
    u64 image_base;
    u64 preferred_image_base;
    u64 image_size;
    bool is_pe32;
};
struct PeDataDir
{
    u32 rva, size;
};
struct ImportBinding
{
    u64 stub_va = 0;
    bool is_noop_stub = false;
};
PeDataDir g_dir{};
PeDataDir g_reloc_dir{};

u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}
u64 LeU64(const u8* p)
{
    return u64(LeU32(p)) | (u64(LeU32(p + 4)) << 32);
}
PeDataDir ReadDataDir(const u8*, u64, const PeHeaders&, u64 idx)
{
    return idx == kDirEntryBaseReloc ? g_reloc_dir : g_dir;
}
u64 RvaToFile(const u8*, u64 file_len, const PeHeaders&, u32 rva)
{
    return rva < file_len ? rva : ~u64(0);
}
bool ReadUserSpan(mm::AddressSpace*, u64 va, void* dst, u64 len)
{
    if (va < kBase || !loader::ImageRangeInBounds(va - kBase, len, g_image.size()))
        return false;
    std::memcpy(dst, g_image.data() + (va - kBase), len);
    return true;
}
bool ReadMappedCString(mm::AddressSpace*, u64, u64 image_size, u32 rva, char* out, u64 cap)
{
    for (u64 i = 0; i < cap && rva + i < image_size; ++i)
    {
        out[i] = static_cast<char>(g_image[rva + i]);
        if (out[i] == '\0')
            return true;
    }
    return false;
}
void BuildFixJournalPin(const char*, const char*, char (&)[40]) {}
u64 FindPreloadedDllBaseForDelayHmod(const char*, const DllImage*, u64)
{
    return 0;
}
bool BindImportSymbol(const PeHeaders&, const char*, const char*, bool, u32, const DllImage*, u64, u64, u32, u32,
                      ImportBinding& out)
{
    ++g_binds;
    out.stub_va = 0x7000;
    return true;
}

#include "pil_bounded_cstring.inc"
#include "pil_decode_thunk.inc"
#include "pil_decode_thunk_mapped.inc"
#include "pil_resolve_delay.inc"
#include "pil_resolve_delay_mapped.inc"
#include "pil_resolve_imports.inc"
#include "pil_resolve_imports_mapped.inc"
#include "pil_relocate_mapped.inc"
} // namespace
} // namespace duetos::core

namespace
{
using namespace duetos::core;

void Put32(u64 off, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        g_image[off + i] = static_cast<u8>(v >> (8 * i));
}

constexpr u32 kTable = 0x1000;
constexpr u32 kName = 0x3000;
constexpr u32 kThunks = 0x4000;

// `dlls` descriptors that all name one table of `functions` entries, and one
// IAT each time the same. Returns the IAT's address.
u32 Build(u32 dlls, u32 functions, bool delay, bool pe32)
{
    const u32 ent = pe32 ? 4 : 8;
    const u32 stride = delay ? 32 : 20;
    const u32 iat = kThunks + (functions + 1) * ent;
    const u32 names = iat + (functions + 1) * ent;
    g_image.assign(names + functions * 8 + 64, 0);
    g_written.assign(g_image.size(), false);
    g_binds = 0;
    std::memcpy(g_image.data() + kName, "Qt6Widgets.dll", 15);
    for (u32 i = 0; i < functions; ++i)
    {
        Put32(kThunks + i * ent, names + i * 8);
        const std::string fn = "f" + std::to_string(i);
        std::memcpy(g_image.data() + names + i * 8 + 2, fn.c_str(), fn.size() < 6 ? fn.size() : 6);
    }
    for (u32 d = 0; d < dlls; ++d)
    {
        const u32 at = kTable + d * stride;
        if (delay)
        {
            Put32(at, 1);
            Put32(at + 4, kName);
            Put32(at + 12, iat);
            Put32(at + 16, kThunks);
        }
        else
        {
            Put32(at, kThunks);
            Put32(at + 12, kName);
            Put32(at + 16, iat);
        }
    }
    g_dir = PeDataDir{kTable, (dlls + 1) * stride};
    return iat;
}

// The streamed image's two resolvers, reporting the injection-family names
// they bound. A loader that reports none leaves `bound` alone.
template <class Headers> bool ResolveMapped(bool delay, const Headers& h, duetos::mm::AddressSpace* as, u32& bound)
{
    const u8* file = g_image.data();
    const u64 len = g_image.size();
    const DllImage* none = nullptr;
    if constexpr (requires { ResolveImportsFromMappedAs(file, len, h, as, none, u64{0}, bound); })
        return delay ? ResolveDelayImportsFromMappedAs(file, len, h, as, none, u64{0}, bound)
                     : ResolveImportsFromMappedAs(file, len, h, as, none, u64{0}, bound);
    else
        return delay ? ResolveDelayImportsFromMappedAs(file, len, h, as, none, u64{0})
                     : ResolveImportsFromMappedAs(file, len, h, as, none, u64{0});
}

bool Resolve(bool delay, bool mapped, bool pe32)
{
    duetos::mm::AddressSpace as{};
    const PeHeaders h{kBase, kBase, g_image.size(), pe32};
    const u8* file = g_image.data();
    const u64 len = g_image.size();
    u32 bound = 0;
    if (mapped)
        return ResolveMapped(delay, h, &as, bound);
    return delay ? ResolveDelayImports(file, len, h, &as, nullptr, 0) : ResolveImports(file, len, h, &as, nullptr, 0);
}

void TestEveryFunctionOfALargeDllIsBound()
{
    for (const bool delay : {false, true})
        for (const bool mapped : {false, true})
            for (const bool pe32 : {false, true})
                for (const u32 functions : {3u, 2054u, 9000u})
                {
                    const u32 iat = Build(1, functions, delay, pe32);
                    EXPECT_TRUE(Resolve(delay, mapped, pe32));
                    EXPECT_EQ(g_binds, u64{functions});
                    EXPECT_TRUE(g_written[iat]);
                    EXPECT_TRUE(g_written[iat + (functions - 1) * (pe32 ? 4 : 8)]);
                }
}

// 60 descriptors, 6000 functions each, one table: 360000 lookups if nothing
// stops it.
void TestSharedTableIsRefusedEarly()
{
    for (const bool delay : {false, true})
        for (const bool mapped : {false, true})
        {
            (void)Build(60, 6000, delay, false);
            EXPECT_FALSE(Resolve(delay, mapped, false));
            EXPECT_TRUE(g_binds <= 64 * 1024);
        }
}

// Three imports, and one relocation of the second name-table entry. In the
// file that entry names "ExitProcess"; 64 KiB further on lies the name that
// the entry points at once the image is mapped there.
struct Relocated
{
    u32 bound = 0;
    bool resolved = false;

    Relocated(bool delay, bool pe32, u64 delta, const char* first, const char* second)
    {
        (void)Build(1, 3, delay, pe32);
        const u32 names = 0x8000;
        g_image.resize(0x20000, 0);
        g_written.assign(g_image.size(), false);
        const u32 ent = pe32 ? 4 : 8;
        const char* const in_file[3] = {first, "ExitProcess", "CloseHandle"};
        for (u32 i = 0; i < 3; ++i)
        {
            Put32(kThunks + i * ent, names + i * 0x40);
            std::memcpy(g_image.data() + names + i * 0x40 + 2, in_file[i], std::strlen(in_file[i]) + 1);
        }
        std::memcpy(g_image.data() + names + 0x10040 + 2, second, std::strlen(second) + 1);
        // One block, one entry for the slot and one of padding.
        g_reloc_dir = PeDataDir{0xF000, 12};
        Put32(0xF000, kThunks);
        Put32(0xF004, 12);
        Put32(0xF008, ((pe32 ? 3u : 10u) << 12) | ent);

        duetos::mm::AddressSpace as{};
        const PeHeaders h{kBase, kBase - delta, g_image.size(), pe32};
        EXPECT_TRUE(ApplyRelocationsFromMappedAs(g_image.data(), g_image.size(), h, &as, delta));
        resolved = ResolveMapped(delay, h, &as, bound);
        g_reloc_dir = PeDataDir{};
    }
};

// Asked with what the guard saw in the file; true when loading may go on.
bool AdmittedAfter(const Relocated& image, u32 seen_in_file, bool gate_answer)
{
    namespace sec = duetos::security;
    sec::StreamedPeJudgement judgement{};
    judgement.imports = sec::PeImportSummary{true, false, 1, seen_in_file};
    const sec::ImageDescriptor desc{sec::ImageKind::WindowsPE, "big.exe", g_image.data(), 0x400};
    sec::g_gate_calls = 0;
    sec::g_gate_apis = 0;
    sec::g_gate_answer = gate_answer;
    return sec::GateBoundPeImports(desc, image.bound, judgement);
}

void TestNamesBoundAfterRelocationAreJudged()
{
    constexpr u32 kRemoteThread = 1u << 0;
    constexpr u32 kWriteMemory = 1u << 3;
    for (const bool delay : {false, true})
        for (const bool pe32 : {false, true})
        {
            // Not moved: the names are the ones in the file.
            const Relocated still(delay, pe32, 0, "WriteProcessMemory", "CreateRemoteThread");
            EXPECT_TRUE(still.resolved);
            EXPECT_TRUE(AdmittedAfter(still, kWriteMemory, false));
            EXPECT_EQ(duetos::security::g_gate_calls, 0);

            // Moved by 64 KiB: the guard is asked about both, and its answer counts.
            const Relocated moved(delay, pe32, 0x10000, "WriteProcessMemory", "CreateRemoteThread");
            EXPECT_TRUE(moved.resolved);
            EXPECT_FALSE(AdmittedAfter(moved, kWriteMemory, false));
            EXPECT_EQ(duetos::security::g_gate_calls, 1);
            EXPECT_EQ(duetos::security::g_gate_apis, kRemoteThread | kWriteMemory);
            EXPECT_TRUE(AdmittedAfter(moved, kWriteMemory, true));

            // It knew both from the file: no second question.
            EXPECT_TRUE(AdmittedAfter(moved, kRemoteThread | kWriteMemory, false));
            EXPECT_EQ(duetos::security::g_gate_calls, 0);

            // Moved to another ordinary name.
            const Relocated harmless(delay, pe32, 0x10000, "GetTickCount", "ReadFile");
            EXPECT_TRUE(harmless.resolved);
            EXPECT_TRUE(AdmittedAfter(harmless, 0, false));
            EXPECT_EQ(duetos::security::g_gate_calls, 0);
        }
}

} // namespace

int main()
{
    TestEveryFunctionOfALargeDllIsBound();
    TestSharedTableIsRefusedEarly();
    TestNamesBoundAfterRelocationAreJudged();
    return ::duetos_host_test::finish_main("pe_import_limits");
}
