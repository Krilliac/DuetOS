// Hosted tests for the fail-closed Win32 thunk-retirement policy.
//
// Including the policy's X-macro manifest here proves that the loader
// deny list and the build-gated DLL export list cannot drift apart.

#include "host_test_helper.h"
#include "subsystems/win32/thunk_retirement_policy.h"

#include <cstddef>
#include <cstdio>
#include <fstream>
#include <regex>
#include <string>

#ifndef DUETOS_THUNKS_TABLE_INC
#error "DUETOS_THUNKS_TABLE_INC must point at kernel/subsystems/win32/thunks_table.inc"
#endif

using duetos::win32::IsRetiredKernel32ImportName;
using duetos::win32::kRetiredKernel32Imports;
using duetos::win32::RetiredNamedImportWouldFallBack;
using duetos::win32::ThunkRetirementRequiresRealDll;

namespace
{
// BOOL/BOOLEAN-returning security APIs whose TRUE asserts out-params hold a
// verdict / random bytes: a constant fallback may only return 0.
constexpr const char* kBoolSecurityImports[] = {
    "AccessCheck",
    "AccessCheckByType",
    "AccessCheckByTypeResultList",
    "AccessCheckAndAuditAlarmA",
    "AccessCheckAndAuditAlarmW",
    "CheckTokenMembership",
    "PrivilegeCheck",
    "SystemFunction036",
    "RtlGenRandom",
    "CryptGenRandom",
};
// NTSTATUS-returning RNG: 0 means success, so a zero pin is fail-open.
constexpr const char* kStatusRngImports[] = {"BCryptGenRandom"};

template <std::size_t N> bool InList(const std::string& n, const char* const (&list)[N])
{
    for (const char* item : list)
    {
        if (n == item)
            return true;
    }
    return false;
}

// Text scan of the real table, so the rule holds even for rows a reviewer
// never reads. kernel/subsystems/win32/thunks.cpp static_asserts the same.
void SecurityThunksFailClosed()
{
    std::ifstream in(DUETOS_THUNKS_TABLE_INC);
    EXPECT_TRUE(in.good());
    if (!in.good())
        return;
    // Strip line comments so prose cannot masquerade as a row.
    std::string stripped;
    std::string line;
    while (std::getline(in, line))
    {
        const std::size_t c = line.find("//");
        stripped += (c == std::string::npos) ? line : line.substr(0, c);
        stripped += '\n';
    }
    const std::regex row(R"re(\{\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*(kOff\w+)\s*\})re");
    unsigned rows = 0;
    unsigned security_rows = 0;
    for (std::sregex_iterator it(stripped.begin(), stripped.end(), row), end; it != end; ++it)
    {
        ++rows;
        const std::string dll = (*it)[1].str();
        const std::string name = (*it)[2].str();
        const std::string off = (*it)[3].str();
        if (dll == "kernel32.dll" && IsRetiredKernel32ImportName(name.c_str()))
        {
            std::fprintf(stderr, "retired kernel32 import still present in thunks_table.inc: %s\n", name.c_str());
            EXPECT_TRUE(false);
        }
        const bool is_bool = InList(name, kBoolSecurityImports);
        const bool is_status = InList(name, kStatusRngImports);
        if (is_bool || is_status)
            ++security_rows;
        const bool bool_bad = is_bool && off != "kOffPinReturn0" && off != "kOffReturnZero";
        const bool status_bad =
            is_status && (off == "kOffPinReturn0" || off == "kOffReturnZero" || off == "kOffPinHresultSOk");
        if (bool_bad || status_bad)
        {
            std::fprintf(stderr, "fail-open security thunk row: {%s, %s, %s}\n", dll.c_str(), name.c_str(),
                         off.c_str());
            EXPECT_TRUE(false);
        }
    }
    // Parser-rot guards: a regex miss must not pass vacuously.
    EXPECT_TRUE(rows > 500u);
    EXPECT_TRUE(security_rows > 0u);
}
} // namespace

int main()
{
    unsigned count = 0;
    for (const char* name : kRetiredKernel32Imports)
    {
        ++count;
        EXPECT_TRUE(ThunkRetirementRequiresRealDll("kernel32.dll", name));
        EXPECT_TRUE(ThunkRetirementRequiresRealDll("KERNEL32.DLL", name));
        EXPECT_TRUE(ThunkRetirementRequiresRealDll("kernel32", name));
        EXPECT_TRUE(ThunkRetirementRequiresRealDll("kernelbase.dll", name));
        EXPECT_TRUE(IsRetiredKernel32ImportName(name));
    }
    EXPECT_EQ(count, 44u);

    EXPECT_FALSE(ThunkRetirementRequiresRealDll("kernel32.dll", "createthread"));
    EXPECT_FALSE(ThunkRetirementRequiresRealDll("kernel32.dll", "CreateThreadEx"));
    EXPECT_FALSE(ThunkRetirementRequiresRealDll("kernelbase.dll", "CreateThreadEx"));
    EXPECT_FALSE(ThunkRetirementRequiresRealDll("ntdll.dll", "GetLastError"));
    EXPECT_FALSE(ThunkRetirementRequiresRealDll("api-ms-win-not-a-contract.dll", "GetLastError"));
    EXPECT_FALSE(ThunkRetirementRequiresRealDll(nullptr, "CreateThread"));
    EXPECT_FALSE(ThunkRetirementRequiresRealDll("kernel32.dll", nullptr));
    EXPECT_FALSE(IsRetiredKernel32ImportName(nullptr));
    EXPECT_FALSE(IsRetiredKernel32ImportName("interlockedincrement"));
    EXPECT_FALSE(IsRetiredKernel32ImportName("_InterlockedIncrement"));
    EXPECT_FALSE(IsRetiredKernel32ImportName("InterlockedIncrement64"));
    EXPECT_FALSE(IsRetiredKernel32ImportName("tlsalloc"));
    EXPECT_TRUE(IsRetiredKernel32ImportName("FlsAlloc"));
    EXPECT_TRUE(IsRetiredKernel32ImportName("IsThreadAFiber"));
    EXPECT_TRUE(IsRetiredKernel32ImportName("GetOverlappedResult"));
    EXPECT_TRUE(IsRetiredKernel32ImportName("GetOverlappedResultEx"));
    EXPECT_TRUE(IsRetiredKernel32ImportName("CreateFileA"));
    EXPECT_TRUE(IsRetiredKernel32ImportName("ReadDirectoryChangesW"));
    EXPECT_FALSE(IsRetiredKernel32ImportName("TlsAllocEx"));

    EXPECT_TRUE(RetiredNamedImportWouldFallBack(false, false, false, "GetLastError"));
    EXPECT_FALSE(RetiredNamedImportWouldFallBack(false, false, true, "GetLastError"));
    EXPECT_FALSE(RetiredNamedImportWouldFallBack(true, false, false, "GetLastError"));
    EXPECT_FALSE(RetiredNamedImportWouldFallBack(true, false, false, "GetTickCount"));
    EXPECT_FALSE(RetiredNamedImportWouldFallBack(true, false, false, "InterlockedIncrement"));
    EXPECT_FALSE(RetiredNamedImportWouldFallBack(true, false, false, "TlsAlloc"));
    EXPECT_FALSE(RetiredNamedImportWouldFallBack(false, true, false, "GetLastError"));
    EXPECT_FALSE(RetiredNamedImportWouldFallBack(false, false, false, "getlasterror"));
    EXPECT_FALSE(RetiredNamedImportWouldFallBack(false, false, false, "GetLastErrorEx"));
    EXPECT_FALSE(RetiredNamedImportWouldFallBack(false, false, false, nullptr));

    SecurityThunksFailClosed();

    return duetos_host_test::finish_main("thunk_retirement_policy");
}
