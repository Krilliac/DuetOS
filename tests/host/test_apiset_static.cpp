// test_apiset_static.cpp -- hosted coverage for the static API-set contract
// table (kernel/loader/apiset_static.cpp). ApiSetSelfTest only runs in a QEMU
// boot; these checks run in host CI.
//
// The production TU is compiled into this test so the anonymous-namespace
// table is visible. Every lookup is compared with an independent linear
// oracle, so a broken binary search or a row no real import can reach fails.

#include "host_test_helper.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "loader/apiset_static.cpp"

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub, msg);
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 v)
{
    std::fprintf(stderr, "Panic(%s): %s 0x%llx\n", sub, msg, static_cast<unsigned long long>(v));
    std::abort();
}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace
{

namespace ld = duetos::loader;
using duetos::u32;

std::string LowerCopy(std::string s)
{
    for (char& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string UpperCopy(std::string s)
{
    for (char& c : s)
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return s;
}

bool EndsWith(const std::string& s, const char* tail)
{
    const std::size_t n = std::strlen(tail);
    return s.size() >= n && s.compare(s.size() - n, n, tail) == 0;
}

bool AllDigitsFrom(const std::string& s, std::size_t from)
{
    if (from >= s.size())
        return false;
    for (std::size_t i = from; i < s.size(); ++i)
    {
        if (s[i] < '0' || s[i] > '9')
            return false;
    }
    return true;
}

// Independent statement of the import-name -> contract-head rule: fold ASCII
// A-Z only (as the kernel's Lc does), drop ".dll", then drop at most two
// trailing "-<digits>" groups.
std::string AsciiLower(std::string s)
{
    for (char& c : s)
    {
        if (c >= 'A' && c <= 'Z')
            c = static_cast<char>(c + ('a' - 'A'));
    }
    return s;
}

std::string OracleHead(const std::string& name)
{
    std::string s = AsciiLower(name);
    if (EndsWith(s, ".dll"))
        s.resize(s.size() - 4);
    for (int drops = 0; drops < 2; ++drops)
    {
        const std::size_t dash = s.rfind('-');
        if (dash == std::string::npos || !AllDigitsFrom(s, dash + 1))
            break;
        s.resize(dash);
    }
    return s;
}

const char* OracleResolve(const std::string& name)
{
    const std::string head = OracleHead(name);
    if (head.empty())
        return nullptr;
    for (u32 i = 0; i < ld::kApiSetTableCount; ++i)
    {
        if (head == ld::kApiSetTable[i].contract)
            return ld::kApiSetTable[i].host;
    }
    return nullptr;
}

void ExpectAgreesWithOracle(const std::string& name)
{
    const char* const sentinel = "untouched";
    const char* host = sentinel;
    const bool hit = ld::ApiSetResolveStatic(name.c_str(), &host);
    const char* const want = OracleResolve(name);
    const bool agree = (want == nullptr) ? (!hit && host == sentinel) : (hit && host == want);
    if (!agree)
        std::fprintf(stderr, "  apiset lookup disagrees with oracle for '%.80s'\n", name.c_str());
    EXPECT_TRUE(agree);
}

// A real api-set contract head always ends in its level tag "-l<N>"
// (api-ms-win-<area>-<name>-l<N>-<major>-<minor>.dll). A row without it can
// never equal the head of a real import name, so it is dead.
bool EndsWithLevelTag(const std::string& contract)
{
    const std::size_t dash = contract.rfind('-');
    return dash != std::string::npos && dash + 1 < contract.size() && contract[dash + 1] == 'l' &&
           AllDigitsFrom(contract, dash + 2);
}

void TestTableShape()
{
    EXPECT_TRUE(ld::kApiSetTableCount > 0u);
    for (u32 i = 0; i < ld::kApiSetTableCount; ++i)
    {
        const std::string contract = ld::kApiSetTable[i].contract;
        const std::string host = ld::kApiSetTable[i].host;
        const bool ok = contract == LowerCopy(contract) && host == LowerCopy(host) && host.size() > 4 &&
                        EndsWith(host, ".dll") && OracleHead(contract) == contract &&
                        ld::ContractHeadLen(contract.c_str()) == contract.size() && EndsWithLevelTag(contract) &&
                        (i == 0 || std::strcmp(ld::kApiSetTable[i - 1].contract, contract.c_str()) < 0);
        if (!ok)
            std::fprintf(stderr, "  bad api-set row %u: '%s' -> '%s'\n", static_cast<unsigned>(i), contract.c_str(),
                         host.c_str());
        EXPECT_TRUE(ok);
    }
}

void TestEveryRowReachable()
{
    const char* const suffixes[] = {"", ".dll", ".DLL", "-1-0.dll", "-2-1.dll", "-1-0", "-3"};
    for (u32 i = 0; i < ld::kApiSetTableCount; ++i)
    {
        const std::string contract = ld::kApiSetTable[i].contract;
        for (const char* suffix : suffixes)
        {
            const std::string name = contract + suffix;
            const char* found = nullptr;
            const bool hit = ld::ApiSetResolveStatic(name.c_str(), &found);
            if (!hit || found != ld::kApiSetTable[i].host)
                std::fprintf(stderr, "  row unreachable as '%s'\n", name.c_str());
            EXPECT_TRUE(hit && found == ld::kApiSetTable[i].host);
        }
        const char* upper_host = nullptr;
        EXPECT_TRUE(ld::ApiSetResolveStatic(UpperCopy(contract + "-1-0.dll").c_str(), &upper_host) &&
                    upper_host == ld::kApiSetTable[i].host);
        ExpectAgreesWithOracle(contract.substr(0, contract.size() - 1));
        ExpectAgreesWithOracle(contract + "x");
        ExpectAgreesWithOracle(contract + "-1-0-0.dll");
    }
}

void TestEdgeInputs()
{
    const char* const probes[] = {
        "",
        ".dll",
        "-",
        "-1",
        "-1-0.dll",
        "l1-1-0.dll",
        "kernel32.dll",
        "api-ms-win-core-file-l1-2-3-4.dll", // three version groups: only two are dropped
        "api-ms-win-core-file-l1-.dll",      // an empty group is not a version
        "api-ms-win-core-file-l1-1-0.dllx",  // not a .dll suffix
        "api-ms-win-core-file-l1-1-0.dll",
        "API-MS-WIN-CORE-FILE-L1-1-0.DLL",
        "\xC0pi-ms-win-core-file-l1-1-0.dll", // high-bit byte: only A-Z fold, never matches
        "api-ms-win-core-file",
        "api-ms-win-core-com",
        "api-ms-win-fake-nonexistent-l99-0-0.dll",
    };
    for (const char* probe : probes)
        ExpectAgreesWithOracle(probe);

    const char* host = nullptr;
    EXPECT_FALSE(ld::ApiSetResolveStatic("api-ms-win-core-file-l1-2-3-4.dll", &host));
    EXPECT_TRUE(ld::ApiSetResolveStatic("API-MS-WIN-CORE-FILE-L1-1-0.DLL", &host) && host != nullptr &&
                std::strcmp(host, "kernelbase.dll") == 0);

    // The "obsolete" localization head is its own contract, not a version of
    // "-localization-l1".
    host = nullptr;
    EXPECT_TRUE(ld::ApiSetResolveStatic("api-ms-win-core-localization-obsolete-l1-2-0.dll", &host) && host != nullptr &&
                std::strcmp(host, "kernelbase.dll") == 0);

    ExpectAgreesWithOracle(std::string(64 * 1024, 'a') + "-1-0.dll");

    EXPECT_FALSE(ld::ApiSetResolveStatic(nullptr, &host));
    EXPECT_FALSE(ld::ApiSetResolveStatic("api-ms-win-core-file-l1", nullptr));
}

// Direct pins on the head rule (ContractHeadLen, lines up to the binary
// search).
void TestContractHeadLen()
{
    EXPECT_EQ(ld::ContractHeadLen("api-ms-win-core-string-l1-2-0.dll"),
              static_cast<u32>(std::strlen("api-ms-win-core-string-l1")));
    EXPECT_EQ(ld::ContractHeadLen("api-ms-win-core-string-l1"),
              static_cast<u32>(std::strlen("api-ms-win-core-string-l1")));
    EXPECT_EQ(ld::ContractHeadLen("api-ms-win-core-string-l1.DLL"),
              static_cast<u32>(std::strlen("api-ms-win-core-string-l1")));
    EXPECT_EQ(ld::ContractHeadLen("x-"), 2u); // an empty digit group is not dropped
}

void TestComContractResolves()
{
    const char* host = nullptr;
    EXPECT_TRUE(ld::ApiSetResolveStatic("api-ms-win-core-com-l1-1-0.dll", &host) && host != nullptr &&
                std::strcmp(host, "ole32.dll") == 0);
    host = nullptr;
    EXPECT_TRUE(ld::ApiSetResolveStatic("api-ms-win-core-com-l1-1-1.dll", &host) && host != nullptr &&
                std::strcmp(host, "ole32.dll") == 0);
}

} // namespace

int main()
{
    TestTableShape();
    TestEveryRowReachable();
    TestEdgeInputs();
    TestContractHeadLen();
    TestComContractResolves();
    ld::ApiSetSelfTest(); // the Panic stub aborts on any regression
    return ::duetos_host_test::finish_main("apiset_static");
}
