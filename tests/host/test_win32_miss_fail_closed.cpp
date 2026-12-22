// An import the loader cannot resolve is bound to a miss stub. For most Win32
// functions a returned 0 means failure or NULL. For NTSTATUS, SECURITY_STATUS
// and WinVerifyTrust it means success, so a signature check that never ran
// would pass. This test reads the machine code behind the VA that the loader
// writes into the IAT.

#include "host_test_helper.h"

#include "subsystems/win32/thunks.h"
#include "util/types.h"

#include <vector>

using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

std::vector<u8> g_page;

const u8* StubFor(const char* dll, const char* fn)
{
    u64 va = 0;
    EXPECT_TRUE(duetos::win32::Win32ThunksLookupMiss(dll, fn, &va));
    const u64 off = va - duetos::win32::kWin32ThunksVa;
    if (off + 32 > g_page.size())
    {
        std::fprintf(stderr, "%s!%s: the stub is outside the thunks mapping\n", dll, fn);
        ++::duetos_host_test::failure_count();
        return g_page.data();
    }
    return g_page.data() + off;
}

// The part every miss stub shares: report the call site, keep RDI.
constexpr u8 kLogPrologue[] = {0x48, 0x8B, 0x04, 0x24, 0x57, 0x48, 0x89, 0xC7,
                               0xB8, 0x10, 0x00, 0x00, 0x00, 0xCD, 0x80, 0x5F};

void ExpectFails(const char* dll, const char* fn)
{
    const u8* p = StubFor(dll, fn);
    EXPECT_TRUE(std::memcmp(p, kLogPrologue, sizeof(kLogPrologue)) == 0);
    p += sizeof(kLogPrologue);
    // mov eax, imm32 ; ret, with bit 31 set: negative as NTSTATUS, HRESULT and LONG.
    const bool fails = p[0] == 0xB8 && (p[4] & 0x80) != 0 && p[5] == 0xC3;
    if (!fails)
        std::fprintf(stderr, "%s!%s: the miss stub reports success\n", dll, fn);
    EXPECT_TRUE(fails);
}

void ExpectReturnsZero(const char* dll, const char* fn)
{
    const u8* p = StubFor(dll, fn);
    EXPECT_TRUE(std::memcmp(p, kLogPrologue, sizeof(kLogPrologue)) == 0);
    p += sizeof(kLogPrologue);
    EXPECT_TRUE(p[0] == 0x31 && p[1] == 0xC0 && p[2] == 0xC3); // xor eax, eax ; ret
}

} // namespace

int main()
{
    g_page.assign(8192, 0xCC);
    duetos::win32::Win32ThunksPopulate(g_page.data());

    ExpectFails("bcrypt.dll", "BCryptVerifySignature");
    ExpectFails("BCRYPT.DLL", "BCryptHash");
    ExpectFails("bcrypt.dll", "BCryptDeriveKeyPBKDF2");
    ExpectFails("bcrypt.dll", "#27");
    ExpectFails("ncrypt.dll", "NCryptVerifySignature");
    ExpectFails("NCrypt.dll", "NCryptOpenStorageProvider");
    ExpectFails("wintrust.dll", "WinVerifyTrust");
    ExpectFails("WINTRUST.dll", "WinVerifyTrustEx");
    ExpectFails("wintrust.dll", "WTHelperCertCheckValidSignature"); // HRESULT, S_OK = "valid"
    // LONG, 0 = "within its validity period".
    ExpectFails("crypt32.dll", "CertVerifyTimeValidity");
    ExpectFails("CRYPT32.dll", "CertVerifyCRLTimeValidity");
    // The loader keeps the name as the file spells it, and ".dll" is optional there.
    ExpectFails("bcrypt", "BCryptVerifySignature");

    // 0 is the failure value of BOOL and pointer functions; a status code there
    // would be used as a pointer.
    ExpectReturnsZero("wintrust.dll", "WTHelperProvDataFromStateData");
    ExpectReturnsZero("wintrust.dll", "CryptCATAdminAcquireContext");
    ExpectReturnsZero("ncrypt.dll", "NCryptIsKeyHandle"); // BOOL: a status code would say TRUE
    ExpectReturnsZero("crypt32.dll", "CertOpenSystemStoreW");
    ExpectReturnsZero("user32.dll", "Foo");
    ExpectReturnsZero("bcryptprimitives.dll", "Foo");
    ExpectReturnsZero("mybcrypt.dll", "BCryptHash");

    u64 va = 0;
    EXPECT_FALSE(duetos::win32::Win32ThunksLookupMiss("bcrypt.dll", "BCryptHash", nullptr));
    EXPECT_TRUE(duetos::win32::Win32ThunksLookupMiss(nullptr, nullptr, &va));

    return ::duetos_host_test::finish_main("test_win32_miss_fail_closed");
}
