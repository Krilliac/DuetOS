// tests/host/test_wow64_parity.cpp — hosted unit test for the freestanding
// pure-logic cores behind the WoW64 PE32 parity sweep:
//
//   userland/libs/kernel32_32/kernel32_32_envtable.h
//     The i386 kernel32 companion's process environment: case-insensitive
//     NAME=VALUE table, GetEnvironmentVariable / SetEnvironmentVariable /
//     ExpandEnvironmentStrings contracts, the "NAME=VALUE\0...\0\0" block
//     builder, the kernel proc-env block merger, and the seeded defaults.
//   userland/libs/ole32_32/ole32_32_clsreg.h
//     The i386 ole32 companion's COM class registry: GUID formatting, the
//     CLSID -> HKCR\CLSID\{...}\InprocServer32 key spelling, the
//     InprocServer32 value -> DLL base-name reduction, and the in-process
//     class-object table behind CoRegisterClassObject / CoRevokeClassObject
//     / CoGetClassObject.
//
// What this does NOT cover (it cannot): the DLL glue — the SYS_REGISTRY
// create/delete-key calls in advapi32_32_reg.c, the heap-backed environment
// blocks, and every __stdcall COM vtable call. Those are exercised by the
// live PE32 fixture userland/apps/pe32_smoke (see its WoW64 parity section).
//
// Why the env table rejects instead of truncating, and why deleting an
// absent variable succeeds: both match Win32 / 64-bit kernel32 (an
// over-long PATH silently cut in half is worse than a refused Set;
// SetEnvironmentVariable(name, NULL) on a name that does not exist
// returns TRUE / DUET32_ENV_OK) and the DLL hands these codes straight
// to SetLastError, so they are pinned here.

#include "host_test_helper.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "../../userland/libs/kernel32_32/kernel32_32_envtable.h"
#include "../../userland/libs/ole32_32/ole32_32_clsreg.h"

using namespace duetos_host_test;

namespace
{

// ---- helpers --------------------------------------------------------

std::vector<unsigned short> wide(const char* s)
{
    std::vector<unsigned short> v;
    for (; *s != '\0'; ++s)
        v.push_back(static_cast<unsigned short>(static_cast<unsigned char>(*s)));
    v.push_back(0);
    return v;
}

Duet32EnvTable* new_table()
{
    static Duet32EnvTable t;
    Duet32EnvClear(&t);
    return &t;
}

unsigned set_a(Duet32EnvTable* t, const char* name, const char* val)
{
    return Duet32EnvSet(t, name, 0, val, 0);
}

// GetEnvironmentVariableA into a fresh buffer; returns the DWORD result and
// copies the string (when written) into `out`.
unsigned get_a(const Duet32EnvTable* t, const char* name, char* out, unsigned size, unsigned* err)
{
    return Duet32EnvGet(t, name, 0, out, 0, size, err);
}

// ---- environment: defaults ------------------------------------------

void test_env_defaults()
{
    Duet32EnvTable* t = new_table();
    Duet32EnvSeedDefaults(t);

    char buf[64];
    unsigned err = 99;
    EXPECT_EQ(get_a(t, "PATH", buf, sizeof(buf), &err), 15u);
    EXPECT_EQ(err, 0u);
    EXPECT_STREQ(buf, "X:\\System32;X:\\");

    // WoW64: a 32-bit process reports x86 and carries ARCHITEW6432.
    EXPECT_EQ(get_a(t, "PROCESSOR_ARCHITECTURE", buf, sizeof(buf), &err), 3u);
    EXPECT_STREQ(buf, "x86");
    EXPECT_EQ(get_a(t, "PROCESSOR_ARCHITEW6432", buf, sizeof(buf), &err), 5u);
    EXPECT_STREQ(buf, "AMD64");

    // Same names the 64-bit kernel32 seeds.
    const char* const kSeeded[] = {"PATH",       "OS",     "USERNAME", "USERDOMAIN", "COMPUTERNAME",
                                   "SystemRoot", "windir", "TEMP",     "TMP",        "USERPROFILE"};
    for (const char* name : kSeeded)
    {
        EXPECT_TRUE(get_a(t, name, buf, sizeof(buf), &err) > 0u);
        EXPECT_EQ(err, 0u);
    }
}

// ---- environment: Get contract --------------------------------------

void test_env_get_contract()
{
    Duet32EnvTable* t = new_table();
    EXPECT_EQ(set_a(t, "DUETOS_PARITY", "alpha"), DUET32_ENV_OK);

    char buf[32];
    unsigned err = 99;
    EXPECT_EQ(get_a(t, "DUETOS_PARITY", buf, sizeof(buf), &err), 5u);
    EXPECT_EQ(err, 0u);
    EXPECT_STREQ(buf, "alpha");

    // Case-insensitive on the name.
    EXPECT_EQ(get_a(t, "duetos_PARITY", buf, sizeof(buf), &err), 5u);
    EXPECT_EQ(err, 0u);

    // Exact fit (size == len + 1) succeeds; one short reports len + 1 and
    // leaves the buffer untouched.
    std::memset(buf, 'Z', sizeof(buf));
    EXPECT_EQ(get_a(t, "DUETOS_PARITY", buf, 6, &err), 5u);
    EXPECT_STREQ(buf, "alpha");
    std::memset(buf, 'Z', sizeof(buf));
    EXPECT_EQ(get_a(t, "DUETOS_PARITY", buf, 5, &err), 6u);
    EXPECT_EQ(err, 0u);
    EXPECT_EQ(buf[0], 'Z');
    // NULL buffer is a size probe.
    EXPECT_EQ(Duet32EnvGet(t, "DUETOS_PARITY", 0, nullptr, 0, 0, &err), 6u);

    // Missing -> 0 + ERROR_ENVVAR_NOT_FOUND (203).
    EXPECT_EQ(get_a(t, "NO_SUCH_VAR", buf, sizeof(buf), &err), 0u);
    EXPECT_EQ(err, 203u);
    // Names Win32 can never hold: empty, NULL, containing '='.
    EXPECT_EQ(get_a(t, "", buf, sizeof(buf), &err), 0u);
    EXPECT_EQ(err, 203u);
    EXPECT_EQ(Duet32EnvGet(t, nullptr, 0, buf, 0, sizeof(buf), &err), 0u);
    EXPECT_EQ(err, 203u);
    EXPECT_EQ(get_a(t, "A=B", buf, sizeof(buf), &err), 0u);
    EXPECT_EQ(err, 203u);
    // A name longer than any storable name is simply not found.
    const std::vector<char> longname(200, 'N');
    std::vector<char> ln(longname);
    ln.push_back('\0');
    EXPECT_EQ(get_a(t, ln.data(), buf, sizeof(buf), &err), 0u);
    EXPECT_EQ(err, 203u);

    // Prefix / extension of an existing name must not match.
    EXPECT_EQ(get_a(t, "DUETOS_PARIT", buf, sizeof(buf), &err), 0u);
    EXPECT_EQ(err, 203u);
    EXPECT_EQ(get_a(t, "DUETOS_PARITYX", buf, sizeof(buf), &err), 0u);
    EXPECT_EQ(err, 203u);
}

void test_env_empty_value()
{
    Duet32EnvTable* t = new_table();
    EXPECT_EQ(set_a(t, "EMPTY_ONE", ""), DUET32_ENV_OK);
    char buf[8] = {'Z', 'Z', 'Z', 'Z', 'Z', 'Z', 'Z', 'Z'};
    unsigned err = 99;
    // Returns 0 with err == 0: success, distinguishable from "not found".
    EXPECT_EQ(get_a(t, "EMPTY_ONE", buf, sizeof(buf), &err), 0u);
    EXPECT_EQ(err, 0u);
    EXPECT_EQ(buf[0], '\0');
}

// ---- environment: Set / delete contract -----------------------------

void test_env_set_delete()
{
    Duet32EnvTable* t = new_table();
    EXPECT_EQ(set_a(t, "Mixed_Case", "one"), DUET32_ENV_OK);
    // Overwrite via a differently-cased name updates the same slot...
    EXPECT_EQ(set_a(t, "MIXED_CASE", "two"), DUET32_ENV_OK);
    char buf[16];
    unsigned err = 99;
    EXPECT_EQ(get_a(t, "mixed_case", buf, sizeof(buf), &err), 3u);
    EXPECT_STREQ(buf, "two");
    // ...and consumes no additional slot, and keeps the original spelling.
    unsigned live = 0;
    for (unsigned i = 0; i < DUET32_ENV_MAX; ++i)
        live += t->slots[i].in_use ? 1u : 0u;
    EXPECT_EQ(live, 1u);
    EXPECT_EQ(t->slots[0].name[0], static_cast<unsigned short>('M'));
    EXPECT_EQ(t->slots[0].name[6], static_cast<unsigned short>('C'));

    // Delete (value == NULL).
    EXPECT_EQ(Duet32EnvSet(t, "mixed_case", 0, nullptr, 0), DUET32_ENV_OK);
    EXPECT_EQ(get_a(t, "Mixed_Case", buf, sizeof(buf), &err), 0u);
    EXPECT_EQ(err, 203u);
    // Deleting an absent variable succeeds (matching Win32 & 64-bit kernel32).
    EXPECT_EQ(Duet32EnvSet(t, "Mixed_Case", 0, nullptr, 0), DUET32_ENV_OK);

    // Invalid names -> ERROR_INVALID_PARAMETER (87), for both set and delete.
    EXPECT_EQ(set_a(t, "", "x"), DUET32_ENV_ERR_INVALID_PARAMETER);
    EXPECT_EQ(set_a(t, "A=B", "x"), DUET32_ENV_ERR_INVALID_PARAMETER);
    EXPECT_EQ(Duet32EnvSet(t, nullptr, 0, "x", 0), DUET32_ENV_ERR_INVALID_PARAMETER);
    EXPECT_EQ(Duet32EnvSet(t, "A=B", 0, nullptr, 0), DUET32_ENV_ERR_INVALID_PARAMETER);
}

void test_env_limits_reject_not_truncate()
{
    Duet32EnvTable* t = new_table();

    // Name: DUET32_ENV_NAME_MAX - 1 chars fits, one more is refused.
    std::vector<char> name(DUET32_ENV_NAME_MAX - 1, 'n');
    name.push_back('\0');
    EXPECT_EQ(set_a(t, name.data(), "v"), DUET32_ENV_OK);
    std::vector<char> name2(DUET32_ENV_NAME_MAX, 'm');
    name2.push_back('\0');
    EXPECT_EQ(set_a(t, name2.data(), "v"), DUET32_ENV_ERR_NOT_ENOUGH_MEMORY);

    // Value: DUET32_ENV_VAL_MAX - 1 chars fits and round-trips whole.
    std::vector<char> val(DUET32_ENV_VAL_MAX - 1, 'x');
    val.push_back('\0');
    EXPECT_EQ(set_a(t, "BIG", val.data()), DUET32_ENV_OK);
    std::vector<char> back(DUET32_ENV_VAL_MAX, '\0');
    unsigned err = 99;
    EXPECT_EQ(get_a(t, "BIG", back.data(), DUET32_ENV_VAL_MAX, &err), DUET32_ENV_VAL_MAX - 1u);
    EXPECT_EQ(std::strlen(back.data()), static_cast<std::size_t>(DUET32_ENV_VAL_MAX - 1));
    // One more is refused, and the stored value is not clobbered.
    std::vector<char> val2(DUET32_ENV_VAL_MAX, 'y');
    val2.push_back('\0');
    EXPECT_EQ(set_a(t, "BIG", val2.data()), DUET32_ENV_ERR_NOT_ENOUGH_MEMORY);
    EXPECT_EQ(get_a(t, "BIG", back.data(), DUET32_ENV_VAL_MAX, &err), DUET32_ENV_VAL_MAX - 1u);
    EXPECT_EQ(back[0], 'x');

    // Capacity: fill every remaining slot, the next new name is refused,
    // overwriting an existing one still works, and a delete frees a slot.
    Duet32EnvClear(t);
    for (unsigned i = 0; i < DUET32_ENV_MAX; ++i)
    {
        char nm[16];
        std::snprintf(nm, sizeof(nm), "V%u", i);
        EXPECT_EQ(set_a(t, nm, "1"), DUET32_ENV_OK);
    }
    EXPECT_EQ(set_a(t, "ONE_TOO_MANY", "1"), DUET32_ENV_ERR_NOT_ENOUGH_MEMORY);
    EXPECT_EQ(set_a(t, "V3", "2"), DUET32_ENV_OK);
    EXPECT_EQ(Duet32EnvSet(t, "V3", 0, nullptr, 0), DUET32_ENV_OK);
    EXPECT_EQ(set_a(t, "ONE_TOO_MANY", "1"), DUET32_ENV_OK);
}

void test_env_wide_and_narrow()
{
    Duet32EnvTable* t = new_table();
    // A wide value with a non-Latin-1 code unit survives a wide round trip...
    const unsigned short val[] = {'h', 'i', 0x263A, 0};
    const std::vector<unsigned short> name = wide("Smile");
    EXPECT_EQ(Duet32EnvSet(t, name.data(), 1, val, 1), DUET32_ENV_OK);
    unsigned short wbuf[8] = {};
    unsigned err = 99;
    EXPECT_EQ(Duet32EnvGet(t, name.data(), 1, wbuf, 1, 8, &err), 3u);
    EXPECT_EQ(wbuf[2], static_cast<unsigned short>(0x263A));
    EXPECT_EQ(wbuf[3], static_cast<unsigned short>(0));
    // ...and degrades to '?' (not garbage) when read through the A entry.
    char abuf[8] = {};
    EXPECT_EQ(get_a(t, "smile", abuf, sizeof(abuf), &err), 3u);
    EXPECT_STREQ(abuf, "hi?");

    // An A caller's high bytes widen as Latin-1 (0xE9 -> U+00E9).
    const char latin[] = {'c', 'a', 'f', static_cast<char>(0xE9), 0};
    EXPECT_EQ(Duet32EnvSet(t, "Cafe", 0, latin, 0), DUET32_ENV_OK);
    EXPECT_EQ(Duet32EnvGet(t, wide("CAFE").data(), 1, wbuf, 1, 8, &err), 4u);
    EXPECT_EQ(wbuf[3], static_cast<unsigned short>(0xE9));
    // A name in W form matches an A-form entry and vice versa.
    EXPECT_EQ(Duet32EnvGet(t, wide("cafe").data(), 1, nullptr, 0, 0, &err), 5u);
}

// ---- environment: block build / kernel block merge -------------------

// Walk a built block and return its entries.
std::vector<std::string> block_entries_a(const std::vector<char>& blk)
{
    std::vector<std::string> out;
    std::size_t i = 0;
    while (i < blk.size() && blk[i] != '\0')
    {
        std::string s(&blk[i]);
        i += s.size() + 1;
        out.push_back(s);
    }
    return out;
}

void test_env_block_build()
{
    Duet32EnvTable* t = new_table();

    // Empty environment is "\0\0": two units.
    EXPECT_EQ(Duet32EnvBuildBlock(t, nullptr, 0, 0), 2u);
    char two[2] = {'Z', 'Z'};
    EXPECT_EQ(Duet32EnvBuildBlock(t, two, 0, 2), 2u);
    EXPECT_EQ(two[0], '\0');
    EXPECT_EQ(two[1], '\0');

    EXPECT_EQ(set_a(t, "AA", "11"), DUET32_ENV_OK);
    EXPECT_EQ(set_a(t, "B", ""), DUET32_ENV_OK);
    // "AA=11\0" (6) + "B=\0" (3) + final "\0" (1).
    const unsigned need = Duet32EnvBuildBlock(t, nullptr, 0, 0);
    EXPECT_EQ(need, 10u);

    // Too small a buffer: reports the size, writes nothing.
    std::vector<char> small(need - 1, 'Z');
    EXPECT_EQ(Duet32EnvBuildBlock(t, small.data(), 0, need - 1), need);
    EXPECT_EQ(small[0], 'Z');

    std::vector<char> blk(need, 'Z');
    EXPECT_EQ(Duet32EnvBuildBlock(t, blk.data(), 0, need), need);
    EXPECT_EQ(blk[need - 1], '\0');
    EXPECT_EQ(blk[need - 2], '\0'); // double-NUL terminator
    const std::vector<std::string> entries = block_entries_a(blk);
    EXPECT_EQ(entries.size(), static_cast<std::size_t>(2));
    if (entries.size() == 2)
    {
        EXPECT_STREQ(entries[0].c_str(), "AA=11");
        EXPECT_STREQ(entries[1].c_str(), "B=");
    }

    // Wide block is the same shape in UTF-16 units.
    std::vector<unsigned short> wblk(need, 0xFFFF);
    EXPECT_EQ(Duet32EnvBuildBlock(t, wblk.data(), 1, need), need);
    EXPECT_EQ(wblk[0], static_cast<unsigned short>('A'));
    EXPECT_EQ(wblk[2], static_cast<unsigned short>('='));
    EXPECT_EQ(wblk[need - 1], static_cast<unsigned short>(0));
    EXPECT_EQ(wblk[need - 2], static_cast<unsigned short>(0));
}

void test_env_merge_kernel_block()
{
    Duet32EnvTable* t = new_table();
    Duet32EnvSeedDefaults(t);

    // NULL or empty kernel block: nothing changes.
    EXPECT_EQ(Duet32EnvMergeBlockW(t, nullptr, 4), 0u);
    const unsigned short empty[4] = {0, 0, 0, 0};
    EXPECT_EQ(Duet32EnvMergeBlockW(t, empty, 4), 0u);
    char buf[32];
    unsigned err = 99;
    EXPECT_EQ(get_a(t, "OS", buf, sizeof(buf), &err), 6u);

    // Populated block: new var added, a default overridden, "=C:" skipped,
    // a nameless "=x" skipped, an unterminated tail dropped.
    std::vector<unsigned short> blk;
    auto add = [&blk](const char* entry)
    {
        for (const char* p = entry; *p != '\0'; ++p)
            blk.push_back(static_cast<unsigned short>(static_cast<unsigned char>(*p)));
        blk.push_back(0);
    };
    add("FROM_KERNEL=yes");
    add("os=Overridden");
    add("=C:=C:\\");
    add("=nameless");
    add("NOVALUE=");
    blk.push_back(0); // list terminator
    EXPECT_EQ(Duet32EnvMergeBlockW(t, blk.data(), static_cast<unsigned>(blk.size())), 3u);
    EXPECT_EQ(get_a(t, "FROM_KERNEL", buf, sizeof(buf), &err), 3u);
    EXPECT_STREQ(buf, "yes");
    EXPECT_EQ(get_a(t, "OS", buf, sizeof(buf), &err), 10u);
    EXPECT_STREQ(buf, "Overridden");
    EXPECT_EQ(get_a(t, "NOVALUE", buf, sizeof(buf), &err), 0u);
    EXPECT_EQ(err, 0u); // present with an empty value
    EXPECT_EQ(get_a(t, "=C:", buf, sizeof(buf), &err), 0u);
    EXPECT_EQ(err, 203u);

    // A window that ends mid-entry drops that entry (never reads past it).
    Duet32EnvTable* t2 = new_table();
    std::vector<unsigned short> trunc;
    for (const char* p = "CUT_OFF=abc"; *p != '\0'; ++p)
        trunc.push_back(static_cast<unsigned short>(*p));
    EXPECT_EQ(Duet32EnvMergeBlockW(t2, trunc.data(), static_cast<unsigned>(trunc.size())), 0u);
    EXPECT_EQ(get_a(t2, "CUT_OFF", buf, sizeof(buf), &err), 0u);
}

// ---- environment: ExpandEnvironmentStrings ---------------------------

void test_env_expand()
{
    Duet32EnvTable* t = new_table();
    EXPECT_EQ(set_a(t, "NAME", "beta"), DUET32_ENV_OK);
    EXPECT_EQ(set_a(t, "EMPTY", ""), DUET32_ENV_OK);

    char out[64];
    // Substitution, case-insensitive, returns size incl. NUL.
    EXPECT_EQ(Duet32EnvExpand(t, "v=%name%;", 0, out, 0, sizeof(out)), 8u);
    EXPECT_STREQ(out, "v=beta;");
    // Unknown reference is kept verbatim.
    EXPECT_EQ(Duet32EnvExpand(t, "%NOPE%", 0, out, 0, sizeof(out)), 7u);
    EXPECT_STREQ(out, "%NOPE%");
    // Unterminated '%' and the empty "%%" are literal text.
    EXPECT_EQ(Duet32EnvExpand(t, "100%", 0, out, 0, sizeof(out)), 5u);
    EXPECT_STREQ(out, "100%");
    EXPECT_EQ(Duet32EnvExpand(t, "a%%b", 0, out, 0, sizeof(out)), 5u);
    EXPECT_STREQ(out, "a%%b");
    // Empty value expands to nothing.
    EXPECT_EQ(Duet32EnvExpand(t, "[%EMPTY%]", 0, out, 0, sizeof(out)), 3u);
    EXPECT_STREQ(out, "[]");
    // A '=' inside the reference can never name a variable.
    EXPECT_EQ(Duet32EnvExpand(t, "%A=B%", 0, out, 0, sizeof(out)), 6u);
    EXPECT_STREQ(out, "%A=B%");
    // Unmatched '%' pairs leave the closing '%' unconsumed so a following
    // valid variable still expands (matching Windows RtlExpandEnvironmentStrings).
    EXPECT_EQ(set_a(t, "OS", "DuetOS"), DUET32_ENV_OK);
    EXPECT_EQ(Duet32EnvExpand(t, "100% %OS%", 0, out, 0, sizeof(out)), 12u);
    EXPECT_STREQ(out, "100% DuetOS");
    EXPECT_EQ(Duet32EnvExpand(t, "%NOPE%OS%", 0, out, 0, sizeof(out)), 12u);
    EXPECT_STREQ(out, "%NOPEDuetOS");
    EXPECT_EQ(Duet32EnvExpand(t, "%NOPE%%OS%", 0, out, 0, sizeof(out)), 13u);
    EXPECT_STREQ(out, "%NOPE%DuetOS");

    // Too small: reports the size needed and does not write at all.
    std::memset(out, 'Z', sizeof(out));
    EXPECT_EQ(Duet32EnvExpand(t, "x%NAME%y", 0, out, 0, 4), 7u);
    EXPECT_EQ(out[0], 'Z');
    // NULL destination is a size probe; NULL source is 0.
    EXPECT_EQ(Duet32EnvExpand(t, "x%NAME%y", 0, nullptr, 0, 0), 7u);
    EXPECT_EQ(Duet32EnvExpand(t, nullptr, 0, out, 0, sizeof(out)), 0u);

    // Wide in, wide out.
    unsigned short wout[32] = {};
    EXPECT_EQ(Duet32EnvExpand(t, wide("<%Name%>").data(), 1, wout, 1, 32), 7u);
    EXPECT_EQ(wout[0], static_cast<unsigned short>('<'));
    EXPECT_EQ(wout[1], static_cast<unsigned short>('b'));
    EXPECT_EQ(wout[4], static_cast<unsigned short>('a'));
    EXPECT_EQ(wout[5], static_cast<unsigned short>('>'));
    EXPECT_EQ(wout[6], static_cast<unsigned short>(0));
}

// ---- COM: GUID / registry key spelling -------------------------------

const Ole32Guid kShellLink = {0x00021401u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}};
const Ole32Guid kDeadBeef = {0xDEADBEEFu, 0xABCDu, 0x1234u, {0x01u, 0x23u, 0x45u, 0x67u, 0x89u, 0xABu, 0xCDu, 0xEFu}};

void test_clsid_formatting()
{
    char g[40];
    EXPECT_EQ(Ole32FormatGuidA(&kShellLink, g, sizeof(g)), 38u);
    EXPECT_STREQ(g, "{00021401-0000-0000-C000-000000000046}");
    EXPECT_EQ(Ole32FormatGuidA(&kDeadBeef, g, sizeof(g)), 38u);
    EXPECT_STREQ(g, "{DEADBEEF-ABCD-1234-0123-456789ABCDEF}");
    // Capacity is enforced (needs 39 with the NUL).
    char tiny[38];
    EXPECT_EQ(Ole32FormatGuidA(&kShellLink, tiny, sizeof(tiny)), 0u);

    char key[64];
    EXPECT_EQ(Ole32FormatInprocKey(&kDeadBeef, key, sizeof(key)), 59u);
    EXPECT_STREQ(key, "CLSID\\{DEADBEEF-ABCD-1234-0123-456789ABCDEF}\\InprocServer32");
    EXPECT_EQ(std::strlen(key), static_cast<std::size_t>(59));
    // The key must fit the kernel registry's 128-byte dynamic path pool.
    EXPECT_TRUE(std::strlen(key) < 128u);
    char shortkey[59];
    EXPECT_EQ(Ole32FormatInprocKey(&kDeadBeef, shortkey, sizeof(shortkey)), 0u);
}

void test_inproc_base_name()
{
    char out[32];
    EXPECT_EQ(Ole32InprocBaseName("C:\\Program Files\\Foo\\Server32.dll", out, sizeof(out)), 12u);
    EXPECT_STREQ(out, "Server32.dll");
    EXPECT_EQ(Ole32InprocBaseName("\"C:\\dir\\Quoted.dll\"", out, sizeof(out)), 10u);
    EXPECT_STREQ(out, "Quoted.dll");
    EXPECT_EQ(Ole32InprocBaseName("bare.dll", out, sizeof(out)), 8u);
    EXPECT_STREQ(out, "bare.dll");
    EXPECT_EQ(Ole32InprocBaseName("/lib/unix.dll", out, sizeof(out)), 8u);
    EXPECT_STREQ(out, "unix.dll");
    // Degenerate values reduce to nothing.
    EXPECT_EQ(Ole32InprocBaseName("", out, sizeof(out)), 0u);
    EXPECT_EQ(Ole32InprocBaseName("C:\\dir\\", out, sizeof(out)), 0u);
    EXPECT_EQ(Ole32InprocBaseName("\"\"", out, sizeof(out)), 0u);
    EXPECT_EQ(Ole32InprocBaseName(nullptr, out, sizeof(out)), 0u);
    // Over-long names are refused rather than truncated.
    char tiny[8];
    EXPECT_EQ(Ole32InprocBaseName("C:\\x\\Server32.dll", tiny, sizeof(tiny)), 0u);
}

// ---- COM: class-object table ----------------------------------------

void test_class_table_register_lookup_revoke()
{
    static Ole32ClassTable t;
    std::memset(&t, 0, sizeof(t)); // zero-init must be a valid empty table
    int fa = 0;
    int fb = 0;
    unsigned ca = 0;
    unsigned cb = 0;

    EXPECT_TRUE(Ole32ClassLookup(&t, &kShellLink, OLE32_CLSCTX_INPROC_SERVER) == nullptr);
    EXPECT_EQ(Ole32ClassRegister(&t, &kShellLink, &fa, OLE32_CLSCTX_INPROC_SERVER, OLE32_REGCLS_MULTIPLEUSE, &ca),
              OLE32_S_OK);
    EXPECT_NE(ca, 0u);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kShellLink, OLE32_CLSCTX_INPROC_SERVER) == &fa);
    // ctx 0 means CLSCTX_ALL (matches); a disjoint ctx does not.
    EXPECT_TRUE(Ole32ClassLookup(&t, &kShellLink, 0) == &fa);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kShellLink, OLE32_CLSCTX_LOCAL_SERVER) == nullptr);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kShellLink, OLE32_CLSCTX_ALL) == &fa);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kDeadBeef, OLE32_CLSCTX_ALL) == nullptr);

    // Same CLSID, overlapping ctx -> CO_E_OBJISREG; the cookie is untouched.
    unsigned dup = 0xFEEDu;
    EXPECT_EQ(Ole32ClassRegister(&t, &kShellLink, &fb, OLE32_CLSCTX_ALL, 0, &dup), OLE32_CO_E_OBJISREG);
    // A different CLSID registers and gets a different cookie.
    EXPECT_EQ(Ole32ClassRegister(&t, &kDeadBeef, &fb, 0 /* defaults to INPROC_SERVER */, 0, &cb), OLE32_S_OK);
    EXPECT_NE(cb, 0u);
    EXPECT_NE(ca, cb);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kDeadBeef, OLE32_CLSCTX_INPROC_SERVER) == &fb);
    // The same CLSID in a DISJOINT context is a separate registration.
    int fc = 0;
    unsigned cc = 0;
    EXPECT_EQ(Ole32ClassRegister(&t, &kShellLink, &fc, OLE32_CLSCTX_LOCAL_SERVER, 0, &cc), OLE32_S_OK);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kShellLink, OLE32_CLSCTX_LOCAL_SERVER) == &fc);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kShellLink, OLE32_CLSCTX_INPROC_SERVER) == &fa);

    // Argument validation.
    unsigned junk = 0;
    EXPECT_EQ(Ole32ClassRegister(&t, nullptr, &fa, 1, 0, &junk), OLE32_E_INVALIDARG);
    EXPECT_EQ(Ole32ClassRegister(&t, &kShellLink, nullptr, 1, 0, &junk), OLE32_E_INVALIDARG);
    EXPECT_EQ(Ole32ClassRegister(&t, &kShellLink, &fa, 1, 0, nullptr), OLE32_E_INVALIDARG);

    // Revoke returns the stored factory (so the DLL can Release it).
    void* got = nullptr;
    EXPECT_EQ(Ole32ClassRevoke(&t, ca, &got), OLE32_S_OK);
    EXPECT_TRUE(got == &fa);
    EXPECT_TRUE(Ole32ClassLookup(&t, &kShellLink, OLE32_CLSCTX_INPROC_SERVER) == nullptr);
    // Revoking twice / a bogus cookie / cookie 0.
    EXPECT_EQ(Ole32ClassRevoke(&t, ca, &got), OLE32_REGDB_E_CLASSNOTREG);
    EXPECT_EQ(Ole32ClassRevoke(&t, 0, &got), OLE32_E_INVALIDARG);
    EXPECT_EQ(Ole32ClassRevoke(&t, 0x7777777u, nullptr), OLE32_REGDB_E_CLASSNOTREG);
    // Re-registering after revoke works and yields a fresh cookie.
    unsigned ca2 = 0;
    EXPECT_EQ(Ole32ClassRegister(&t, &kShellLink, &fa, OLE32_CLSCTX_INPROC_SERVER, 0, &ca2), OLE32_S_OK);
    EXPECT_NE(ca2, ca);
    // The other registrations were not disturbed.
    EXPECT_TRUE(Ole32ClassLookup(&t, &kDeadBeef, OLE32_CLSCTX_INPROC_SERVER) == &fb);
}

void test_class_table_capacity_and_cookies()
{
    static Ole32ClassTable t;
    std::memset(&t, 0, sizeof(t));
    static int factories[OLE32_CLASS_MAX + 1];
    unsigned cookies[OLE32_CLASS_MAX + 1] = {};
    Ole32Guid g = kDeadBeef;

    for (unsigned i = 0; i < OLE32_CLASS_MAX; ++i)
    {
        g.Data1 = 0x1000u + i;
        EXPECT_EQ(Ole32ClassRegister(&t, &g, &factories[i], OLE32_CLSCTX_INPROC_SERVER, 0, &cookies[i]), OLE32_S_OK);
        EXPECT_NE(cookies[i], 0u);
        for (unsigned j = 0; j < i; ++j)
            EXPECT_NE(cookies[i], cookies[j]);
    }
    // Table full -> E_OUTOFMEMORY, cookie untouched.
    g.Data1 = 0x2000u;
    unsigned over = 0xABCDu;
    EXPECT_EQ(Ole32ClassRegister(&t, &g, &factories[OLE32_CLASS_MAX], OLE32_CLSCTX_INPROC_SERVER, 0, &over),
              OLE32_E_OUTOFMEMORY);
    EXPECT_EQ(over, 0xABCDu);
    // Revoking one frees exactly one slot.
    void* got = nullptr;
    EXPECT_EQ(Ole32ClassRevoke(&t, cookies[5], &got), OLE32_S_OK);
    EXPECT_EQ(Ole32ClassRegister(&t, &g, &factories[OLE32_CLASS_MAX], OLE32_CLSCTX_INPROC_SERVER, 0, &over),
              OLE32_S_OK);
    EXPECT_NE(over, cookies[5]); // a revoked cookie is not recycled immediately

    // Cookie wrap: next_cookie at the top of the range still never yields 0
    // and never collides with a live cookie.
    static Ole32ClassTable w;
    std::memset(&w, 0, sizeof(w));
    w.next_cookie = 0xFFFFFFFFu;
    unsigned c1 = 0;
    unsigned c2 = 0;
    EXPECT_EQ(Ole32ClassRegister(&w, &kShellLink, &factories[0], OLE32_CLSCTX_INPROC_SERVER, 0, &c1), OLE32_S_OK);
    EXPECT_EQ(c1, 0xFFFFFFFFu);
    EXPECT_EQ(Ole32ClassRegister(&w, &kDeadBeef, &factories[1], OLE32_CLSCTX_INPROC_SERVER, 0, &c2), OLE32_S_OK);
    EXPECT_NE(c2, 0u);
    EXPECT_NE(c2, c1);
}

// ---- static ABI pins -------------------------------------------------

void test_abi_pins()
{
    // The GUID is the 16-byte COM GUID the PE32 callers pass by pointer.
    static_assert(sizeof(Ole32Guid) == 16, "GUID must be 16 bytes");
    static_assert(offsetof(Ole32Guid, Data2) == 4 && offsetof(Ole32Guid, Data3) == 6 && offsetof(Ole32Guid, Data4) == 8,
                  "GUID field layout");
    EXPECT_EQ(sizeof(Ole32Guid), 16u);

    // Real Windows HRESULT / context values the DLL and callers compare against.
    EXPECT_EQ(static_cast<std::uint32_t>(OLE32_REGDB_E_CLASSNOTREG), 0x80040154u);
    EXPECT_EQ(static_cast<std::uint32_t>(OLE32_CO_E_OBJISREG), 0x800401FCu);
    EXPECT_EQ(static_cast<std::uint32_t>(OLE32_E_INVALIDARG), 0x80070057u);
    EXPECT_EQ(static_cast<std::uint32_t>(OLE32_E_POINTER), 0x80004003u);
    EXPECT_EQ(static_cast<std::uint32_t>(OLE32_CO_S_NOTALLINTERFACES), 0x00080012u);
    EXPECT_EQ(OLE32_CLSCTX_ALL, 0x17u);
    EXPECT_EQ(OLE32_CLSCTX_INPROC_SERVER, 1u);
    EXPECT_EQ(OLE32_REGCLS_MULTIPLEUSE, 1u);

    // The environment error codes are the Win32 numbers themselves.
    EXPECT_EQ(DUET32_ENV_ERR_ENVVAR_NOT_FOUND, 203u);
    EXPECT_EQ(DUET32_ENV_ERR_INVALID_PARAMETER, 87u);
    EXPECT_EQ(DUET32_ENV_ERR_NOT_ENOUGH_MEMORY, 8u);
    // Slot geometry: UTF-16 units, so a snapshot block is 2 bytes per unit.
    EXPECT_EQ(sizeof(static_cast<Duet32EnvSlot*>(nullptr)->name), DUET32_ENV_NAME_MAX * sizeof(unsigned short));
    EXPECT_EQ(sizeof(static_cast<Duet32EnvSlot*>(nullptr)->val), DUET32_ENV_VAL_MAX * sizeof(unsigned short));
    // The kernel proc-env envBlockW window the DLL merges is 0x100 bytes:
    // 128 wide units ending before kProcEnvModuleBaseOff (0x500).
    EXPECT_EQ((0x500u - 0x400u) / sizeof(unsigned short), 128u);
}

} // namespace

int main()
{
    test_env_defaults();
    test_env_get_contract();
    test_env_empty_value();
    test_env_set_delete();
    test_env_limits_reject_not_truncate();
    test_env_wide_and_narrow();
    test_env_block_build();
    test_env_merge_kernel_block();
    test_env_expand();
    test_clsid_formatting();
    test_inproc_base_name();
    test_class_table_register_lookup_revoke();
    test_class_table_capacity_and_cookies();
    test_abi_pins();
    return ::duetos_host_test::finish_main(__FILE__);
}
