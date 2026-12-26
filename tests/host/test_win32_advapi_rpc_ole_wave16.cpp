// SPDX-License-Identifier: MIT
//
// Host unit tests for Wave 16 Track 4 (`w16-win32-advapi-rpc-ole`):
//   1. Shared Security / SID / ACL / SDDL / AccessCheck / TokenInformation /
//      ETW event ring (`userland/libs/common/duet_security_acl.h`).
//   2. Real `rpcrt4.c`: RFC 4122 v4/v1 UUIDs, DCE/RPC binding string compose/
//      parse/handles, and NDR Type-1 pickling serialization.
//   3. Real `ole32.c`: size-tracking IMalloc, IStream/ILockBytes on HGlobal,
//      MS-CFB v3 512-byte sector + FAT + mini-FAT + directory structured
//      storage persistence round-trip, and COM Monikers.
//   4. Real `iphlpapi.c`: GetAdaptersAddresses, GetAdaptersInfo, GetIfTable/2,
//      GetIpAddrTable, GetIpForwardTable/2, GetTcpTable/2, GetUdpTable,
//      GetNetworkParams, and Longest-Prefix-Match GetBestRoute.

#include "host_test_helper.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

#include "../../userland/libs/common/duet_security_acl.h"

// Host-compile production C DLL implementations directly in isolated namespaces
// so ASan+UBSan (WSL Clang-18) and MSVC /W4 /WX test the exact shipping code.
#if !defined(_MSC_VER)
#define __declspec(x)
#define __stdcall
#endif

namespace host_rpcrt4
{
#define DUETOS_RPCRT4_HOST_TEST 1

static uint64_t g_mock_perf = 100000ULL;
static int g_mock_last_exc = 0;

static void* rpc_alloc(unsigned long long bytes)
{
    return std::malloc(static_cast<size_t>(bytes ? bytes : 1ULL));
}

static void rpc_free(void* p)
{
    std::free(p);
}

static long long rpc_random_bytes(void* dst, unsigned long long len)
{
    // Deterministic stand-in for SYS_RANDOM_BYTES: a full fill, as the
    // kernel returns. rpcrt4 has no fallback generator any more.
    static unsigned char ctr = 0x5Au;
    unsigned char* p = static_cast<unsigned char*>(dst);
    for (unsigned long long i = 0; i < len; ++i)
        p[i] = ctr++;
    return static_cast<long long>(len);
}

static unsigned long long rpc_perf_counter(void)
{
    g_mock_perf += 17ULL;
    return g_mock_perf;
}

static void rpc_exit_exception(long exception)
{
    g_mock_last_exc = static_cast<int>(exception);
}

#include "../../userland/libs/rpcrt4/rpcrt4.c"
#undef DUETOS_RPCRT4_HOST_TEST
} // namespace host_rpcrt4

namespace host_ole32
{
#define DUETOS_OLE32_HOST_TEST 1

static std::unordered_map<std::string, std::vector<uint8_t>> g_mock_vfs;
struct MockFd
{
    std::string path;
    size_t pos = 0;
    bool writable = false;
    bool open = false;
};
static std::vector<MockFd> g_mock_fds;

static unsigned int current_tid(void)
{
    return 42u;
}

// Block sizes, so SYS_HEAP_SIZE answers for a heap block and returns 0 for
// anything else, as the kernel does.
static std::unordered_map<void*, size_t> g_mock_heap;

static void* ole_sys_heap_alloc(unsigned long long cb)
{
    const size_t n = static_cast<size_t>(cb ? cb : 1ULL);
    void* p = std::malloc(n);
    if (p != nullptr)
        g_mock_heap[p] = n;
    return p;
}

static void ole_sys_heap_free(void* pv)
{
    g_mock_heap.erase(pv);
    std::free(pv);
}

static void* ole_sys_heap_realloc(void* pv, unsigned long long cb)
{
    const size_t n = static_cast<size_t>(cb ? cb : 1ULL);
    g_mock_heap.erase(pv);
    void* p = std::realloc(pv, n);
    if (p != nullptr)
        g_mock_heap[p] = n;
    return p;
}

static unsigned long long ole_sys_heap_size(void* pv)
{
    const auto it = g_mock_heap.find(pv);
    return it == g_mock_heap.end() ? 0ULL : static_cast<unsigned long long>(it->second);
}

static long long ole_sys_file_create(const char* path)
{
    if (g_mock_vfs.find(path) != g_mock_vfs.end())
        return -1; /* kernel SYS_FILE_CREATE fails if path already exists */
    g_mock_vfs[path] = {};
    MockFd fd;
    fd.path = path;
    fd.pos = 0;
    fd.writable = true;
    fd.open = true;
    g_mock_fds.push_back(fd);
    return static_cast<long long>(g_mock_fds.size() - 1u);
}

static long long ole_sys_file_open(const char* path)
{
    if (g_mock_vfs.find(path) == g_mock_vfs.end())
        return -1;
    MockFd fd;
    fd.path = path;
    fd.pos = 0;
    fd.writable = false;
    fd.open = true;
    g_mock_fds.push_back(fd);
    return static_cast<long long>(g_mock_fds.size() - 1u);
}

static long long ole_sys_file_read(long long h, void* buf, size_t n)
{
    if (h < 0 || static_cast<size_t>(h) >= g_mock_fds.size() || !g_mock_fds[static_cast<size_t>(h)].open)
        return -1;
    auto& fd = g_mock_fds[static_cast<size_t>(h)];
    const auto& data = g_mock_vfs[fd.path];
    if (fd.pos >= data.size())
        return 0;
    const size_t avail = data.size() - fd.pos;
    const size_t take = (n < avail) ? n : avail;
    std::memcpy(buf, data.data() + fd.pos, take);
    fd.pos += take;
    return static_cast<long long>(take);
}

static long long ole_sys_file_write(long long h, const void* buf, size_t n)
{
    if (h < 0 || static_cast<size_t>(h) >= g_mock_fds.size() || !g_mock_fds[static_cast<size_t>(h)].open)
        return -1;
    auto& fd = g_mock_fds[static_cast<size_t>(h)];
    auto& data = g_mock_vfs[fd.path];
    if (fd.pos + n > data.size())
        data.resize(fd.pos + n);
    std::memcpy(data.data() + fd.pos, buf, n);
    fd.pos += n;
    return static_cast<long long>(n);
}

static void ole_sys_file_close(long long h)
{
    if (h >= 0 && static_cast<size_t>(h) < g_mock_fds.size())
        g_mock_fds[static_cast<size_t>(h)].open = false;
}

static long long ole_sys_file_truncate(long long h, long long sz)
{
    if (h < 0 || static_cast<size_t>(h) >= g_mock_fds.size() || !g_mock_fds[static_cast<size_t>(h)].open || sz < 0)
        return -1;
    auto& fd = g_mock_fds[static_cast<size_t>(h)];
    auto& data = g_mock_vfs[fd.path];
    data.resize(static_cast<size_t>(sz));
    if (fd.pos > data.size())
        fd.pos = data.size();
    return 0;
}

static long long ole_sys_file_unlink(const char* path)
{
    auto it = g_mock_vfs.find(path);
    if (it == g_mock_vfs.end())
        return -1;
    g_mock_vfs.erase(it);
    return 0;
}

// Set to make the next renames fail, as a full or refusing volume would.
static bool g_mock_rename_fails = false;

static long long ole_sys_file_rename(const char* src, const char* dst)
{
    if (g_mock_rename_fails)
        return -1;
    auto it = g_mock_vfs.find(src);
    if (it == g_mock_vfs.end())
        return -1;
    g_mock_vfs[dst] = std::move(it->second);
    if (std::string(src) != std::string(dst))
        g_mock_vfs.erase(it);
    return 0;
}

static unsigned long long sys_load_library(const char*)
{
    return 0ULL;
}

static unsigned long long sys_get_proc_address(unsigned long long, const char*)
{
    return 0ULL;
}

// SYS_RANDOM_BYTES stand-in (CoCreateGuid): a full fill, as the kernel
// returns, so no real int 0x80 wrapper is compiled into the host binary.
#define DUETOS_OLE32_RANDOM_HOST_TEST 1
static long long ole_sys_random_bytes(void* buf, unsigned long long len)
{
    static unsigned char ctr = 0xA5u;
    unsigned char* p = static_cast<unsigned char*>(buf);
    for (unsigned long long i = 0; i < len; ++i)
        p[i] = ctr++;
    return static_cast<long long>(len);
}

#include "../../userland/libs/ole32/ole32.c"
#undef DUETOS_OLE32_RANDOM_HOST_TEST
#undef DUETOS_OLE32_HOST_TEST
} // namespace host_ole32

namespace host_iphlpapi
{
#define DUETOS_IPHLPAPI_HOST_TEST 1

struct MockLeaseBox
{
    uint32_t valid = 0;
    uint32_t ip_be = 0;
    uint32_t netmask_be = 0;
    uint32_t gateway_be = 0;
    uint32_t dns_be = 0;
    uint32_t lease_seconds = 0;
    uint8_t mac[6] = {};
    uint8_t iface_index = 0;
    uint8_t config_source = 0;
    uint8_t reserved1[8] = {};
};
static MockLeaseBox g_mock_lease;

static void* iphlp_alloc(size_t bytes)
{
    return std::malloc(bytes ? bytes : 1u);
}

static void iphlp_free(void* p)
{
    std::free(p);
}

#define iphlp_get_lease iphlp_get_lease_impl_unused
static int iphlp_get_lease_mock(void* out)
{
    std::memcpy(out, &g_mock_lease, sizeof(g_mock_lease));
    return 1;
}
#undef iphlp_get_lease
#define iphlp_get_lease(out) iphlp_get_lease_mock(out)

#include "../../userland/libs/iphlpapi/iphlpapi.c"
#undef iphlp_get_lease
#undef DUETOS_IPHLPAPI_HOST_TEST
} // namespace host_iphlpapi

#if !defined(_MSC_VER)
#undef __declspec
#undef __stdcall
#endif

namespace
{

using namespace duetos_host_test;

void* HostSecAlloc(size_t n)
{
    return std::malloc(n ? n : 1u);
}

void HostSecFree(void* p)
{
    std::free(p);
}

uint64_t g_etw_clock = 1000ULL;
uint64_t HostSecClock()
{
    g_etw_clock += 50ULL;
    return g_etw_clock;
}

const DuetSecOps kHostSecOps = {HostSecAlloc, HostSecFree, HostSecClock};

std::vector<uint16_t> ToUtf16(const char* s)
{
    std::vector<uint16_t> out;
    for (size_t i = 0; s[i] != '\0'; ++i)
        out.push_back(static_cast<uint16_t>(static_cast<unsigned char>(s[i])));
    out.push_back(0);
    return out;
}

// What a program calls the file `path` of the kernel's own tree.
static auto StorageName(const char* path)
{
    std::string name = "\\\\?\\GLOBALROOT";
    for (; *path != '\0'; ++path)
        name += *path == '/' ? '\\' : *path;
    return ToUtf16(name.c_str());
}

std::string FromUtf16(const uint16_t* ws)
{
    std::string out;
    if (!ws)
        return out;
    for (size_t i = 0; ws[i] != 0; ++i)
        out.push_back(static_cast<char>(ws[i] & 0x7Fu));
    return out;
}

// ============================================================================
// 1. Security / SID / ACL / SDDL / AccessCheck / TokenInformation / ETW
// ============================================================================

void TestSddlRoundTripAndAliases()
{
    const char* sddl =
        "O:SYG:BAD:P(D;;GW;;;BG)(A;OICI;GA;;;SY)(A;OICI;GRGW;;;BA)(A;;FR;;;WD)(A;;0x120089;;;S-1-5-21-1-1-1-1000)";
    void* sd = nullptr;
    uint32_t sd_size = 0;
    uint32_t err = 0;
    EXPECT_TRUE(duet_sec_sddl_to_sd_a(sddl, DUET_SDDL_REVISION_1, &sd, &sd_size, &kHostSecOps, &err));
    EXPECT_EQ(err, DUET_ERR_SUCCESS);
    EXPECT_TRUE(sd != nullptr);
    EXPECT_TRUE(sd_size >= sizeof(DuetSecurityDescriptorRel));
    EXPECT_TRUE(duet_sec_sd_is_valid(sd));
    EXPECT_EQ(duet_sec_sd_length(sd), sd_size);

    // Check Owner == SY (S-1-5-18), Group == BA (S-1-5-32-544), DACL has 5 ACEs.
    void* owner = nullptr;
    int owner_def = 1;
    EXPECT_TRUE(duet_sec_sd_get_owner(sd, &owner, &owner_def));
    EXPECT_EQ(owner_def, 0);
    char sid_str[64] = {};
    EXPECT_TRUE(duet_sec_format_sid_a(owner, sid_str, sizeof(sid_str), 0));
    EXPECT_STREQ(sid_str, "S-1-5-18");

    void* group = nullptr;
    int group_def = 1;
    EXPECT_TRUE(duet_sec_sd_get_group(sd, &group, &group_def));
    EXPECT_TRUE(duet_sec_format_sid_a(group, sid_str, sizeof(sid_str), 0));
    EXPECT_STREQ(sid_str, "S-1-5-32-544");

    int dacl_present = 0;
    void* dacl = nullptr;
    int dacl_def = 0;
    EXPECT_TRUE(duet_sec_sd_get_dacl(sd, &dacl_present, &dacl, &dacl_def));
    EXPECT_EQ(dacl_present, 1);
    EXPECT_TRUE(dacl != nullptr);
    const auto* hdr = static_cast<const DuetAclHeader*>(dacl);
    EXPECT_EQ(hdr->AceCount, 5u);

    // Serialize back to SDDL and verify round-trip stability.
    char* sddl_out = nullptr;
    uint32_t sddl_len = 0;
    const uint32_t all_info =
        DUET_OWNER_SECURITY_INFORMATION | DUET_GROUP_SECURITY_INFORMATION | DUET_DACL_SECURITY_INFORMATION;
    EXPECT_TRUE(duet_sec_sd_to_sddl_a(sd, DUET_SDDL_REVISION_1, all_info, &sddl_out, &sddl_len, &kHostSecOps, &err));
    EXPECT_TRUE(sddl_out != nullptr);
    EXPECT_TRUE(sddl_len > 20u);

    // Re-parse serialized SDDL and confirm identical binary SD bytes.
    void* sd2 = nullptr;
    uint32_t sd2_size = 0;
    EXPECT_TRUE(duet_sec_sddl_to_sd_a(sddl_out, DUET_SDDL_REVISION_1, &sd2, &sd2_size, &kHostSecOps, &err));
    EXPECT_EQ(sd2_size, sd_size);
    EXPECT_EQ(std::memcmp(sd, sd2, sd_size), 0);

    // Check additional aliases (AU, IU, CO, LS, NS).
    const char* alias_sddl = "O:QQG:NSD:(A;;GR;;;AU)(A;;GR;;;IU)(A;;GA;;;CO)(A;;GR;;;LS)(A;;GR;;;NS)";
    void* bad_sd = nullptr;
    EXPECT_FALSE(duet_sec_sddl_to_sd_a(alias_sddl, DUET_SDDL_REVISION_1, &bad_sd, nullptr, &kHostSecOps, &err));
    EXPECT_EQ(bad_sd, nullptr);

    const char* valid_aliases = "O:LSG:NSD:(A;;GR;;;AU)(A;;GR;;;IU)(A;;GA;;;CO)(A;;GR;;;LS)(A;;GR;;;NS)";
    void* sd_al = nullptr;
    uint32_t sd_al_sz = 0;
    EXPECT_TRUE(duet_sec_sddl_to_sd_a(valid_aliases, DUET_SDDL_REVISION_1, &sd_al, &sd_al_sz, &kHostSecOps, &err));
    EXPECT_TRUE(duet_sec_sd_is_valid(sd_al));

    // Malformed SDDL must fail cleanly.
    void* malformed = nullptr;
    EXPECT_FALSE(
        duet_sec_sddl_to_sd_a("D:(A;;GR;;;BAD_SID)", DUET_SDDL_REVISION_1, &malformed, nullptr, &kHostSecOps, &err));
    EXPECT_EQ(malformed, nullptr);

    HostSecFree(sd_al);
    HostSecFree(sd2);
    HostSecFree(sddl_out);
    HostSecFree(sd);
}

void TestSetEntriesInAclAndAccessCheck()
{
    DuetTokenState tok;
    duet_sec_token_init_from_caps(&tok, DUET_CAP_BIT_FS_READ | DUET_CAP_BIT_FS_WRITE, 1u);

    const DuetGenericMapping file_gm = {
        0x00120089u, // FILE_GENERIC_READ
        0x00120116u, // FILE_GENERIC_WRITE
        0x001200A0u, // FILE_GENERIC_EXECUTE
        0x001F01FFu, // FILE_ALL_ACCESS
    };

    uint8_t wd_sid[DUET_SID_MAX_BYTES] = {};
    uint32_t wd_len = 0;
    EXPECT_TRUE(duet_sec_sid_from_alias_a("WD", 2, wd_sid, &wd_len));

    uint8_t bu_sid[DUET_SID_MAX_BYTES] = {};
    uint32_t bu_len = 0;
    EXPECT_TRUE(duet_sec_sid_from_alias_a("BU", 2, bu_sid, &bu_len));

    // Build ACL via SetEntriesInAclA: GRANT Everyone READ, GRANT user WRITE, DENY Users WRITE.
    // Canonical order places explicit DENY before ALLOW -> WRITE must be denied!
    DuetExplicitAccessA eas[3] = {};
    eas[0].grfAccessPermissions = DUET_GENERIC_READ;
    eas[0].grfAccessMode = DUET_GRANT_ACCESS;
    eas[0].Trustee.TrusteeForm = DUET_TRUSTEE_IS_SID;
    eas[0].Trustee.ptstrName = reinterpret_cast<char*>(wd_sid);

    eas[1].grfAccessPermissions = DUET_GENERIC_WRITE;
    eas[1].grfAccessMode = DUET_GRANT_ACCESS;
    eas[1].Trustee.TrusteeForm = DUET_TRUSTEE_IS_NAME;
    eas[1].Trustee.ptstrName = const_cast<char*>("user");

    eas[2].grfAccessPermissions = 0x00000002u; // FILE_WRITE_DATA (part of FILE_GENERIC_WRITE)
    eas[2].grfAccessMode = DUET_DENY_ACCESS;
    eas[2].Trustee.TrusteeForm = DUET_TRUSTEE_IS_SID;
    eas[2].Trustee.ptstrName = reinterpret_cast<char*>(bu_sid);

    void* acl = nullptr;
    EXPECT_EQ(duet_sec_set_entries_in_acl_common(3, eas, 0, nullptr, &acl, &kHostSecOps), DUET_ERR_SUCCESS);
    EXPECT_TRUE(acl != nullptr);
    EXPECT_TRUE(duet_sec_acl_is_valid(acl));

    // First ACE must be DENY (canonical ordering).
    void* ace0 = nullptr;
    EXPECT_TRUE(duet_sec_acl_get_ace(acl, 0, &ace0));
    EXPECT_EQ(static_cast<const DuetAceHeader*>(ace0)->AceType, DUET_ACCESS_DENIED_ACE_TYPE);

    DuetSecurityDescriptorAbs sd_abs;
    EXPECT_TRUE(duet_sec_sd_init(&sd_abs, DUET_SD_REVISION));
    uint8_t owner_copy[DUET_SID_MAX_BYTES] = {};
    EXPECT_TRUE(duet_sec_sid_copy(sizeof(owner_copy), owner_copy, tok.user_sid));
    EXPECT_TRUE(duet_sec_sd_set_owner(&sd_abs, owner_copy, 0));
    EXPECT_TRUE(duet_sec_sd_set_group(&sd_abs, bu_sid, 0));
    EXPECT_TRUE(duet_sec_sd_set_dacl(&sd_abs, 1, acl, 0));

    // Convert to self-relative SD too and test AccessCheck on it.
    uint32_t rel_len = 0;
    uint32_t err = 0;
    EXPECT_FALSE(duet_sec_make_self_relative_sd(&sd_abs, nullptr, &rel_len, &err));
    EXPECT_EQ(err, DUET_ERR_INSUFFICIENT_BUFFER);
    std::vector<uint8_t> rel_buf(rel_len);
    EXPECT_TRUE(duet_sec_make_self_relative_sd(&sd_abs, rel_buf.data(), &rel_len, &err));

    uint32_t granted = 0;
    int status = 0;
    // GENERIC_READ -> allowed via Everyone.
    EXPECT_TRUE(duet_sec_access_check(rel_buf.data(), &tok, DUET_GENERIC_READ, &file_gm, &granted, &status, &err));
    EXPECT_EQ(status, 1);
    EXPECT_EQ(granted, file_gm.GenericRead);

    // GENERIC_WRITE -> DENIED because Users DENY ACE blocks FILE_WRITE_DATA before user ALLOW ACE!
    EXPECT_TRUE(duet_sec_access_check(rel_buf.data(), &tok, DUET_GENERIC_WRITE, &file_gm, &granted, &status, &err));
    EXPECT_EQ(status, 0);
    EXPECT_EQ(granted, 0u);
    EXPECT_EQ(err, DUET_ERR_ACCESS_DENIED);

    // Now REVOKE Users DENY via SetEntriesInAclW -> READ | WRITE accumulates across WD + user!
    auto bu_wname = ToUtf16("BUILTIN\\Users");
    DuetExplicitAccessW rev_ea = {};
    rev_ea.grfAccessMode = DUET_REVOKE_ACCESS;
    rev_ea.Trustee.TrusteeForm = DUET_TRUSTEE_IS_NAME;
    rev_ea.Trustee.ptstrName = bu_wname.data();
    void* acl2 = nullptr;
    EXPECT_EQ(duet_sec_set_entries_in_acl_common(1, &rev_ea, 1, acl, &acl2, &kHostSecOps), DUET_ERR_SUCCESS);
    EXPECT_TRUE(duet_sec_sd_set_dacl(&sd_abs, 1, acl2, 0));

    EXPECT_TRUE(duet_sec_access_check(&sd_abs, &tok, DUET_GENERIC_READ | DUET_GENERIC_WRITE, &file_gm, &granted,
                                      &status, &err));
    EXPECT_EQ(status, 1);
    EXPECT_EQ(granted, file_gm.GenericRead | file_gm.GenericWrite);

    // Empty DACL grants NOTHING.
    uint8_t empty_acl[64];
    EXPECT_TRUE(duet_sec_acl_init(empty_acl, sizeof(empty_acl), DUET_ACL_REVISION));
    EXPECT_TRUE(duet_sec_sd_set_dacl(&sd_abs, 1, empty_acl, 0));
    EXPECT_TRUE(duet_sec_access_check(&sd_abs, &tok, DUET_GENERIC_READ, &file_gm, &granted, &status, &err));
    EXPECT_EQ(status, 0);
    EXPECT_EQ(err, DUET_ERR_ACCESS_DENIED);

    // NULL DACL (present=TRUE, dacl=NULL) grants ALL requested.
    EXPECT_TRUE(duet_sec_sd_set_dacl(&sd_abs, 1, nullptr, 0));
    EXPECT_TRUE(duet_sec_access_check(&sd_abs, &tok, DUET_GENERIC_ALL, &file_gm, &granted, &status, &err));
    EXPECT_EQ(status, 1);
    EXPECT_EQ(granted, file_gm.GenericAll);

    HostSecFree(acl2);
    HostSecFree(acl);
}

void TestTokenInformationAndMembership()
{
    DuetTokenState std_tok;
    duet_sec_token_init_from_caps(&std_tok, DUET_CAP_BIT_FS_READ | DUET_CAP_BIT_FS_WRITE, 2u);

    uint8_t buf[512];
    uint32_t ret = 0, err = 0;

    // TokenUser
    EXPECT_TRUE(duet_sec_get_token_info(&std_tok, DUET_TOKEN_USER, buf, sizeof(buf), &ret, &err));
    auto* tu = reinterpret_cast<DuetSidAndAttributes*>(buf);
    char sbuf[64] = {};
    EXPECT_TRUE(duet_sec_format_sid_a(tu->Sid, sbuf, sizeof(sbuf), 0));
    EXPECT_STREQ(sbuf, "S-1-5-21-1-1-1-1000");

    // TokenGroups (4 standard groups, NOT Administrators)
    EXPECT_TRUE(duet_sec_get_token_info(&std_tok, DUET_TOKEN_GROUPS, buf, sizeof(buf), &ret, &err));
    EXPECT_EQ(duet_sec_rd32(buf), 4u);

    // TokenPrivileges (SeChangeNotify + SeBackup + SeRestore = 3)
    EXPECT_TRUE(duet_sec_get_token_info(&std_tok, DUET_TOKEN_PRIVILEGES, buf, sizeof(buf), &ret, &err));
    EXPECT_EQ(duet_sec_rd32(buf), 3u);

    // TokenElevation = 0, TokenElevationType = 1 (Default)
    uint32_t elev = 99u, etype = 99u;
    EXPECT_TRUE(duet_sec_get_token_info(&std_tok, DUET_TOKEN_ELEVATION, &elev, 4, &ret, &err));
    EXPECT_EQ(elev, 0u);
    EXPECT_TRUE(duet_sec_get_token_info(&std_tok, DUET_TOKEN_ELEVATION_TYPE, &etype, 4, &ret, &err));
    EXPECT_EQ(etype, 1u);

    // TokenIntegrityLevel = Medium (S-1-16-8192)
    EXPECT_TRUE(duet_sec_get_token_info(&std_tok, DUET_TOKEN_INTEGRITY_LEVEL, buf, sizeof(buf), &ret, &err));
    auto* il = reinterpret_cast<DuetSidAndAttributes*>(buf);
    EXPECT_TRUE(duet_sec_format_sid_a(il->Sid, sbuf, sizeof(sbuf), 0));
    EXPECT_STREQ(sbuf, "S-1-16-8192");

    // TokenDefaultDacl
    EXPECT_TRUE(duet_sec_get_token_info(&std_tok, DUET_TOKEN_DEFAULT_DACL, buf, sizeof(buf), &ret, &err));
    void* def_dacl = *reinterpret_cast<void**>(buf);
    EXPECT_TRUE(duet_sec_acl_is_valid(def_dacl));

    // CheckTokenMembership: Everyone = TRUE, Administrators = FALSE for standard token.
    uint8_t wd_sid[DUET_SID_MAX_BYTES] = {};
    uint8_t ba_sid[DUET_SID_MAX_BYTES] = {};
    duet_sec_sid_from_alias_a("WD", 2, wd_sid, nullptr);
    duet_sec_sid_from_alias_a("BA", 2, ba_sid, nullptr);
    int is_mem = -1;
    EXPECT_TRUE(duet_sec_check_token_membership(&std_tok, wd_sid, &is_mem));
    EXPECT_EQ(is_mem, 1);
    EXPECT_TRUE(duet_sec_check_token_membership(&std_tok, ba_sid, &is_mem));
    EXPECT_EQ(is_mem, 0);

    // Elevated token with ADMIN + DEBUG cap.
    DuetTokenState admin_tok;
    duet_sec_token_init_from_caps(&admin_tok, DUET_CAP_BIT_ADMIN | DUET_CAP_BIT_DEBUG, 1u);
    EXPECT_TRUE(duet_sec_get_token_info(&admin_tok, DUET_TOKEN_ELEVATION, &elev, 4, &ret, &err));
    EXPECT_EQ(elev, 1u);
    EXPECT_TRUE(duet_sec_get_token_info(&admin_tok, DUET_TOKEN_ELEVATION_TYPE, &etype, 4, &ret, &err));
    EXPECT_EQ(etype, 2u);
    EXPECT_TRUE(duet_sec_get_token_info(&admin_tok, DUET_TOKEN_INTEGRITY_LEVEL, buf, sizeof(buf), &ret, &err));
    EXPECT_TRUE(duet_sec_format_sid_a(reinterpret_cast<DuetSidAndAttributes*>(buf)->Sid, sbuf, sizeof(sbuf), 0));
    EXPECT_STREQ(sbuf, "S-1-16-12288");
    EXPECT_TRUE(duet_sec_check_token_membership(&admin_tok, ba_sid, &is_mem));
    EXPECT_EQ(is_mem, 1);
}

struct EtwCbLog
{
    uint32_t calls = 0;
    uint32_t last_enabled = 0;
    uint8_t last_level = 0;
};

void TestEtwCallback(const void*, uint32_t is_enabled, uint8_t level, uint64_t, uint64_t, void*, void* ctx)
{
    auto* log = static_cast<EtwCbLog*>(ctx);
    ++log->calls;
    log->last_enabled = is_enabled;
    log->last_level = level;
}

void TestEtwRing()
{
    auto* etw = static_cast<DuetEtwState*>(HostSecAlloc(sizeof(DuetEtwState)));
    duet_etw_init(etw);

    const uint8_t prov_guid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const uint8_t act_guid[16] = {0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2};
    EtwCbLog cb_log;
    uint64_t reg = 0;
    EXPECT_EQ(duet_etw_register(etw, prov_guid, TestEtwCallback, &cb_log, &reg), DUET_ERR_SUCCESS);
    EXPECT_NE(reg, 0ULL);

    DuetEtwEventDescriptor desc = {};
    desc.Id = 42;
    desc.Level = 4; // Informational
    desc.Keyword = 0x05ULL;
    EXPECT_EQ(duet_etw_event_enabled(etw, reg, &desc), 0);

    // Start trace session & enable provider at level 4 with keyword mask 0x01.
    uint8_t props[160] = {};
    duet_sec_wr32(props, sizeof(props));
    uint64_t ses = 0;
    EXPECT_EQ(duet_etw_start_trace_a(etw, &ses, "DuetTestSession", props), DUET_ERR_SUCCESS);
    EXPECT_NE(ses, 0ULL);

    EXPECT_EQ(duet_etw_enable_trace_ex2(etw, ses, prov_guid, DUET_ETW_ENABLE_ENABLE, 4u, 0x01ULL, 0x01ULL),
              DUET_ERR_SUCCESS);
    EXPECT_EQ(cb_log.calls, 1u);
    EXPECT_EQ(cb_log.last_enabled, DUET_ETW_ENABLE_ENABLE);
    EXPECT_EQ(duet_etw_event_enabled(etw, reg, &desc), 1);

    // Verbose (level 5) must be filtered out when session level is 4.
    DuetEtwEventDescriptor verbose_desc = desc;
    verbose_desc.Level = 5;
    EXPECT_EQ(duet_etw_event_enabled(etw, reg, &verbose_desc), 0);

    // Write scatter payload with activity GUID.
    const char part1[] = "hello-";
    const char part2[] = "etw!";
    DuetEtwDataDescriptor dds[2] = {};
    dds[0].Ptr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(part1));
    dds[0].Size = 6u;
    dds[1].Ptr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(part2));
    dds[1].Size = 5u; // includes NUL
    EXPECT_EQ(duet_etw_write_transfer(etw, reg, &desc, act_guid, nullptr, 2u, dds, HostSecClock), DUET_ERR_SUCCESS);
    EXPECT_EQ(duet_etw_buffered_count(etw, ses), 1u);

    DuetEtwRecord rec = {};
    EXPECT_EQ(duet_etw_drain_event(etw, ses, &rec), 1);
    EXPECT_EQ(rec.descriptor.Id, 42u);
    EXPECT_EQ(rec.has_activity, 1u);
    EXPECT_EQ(std::memcmp(rec.activity_id, act_guid, 16u), 0);
    EXPECT_EQ(rec.payload_size, 11u);
    EXPECT_STREQ(reinterpret_cast<const char*>(rec.payload), "hello-etw!");
    EXPECT_TRUE(rec.timestamp > 0ULL);

    // Cycle-1 regression: uint32_t wrap in flat_len + data[1].Size must clamp safely to DUET_ETW_PAYLOAD_CAP.
    {
        uint8_t big_src[128] = {};
        std::memset(big_src, 0x5Au, sizeof(big_src));
        DuetEtwDataDescriptor wrap_dd[2] = {};
        wrap_dd[0].Ptr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(part1));
        wrap_dd[0].Size = 6u;
        wrap_dd[1].Ptr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(big_src));
        wrap_dd[1].Size = 0xFFFFFFFCu;
        EXPECT_EQ(duet_etw_write_transfer(etw, reg, &desc, nullptr, nullptr, 2u, wrap_dd, HostSecClock),
                  DUET_ERR_SUCCESS);
        DuetEtwRecord wrec = {};
        EXPECT_EQ(duet_etw_drain_event(etw, ses, &wrec), 1);
        EXPECT_EQ(wrec.payload_size, DUET_ETW_PAYLOAD_CAP);
    }

    // Cycle-1 regression: SetEntriesInAcl count > 4096 rejected before old_count + count / size_t multiply.
    {
        void* bad_acl = nullptr;
        DuetExplicitAccessA dummy_ea = {};
        EXPECT_EQ(duet_sec_set_entries_in_acl_common(5000u, &dummy_ea, 0, nullptr, &bad_acl, &kHostSecOps),
                  DUET_ERR_INVALID_PARAMETER);
        EXPECT_EQ(bad_acl, nullptr);
    }

    // Overflow ring (> 32 writes) and check EventsLost via ControlTrace(QUERY).
    for (uint32_t i = 0; i < DUET_ETW_RING_CAP + 3u; ++i)
        EXPECT_EQ(duet_etw_write_transfer(etw, reg, &desc, nullptr, nullptr, 0, nullptr, HostSecClock),
                  DUET_ERR_SUCCESS);
    EXPECT_EQ(duet_etw_control_trace_a(etw, ses, nullptr, props, DUET_ETW_CONTROL_QUERY), DUET_ERR_SUCCESS);
    EXPECT_EQ(duet_sec_rd32(props + 88u), 3u); // EventsLost
    EXPECT_EQ(duet_sec_rd32(props + 92u), 2u + DUET_ETW_RING_CAP + 3u);

    // Stop session -> callback invoked with DISABLE.
    EXPECT_EQ(duet_etw_control_trace_a(etw, ses, nullptr, props, DUET_ETW_CONTROL_STOP), DUET_ERR_SUCCESS);
    EXPECT_EQ(cb_log.last_enabled, DUET_ETW_ENABLE_DISABLE);
    EXPECT_EQ(duet_etw_event_enabled(etw, reg, &desc), 0);
    EXPECT_EQ(duet_etw_unregister(etw, reg), DUET_ERR_SUCCESS);
    HostSecFree(etw);
}

// ============================================================================
// 2. rpcrt4: UUIDs, Binding strings/handles, NDR Type-1 pickling
// ============================================================================

struct IncrBufState
{
    std::vector<char> wire;
    size_t read_pos = 0;
    std::vector<char> scratch;
};

void IncrAlloc(void* st, char** pbuf, unsigned int* psz)
{
    auto* s = static_cast<IncrBufState*>(st);
    s->scratch.resize(*psz);
    *pbuf = s->scratch.data();
}

void IncrWrite(void* st, char* buf, unsigned int sz)
{
    auto* s = static_cast<IncrBufState*>(st);
    s->wire.insert(s->wire.end(), buf, buf + sz);
}

void IncrRead(void* st, char** pbuf, unsigned int* psz)
{
    auto* s = static_cast<IncrBufState*>(st);
    if (s->read_pos + *psz > s->wire.size())
    {
        *pbuf = nullptr;
        *psz = 0;
        return;
    }
    *pbuf = s->wire.data() + s->read_pos;
    s->read_pos += *psz;
}

void TestRpcrt4UuidsBindingsAndNdr()
{
    using namespace host_rpcrt4;

    // UUID v4 + v1 sequential + string round-trip.
    DUET_UUID u4 = {}, u1a = {}, u1b = {}, parsed = {};
    EXPECT_EQ(UuidCreate(&u4), RPC_S_OK);
    EXPECT_EQ((u4.Data3 >> 12) & 0xFu, 4u);
    EXPECT_EQ((u4.Data4[0] >> 6) & 0x3u, 2u);

    EXPECT_EQ(UuidCreateSequential(&u1a), RPC_S_OK);
    EXPECT_EQ(UuidCreateSequential(&u1b), RPC_S_OK);
    EXPECT_EQ((u1a.Data3 >> 12) & 0xFu, 1u);
    EXPECT_TRUE(u1b.Data1 > u1a.Data1 || u1b.Data2 > u1a.Data2);

    unsigned char* ustr = nullptr;
    EXPECT_EQ(UuidToStringA(&u4, &ustr), RPC_S_OK);
    EXPECT_EQ(UuidFromStringA(ustr, &parsed), RPC_S_OK);
    RPC_STATUS st = RPC_S_INVALID_ARG;
    EXPECT_EQ(UuidEqual(&u4, &parsed, &st), 1);
    EXPECT_EQ(UuidCompare(&u4, &parsed, &st), 0);
    EXPECT_EQ(UuidIsNil(&u4, &st), 0);
    EXPECT_EQ(RpcStringFreeA(&ustr), RPC_S_OK);

    // Binding string compose -> parse -> handle -> to-string round-trip.
    unsigned char* sb = nullptr;
    EXPECT_EQ(RpcStringBindingComposeA(reinterpret_cast<const unsigned char*>("12345678-1234-4321-8888-aabbccddeeff"),
                                       reinterpret_cast<const unsigned char*>("ncacn_ip_tcp"),
                                       reinterpret_cast<const unsigned char*>("10.0.0.5"),
                                       reinterpret_cast<const unsigned char*>("135"),
                                       reinterpret_cast<const unsigned char*>("Security=Impersonation"), &sb),
              RPC_S_OK);
    EXPECT_STREQ(reinterpret_cast<const char*>(sb),
                 "12345678-1234-4321-8888-aabbccddeeff@ncacn_ip_tcp:10.0.0.5[135,Security=Impersonation]");

    unsigned char* pu = nullptr;
    unsigned char* pp = nullptr;
    unsigned char* pa = nullptr;
    unsigned char* pe = nullptr;
    unsigned char* po = nullptr;
    EXPECT_EQ(RpcStringBindingParseA(sb, &pu, &pp, &pa, &pe, &po), RPC_S_OK);
    EXPECT_STREQ(reinterpret_cast<const char*>(pu), "12345678-1234-4321-8888-aabbccddeeff");
    EXPECT_STREQ(reinterpret_cast<const char*>(pp), "ncacn_ip_tcp");
    EXPECT_STREQ(reinterpret_cast<const char*>(pa), "10.0.0.5");
    EXPECT_STREQ(reinterpret_cast<const char*>(pe), "135");
    EXPECT_STREQ(reinterpret_cast<const char*>(po), "Security=Impersonation");
    RpcStringFreeA(&pu);
    RpcStringFreeA(&pp);
    RpcStringFreeA(&pa);
    RpcStringFreeA(&pe);
    RpcStringFreeA(&po);

    void* binding = nullptr;
    EXPECT_EQ(RpcBindingFromStringBindingA(sb, &binding), RPC_S_OK);
    EXPECT_TRUE(binding != nullptr);
    unsigned char* sb_rt = nullptr;
    EXPECT_EQ(RpcBindingToStringBindingA(binding, &sb_rt), RPC_S_OK);
    EXPECT_STREQ(reinterpret_cast<const char*>(sb_rt), reinterpret_cast<const char*>(sb));
    EXPECT_EQ(RpcBindingFree(&binding), RPC_S_OK);
    EXPECT_EQ(binding, nullptr);
    RpcStringFreeA(&sb_rt);
    RpcStringFreeA(&sb);

    // Wide compose + parse check.
    auto wprot = ToUtf16("ncalrpc");
    auto wep = ToUtf16("duet_rpc_ep");
    WCHAR* wsb = nullptr;
    EXPECT_EQ(RpcStringBindingComposeW(nullptr, wprot.data(), nullptr, wep.data(), nullptr, &wsb), RPC_S_OK);
    const std::string wsb_str = FromUtf16(wsb);
    EXPECT_STREQ(wsb_str.c_str(), "ncalrpc:[duet_rpc_ep]");
    WCHAR* wout_ep = nullptr;
    EXPECT_EQ(RpcStringBindingParseW(wsb, nullptr, nullptr, nullptr, &wout_ep, nullptr), RPC_S_OK);
    const std::string wep_str = FromUtf16(wout_ep);
    EXPECT_STREQ(wep_str.c_str(), "duet_rpc_ep");
    RpcStringFreeW(&wout_ep);
    RpcStringFreeW(&wsb);

    // NDR Type-1 pickling: struct with scalars + bogus struct with unique pointer to conformant string.
    struct SampleRec
    {
        uint8_t tag;
        uint16_t flags;
        uint32_t count;
        uint64_t timestamp;
        const char* label;
        const char* optional_note;
    };

    // Format string:
    //   [0..1]:  FC_C_CSTRING, FC_PAD
    //   [2..5]:  FC_UP, 0, rel(-4) -> offset 0 (FC_C_CSTRING)
    //   [6..9]:  FC_UP, 0, rel(-8) -> offset 0 (FC_C_CSTRING)
    //   [10..]:  FC_BOGUS_STRUCT, align=7, mem_size, conform_off=0, ptr_layout_off=-14 (16-14=2),
    //            FC_BYTE, FC_SHORT, FC_LONG, FC_HYPER, FC_POINTER, FC_POINTER, FC_END
    const uint16_t sz_rec = static_cast<uint16_t>(sizeof(SampleRec));
    const BYTE fmt_table[] = {
        NDR_FC_C_CSTRING,
        NDR_FC_PAD,
        /* 2: */ NDR_FC_UP,
        0x00u,
        0xFCu,
        0xFFu, /* 4 + (-4) = 0 */
        /* 6: */ NDR_FC_UP,
        0x00u,
        0xF8u,
        0xFFu, /* 8 + (-8) = 0 */
        /* 10: */ NDR_FC_BOGUS_STRUCT,
        7u,
        static_cast<BYTE>(sz_rec & 0xFFu),
        static_cast<BYTE>((sz_rec >> 8) & 0xFFu),
        0x00u,
        0x00u,
        0xF2u,
        0xFFu, /* 16 + (-14) = 2 */
        NDR_FC_BYTE,
        NDR_FC_SHORT,
        NDR_FC_LONG,
        NDR_FC_HYPER,
        NDR_FC_POINTER,
        NDR_FC_POINTER,
        NDR_FC_END,
    };

    SampleRec in_rec = {};
    in_rec.tag = 0x5Au;
    in_rec.flags = 0x1234u;
    in_rec.count = 0xDEADBEEFu;
    in_rec.timestamp = 0x0123456789ABCDEFULL;
    in_rec.label = "DuetOS-NDR-Pickling";
    in_rec.optional_note = nullptr;

    IncrBufState enc_st;
    void* mes_enc = nullptr;
    EXPECT_EQ(MesEncodeIncrementalHandleCreate(&enc_st, IncrAlloc, IncrWrite, &mes_enc), RPC_S_OK);
    const size_t aligned_sz = NdrMesTypeAlignSize2(mes_enc, nullptr, nullptr, fmt_table + 10, &in_rec);
    EXPECT_TRUE(aligned_sz >= 32u);
    EXPECT_EQ(aligned_sz % 8u, 0u);
    NdrMesTypeEncode2(mes_enc, nullptr, nullptr, fmt_table + 10, &in_rec);
    EXPECT_EQ(enc_st.wire.size(), aligned_sz);
    // Verify Type-1 Common Header bytes.
    EXPECT_EQ(static_cast<uint8_t>(enc_st.wire[0]), 1u);
    EXPECT_EQ(static_cast<uint8_t>(enc_st.wire[1]), 0x10u);
    EXPECT_EQ(static_cast<uint8_t>(enc_st.wire[2]), 8u);
    EXPECT_EQ(static_cast<uint8_t>(enc_st.wire[4]), 0xCCu);
    EXPECT_EQ(MesHandleFree(mes_enc), RPC_S_OK);

    void* mes_dec = nullptr;
    EXPECT_EQ(MesDecodeIncrementalHandleCreate(&enc_st, IncrRead, &mes_dec), RPC_S_OK);
    SampleRec out_rec = {};
    NdrMesTypeDecode2(mes_dec, nullptr, nullptr, fmt_table + 10, &out_rec);
    EXPECT_EQ(out_rec.tag, in_rec.tag);
    EXPECT_EQ(out_rec.flags, in_rec.flags);
    EXPECT_EQ(out_rec.count, in_rec.count);
    EXPECT_EQ(out_rec.timestamp, in_rec.timestamp);
    EXPECT_TRUE(out_rec.label != nullptr);
    EXPECT_STREQ(out_rec.label, "DuetOS-NDR-Pickling");
    EXPECT_EQ(out_rec.optional_note, nullptr);
    rpc_free(const_cast<char*>(out_rec.label));
    EXPECT_EQ(MesHandleFree(mes_dec), RPC_S_OK);

    // Fixed-buffer conformant array encode + MesBufferHandleReset + decode.
    struct ConfArr
    {
        DWORD count;
        uint32_t* items;
    };
    const BYTE arr_fmt[] = {NDR_FC_CARRAY, 3u, 4u, 0u, 0u, 0u, 0u, 0u, NDR_FC_ULONG};
    uint32_t vals[4] = {10u, 20u, 30u, 40u};
    ConfArr arr_in = {4u, vals};
    char fixed_buf[128] = {};
    ULONG enc_bytes = 0;
    void* fh = nullptr;
    EXPECT_EQ(MesEncodeFixedBufferHandleCreate(fixed_buf, sizeof(fixed_buf), &enc_bytes, &fh), RPC_S_OK);
    NdrMesTypeEncode2(fh, nullptr, nullptr, arr_fmt, &arr_in);
    EXPECT_TRUE(enc_bytes >= 32u);
    char* pbuf = fixed_buf;
    EXPECT_EQ(MesBufferHandleReset(fh, DUET_MES_STYLE_FIXED_BUFFER, DUET_MES_DECODE, &pbuf, enc_bytes, nullptr),
              RPC_S_OK);
    ConfArr arr_out = {0u, nullptr};
    NdrMesTypeDecode2(fh, nullptr, nullptr, arr_fmt, &arr_out);
    EXPECT_EQ(arr_out.count, 4u);
    EXPECT_TRUE(arr_out.items != nullptr);
    for (int i = 0; i < 4; ++i)
        EXPECT_EQ(arr_out.items[i], vals[i]);
    rpc_free(arr_out.items);
    // Cycle-1 regression: crafted Type-1 header with payload_len=0xFFFFFFF8 must not wrap/OOB read.
    {
        char bad_fixed[32] = {};
        bad_fixed[0] = 1;
        bad_fixed[1] = 0x10;
        bad_fixed[2] = 8;
        bad_fixed[3] = 0;
        bad_fixed[8] = static_cast<char>(0xF8u);
        bad_fixed[9] = static_cast<char>(0xFFu);
        bad_fixed[10] = static_cast<char>(0xFFu);
        bad_fixed[11] = static_cast<char>(0xFFu);
        void* bh = nullptr;
        EXPECT_EQ(MesDecodeBufferHandleCreate(bad_fixed, 16u, &bh), RPC_S_OK);
        ConfArr dummy = {0u, nullptr};
        NdrMesTypeDecode2(bh, nullptr, nullptr, arr_fmt, &dummy);
        EXPECT_EQ(dummy.count, 0u);
        EXPECT_EQ(dummy.items, nullptr);
        EXPECT_EQ(MesHandleFree(bh), RPC_S_OK);
    }
    EXPECT_EQ(MesHandleFree(fh), RPC_S_OK);
}

// ============================================================================
// 3. ole32: IMalloc::GetSize, MS-CFB v3 Structured Storage, COM Monikers
// ============================================================================

void TestOle32MallocCfbAndMonikers()
{
    using namespace host_ole32;

    // 1. IMalloc size tracking + DidAlloc.
    void* pmalloc_raw = nullptr;
    EXPECT_EQ(CoGetMalloc(1u, &pmalloc_raw), S_OK);
    auto* mal = static_cast<IMallocObj*>(pmalloc_raw);
    auto* mvt = static_cast<const IMallocVtbl*>(mal->lpVtbl);
    void* blk = mvt->Alloc(mal, 37u);
    EXPECT_TRUE(blk != nullptr);
    EXPECT_EQ(mvt->GetSize(mal, blk), 37u);
    EXPECT_EQ(mvt->DidAlloc(mal, blk), 1);
    std::memset(blk, 0xAB, 37u);
    blk = mvt->Realloc(mal, blk, 128u);
    EXPECT_TRUE(blk != nullptr);
    EXPECT_EQ(mvt->GetSize(mal, blk), 128u);
    EXPECT_EQ(static_cast<uint8_t*>(blk)[36], 0xABu);
    mvt->Free(mal, blk);
    EXPECT_EQ(mvt->GetSize(mal, nullptr), static_cast<SIZE_T>(-1));
    EXPECT_EQ(mvt->DidAlloc(mal, nullptr), -1);
    mvt->Release(mal);

    // 2. IStream on HGlobal (Write / Seek / Read / CopyTo / Clone / Stat).
    void* hstm_raw = nullptr;
    EXPECT_EQ(CreateStreamOnHGlobal(nullptr, 1, &hstm_raw), S_OK);
    auto* hstm = static_cast<OleStreamObj*>(hstm_raw);
    ULONG wr = 0, rd = 0;
    const char payload[] = "StreamOnHGlobal-Payload";
    EXPECT_EQ(hstm->lpVtbl->Write(hstm, payload, sizeof(payload), &wr), S_OK);
    EXPECT_EQ(wr, sizeof(payload));
    void* clone_raw = nullptr;
    EXPECT_EQ(hstm->lpVtbl->Clone(hstm, &clone_raw), S_OK);
    auto* hclone = static_cast<OleStreamObj*>(clone_raw);
    uint64_t pos = 99;
    EXPECT_EQ(hclone->lpVtbl->Seek(hclone, 0, 0, &pos), S_OK);
    EXPECT_EQ(pos, 0u);
    char rbuf[64] = {};
    EXPECT_EQ(hclone->lpVtbl->Read(hclone, rbuf, sizeof(payload), &rd), S_OK);
    EXPECT_STREQ(rbuf, payload);
    void* hg = nullptr;
    EXPECT_EQ(GetHGlobalFromStream(hstm, &hg), S_OK);
    EXPECT_TRUE(hg != nullptr);
    hclone->lpVtbl->Release(hclone);
    hstm->lpVtbl->Release(hstm);

    // 3. MS-CFB v3 Structured Storage persistence round-trip over ILockBytes.
    void* lkb_raw = nullptr;
    EXPECT_EQ(CreateILockBytesOnHGlobal(nullptr, 1, &lkb_raw), S_OK);
    void* stg_raw = nullptr;
    EXPECT_EQ(StgCreateDocfileOnILockBytes(lkb_raw, 0x1012u, 0u, &stg_raw), S_OK);
    EXPECT_EQ(StgIsStorageILockBytes(lkb_raw), S_OK);

    auto* root = static_cast<OleStorageObj*>(stg_raw);
    const struct Guid custom_clsid = {0x11223344u, 0x5566u, 0x7788u, {1, 2, 3, 4, 5, 6, 7, 8}};
    EXPECT_EQ(root->lpVtbl->SetClass(root, &custom_clsid), S_OK);
    EXPECT_EQ(root->lpVtbl->SetStateBits(root, 0x5Au, 0xFFu), S_OK);

    // Small stream (< 4096 B -> stored in MS-CFB mini-stream + mini-FAT).
    auto small_name = ToUtf16("SummaryInfo");
    void* s_small_raw = nullptr;
    EXPECT_EQ(root->lpVtbl->CreateStream(root, small_name.data(), 0x1012u, 0, 0, &s_small_raw), S_OK);
    auto* s_small = static_cast<OleStreamObj*>(s_small_raw);
    const char small_msg[] = "MS-CFB v3 mini-stream content!";
    EXPECT_EQ(s_small->lpVtbl->Write(s_small, small_msg, sizeof(small_msg), &wr), S_OK);
    s_small->lpVtbl->Release(s_small);

    // Large stream (>= 4096 B -> stored in regular 512-byte FAT sectors).
    std::vector<uint8_t> big_data(5300u);
    for (size_t i = 0; i < big_data.size(); ++i)
        big_data[i] = static_cast<uint8_t>((i * 37u + 11u) & 0xFFu);
    auto sub_name = ToUtf16("SubFolder");
    void* sub_raw = nullptr;
    EXPECT_EQ(root->lpVtbl->CreateStorage(root, sub_name.data(), 0x1012u, 0, 0, &sub_raw), S_OK);
    auto* sub = static_cast<OleStorageObj*>(sub_raw);
    auto big_name = ToUtf16("LargeBlob");
    void* s_big_raw = nullptr;
    EXPECT_EQ(sub->lpVtbl->CreateStream(sub, big_name.data(), 0x1012u, 0, 0, &s_big_raw), S_OK);
    auto* s_big = static_cast<OleStreamObj*>(s_big_raw);
    EXPECT_EQ(s_big->lpVtbl->Write(s_big, big_data.data(), static_cast<ULONG>(big_data.size()), &wr), S_OK);
    s_big->lpVtbl->Release(s_big);

    // Create + Destroy an element to verify DestroyElement works.
    auto tmp_name = ToUtf16("ToBeDeleted");
    void* s_tmp_raw = nullptr;
    EXPECT_EQ(root->lpVtbl->CreateStream(root, tmp_name.data(), 0x1012u, 0, 0, &s_tmp_raw), S_OK);
    static_cast<OleStreamObj*>(s_tmp_raw)->lpVtbl->Release(static_cast<OleStreamObj*>(s_tmp_raw));
    EXPECT_EQ(root->lpVtbl->DestroyElement(root, tmp_name.data()), S_OK);

    EXPECT_EQ(root->lpVtbl->Commit(root, 0u), S_OK);
    sub->lpVtbl->Release(sub);
    root->lpVtbl->Release(root);

    // Reopen from raw ILockBytes and verify full MS-CFB v3 binary round-trip!
    void* stg2_raw = nullptr;
    EXPECT_EQ(StgOpenStorageOnILockBytes(lkb_raw, nullptr, 0x10u, nullptr, 0, &stg2_raw), S_OK);
    auto* root2 = static_cast<OleStorageObj*>(stg2_raw);
    DuetStatStg stg_stat = {};
    EXPECT_EQ(root2->lpVtbl->Stat(root2, &stg_stat, 0u), S_OK);
    EXPECT_TRUE(guid_equal(&stg_stat.clsid, &custom_clsid));
    EXPECT_EQ(stg_stat.grfStateBits, 0x5Au);
    CoTaskMemFree(stg_stat.pwcsName);

    // EnumElements should find exactly 2 children (SummaryInfo + SubFolder).
    void* enum_raw = nullptr;
    EXPECT_EQ(root2->lpVtbl->EnumElements(root2, 0, nullptr, 0, &enum_raw), S_OK);
    auto* en = static_cast<OleEnumStatStgObj*>(enum_raw);
    DuetStatStg items[4] = {};
    ULONG fetched = 0;
    EXPECT_EQ(en->lpVtbl->Next(en, 4u, items, &fetched), S_FALSE);
    EXPECT_EQ(fetched, 2u);
    for (ULONG i = 0; i < fetched; ++i)
        CoTaskMemFree(items[i].pwcsName);
    en->lpVtbl->Release(en);

    // Read back mini-stream.
    void* rs_raw = nullptr;
    EXPECT_EQ(root2->lpVtbl->OpenStream(root2, small_name.data(), nullptr, 0x10u, 0, &rs_raw), S_OK);
    auto* rs = static_cast<OleStreamObj*>(rs_raw);
    char sm_out[64] = {};
    EXPECT_EQ(rs->lpVtbl->Read(rs, sm_out, sizeof(small_msg), &rd), S_OK);
    EXPECT_STREQ(sm_out, small_msg);
    rs->lpVtbl->Release(rs);

    // Read back large FAT-chained stream inside SubFolder.
    void* sub2_raw = nullptr;
    EXPECT_EQ(root2->lpVtbl->OpenStorage(root2, sub_name.data(), nullptr, 0x10u, nullptr, 0, &sub2_raw), S_OK);
    auto* sub2 = static_cast<OleStorageObj*>(sub2_raw);
    void* rb_raw = nullptr;
    EXPECT_EQ(sub2->lpVtbl->OpenStream(sub2, big_name.data(), nullptr, 0x10u, 0, &rb_raw), S_OK);
    auto* rb = static_cast<OleStreamObj*>(rb_raw);
    std::vector<uint8_t> big_out(big_data.size());
    EXPECT_EQ(rb->lpVtbl->Read(rb, big_out.data(), static_cast<ULONG>(big_out.size()), &rd), S_OK);
    EXPECT_EQ(rd, static_cast<ULONG>(big_data.size()));
    EXPECT_EQ(std::memcmp(big_out.data(), big_data.data(), big_data.size()), 0);
    rb->lpVtbl->Release(rb);
    sub2->lpVtbl->Release(sub2);
    root2->lpVtbl->Release(root2);
    static_cast<OleLockBytesObj*>(lkb_raw)->lpVtbl->Release(static_cast<OleLockBytesObj*>(lkb_raw));

    // File-backed StgCreateDocfile -> StgOpenStorage round-trip via mock VFS.
    auto fpath = StorageName("/tmp/doc1.ole");
    void* fst_raw = nullptr;
    EXPECT_EQ(StgCreateStorageEx(fpath.data(), 0x1012u, 0, 0, nullptr, nullptr, &kIID_IStorage, &fst_raw), S_OK);
    auto* fst = static_cast<OleStorageObj*>(fst_raw);
    void* fstm_raw = nullptr;
    EXPECT_EQ(fst->lpVtbl->CreateStream(fst, small_name.data(), 0x1012u, 0, 0, &fstm_raw), S_OK);
    static_cast<OleStreamObj*>(fstm_raw)->lpVtbl->Write(static_cast<OleStreamObj*>(fstm_raw), "DOCFILE", 8, &wr);
    static_cast<OleStreamObj*>(fstm_raw)->lpVtbl->Release(static_cast<OleStreamObj*>(fstm_raw));
    EXPECT_EQ(fst->lpVtbl->Commit(fst, 0), S_OK);
    fst->lpVtbl->Release(fst);

    void* fst2_raw = nullptr;
    EXPECT_EQ(StgOpenStorage(fpath.data(), nullptr, 0x10u, nullptr, 0, &fst2_raw), S_OK);
    auto* fst2 = static_cast<OleStorageObj*>(fst2_raw);
    void* fstm2_raw = nullptr;
    EXPECT_EQ(fst2->lpVtbl->OpenStream(fst2, small_name.data(), nullptr, 0x10u, 0, &fstm2_raw), S_OK);
    char doc_out[16] = {};
    EXPECT_EQ(
        static_cast<OleStreamObj*>(fstm2_raw)->lpVtbl->Read(static_cast<OleStreamObj*>(fstm2_raw), doc_out, 8, &rd),
        S_OK);
    EXPECT_STREQ(doc_out, "DOCFILE");
    static_cast<OleStreamObj*>(fstm2_raw)->lpVtbl->Release(static_cast<OleStreamObj*>(fstm2_raw));
    fst2->lpVtbl->Release(fst2);

    // 4. COM Monikers: FileMoniker + ItemMoniker + GenericComposite + BindCtx.
    void* pbc = nullptr;
    EXPECT_EQ(CreateBindCtx(0, &pbc), S_OK);
    auto path_w = ToUtf16("C:\\Work\\Book.xlsx");
    auto delim_w = ToUtf16("!");
    auto item_w = ToUtf16("Sheet1");
    void* mk_f_raw = nullptr;
    void* mk_i_raw = nullptr;
    void* mk_c_raw = nullptr;
    void* mk_c2_raw = nullptr;
    EXPECT_EQ(CreateFileMoniker(path_w.data(), &mk_f_raw), S_OK);
    EXPECT_EQ(CreateItemMoniker(delim_w.data(), item_w.data(), &mk_i_raw), S_OK);
    auto* mk_f = static_cast<OleMonikerObj*>(mk_f_raw);
    auto* mk_i = static_cast<OleMonikerObj*>(mk_i_raw);
    EXPECT_EQ(mk_f->lpVtbl->ComposeWith(mk_f, mk_i, 0, &mk_c_raw), S_OK);
    EXPECT_EQ(CreateGenericComposite(mk_f, mk_i, &mk_c2_raw), S_OK);
    auto* mk_c = static_cast<OleMonikerObj*>(mk_c_raw);
    auto* mk_c2 = static_cast<OleMonikerObj*>(mk_c2_raw);

    wchar_t16* disp = nullptr;
    EXPECT_EQ(mk_c->lpVtbl->GetDisplayName(mk_c, pbc, nullptr, &disp), S_OK);
    const std::string disp_str = FromUtf16(disp);
    EXPECT_STREQ(disp_str.c_str(), "C:\\Work\\Book.xlsx!Sheet1");
    CoTaskMemFree(disp);

    EXPECT_EQ(mk_c->lpVtbl->IsEqual(mk_c, mk_c2), S_OK);
    EXPECT_EQ(mk_c->lpVtbl->IsEqual(mk_c, mk_f), S_FALSE);
    DWORD mksys = 0;
    EXPECT_EQ(mk_c->lpVtbl->IsSystemMoniker(mk_c, &mksys), S_OK);
    EXPECT_EQ(mksys, MKSYS_GENERICCOMPOSITE);

    // Cycle-1 regressions: overflow guards in CoTaskMemAlloc, IStream Seek/SetSize, and MS-CFB v3 deserializer.
    {
        EXPECT_EQ(CoTaskMemAlloc(static_cast<SIZE_T>(-1)), nullptr);
        void* ostm_raw = nullptr;
        EXPECT_EQ(CreateStreamOnHGlobal(nullptr, 1, &ostm_raw), S_OK);
        auto* ostm = static_cast<OleStreamObj*>(ostm_raw);
        EXPECT_EQ(ostm->lpVtbl->SetSize(ostm, static_cast<uint64_t>(-1)), STG_E_INSUFFICIENTMEMORY);
        const int64_t i64_max = static_cast<int64_t>((~0ULL) >> 1);
        const int64_t i64_min = (-i64_max) - 1;
        EXPECT_EQ(ostm->lpVtbl->Seek(ostm, i64_min, 0u, nullptr), STG_E_SEEKERROR);
        EXPECT_EQ(ostm->lpVtbl->Seek(ostm, i64_max, 0u, nullptr), S_OK);
        EXPECT_EQ(ostm->lpVtbl->Seek(ostm, 1, 1u, nullptr), STG_E_SEEKERROR);
        EXPECT_EQ(ostm->lpVtbl->Seek(ostm, i64_min, 1u, nullptr), STG_E_SEEKERROR);
        ostm->lpVtbl->Release(ostm);

        // Malformed MS-CFB v3: fsec == 0xFFFFFFFF (CFB_FREESECT) in DIFAT[0] must be rejected, not wrap to sector 0.
        std::vector<uint8_t> bad_cfb(1024u, 0u);
        std::memcpy(bad_cfb.data(), k_cfb_sig, 8u);
        bad_cfb[26] = 3u;
        bad_cfb[30] = 9u;
        bad_cfb[44] = 1u; // fat_sectors = 1
        bad_cfb[76] = 0xFFu;
        bad_cfb[77] = 0xFFu;
        bad_cfb[78] = 0xFFu;
        bad_cfb[79] = 0xFFu;
        void* bad_lkb_raw = nullptr;
        EXPECT_EQ(CreateILockBytesOnHGlobal(nullptr, 1, &bad_lkb_raw), S_OK);
        auto* bad_lkb = static_cast<OleLockBytesObj*>(bad_lkb_raw);
        EXPECT_EQ(bad_lkb->lpVtbl->WriteAt(bad_lkb, 0, bad_cfb.data(), static_cast<ULONG>(bad_cfb.size()), &wr), S_OK);
        void* bad_stg = nullptr;
        EXPECT_EQ(StgOpenStorageOnILockBytes(bad_lkb_raw, nullptr, 0x10u, nullptr, 0, &bad_stg), STG_E_INVALIDHEADER);
        bad_lkb->lpVtbl->Release(bad_lkb);
    }

    mk_c2->lpVtbl->Release(mk_c2);
    mk_c->lpVtbl->Release(mk_c);
    mk_i->lpVtbl->Release(mk_i);
    mk_f->lpVtbl->Release(mk_f);
    static_cast<IUnknownLike*>(pbc)->lpVtbl->Release(static_cast<IUnknownLike*>(pbc));
}

// An HGLOBAL is the caller's bytes (a picture or document read from a file).
// Content that looks like ole32's own buffer header must stay plain content.
void TestOle32HGlobalContentIsNotAHeader()
{
    using namespace host_ole32;

    auto* canary = static_cast<uint8_t*>(ole_sys_heap_alloc(16u));
    std::memset(canary, 0x5C, 16u);
    uint8_t canary_before[16];
    std::memcpy(canary_before, canary, 16u);

    auto* block = static_cast<uint8_t*>(ole_sys_heap_alloc(64u));
    std::memset(block, 0, 64u);
    const uint32_t magic = 0x4D454D42u; // "BMEM"
    const uint32_t refs = 1u;
    const uint64_t len = 16u;
    std::memcpy(block, &magic, 4u);
    std::memcpy(block + 4, &refs, 4u);
    std::memcpy(block + 8, &canary, sizeof(canary));
    std::memcpy(block + 16, &len, 8u);
    std::memcpy(block + 24, &len, 8u);
    uint8_t block_before[64];
    std::memcpy(block_before, block, 64u);

    uint8_t fill[16];
    std::memset(fill, 0xEE, sizeof(fill));
    ULONG n = 0;
    uint8_t got[16] = {};

    void* raw = nullptr;
    EXPECT_EQ(CreateStreamOnHGlobal(block, 0, &raw), S_OK);
    auto* s = static_cast<OleStreamObj*>(raw);
    DuetStatStg st = {};
    EXPECT_EQ(s->lpVtbl->Stat(s, &st, 1u), S_OK);
    EXPECT_EQ(st.cbSize, 64u);
    EXPECT_EQ(s->lpVtbl->Read(s, got, 16u, &n), S_OK);
    EXPECT_EQ(std::memcmp(got, block_before, 16u), 0);
    EXPECT_EQ(s->lpVtbl->Seek(s, 0, 0u, nullptr), S_OK);
    EXPECT_EQ(s->lpVtbl->Write(s, fill, 16u, &n), S_OK);
    EXPECT_EQ(std::memcmp(canary, canary_before, 16u), 0);
    EXPECT_EQ(std::memcmp(block, fill, 16u), 0);
    void* hg = nullptr;
    EXPECT_EQ(GetHGlobalFromStream(s, &hg), S_OK);
    EXPECT_TRUE(hg == block);
    s->lpVtbl->Release(s);
    EXPECT_EQ(ole_sys_heap_size(block), 64u); // fDeleteOnRelease = FALSE

    std::memcpy(block, block_before, 64u);
    void* lkb_raw = nullptr;
    EXPECT_EQ(CreateILockBytesOnHGlobal(block, 0, &lkb_raw), S_OK);
    auto* lkb = static_cast<OleLockBytesObj*>(lkb_raw);
    std::memset(got, 0, sizeof(got));
    EXPECT_EQ(lkb->lpVtbl->ReadAt(lkb, 0u, got, 16u, &n), S_OK);
    EXPECT_EQ(std::memcmp(got, block_before, 16u), 0);
    EXPECT_EQ(lkb->lpVtbl->WriteAt(lkb, 0u, fill, 16u, &n), S_OK);
    EXPECT_EQ(std::memcmp(canary, canary_before, 16u), 0);
    hg = nullptr;
    EXPECT_EQ(GetHGlobalFromILockBytes(lkb, &hg), S_OK);
    EXPECT_TRUE(hg == block);
    lkb->lpVtbl->Release(lkb);

    // GetHGlobalFrom* hands back the stream bytes, also after growth.
    void* own_raw = nullptr;
    EXPECT_EQ(CreateStreamOnHGlobal(nullptr, 1, &own_raw), S_OK);
    auto* own = static_cast<OleStreamObj*>(own_raw);
    std::vector<uint8_t> big(2000u, 0x41u);
    EXPECT_EQ(own->lpVtbl->Write(own, "hello", 5u, &n), S_OK);
    EXPECT_EQ(own->lpVtbl->Write(own, big.data(), 2000u, &n), S_OK);
    hg = nullptr;
    EXPECT_EQ(GetHGlobalFromStream(own, &hg), S_OK);
    EXPECT_EQ(ole_sys_heap_size(hg), 2005u);
    EXPECT_TRUE(ole_sys_heap_size(hg) >= 5u && std::memcmp(hg, "hello", 5u) == 0);
    own->lpVtbl->Release(own);
    EXPECT_EQ(ole_sys_heap_size(hg), 0u); // fDeleteOnRelease = TRUE

    // A caller's block handed over with fDeleteOnRelease is freed, not leaked.
    auto* given = static_cast<uint8_t*>(ole_sys_heap_alloc(32u));
    std::memset(given, 0x22, 32u);
    void* gs_raw = nullptr;
    EXPECT_EQ(CreateStreamOnHGlobal(given, 1, &gs_raw), S_OK);
    static_cast<OleStreamObj*>(gs_raw)->lpVtbl->Release(static_cast<OleStreamObj*>(gs_raw));
    EXPECT_EQ(ole_sys_heap_size(given), 0u);

    // Not a heap block: refused rather than read, resized or freed.
    uint8_t not_a_block[32] = {};
    void* bad_raw = nullptr;
    EXPECT_EQ(CreateStreamOnHGlobal(not_a_block + 16, 1, &bad_raw), E_INVALIDARG);

    ole_sys_heap_free(block);
    ole_sys_heap_free(canary);
}

// An existing document is never replaced or changed unless the mode asks for it.
void TestOle32DocfileModes()
{
    using namespace host_ole32;
    const uint32_t kAccessDenied = 0x80030005u;
    const uint32_t kFileNotFound = 0x80030002u;
    const uint32_t kExists = 0x80030050u;
    const uint32_t kBadName = 0x800300FCu;

    auto path = StorageName("/tmp/Abc.ole");
    auto a = ToUtf16("A");
    auto b = ToUtf16("B");
    ULONG n = 0;

    void* raw = nullptr;
    EXPECT_EQ(StgCreateDocfile(path.data(), 0x12u, 0, &raw), S_OK); // no file yet
    auto* stg = static_cast<OleStorageObj*>(raw);
    void* sraw = nullptr;
    EXPECT_EQ(stg->lpVtbl->CreateStream(stg, a.data(), 0x12u, 0, 0, &sraw), S_OK);
    auto* sm = static_cast<OleStreamObj*>(sraw);
    EXPECT_EQ(sm->lpVtbl->Write(sm, "keep me", 8u, &n), S_OK);
    sm->lpVtbl->Release(sm);
    stg->lpVtbl->Release(stg); // direct mode saves on the last release
    const std::vector<uint8_t> original = g_mock_vfs["/tmp/Abc.ole"];
    EXPECT_TRUE(!original.empty());

    // Default creation mode is STGM_FAILIFTHERE.
    raw = nullptr;
    EXPECT_EQ(StgCreateDocfile(path.data(), 0x12u, 0, &raw), kExists);
    EXPECT_TRUE(raw == nullptr);
    if (raw)
        static_cast<OleStorageObj*>(raw)->lpVtbl->Release(static_cast<OleStorageObj*>(raw));
    EXPECT_TRUE(g_mock_vfs["/tmp/Abc.ole"] == original);
    g_mock_vfs["/tmp/Abc.ole"] = original;

    // STGM_CONVERT is not implemented: refused, file untouched.
    raw = nullptr;
    EXPECT_TRUE(StgCreateDocfile(path.data(), 0x20012u, 0, &raw) != S_OK);
    EXPECT_TRUE(g_mock_vfs["/tmp/Abc.ole"] == original);
    g_mock_vfs["/tmp/Abc.ole"] = original;

    // Transacted: released without Commit, nothing is written.
    raw = nullptr;
    EXPECT_EQ(StgOpenStorage(path.data(), nullptr, 0x10012u, nullptr, 0, &raw), S_OK);
    stg = static_cast<OleStorageObj*>(raw);
    sraw = nullptr;
    EXPECT_EQ(stg->lpVtbl->CreateStream(stg, b.data(), 0x12u, 0, 0, &sraw), S_OK);
    static_cast<OleStreamObj*>(sraw)->lpVtbl->Release(static_cast<OleStreamObj*>(sraw));
    stg->lpVtbl->Release(stg);
    EXPECT_TRUE(g_mock_vfs["/tmp/Abc.ole"] == original);
    g_mock_vfs["/tmp/Abc.ole"] = original;

    // Transacted Revert goes back to the committed image.
    raw = nullptr;
    EXPECT_EQ(StgOpenStorage(path.data(), nullptr, 0x10012u, nullptr, 0, &raw), S_OK);
    stg = static_cast<OleStorageObj*>(raw);
    sraw = nullptr;
    EXPECT_EQ(stg->lpVtbl->CreateStream(stg, b.data(), 0x12u, 0, 0, &sraw), S_OK);
    static_cast<OleStreamObj*>(sraw)->lpVtbl->Release(static_cast<OleStreamObj*>(sraw));
    EXPECT_EQ(stg->lpVtbl->Revert(stg), S_OK);
    sraw = nullptr;
    EXPECT_EQ(stg->lpVtbl->OpenStream(stg, b.data(), nullptr, 0x10u, 0, &sraw), kFileNotFound);
    if (sraw)
        static_cast<OleStreamObj*>(sraw)->lpVtbl->Release(static_cast<OleStreamObj*>(sraw));
    sraw = nullptr;
    EXPECT_EQ(stg->lpVtbl->OpenStream(stg, a.data(), nullptr, 0x10u, 0, &sraw), S_OK);
    static_cast<OleStreamObj*>(sraw)->lpVtbl->Release(static_cast<OleStreamObj*>(sraw));
    stg->lpVtbl->Release(stg);
    EXPECT_TRUE(g_mock_vfs["/tmp/Abc.ole"] == original);
    g_mock_vfs["/tmp/Abc.ole"] = original;

    // STGM_READ: every modification is refused and nothing is written.
    raw = nullptr;
    EXPECT_EQ(StgOpenStorage(path.data(), nullptr, 0x10u, nullptr, 0, &raw), S_OK);
    stg = static_cast<OleStorageObj*>(raw);
    sraw = nullptr;
    EXPECT_EQ(stg->lpVtbl->OpenStream(stg, a.data(), nullptr, 0x10u, 0, &sraw), S_OK);
    sm = static_cast<OleStreamObj*>(sraw);
    EXPECT_EQ(sm->lpVtbl->Write(sm, "x", 1u, &n), kAccessDenied);
    EXPECT_EQ(sm->lpVtbl->SetSize(sm, 0u), kAccessDenied);
    sm->lpVtbl->Release(sm);
    const struct Guid clsid = {1u, 2u, 3u, {4, 5, 6, 7, 8, 9, 10, 11}};
    void* child = nullptr;
    EXPECT_EQ(stg->lpVtbl->CreateStream(stg, b.data(), 0x12u, 0, 0, &child), kAccessDenied);
    EXPECT_EQ(stg->lpVtbl->CreateStorage(stg, b.data(), 0x12u, 0, 0, &child), kAccessDenied);
    EXPECT_EQ(stg->lpVtbl->RenameElement(stg, a.data(), b.data()), kAccessDenied);
    EXPECT_EQ(stg->lpVtbl->DestroyElement(stg, a.data()), kAccessDenied);
    EXPECT_EQ(stg->lpVtbl->SetClass(stg, &clsid), kAccessDenied);
    EXPECT_EQ(stg->lpVtbl->Commit(stg, 0u), kAccessDenied);
    stg->lpVtbl->Release(stg);
    EXPECT_TRUE(g_mock_vfs["/tmp/Abc.ole"] == original);
    g_mock_vfs["/tmp/Abc.ole"] = original;

    // U+0141 masked to 7 bits is 'A': it must not reach that file. Nor may a cut name.
    auto alias = StorageName("/tmp/?bc.ole");
    alias[5] = 0x0141;
    raw = nullptr;
    EXPECT_EQ(StgCreateDocfile(alias.data(), 0x1012u, 0, &raw), kBadName);
    if (raw)
        static_cast<OleStorageObj*>(raw)->lpVtbl->Release(static_cast<OleStorageObj*>(raw));
    EXPECT_TRUE(g_mock_vfs["/tmp/Abc.ole"] == original);
    raw = nullptr;
    EXPECT_EQ(StgOpenStorage(alias.data(), nullptr, 0x10u, nullptr, 0, &raw), kBadName);
    if (raw)
        static_cast<OleStorageObj*>(raw)->lpVtbl->Release(static_cast<OleStorageObj*>(raw));
    auto longname = ToUtf16(("/tmp/" + std::string(300u, 'n')).c_str());
    const size_t files_before = g_mock_vfs.size();
    raw = nullptr;
    EXPECT_EQ(StgCreateDocfile(longname.data(), 0x1012u, 0, &raw), kBadName);
    if (raw)
        static_cast<OleStorageObj*>(raw)->lpVtbl->Release(static_cast<OleStorageObj*>(raw));
    EXPECT_EQ(g_mock_vfs.size(), files_before);
}

// Compound-file helpers for the tests below (all calls stay in the mock VFS).
namespace docfile
{
using namespace host_ole32;

// Create an empty stream called `name` under stg.
void AddStream(OleStorageObj* stg, const char* name)
{
    auto wname = ToUtf16(name);
    void* raw = nullptr;
    EXPECT_EQ(stg->lpVtbl->CreateStream(stg, wname.data(), 0x12u, 0, 0, &raw), S_OK);
    if (raw)
        static_cast<OleStreamObj*>(raw)->lpVtbl->Release(static_cast<OleStreamObj*>(raw));
}

bool HasStream(OleStorageObj* stg, const char* name)
{
    auto wname = ToUtf16(name);
    void* raw = nullptr;
    const bool ok = stg->lpVtbl->OpenStream(stg, wname.data(), nullptr, 0x10u, 0, &raw) == S_OK;
    if (raw)
        static_cast<OleStreamObj*>(raw)->lpVtbl->Release(static_cast<OleStreamObj*>(raw));
    return ok;
}

void Close(OleStorageObj* stg)
{
    if (stg)
        stg->lpVtbl->Release(stg);
}

OleStorageObj* Create(const char* path, DWORD mode)
{
    auto wpath = StorageName(path);
    void* raw = nullptr;
    EXPECT_EQ(StgCreateDocfile(wpath.data(), mode, 0, &raw), S_OK);
    return static_cast<OleStorageObj*>(raw);
}

OleStorageObj* Open(const char* path, DWORD mode)
{
    auto wpath = StorageName(path);
    void* raw = nullptr;
    EXPECT_EQ(StgOpenStorage(wpath.data(), nullptr, mode, nullptr, 0, &raw), S_OK);
    return static_cast<OleStorageObj*>(raw);
}
} // namespace docfile

// A transacted overwrite happens at root Commit; without one the old contents stay.
void TestOle32TransactedCreateDefersTheOverwrite()
{
    using namespace host_ole32;
    const DWORD kTransactedCreate = 0x11012u;
    const char* path = "/tmp/report.ole";

    auto* stg = docfile::Create(path, 0x1012u);
    docfile::AddStream(stg, "Old");
    docfile::Close(stg);
    const std::vector<uint8_t> original = g_mock_vfs[path];

    // Released without Commit.
    stg = docfile::Create(path, kTransactedCreate);
    EXPECT_TRUE(g_mock_vfs[path] == original);
    EXPECT_TRUE(!docfile::HasStream(stg, "Old"));
    docfile::AddStream(stg, "New");
    docfile::Close(stg);
    EXPECT_TRUE(g_mock_vfs[path] == original);
    g_mock_vfs[path] = original;

    // StgCreateStorageEx follows the same rule.
    auto wpath = StorageName(path);
    void* raw = nullptr;
    EXPECT_EQ(StgCreateStorageEx(wpath.data(), kTransactedCreate, 0, 0, nullptr, nullptr, nullptr, &raw), S_OK);
    docfile::Close(static_cast<OleStorageObj*>(raw));
    EXPECT_TRUE(g_mock_vfs[path] == original);
    g_mock_vfs[path] = original;

    // Revert before the first Commit leaves the new, empty storage and the old file.
    stg = docfile::Create(path, kTransactedCreate);
    docfile::AddStream(stg, "New");
    EXPECT_EQ(stg->lpVtbl->Revert(stg), S_OK);
    EXPECT_TRUE(!docfile::HasStream(stg, "New"));
    EXPECT_TRUE(!docfile::HasStream(stg, "Old"));
    EXPECT_TRUE(g_mock_vfs[path] == original);
    g_mock_vfs[path] = original;

    // Commit replaces the file.
    docfile::AddStream(stg, "New");
    EXPECT_EQ(stg->lpVtbl->Commit(stg, 0u), S_OK);
    docfile::Close(stg);
    stg = docfile::Open(path, 0x10u);
    EXPECT_TRUE(docfile::HasStream(stg, "New"));
    EXPECT_TRUE(!docfile::HasStream(stg, "Old"));
    docfile::Close(stg);

    // A name with no file yet is created at once, transacted or not.
    stg = docfile::Create("/tmp/fresh.ole", kTransactedCreate);
    EXPECT_TRUE(!g_mock_vfs["/tmp/fresh.ole"].empty());
    docfile::Close(stg);

    // The same over a byte array that already holds a document.
    void* lkb_raw = nullptr;
    EXPECT_EQ(CreateILockBytesOnHGlobal(nullptr, 1, &lkb_raw), S_OK);
    raw = nullptr;
    EXPECT_EQ(StgCreateDocfileOnILockBytes(lkb_raw, 0x1012u, 0u, &raw), S_OK);
    stg = static_cast<OleStorageObj*>(raw);
    docfile::AddStream(stg, "Old");
    docfile::Close(stg);
    auto reopen = [lkb_raw]()
    {
        void* out = nullptr;
        EXPECT_EQ(StgOpenStorageOnILockBytes(lkb_raw, nullptr, 0x10u, nullptr, 0, &out), S_OK);
        return static_cast<OleStorageObj*>(out);
    };

    raw = nullptr;
    EXPECT_EQ(StgCreateDocfileOnILockBytes(lkb_raw, kTransactedCreate, 0u, &raw), S_OK);
    stg = static_cast<OleStorageObj*>(raw);
    docfile::AddStream(stg, "New");
    docfile::Close(stg);
    auto* seen = reopen();
    EXPECT_TRUE(docfile::HasStream(seen, "Old"));
    docfile::Close(seen);

    raw = nullptr;
    EXPECT_EQ(StgCreateDocfileOnILockBytes(lkb_raw, kTransactedCreate, 0u, &raw), S_OK);
    stg = static_cast<OleStorageObj*>(raw);
    EXPECT_EQ(stg->lpVtbl->Revert(stg), S_OK);
    EXPECT_TRUE(!docfile::HasStream(stg, "Old"));
    docfile::AddStream(stg, "New");
    EXPECT_EQ(stg->lpVtbl->Commit(stg, 0u), S_OK);
    seen = reopen();
    EXPECT_TRUE(docfile::HasStream(seen, "New"));
    EXPECT_TRUE(!docfile::HasStream(seen, "Old"));
    docfile::Close(seen);
    docfile::Close(stg);
    static_cast<OleLockBytesObj*>(lkb_raw)->lpVtbl->Release(static_cast<OleLockBytesObj*>(lkb_raw));
}

// CopyTo reports what the destination refused instead of claiming the copy happened.
void TestOle32CopyToReportsRefusals()
{
    using namespace host_ole32;
    const uint32_t kAccessDenied = 0x80030005u;
    const uint32_t kExists = 0x80030050u;
    const uint32_t kReverted = 0x80030102u;
    auto sname = ToUtf16("S");

    auto addStorage = [](OleStorageObj* stg, const char* name)
    {
        auto wname = ToUtf16(name);
        void* raw = nullptr;
        EXPECT_EQ(stg->lpVtbl->CreateStorage(stg, wname.data(), 0x12u, 0, 0, &raw), S_OK);
        return static_cast<OleStorageObj*>(raw);
    };
    auto copy = [](OleStorageObj* from, OleStorageObj* to)
    { return from->lpVtbl->CopyTo(from, 0, nullptr, nullptr, to); };

    // Source: stream "A", and storage "S" holding stream "Inner".
    auto* src = docfile::Create("/tmp/copy-src.ole", 0x1012u);
    docfile::AddStream(src, "A");
    auto* inner = addStorage(src, "S");
    docfile::AddStream(inner, "Inner");
    docfile::Close(inner);

    auto* dst = docfile::Create("/tmp/copy-dst.ole", 0x1012u);
    EXPECT_EQ(copy(src, dst), S_OK);
    EXPECT_TRUE(docfile::HasStream(dst, "A"));
    docfile::Close(dst);

    // A read-only destination takes nothing, even from an empty source.
    auto* ro = docfile::Open("/tmp/copy-dst.ole", 0x10u);
    EXPECT_EQ(copy(src, ro), kAccessDenied);
    auto* empty = docfile::Create("/tmp/copy-empty.ole", 0x1012u);
    EXPECT_EQ(copy(empty, ro), kAccessDenied);
    docfile::Close(ro);

    // A destroyed destination.
    dst = docfile::Create("/tmp/copy-dst.ole", 0x1012u);
    auto* gone = addStorage(dst, "S");
    EXPECT_EQ(dst->lpVtbl->DestroyElement(dst, sname.data()), S_OK);
    EXPECT_EQ(copy(empty, gone), kReverted);
    docfile::Close(gone);
    docfile::Close(dst);
    docfile::Close(empty);

    // A stream in the way of a source storage, and a storage in the way of a source stream.
    dst = docfile::Create("/tmp/copy-dst.ole", 0x1012u);
    docfile::AddStream(dst, "S");
    EXPECT_EQ(copy(src, dst), kExists);
    docfile::Close(dst);
    dst = docfile::Create("/tmp/copy-dst.ole", 0x1012u);
    docfile::Close(addStorage(dst, "A"));
    EXPECT_EQ(copy(src, dst), kExists);
    docfile::Close(dst);

    // The same one level down.
    dst = docfile::Create("/tmp/copy-dst.ole", 0x1012u);
    auto* sub = addStorage(dst, "S");
    docfile::Close(addStorage(sub, "Inner"));
    docfile::Close(sub);
    EXPECT_EQ(copy(src, dst), kExists);
    docfile::Close(dst);
    docfile::Close(src);
}

// A Commit that could not write the file must not become the "committed" state.
void TestOle32RevertAfterFailedCommit()
{
    using namespace host_ole32;
    const char* path = "/tmp/failed-commit.ole";
    auto* stg = docfile::Create(path, 0x1012u);
    docfile::AddStream(stg, "A");
    docfile::Close(stg);
    const std::vector<uint8_t> original = g_mock_vfs[path];

    stg = docfile::Open(path, 0x10012u);
    docfile::AddStream(stg, "B");
    host_ole32::g_mock_rename_fails = true;
    EXPECT_TRUE(stg->lpVtbl->Commit(stg, 0u) != S_OK);
    host_ole32::g_mock_rename_fails = false;
    EXPECT_TRUE(g_mock_vfs[path] == original);
    EXPECT_EQ(stg->lpVtbl->Revert(stg), S_OK);
    EXPECT_TRUE(!docfile::HasStream(stg, "B"));
    EXPECT_TRUE(docfile::HasStream(stg, "A"));
    docfile::Close(stg);
}

// Objects opened on an element stay callable after it is destroyed, and fail.
void TestOle32DestroyedElementsAreReverted()
{
    using namespace host_ole32;
    const uint32_t kReverted = 0x80030102u;
    void* lkb_raw = nullptr;
    EXPECT_EQ(CreateILockBytesOnHGlobal(nullptr, 1, &lkb_raw), S_OK);
    void* raw = nullptr;
    EXPECT_EQ(StgCreateDocfileOnILockBytes(lkb_raw, 0x1012u, 0u, &raw), S_OK);
    auto* root = static_cast<OleStorageObj*>(raw);
    auto a = ToUtf16("A");
    auto s = ToUtf16("S");
    auto d = ToUtf16("Deep");
    void* sub_raw = nullptr;
    EXPECT_EQ(root->lpVtbl->CreateStorage(root, a.data(), 0x12u, 0, 0, &sub_raw), S_OK);
    auto* sub = static_cast<OleStorageObj*>(sub_raw);
    void* stm_raw = nullptr;
    EXPECT_EQ(sub->lpVtbl->CreateStream(sub, s.data(), 0x12u, 0, 0, &stm_raw), S_OK);
    auto* stm = static_cast<OleStreamObj*>(stm_raw);
    void* deep_raw = nullptr;
    EXPECT_EQ(sub->lpVtbl->CreateStorage(sub, d.data(), 0x12u, 0, 0, &deep_raw), S_OK);
    auto* deep = static_cast<OleStorageObj*>(deep_raw);
    void* enum_raw = nullptr;
    EXPECT_EQ(sub->lpVtbl->EnumElements(sub, 0, nullptr, 0, &enum_raw), S_OK);
    auto* en = static_cast<OleEnumStatStgObj*>(enum_raw);

    EXPECT_EQ(root->lpVtbl->DestroyElement(root, a.data()), S_OK);

    DuetStatStg st = {};
    void* out = nullptr;
    ULONG n = 0;
    char byte = 0;
    EXPECT_EQ(sub->lpVtbl->Stat(sub, &st, 1u), kReverted);
    EXPECT_EQ(sub->lpVtbl->CreateStream(sub, d.data(), 0x12u, 0, 0, &out), kReverted);
    EXPECT_EQ(sub->lpVtbl->OpenStream(sub, s.data(), nullptr, 0x12u, 0, &out), kReverted);
    EXPECT_EQ(sub->lpVtbl->Commit(sub, 0u), kReverted);
    EXPECT_EQ(deep->lpVtbl->Stat(deep, &st, 1u), kReverted);
    EXPECT_EQ(deep->lpVtbl->DestroyElement(deep, d.data()), kReverted);
    EXPECT_EQ(stm->lpVtbl->Write(stm, "x", 1u, &n), kReverted);
    EXPECT_EQ(stm->lpVtbl->Read(stm, &byte, 1u, &n), kReverted);
    EXPECT_EQ(stm->lpVtbl->Stat(stm, &st, 1u), kReverted);
    EXPECT_EQ(stm->lpVtbl->Clone(stm, &out), kReverted);
    EXPECT_EQ(en->lpVtbl->Next(en, 1u, &st, &n), kReverted);

    deep->lpVtbl->Release(deep);
    en->lpVtbl->Release(en);
    stm->lpVtbl->Release(stm);
    sub->lpVtbl->Release(sub);
    root->lpVtbl->Release(root);

    // Revert of a transacted root does the same to what it discards.
    raw = nullptr;
    EXPECT_EQ(StgOpenStorageOnILockBytes(lkb_raw, nullptr, 0x10012u, nullptr, 0, &raw), S_OK);
    root = static_cast<OleStorageObj*>(raw);
    stm_raw = nullptr;
    EXPECT_EQ(root->lpVtbl->CreateStream(root, s.data(), 0x12u, 0, 0, &stm_raw), S_OK);
    stm = static_cast<OleStreamObj*>(stm_raw);
    EXPECT_EQ(root->lpVtbl->Revert(root), S_OK);
    EXPECT_EQ(stm->lpVtbl->Write(stm, "x", 1u, &n), kReverted);
    stm->lpVtbl->Release(stm);
    root->lpVtbl->Release(root);
    static_cast<OleLockBytesObj*>(lkb_raw)->lpVtbl->Release(static_cast<OleLockBytesObj*>(lkb_raw));
}

// ============================================================================
// 4. iphlpapi: MIB tables + Longest-Prefix-Match GetBestRoute
// ============================================================================

void TestIphlpapiMibAndRoutes()
{
    using namespace host_iphlpapi;

    // Configure mock Ethernet DHCP lease: 192.168.10.42/24, gw 192.168.10.1, dns 8.8.8.8.
    g_mock_lease = {};
    g_mock_lease.valid = 1;
    g_mock_lease.ip_be = iphlp_ipv4_be(192, 168, 10, 42);
    g_mock_lease.netmask_be = iphlp_ipv4_be(255, 255, 255, 0);
    g_mock_lease.gateway_be = iphlp_ipv4_be(192, 168, 10, 1);
    g_mock_lease.dns_be = iphlp_ipv4_be(8, 8, 8, 8);
    g_mock_lease.config_source = 2; // DHCP
    const uint8_t mac[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    std::memcpy(g_mock_lease.mac, mac, 6);

    // GetAdaptersAddresses
    ULONG aa_len = 0;
    EXPECT_EQ(GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, nullptr, &aa_len), ERROR_BUFFER_OVERFLOW);
    EXPECT_TRUE(aa_len > 900u);
    std::vector<uint8_t> aa_buf(aa_len);
    EXPECT_EQ(GetAdaptersAddresses(AF_UNSPEC, 0, nullptr, aa_buf.data(), &aa_len), NO_ERROR);
    EXPECT_EQ(iphlp_rd32(aa_buf.data() + 4u), IPHLP_IF_INDEX_ETH0);
    void* next_aa = *reinterpret_cast<void**>(aa_buf.data() + 8u);
    EXPECT_TRUE(next_aa != nullptr);
    EXPECT_EQ(iphlp_rd32(static_cast<uint8_t*>(next_aa) + 4u), IPHLP_IF_INDEX_LOOPBACK);
    // Real x64 IP_ADAPTER_ADDRESSES_LH: FirstWinsServerAddress at 200,
    // FirstGatewayAddress at 208, Luid at 224.
    EXPECT_TRUE(*reinterpret_cast<void**>(aa_buf.data() + 192u) == nullptr); // ReceiveLinkSpeed
    EXPECT_TRUE(*reinterpret_cast<void**>(aa_buf.data() + 200u) == nullptr); // no WINS server
    EXPECT_TRUE(*reinterpret_cast<void**>(aa_buf.data() + 208u) != nullptr);
    EXPECT_EQ(iphlp_rd64(aa_buf.data() + 224u), iphlp_make_luid(IPHLP_IF_INDEX_ETH0));

    // GetAdaptersInfo
    ULONG ai_len = 0;
    EXPECT_EQ(GetAdaptersInfo(nullptr, &ai_len), ERROR_BUFFER_OVERFLOW);
    // Real x64 IP_ADAPTER_INFO (iptypes.h): 704 bytes, IpAddressList at 440
    // (string at +8), GatewayList at 488. Two adapters.
    EXPECT_EQ(ai_len, 2u * 704u);
    std::vector<uint8_t> ai_buf(ai_len);
    EXPECT_EQ(GetAdaptersInfo(ai_buf.data(), &ai_len), NO_ERROR);
    EXPECT_STREQ(reinterpret_cast<const char*>(ai_buf.data() + 448u), "192.168.10.42");
    EXPECT_STREQ(reinterpret_cast<const char*>(ai_buf.data() + 464u), "255.255.255.0");
    EXPECT_STREQ(reinterpret_cast<const char*>(ai_buf.data() + 496u), "192.168.10.1");
    EXPECT_TRUE(*reinterpret_cast<uint8_t**>(ai_buf.data()) == ai_buf.data() + 704u);

    // GetIfTable & GetIfTable2
    ULONG if_len = 0;
    EXPECT_EQ(GetIfTable(nullptr, &if_len, 0), ERROR_INSUFFICIENT_BUFFER);
    std::vector<uint8_t> if_buf(if_len);
    EXPECT_EQ(GetIfTable(if_buf.data(), &if_len, 0), NO_ERROR);
    EXPECT_EQ(iphlp_rd32(if_buf.data()), 2u);

    void* if2 = nullptr;
    EXPECT_EQ(GetIfTable2(&if2), NO_ERROR);
    EXPECT_TRUE(if2 != nullptr);
    EXPECT_EQ(iphlp_rd32(static_cast<uint8_t*>(if2)), 2u);
    FreeMibTable(if2);

    // GetIpAddrTable
    ULONG ia_len = 0;
    EXPECT_EQ(GetIpAddrTable(nullptr, &ia_len, 0), ERROR_INSUFFICIENT_BUFFER);
    std::vector<uint8_t> ia_buf(ia_len);
    EXPECT_EQ(GetIpAddrTable(ia_buf.data(), &ia_len, 0), NO_ERROR);
    EXPECT_EQ(iphlp_rd32(ia_buf.data()), 2u);
    EXPECT_EQ(iphlp_rd32(ia_buf.data() + 4u), iphlp_ipv4_be(127, 0, 0, 1));
    EXPECT_EQ(iphlp_rd32(ia_buf.data() + 4u + 24u), iphlp_ipv4_be(192, 168, 10, 42));

    // GetIpForwardTable + GetIpForwardTable2 + LPM GetBestRoute!
    ULONG fw_len = 0;
    EXPECT_EQ(GetIpForwardTable(nullptr, &fw_len, 1), ERROR_INSUFFICIENT_BUFFER);
    std::vector<uint8_t> fw_buf(fw_len);
    EXPECT_EQ(GetIpForwardTable(fw_buf.data(), &fw_len, 1), NO_ERROR);
    EXPECT_TRUE(iphlp_rd32(fw_buf.data()) >= 5u);

    void* fw2 = nullptr;
    EXPECT_EQ(GetIpForwardTable2(AF_UNSPEC, &fw2), NO_ERROR);
    EXPECT_TRUE(fw2 != nullptr);
    EXPECT_TRUE(iphlp_rd32(static_cast<uint8_t*>(fw2)) >= 6u);
    FreeMibTable(fw2);

    DUET_MIB_IPFORWARDROW best = {};
    // 127.0.0.1 -> /32 loopback
    EXPECT_EQ(GetBestRoute(iphlp_ipv4_be(127, 0, 0, 1), 0, &best), NO_ERROR);
    EXPECT_EQ(best.dwForwardIfIndex, IPHLP_IF_INDEX_LOOPBACK);
    EXPECT_EQ(best.dwForwardMask, iphlp_ipv4_be(255, 255, 255, 255));

    // 192.168.10.99 -> /24 local eth0 direct
    EXPECT_EQ(GetBestRoute(iphlp_ipv4_be(192, 168, 10, 99), 0, &best), NO_ERROR);
    EXPECT_EQ(best.dwForwardIfIndex, IPHLP_IF_INDEX_ETH0);
    EXPECT_EQ(best.dwForwardMask, iphlp_ipv4_be(255, 255, 255, 0));
    EXPECT_EQ(best.dwForwardType, MIB_IPROUTE_TYPE_DIRECT);

    // 1.1.1.1 -> /0 default gateway 192.168.10.1
    EXPECT_EQ(GetBestRoute(iphlp_ipv4_be(1, 1, 1, 1), 0, &best), NO_ERROR);
    EXPECT_EQ(best.dwForwardNextHop, iphlp_ipv4_be(192, 168, 10, 1));
    EXPECT_EQ(best.dwForwardMask, 0u);

    // Custom LPM specificity & metric tie-break test.
    DUET_MIB_IPFORWARDROW r16 = {};
    r16.dwForwardDest = iphlp_ipv4_be(10, 20, 0, 0);
    r16.dwForwardMask = iphlp_ipv4_be(255, 255, 0, 0);
    r16.dwForwardNextHop = iphlp_ipv4_be(192, 168, 10, 2);
    r16.dwForwardIfIndex = IPHLP_IF_INDEX_ETH0;
    r16.dwForwardMetric1 = 10u;

    DUET_MIB_IPFORWARDROW r24 = {};
    r24.dwForwardDest = iphlp_ipv4_be(10, 20, 30, 0);
    r24.dwForwardMask = iphlp_ipv4_be(255, 255, 255, 0);
    r24.dwForwardNextHop = iphlp_ipv4_be(192, 168, 10, 3);
    r24.dwForwardIfIndex = IPHLP_IF_INDEX_ETH0;
    r24.dwForwardMetric1 = 50u;

    EXPECT_EQ(CreateIpForwardEntry(&r16), NO_ERROR);
    EXPECT_EQ(CreateIpForwardEntry(&r24), NO_ERROR);
    // /24 wins over /16 despite higher metric.
    EXPECT_EQ(GetBestRoute(iphlp_ipv4_be(10, 20, 30, 9), 0, &best), NO_ERROR);
    EXPECT_EQ(best.dwForwardNextHop, iphlp_ipv4_be(192, 168, 10, 3));
    // 10.20.99.1 falls back to /16.
    EXPECT_EQ(GetBestRoute(iphlp_ipv4_be(10, 20, 99, 1), 0, &best), NO_ERROR);
    EXPECT_EQ(best.dwForwardNextHop, iphlp_ipv4_be(192, 168, 10, 2));
    EXPECT_EQ(DeleteIpForwardEntry(&r24), NO_ERROR);
    EXPECT_EQ(DeleteIpForwardEntry(&r16), NO_ERROR);

    // GetTcpTable / GetTcpTable2 / GetUdpTable
    g_tcp_row_count = 1;
    g_tcp_rows[0] = {5u, iphlp_ipv4_be(192, 168, 10, 42), 0x5000u, iphlp_ipv4_be(1, 1, 1, 1), 0xBB01u, 1234u, 0u};
    g_udp_row_count = 1;
    g_udp_rows[0] = {0u, 0x3500u};

    ULONG tcp_len = 0;
    EXPECT_EQ(GetTcpTable(nullptr, &tcp_len, 0), ERROR_INSUFFICIENT_BUFFER);
    std::vector<uint8_t> tcp_buf(tcp_len);
    EXPECT_EQ(GetTcpTable(tcp_buf.data(), &tcp_len, 0), NO_ERROR);
    EXPECT_EQ(iphlp_rd32(tcp_buf.data()), 1u);

    ULONG tcp2_len = 0;
    EXPECT_EQ(GetTcpTable2(nullptr, &tcp2_len, 0), ERROR_INSUFFICIENT_BUFFER);
    std::vector<uint8_t> tcp2_buf(tcp2_len);
    EXPECT_EQ(GetTcpTable2(tcp2_buf.data(), &tcp2_len, 0), NO_ERROR);
    EXPECT_EQ(iphlp_rd32(tcp2_buf.data() + 4u + 20u), 1234u); // dwOwningPid

    ULONG udp_len = 0;
    EXPECT_EQ(GetUdpTable(nullptr, &udp_len, 0), ERROR_INSUFFICIENT_BUFFER);
    std::vector<uint8_t> udp_buf(udp_len);
    EXPECT_EQ(GetUdpTable(udp_buf.data(), &udp_len, 0), NO_ERROR);
    EXPECT_EQ(iphlp_rd32(udp_buf.data()), 1u);

    // GetNetworkParams
    ULONG np_len = 0;
    EXPECT_EQ(GetNetworkParams(nullptr, &np_len), ERROR_BUFFER_OVERFLOW);
    std::vector<uint8_t> np_buf(np_len);
    EXPECT_EQ(GetNetworkParams(np_buf.data(), &np_len), NO_ERROR);
    EXPECT_STREQ(reinterpret_cast<const char*>(np_buf.data()), "duetos");
    EXPECT_STREQ(reinterpret_cast<const char*>(np_buf.data() + 272u + 8u), "8.8.8.8");

    // No-lease fallback -> non-loopback unreachable, DNS falls back to 127.0.0.1.
    g_mock_lease = {};
    EXPECT_EQ(GetBestRoute(iphlp_ipv4_be(8, 8, 8, 8), 0, &best), ERROR_HOST_UNREACHABLE);
    EXPECT_EQ(GetNetworkParams(np_buf.data(), &np_len), NO_ERROR);
    EXPECT_STREQ(reinterpret_cast<const char*>(np_buf.data() + 272u + 8u), "127.0.0.1");
}

} // namespace

// Every SID string code with a fixed SID (Microsoft Learn "SID Strings"; RIDs
// as in winnt.h), plus LA/LG on the local machine SID the token code uses.
void test_sddl_fixed_sid_aliases()
{
    struct Alias
    {
        const char* code;
        const char* sid;
    };
    static const Alias kAliases[] = {
        {"AC", "S-1-15-2-1"},         {"AO", "S-1-5-32-548"},       {"SO", "S-1-5-32-549"},
        {"PO", "S-1-5-32-550"},       {"BO", "S-1-5-32-551"},       {"RE", "S-1-5-32-552"},
        {"RU", "S-1-5-32-554"},       {"RD", "S-1-5-32-555"},       {"NO", "S-1-5-32-556"},
        {"MU", "S-1-5-32-558"},       {"LU", "S-1-5-32-559"},       {"IS", "S-1-5-32-568"},
        {"CY", "S-1-5-32-569"},       {"ER", "S-1-5-32-573"},       {"CD", "S-1-5-32-574"},
        {"RA", "S-1-5-32-575"},       {"ES", "S-1-5-32-576"},       {"HA", "S-1-5-32-578"},
        {"AA", "S-1-5-32-579"},       {"RM", "S-1-5-32-580"},       {"MS", "S-1-5-32-577"},
        {"SH", "S-1-5-32-585"},       {"HO", "S-1-5-32-584"},       {"ED", "S-1-5-9"},
        {"WR", "S-1-5-33"},           {"AS", "S-1-18-1"},           {"SS", "S-1-18-2"},
        {"MP", "S-1-16-8448"},        {"UD", "S-1-5-84-0-0-0-0-0"}, {"LA", "S-1-5-21-1-1-1-500"},
        {"LG", "S-1-5-21-1-1-1-501"}, {"AG", "S-1-5-32-586"},
    };
    uint32_t err = 0;
    void* ace_sd = nullptr;
    EXPECT_TRUE(duet_sec_sddl_to_sd_a("D:(A;;GA;;;AC)", DUET_SDDL_REVISION_1, &ace_sd, nullptr, &kHostSecOps, &err));
    HostSecFree(ace_sd);
    for (const Alias& a : kAliases)
    {
        const std::string by_code = std::string("O:") + a.code;
        const std::string by_sid = std::string("O:") + a.sid;
        void* sd_code = nullptr;
        void* sd_sid = nullptr;
        uint32_t code_size = 0;
        uint32_t sid_size = 0;
        const bool parsed =
            duet_sec_sddl_to_sd_a(by_code.c_str(), DUET_SDDL_REVISION_1, &sd_code, &code_size, &kHostSecOps, &err) != 0;
        EXPECT_TRUE(parsed);
        EXPECT_TRUE(
            duet_sec_sddl_to_sd_a(by_sid.c_str(), DUET_SDDL_REVISION_1, &sd_sid, &sid_size, &kHostSecOps, &err));
        if (!parsed)
        {
            std::fprintf(stderr, "  alias %s refused\n", a.code);
            HostSecFree(sd_sid);
            continue;
        }
        EXPECT_EQ(code_size, sid_size);
        EXPECT_EQ(std::memcmp(sd_code, sd_sid, code_size), 0);
        char* text = nullptr;
        uint32_t text_len = 0;
        EXPECT_TRUE(duet_sec_sd_to_sddl_a(sd_code, DUET_SDDL_REVISION_1, DUET_OWNER_SECURITY_INFORMATION, &text,
                                          &text_len, &kHostSecOps, &err));
        EXPECT_TRUE(text != nullptr && by_code == text);
        HostSecFree(text);
        HostSecFree(sd_code);
        HostSecFree(sd_sid);
    }
    // Domain-relative codes stay refused: there is no domain to take a SID
    // from. Windows refuses RS on a machine outside a domain too.
    for (const char* code : {"O:DA", "O:DU", "O:DG", "O:EA", "O:RS", "O:QQ"})
    {
        void* none = nullptr;
        EXPECT_FALSE(duet_sec_sddl_to_sd_a(code, DUET_SDDL_REVISION_1, &none, nullptr, &kHostSecOps, &err));
    }
}

int main()
{
    test_sddl_fixed_sid_aliases();
    TestSddlRoundTripAndAliases();
    TestSetEntriesInAclAndAccessCheck();
    TestTokenInformationAndMembership();
    TestEtwRing();
    TestRpcrt4UuidsBindingsAndNdr();
    TestOle32MallocCfbAndMonikers();
    TestOle32HGlobalContentIsNotAHeader();
    TestOle32DocfileModes();
    TestOle32TransactedCreateDefersTheOverwrite();
    TestOle32CopyToReportsRefusals();
    TestOle32RevertAfterFailedCommit();
    TestOle32DestroyedElementsAreReverted();
    TestIphlpapiMibAndRoutes();
    return finish_main("test_win32_advapi_rpc_ole_wave16");
}
