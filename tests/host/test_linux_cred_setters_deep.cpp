// Deep-pass B-S9: Linux credential setters must not report success for a
// change they cannot apply. Compiles kernel/subsystems/linux/syscall_cred.cpp
// verbatim.
//
// v0 models every uid/gid as 0, the supplementary group list as empty and the
// Linux capability sets as empty. Before the fix setuid / setgid /
// setre*id / setres*id / setgroups / capset returned 0 for ANY request while
// changing nothing, so a privsep daemon that dropped to uid 65534 or cleared
// CAP_NET_RAW believed it was confined while it still held its full DuetOS
// cap set. The contract now: a request that leaves the modelled state
// unchanged succeeds, anything else is -EPERM (setuid(-1) is -EINVAL and an
// oversized group count is -EINVAL, as on Linux).

#include "host_test_helper.h"

#include "subsystems/linux/syscall_internal.h"

#include <cstdint>
#include <cstring>

namespace
{
constexpr std::uintptr_t kFaultAddr = 0xDEAD0000u;
} // namespace

namespace duetos::mm
{
bool CopyFromUser(void* kernel_dst, const void* user_src, u64 len)
{
    if (kernel_dst == nullptr || user_src == nullptr || reinterpret_cast<std::uintptr_t>(user_src) == kFaultAddr)
        return false;
    std::memcpy(kernel_dst, user_src, static_cast<std::size_t>(len));
    return true;
}
bool CopyToUser(void* user_dst, const void* kernel_src, u64 len)
{
    if (user_dst == nullptr || kernel_src == nullptr || reinterpret_cast<std::uintptr_t>(user_dst) == kFaultAddr)
        return false;
    std::memcpy(user_dst, kernel_src, static_cast<std::size_t>(len));
    return true;
}
} // namespace duetos::mm

namespace
{
using namespace duetos;
using namespace duetos::subsystems::linux::internal;

constexpr u64 kUnchanged32 = 0xFFFFFFFFull;         // (uid_t)-1
constexpr u64 kUnchanged64 = 0xFFFFFFFFFFFFFFFFull; // -1 sign-extended in the register
constexpr u64 kNobody = 65534;
constexpr u64 kHighBitsZeroLow = 0x0000000100000000ull; // low 32 bits are 0

struct CapHdr
{
    u32 version;
    i32 pid;
};
constexpr u32 kCapV3 = 0x20080522;
constexpr u32 kCapV1 = 0x19980330;
constexpr u32 kCapV2 = 0x20071026;

u64 Addr(const void* p)
{
    return static_cast<u64>(reinterpret_cast<std::uintptr_t>(p));
}

void TestSingleIdSetters()
{
    EXPECT_EQ(DoSetuid(0), 0);
    EXPECT_EQ(DoSetgid(0), 0);
    EXPECT_EQ(DoSetuid(kHighBitsZeroLow), 0); // uid_t is 32 bits
    EXPECT_EQ(DoSetuid(kNobody), kEPERM);
    EXPECT_EQ(DoSetgid(kNobody), kEPERM);
    EXPECT_EQ(DoSetuid(1000), kEPERM);
    EXPECT_EQ(DoSetuid(kUnchanged32), kEINVAL);
    EXPECT_EQ(DoSetgid(kUnchanged64), kEINVAL);
}

void TestReAndResSetters()
{
    EXPECT_EQ(DoSetreuid(0, 0), 0);
    EXPECT_EQ(DoSetreuid(kUnchanged32, 0), 0);
    EXPECT_EQ(DoSetreuid(kUnchanged64, kUnchanged64), 0);
    EXPECT_EQ(DoSetreuid(kNobody, kNobody), kEPERM);
    EXPECT_EQ(DoSetreuid(kUnchanged32, kNobody), kEPERM);
    EXPECT_EQ(DoSetregid(0, kUnchanged32), 0);
    EXPECT_EQ(DoSetregid(kNobody, 0), kEPERM);

    EXPECT_EQ(DoSetresuid(0, 0, 0), 0);
    EXPECT_EQ(DoSetresuid(kUnchanged32, kUnchanged32, kUnchanged32), 0);
    EXPECT_EQ(DoSetresuid(kNobody, kNobody, kNobody), kEPERM);
    EXPECT_EQ(DoSetresuid(0, 0, kNobody), kEPERM);
    EXPECT_EQ(DoSetresgid(0, kUnchanged64, 0), 0);
    EXPECT_EQ(DoSetresgid(kNobody, kNobody, kNobody), kEPERM);
}

void TestSetgroups()
{
    // Dropping every supplementary group: the list is already empty.
    EXPECT_EQ(DoSetgroups(0, 0), 0);
    u32 groups[2] = {0, 100};
    EXPECT_EQ(DoSetgroups(1, Addr(groups)), kEPERM);
    EXPECT_EQ(DoSetgroups(2, Addr(groups)), kEPERM);
    EXPECT_EQ(DoSetgroups(70000, Addr(groups)), kEINVAL);
}

void TestCapset()
{
    CapHdr hdr{kCapV3, 0};
    u32 data[6] = {0, 0, 0, 0, 0, 0};
    // All-zero masks match the empty sets capget reports: a real no-op.
    EXPECT_EQ(DoCapset(Addr(&hdr), Addr(data)), 0);

    // CAP_NET_RAW (bit 13) in permitted: a change v0 cannot apply.
    data[1] = 1u << 13;
    EXPECT_EQ(DoCapset(Addr(&hdr), Addr(data)), kEPERM);
    data[1] = 0;
    // A bit in the v3 upper half (second struct) must be seen too.
    data[5] = 1u;
    EXPECT_EQ(DoCapset(Addr(&hdr), Addr(data)), kEPERM);
    data[5] = 0;

    CapHdr v1{kCapV1, 0};
    u32 v1data[6] = {0, 0, 0, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu};
    // v1 reads 12 bytes only: the trailing words are not part of the request.
    EXPECT_EQ(DoCapset(Addr(&v1), Addr(v1data)), 0);
    v1data[0] = 1u;
    EXPECT_EQ(DoCapset(Addr(&v1), Addr(v1data)), kEPERM);

    // Unchanged error contracts.
    CapHdr bad{0x12345678u, 0};
    EXPECT_EQ(DoCapset(Addr(&bad), Addr(data)), kEINVAL);
    EXPECT_EQ(bad.version, kCapV3);
    EXPECT_EQ(DoCapset(0, Addr(data)), kEFAULT);
    EXPECT_EQ(DoCapset(Addr(&hdr), 0), kEFAULT);
    EXPECT_EQ(DoCapset(Addr(&hdr), static_cast<u64>(kFaultAddr)), kEFAULT);
}

// uapi linux/capability.h: v2 and v3 both use _LINUX_CAPABILITY_U32S = 2,
// i.e. an array of two __user_cap_data_struct (24 bytes); only v1 uses one.
void TestCapsetCapgetV2Layout()
{
    CapHdr v2{kCapV2, 0};
    u32 data[6] = {0, 0, 0, 0, 0, 0};
    EXPECT_EQ(DoCapset(Addr(&v2), Addr(data)), 0);
    // A bit 32+ (second struct) in a v2 request must be seen, not skipped.
    data[4] = 1u;
    EXPECT_EQ(DoCapset(Addr(&v2), Addr(data)), kEPERM);

    // capget v2 fills both structs; v1 fills exactly one.
    u32 out[6];
    for (u32& w : out)
        w = 0xFFFFFFFFu;
    EXPECT_EQ(DoCapget(Addr(&v2), Addr(out)), 0);
    for (u32 w : out)
        EXPECT_EQ(w, 0u);
    CapHdr v1{kCapV1, 0};
    for (u32& w : out)
        w = 0xFFFFFFFFu;
    EXPECT_EQ(DoCapget(Addr(&v1), Addr(out)), 0);
    EXPECT_EQ(out[2], 0u);
    EXPECT_EQ(out[3], 0xFFFFFFFFu);
}

void TestGettersUnchanged()
{
    EXPECT_EQ(DoGetUid(), 0);
    EXPECT_EQ(DoGetEuid(), 0);
    EXPECT_EQ(DoGetgroups(0, 0), 0);
    // setfsuid returns the previous fsuid whatever the request (Linux
    // semantics), so it was never a false success and stays as is.
    EXPECT_EQ(DoSetfsuid(kNobody), 0);
}

} // namespace

int main()
{
    TestSingleIdSetters();
    TestReAndResSetters();
    TestSetgroups();
    TestCapset();
    TestCapsetCapgetV2Layout();
    TestGettersUnchanged();
    return duetos_host_test::finish_main("linux_cred_setters_deep");
}
