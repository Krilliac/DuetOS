// Hosted ASan + UBSan tests for kernel/subsystems/win32/file_iocp.h
// (the file-handle -> IOCP association behind CreateIoCompletionPort(hFile,
// ...) and SYS_WIN32_EXT_OP ops 13 / 14).
//
// K8: rows hold a retained IocpPort* (object identity), never a handle value.
// S4: rows live in per-process blocks with a per-process cap, so one process
//     filling its quota cannot refuse another process's bind.

#include "host_test_helper.h"

#include "subsystems/win32/file_iocp.h"

namespace duetos::ipc
{
// Opaque in file_iocp.h; the table only stores / compares the pointers.
struct IocpPort
{
    int tag;
};
} // namespace duetos::ipc

using namespace duetos;
using namespace duetos::subsystems::win32;

namespace
{

ipc::IocpPort g_ports[4] = {{1}, {2}, {3}, {4}};

void TestBindLookupGeneration()
{
    static FileIocpProcessRows b{};
    u64 key = 0;
    ipc::IocpPort* displaced = &g_ports[3];
    EXPECT_TRUE(b.Lookup(3, 0x11, &key) == nullptr);
    EXPECT_TRUE(b.Bind(3, 0x11, &g_ports[0], 0xAA, &displaced) == FileIocpBindResult::Bound);
    EXPECT_TRUE(displaced == nullptr);
    EXPECT_TRUE(b.Lookup(3, 0x11, &key) == &g_ports[0]);
    EXPECT_EQ(key, 0xAAu);
    // Same slot, other generation (handle closed and slot reused): the old
    // association must not deliver to the new file.
    EXPECT_TRUE(b.Lookup(3, 0x12, &key) == nullptr);
    // Re-bind of the same slot replaces in place and hands the old port back
    // so the caller can drop the row's reference after unlocking.
    EXPECT_TRUE(b.Bind(3, 0x12, &g_ports[1], 0xBB, &displaced) == FileIocpBindResult::Rebound);
    EXPECT_TRUE(displaced == &g_ports[0]);
    EXPECT_EQ(b.Count(), 1u);
    EXPECT_TRUE(b.Lookup(3, 0x11, &key) == nullptr);
    EXPECT_TRUE(b.Lookup(3, 0x12, &key) == &g_ports[1]);
    EXPECT_EQ(key, 0xBBu);
    // Null port refused, nothing displaced.
    EXPECT_TRUE(b.Bind(1, 1, nullptr, 0, &displaced) == FileIocpBindResult::Invalid);
    EXPECT_TRUE(displaced == nullptr);
    EXPECT_EQ(b.Count(), 1u);
    // TakeIfMatches only removes the exact (slot, generation, port) row.
    EXPECT_FALSE(b.TakeIfMatches(3, 0x12, &g_ports[0]));
    EXPECT_FALSE(b.TakeIfMatches(3, 0x11, &g_ports[1]));
    EXPECT_EQ(b.Count(), 1u);
    // Unbind returns the port whose reference the caller now owns.
    EXPECT_TRUE(b.Unbind(3) == &g_ports[1]);
    EXPECT_TRUE(b.Unbind(3) == nullptr);
    EXPECT_EQ(b.Count(), 0u);
    EXPECT_TRUE(b.Bind(5, 9, &g_ports[2], 1, &displaced) == FileIocpBindResult::Bound);
    EXPECT_TRUE(b.TakeIfMatches(5, 9, &g_ports[2]));
    EXPECT_EQ(b.Count(), 0u);
}

// K8: the row is bound to the port OBJECT. A different port later minted
// under the same handle value cannot be what a lookup returns.
void TestObjectIdentityNotHandleValue()
{
    static FileIocpProcessRows b{};
    ipc::IocpPort* displaced = nullptr;
    EXPECT_TRUE(b.Bind(2, 7, &g_ports[0], 0x55, &displaced) == FileIocpBindResult::Bound);
    // (The handle naming g_ports[0] is closed and the value reused for
    // g_ports[1]; the table never saw a handle value, so nothing changes.)
    u64 key = 0;
    EXPECT_TRUE(b.Lookup(2, 7, &key) == &g_ports[0]);
    EXPECT_FALSE(b.Lookup(2, 7, &key) == &g_ports[1]);
}

// S4: per-process cap, and isolation between processes.
void TestPerProcessCapIsolation()
{
    static FileIocpProcessRows a{};
    static FileIocpProcessRows c{};
    static FileIocpRegistry reg{};
    reg.Insert(100, &a);
    reg.Insert(200, &c);
    EXPECT_TRUE(reg.Find(100) == &a);
    EXPECT_TRUE(reg.Find(200) == &c);
    EXPECT_TRUE(reg.Find(300) == nullptr);
    ipc::IocpPort* displaced = nullptr;
    for (u32 i = 0; i < kFileIocpPerProcessCap; ++i)
        EXPECT_TRUE(a.Bind(i, 1, &g_ports[0], i, &displaced) == FileIocpBindResult::Bound);
    EXPECT_EQ(a.Count(), kFileIocpPerProcessCap);
    // The offender is refused...
    EXPECT_TRUE(a.Bind(kFileIocpPerProcessCap, 1, &g_ports[0], 0, &displaced) == FileIocpBindResult::ProcessCap);
    // ...a re-bind of one of its existing slots still works...
    EXPECT_TRUE(a.Bind(0, 2, &g_ports[1], 0, &displaced) == FileIocpBindResult::Rebound);
    EXPECT_TRUE(displaced == &g_ports[0]);
    // ...and another process is unaffected.
    EXPECT_TRUE(c.Bind(0, 1, &g_ports[2], 0, &displaced) == FileIocpBindResult::Bound);
    u64 key = 0;
    EXPECT_TRUE(c.Lookup(0, 1, &key) == &g_ports[2]);

    // Exit of pid 100: unlink, drain every retained port exactly once.
    FileIocpProcessRows* gone = reg.Remove(100);
    EXPECT_TRUE(gone == &a);
    EXPECT_TRUE(reg.Find(100) == nullptr);
    EXPECT_TRUE(reg.Find(200) == &c);
    ipc::IocpPort* ports[kFileIocpPerProcessCap] = {};
    EXPECT_EQ(gone->DrainAll(ports), kFileIocpPerProcessCap);
    u32 p0 = 0, p1 = 0;
    for (ipc::IocpPort* p : ports)
    {
        p0 += (p == &g_ports[0]) ? 1u : 0u;
        p1 += (p == &g_ports[1]) ? 1u : 0u;
    }
    EXPECT_EQ(p0, kFileIocpPerProcessCap - 1u);
    EXPECT_EQ(p1, 1u);
    EXPECT_EQ(gone->Count(), 0u);
    EXPECT_TRUE(reg.Remove(100) == nullptr);
    EXPECT_TRUE(reg.Remove(200) == &c);
    EXPECT_TRUE(reg.head == nullptr);
}

// Win32: CreateIoCompletionPort on a file handle that is already associated
// fails (ERROR_INVALID_PARAMETER) and leaves the first association in place.
// Regression: the second bind silently re-routed the live handle's
// completions to the new port.
void TestSecondAssociationOfLiveHandleRefused()
{
    static FileIocpProcessRows b{};
    u64 key = 0;
    ipc::IocpPort* displaced = &g_ports[3];
    EXPECT_TRUE(b.Bind(4, 0x21, &g_ports[0], 0x10, &displaced) == FileIocpBindResult::Bound);
    displaced = &g_ports[3];
    EXPECT_TRUE(b.Bind(4, 0x21, &g_ports[1], 0x20, &displaced) == FileIocpBindResult::AlreadyBound);
    EXPECT_TRUE(displaced == nullptr); // nothing handed back: caller still owns its reference
    EXPECT_TRUE(b.Lookup(4, 0x21, &key) == &g_ports[0]);
    EXPECT_EQ(key, 0x10u);
    EXPECT_EQ(b.Count(), 1u);
    // Same port again is also a second association.
    EXPECT_TRUE(b.Bind(4, 0x21, &g_ports[0], 0x30, &displaced) == FileIocpBindResult::AlreadyBound);
    EXPECT_TRUE(b.Lookup(4, 0x21, &key) == &g_ports[0]);
    EXPECT_EQ(key, 0x10u);
    // Explicit unbind (DuetOS detach) then bind again is allowed.
    EXPECT_TRUE(b.Unbind(4) == &g_ports[0]);
    EXPECT_TRUE(b.Bind(4, 0x21, &g_ports[1], 0x40, &displaced) == FileIocpBindResult::Bound);
    EXPECT_TRUE(b.Unbind(4) == &g_ports[1]);
}

} // namespace

int main()
{
    static_assert(kFileIocpQueueFull == 0xC000009Aull);
    static_assert(kFileIocpAlreadyAssociated == 0xC000000Dull);
    static_assert(kFileIocpPosted == 0u && kFileIocpNotAssociated == 1u);
    static_assert(kFileIocpPerProcessCap == 32u);
    TestBindLookupGeneration();
    TestObjectIdentityNotHandleValue();
    TestPerProcessCapIsolation();
    TestSecondAssociationOfLiveHandleRefused();
    return duetos_host_test::finish_main("win32_file_iocp");
}
