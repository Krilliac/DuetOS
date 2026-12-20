#include "subsystems/linux/linux_ipc_scope.h"

#include <cstdio>

using namespace duetos;
using namespace duetos::subsystems::linux::internal;

#define CHECK(c)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(c))                                                                                                      \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #c);                                           \
            return 1;                                                                                                  \
        }                                                                                                              \
    } while (0)

int main()
{
    const auto d1 = ipc::MakeDomainNamedScope(1, 7);
    const auto d1_stale = ipc::MakeDomainNamedScope(1, 6);
    const auto d2 = ipc::MakeDomainNamedScope(2, 3);
    const auto f100 = ipc::MakeProcessFallbackNamedScope(100);
    const auto f101 = ipc::MakeProcessFallbackNamedScope(101);
    const u32 rw = kLinuxIpcWantRead | kLinuxIpcWantWrite;

    CHECK(LinuxIpcKeyVisible(d1, d1));
    CHECK(!LinuxIpcKeyVisible(d1, d2));
    CHECK(!LinuxIpcKeyVisible(d1, d1_stale));
    CHECK(LinuxIpcKeyVisible(f100, f100));
    CHECK(!LinuxIpcKeyVisible(f100, f101));
    // A fallback scope never equals a real domain scope.
    CHECK(!(f100 == ipc::MakeDomainNamedScope(5, 100)));
    CHECK(!LinuxIpcKeyVisible(f100, ipc::MakeDomainNamedScope(5, 100)));
    CHECK(!LinuxIpcKeyVisible(ipc::MakeGlobalNamedScope(), ipc::MakeGlobalNamedScope()));

    // Same scope: root semantics, mode is not consulted.
    CHECK(LinuxIpcCheckAccess(d1, 0000, d1, false, rw) == LinuxIpcAccess::Allowed);
    // Another scope without kCapDebug is Hidden even at 0666 (indistinguishable from a missing id).
    CHECK(LinuxIpcCheckAccess(d1, 0666, d2, false, kLinuxIpcWantRead) == LinuxIpcAccess::Hidden);
    // With kCapDebug the other-class mode bits decide.
    CHECK(LinuxIpcCheckAccess(d1, 0600, d2, true, kLinuxIpcWantRead) == LinuxIpcAccess::Denied);
    CHECK(LinuxIpcCheckAccess(d1, 0604, d2, true, kLinuxIpcWantRead) == LinuxIpcAccess::Allowed);
    CHECK(LinuxIpcCheckAccess(d1, 0604, d2, true, rw) == LinuxIpcAccess::Denied);
    CHECK(LinuxIpcCheckAccess(d1, 0666, d2, true, rw) == LinuxIpcAccess::Allowed);
    // want == 0 is the ctl-mutate rule: another scope needs kCapDebug, mode is moot.
    CHECK(LinuxIpcCheckAccess(d1, 0000, d1, false, 0) == LinuxIpcAccess::Allowed);
    CHECK(LinuxIpcCheckAccess(d1, 0000, d2, false, 0) == LinuxIpcAccess::Hidden);
    CHECK(LinuxIpcCheckAccess(d1, 0000, d2, true, 0) == LinuxIpcAccess::Allowed);
    // IPC_SET: a cross-scope kCapDebug holder can never chmod the object (it would then attach, send, receive).
    CHECK(LinuxIpcCheckAccess(d1, 0600, d2, true, kLinuxIpcWantSet) == LinuxIpcAccess::Denied);
    CHECK(LinuxIpcCheckAccess(d1, 0666, d2, true, kLinuxIpcWantSet) == LinuxIpcAccess::Denied);
    CHECK(LinuxIpcCheckAccess(d1, 0000, d2, false, kLinuxIpcWantSet) == LinuxIpcAccess::Hidden);
    CHECK(LinuxIpcCheckAccess(d1, 0000, d1, false, kLinuxIpcWantSet) == LinuxIpcAccess::Allowed);

    CHECK(LinuxIpcAccessErrno(LinuxIpcAccess::Allowed) == 0);
    CHECK(LinuxIpcAccessErrno(LinuxIpcAccess::Hidden) == -22);
    CHECK(LinuxIpcAccessErrno(LinuxIpcAccess::Denied) == -13);

    CHECK(LinuxIpcScopeHasRoom(kLinuxIpcPerScopeObjectCap - 1));
    CHECK(!LinuxIpcScopeHasRoom(kLinuxIpcPerScopeObjectCap));

    std::puts("[linux-ipc-scope] PASS");
    return 0;
}
