#pragma once

// Included by test_app_path_grants.cpp: what the real ProcessCreate
// (proc/process.cpp), DuplicateForChild (fs/file_route.cpp) and DoFileUnlink
// (subsystems/win32/file_syscall.cpp) and OpRemoveDirectory
// (subsystems/win32/compat_ext_syscall.cpp) need around them. The security owners
// (domain, credentials, authorization) always grant: this test is about the
// path grants alone.

#include "arch/x86_64/traps.h"
#include "debug/probes.h"
#include "diag/kdbg.h"
#include "mm/address_space.h"
#include "mm/paging.h"
#include "subsystems/linux/linux_caps.h"
#include "syscall/syscall.h"
#include "time/timekeeper.h"

namespace model
{
inline core::Process* g_current = nullptr; // CurrentProcess()
} // namespace model

namespace duetos::arch
{
SerialLineGuard::SerialLineGuard() : m_flags(0), m_owned(false) {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::time
{
u64 MonotonicNs()
{
    return 1;
}
} // namespace duetos::time

namespace duetos::mm
{
UserStringCopyResult CopyUserCString(char* dst, u64 cap, const void* src)
{
    const std::size_t len = std::strlen(static_cast<const char*>(src));
    if (len >= cap)
        return UserStringCopyResult{UserStringCopyStatus::NoTerminator, cap};
    std::memcpy(dst, src, len + 1);
    return UserStringCopyResult{UserStringCopyStatus::Ok, len};
}
} // namespace duetos::mm

namespace duetos::drivers::tty
{
bool DevPtsNativeDup(DevPtsHandle)
{
    return false;
}
void DevPtsNativeClose(DevPtsHandle) {}
} // namespace duetos::drivers::tty

namespace duetos::core
{
void LogAWithString(LogLevel, LogArea, const char*, const char*, const char*, const char*, const char*, u32) {}
Process* CurrentProcess()
{
    return model::g_current;
}
bool ResourceDomainRetain(ResourceDomainKey)
{
    return true;
}
bool ResourceDomainCreateSandbox(u64, ResourceDomainKey* out)
{
    *out = ResourceDomainKey{0, 1};
    return true;
}
bool ResourceDomainCreateTrusted(ResourceDomainKey* out)
{
    *out = ResourceDomainKey{0, 1};
    return true;
}
bool CredentialRetain(CredentialKey)
{
    return true;
}
bool CredentialAuthorityCreateNobodySandbox(CredentialKey* out)
{
    *out = CredentialKey{0, 1};
    return true;
}
bool CredentialAuthorityCreateTrustedRoot(CredentialKey* out)
{
    *out = CredentialKey{0, 1};
    return true;
}
bool AuthorizationCreateTrusted(CapSet, CapSet, u64, AuthorizationContextKey* out)
{
    *out = AuthorizationContextKey{0, 1};
    return true;
}
bool AuthorizationCreateSandbox(CapSet, CapSet, u64, AuthorizationContextKey* out)
{
    *out = AuthorizationContextKey{0, 1};
    return true;
}
bool AuthorizationDeriveForSpawnWithClock(AuthorizationContextKey, AuthorizationClockFn, u64, CapSet, CapSet, u64,
                                          AuthorizationLaunchProfile, AuthorizationContextKey* out)
{
    *out = AuthorizationContextKey{0, 1};
    return true;
}
u64 ProcessUserInputEpoch()
{
    return 0;
}
ProcessKey ProcessKeySnapshot(const Process* process)
{
    return ProcessKey{process->process_identity, process->pid};
}
bool ProcessInheritRoot(Process*, const Process*)
{
    return true;
}
void ProcessInheritLinuxSecurityState(const Process*, Process*) {}

// One row table for every process of the test (model::g_rows).
bool ProcessReserveWin32FileHandle(Process*, Process::Win32FileReservation* out)
{
    for (u32 slot = 1; slot < 16; ++slot)
    {
        if (!model::g_row_used[slot])
        {
            *out = Process::Win32FileReservation{slot, 0, 1};
            return true;
        }
    }
    return false;
}
bool ProcessPublishWin32FileHandle(Process*, const Process::Win32FileReservation& reservation,
                                   const Process::Win32FileHandle& candidate, u64* handle_out)
{
    model::g_rows[reservation.slot] = candidate;
    model::g_row_used[reservation.slot] = true;
    *handle_out = reservation.slot;
    return true;
}
void ProcessAbortWin32FileHandle(Process*, const Process::Win32FileReservation&) {}
bool ProcessDetachWin32FileHandle(Process*, u64, Process::Win32FileHandle*)
{
    return false;
}

namespace
{
constinit u64 g_live_processes = 0;
u64 MintProcessKey()
{
    static u64 next = 1;
    return next++;
}
void ReleaseProcessSecurityOwners(Process*, const char*) {}
void ReleaseProcessResourceDomainOwner(Process*, const char*) {}
void SerialWriteCapBits(u64) {}
} // namespace
#include "apg_process_create.inc"
} // namespace duetos::core

namespace duetos::fs::routing
{
#include "apg_duplicate_for_child.inc"
} // namespace duetos::fs::routing

namespace duetos::subsystems::win32
{
#include "apg_do_file_unlink.inc"
namespace
{
constexpr u64 kFail = static_cast<u64>(-1);
#include "apg_op_remove_directory.inc"
} // namespace
} // namespace duetos::subsystems::win32
