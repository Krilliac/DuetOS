/*
 * DuetOS — central syscall capability gate, v0 (plan A4).
 *
 * See `cap_gate.h` for the public contract. This TU owns the
 * lookup, the gate function, and a self-test that walks every row
 * in `kSyscallCapTable` against synthetic empty / trusted
 * processes.
 */

#include "syscall/cap_gate.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "proc/authorization_lease_probe.h"
#include "proc/process.h"
#include "security/cap_audit.h"
#include "time/timekeeper.h"
#include "util/result.h"
#include "util/types.h"

namespace duetos::core
{

u64 RequiredCapMask(u64 syscall_number)
{
    // Most syscalls aren't in the cap table — the handler enforces
    // its own auth (e.g. SYS_PROCESS_OPEN cap-checks foreign PIDs
    // only). Bail without walking the table when the number is
    // outside the known range. Single compare on the common path
    // vs 24-row linear scan.
    if (syscall_number < kSyscallCapTableMin || syscall_number > kSyscallCapTableMax)
    {
        return 0;
    }
    for (u32 i = 0; i < kSyscallCapTableCount; ++i)
    {
        if (kSyscallCapTable[i].nr == syscall_number)
        {
            return kSyscallCapTable[i].required_mask;
        }
    }
    return 0;
}

namespace
{

// First missing-cap bit for diagnostic logging; returns kCapNone
// when every required bit is present.
Cap FirstMissingCap(u64 required_mask, CapSet held)
{
    const u64 missing = required_mask & ~held.bits;
    if (missing == 0)
    {
        return kCapNone;
    }
    for (u32 c = 1; c < static_cast<u32>(kCapCount); ++c)
    {
        if ((missing & (1ULL << c)) != 0)
        {
            return static_cast<Cap>(c);
        }
    }
    return kCapNone;
}

// A write grant (proc/path_grants.h) stands in for kCapFsWrite, and for no
// other missing cap, on the calls whose target fs/file_route.cpp checks
// against the grant. Links stay out: they could tie a file outside the data
// folder to a name inside it.
// GAP: SYS_FILE_SET_MODE, SetFileTime and the Linux file syscalls still need
// kCapFsWrite, so a granted app cannot change attributes or times of its own
// files, and a Linux ELF has its data folder read-only - revisit when
// syscall_fs_mut.cpp / syscall_io.cpp check the mapped target's read_only.
bool GrantCoversGate(u64 syscall_number, u64 required, CapSet held, const Process* proc)
{
    if ((required & ~held.bits) != (1ULL << static_cast<u32>(kCapFsWrite)) || !ProcessWritesLimitedToGrants(proc))
        return false;
    switch (syscall_number)
    {
    case SYS_FILE_CREATE:
    case SYS_FILE_RENAME:
    case SYS_FILE_MKDIR:
    case SYS_FILE_WRITE_AT:
    case SYS_FILE_TRUNCATE:
        return true;
    default:
        return false;
    }
}

void ResetSyntheticAuthorization(Process& process, CapSet durable, CapSet ceiling)
{
    if (AuthorizationContextKeyIsValid(process.authorization) && !AuthorizationRelease(&process.authorization))
        Panic("cap-gate", "synthetic authorization release failed");
    if (!AuthorizationCreateTrusted(durable, ceiling, kTickBudgetTrusted, &process.authorization))
        Panic("cap-gate", "synthetic authorization create failed");
}

void ReleaseSyntheticAuthorization(Process& process)
{
    if (AuthorizationContextKeyIsValid(process.authorization) && !AuthorizationRelease(&process.authorization))
        Panic("cap-gate", "synthetic authorization final release failed");
}

constinit bool g_in_self_test = false;

} // namespace

Result<void> SyscallGate(u64 syscall_number, const Process* proc)
{
    const u64 required = RequiredCapMask(syscall_number);
    if (required == 0)
    {
        return {};
    }

    const CapSet held = ProcessCapsSnapshot(proc);
    const bool allowed = (held.bits & required) == required || GrantCoversGate(syscall_number, required, held, proc);
    const Cap missing = allowed ? kCapNone : FirstMissingCap(required, held);

    // Audit hook — fires on every cap-gated syscall regardless of
    // outcome. Behavior governed by the build-flavor knob
    // `core::kCapAuditMode`; in Off mode the trace is a near-NOP.
    // See kernel/security/cap_audit.{h,cpp}.
    duetos::security::CapAuditEvent event{
        /*syscall_number*/ syscall_number,
        /*proc_id*/ proc != nullptr ? proc->pid : 0,
        /*required_mask*/ required,
        /*missing*/ missing,
    };
    duetos::security::CapAuditTrace(event);

    if (allowed)
    {
        return {};
    }

    RecordSandboxDenial(missing);
    if (!g_in_self_test)
    {
        KLOG_WARN_V("syscall-gate", "cap denied", syscall_number);
    }
    return Err{ErrorCode::PermissionDenied};
}

void SyscallGateSelfTest()
{
    arch::SerialWrite("[cap-gate] self-test: walking kSyscallCapTable.\n");

    // The sweep below deliberately denies every non-zero-mask row with
    // empty/nullptr caps. Those denials are EXPECTED — silence the persistent
    // fix-journal mirror for the duration so they don't pollute KERNEL.FIX
    // with "proc 0" cap-denial records the patch generator flags as bugs.
    duetos::security::CapAuditSuppressJournal(true);
    g_in_self_test = true;

    // Static-storage so we don't put a full Process on the boot
    // stack — the struct is ~hundreds of bytes and growing.
    static Process empty{};
    static Process trusted{};
    ResetSyntheticAuthorization(empty, CapSetEmpty(), CapSetEmpty());
    ResetSyntheticAuthorization(trusted, CapSetTrusted(), CapSetTrusted());
    if (ProcessCapsGrant(&empty, kCapFsRead))
        Panic("cap-gate", "empty-ceiling sandbox accepted a runtime grant");

    const bool lease_clock_available = duetos::time::MonotonicNs() != 0;
    if (lease_clock_available)
    {
        // Revoking a broker lease must not clobber a durable grant of the
        // same bit, and a stale generation must not revoke a renewal.
        static Process promoted{};
        ResetSyntheticAuthorization(promoted, CapSetEmpty(), CapSetTrusted());
        constexpr u64 kPromotionGeneration = 0xCA501;
        if (!ProcessCapsGrantLease(&promoted, kCapFsRead, ~0ULL, kPromotionGeneration) ||
            !ProcessCapsGrant(&promoted, kCapFsRead) ||
            !ProcessCapsRevokeLease(&promoted, kCapFsRead, kPromotionGeneration) ||
            !ProcessHasCap(&promoted, kCapFsRead))
            Panic("cap-gate", "lease revocation clobbered durable authority");

        static Process renewed{};
        ResetSyntheticAuthorization(renewed, CapSetEmpty(), CapSetTrusted());
        constexpr u64 kOldGeneration = 0xCA503;
        constexpr u64 kNewGeneration = 0xCA504;
        if (!ProcessCapsGrantLease(&renewed, kCapFsWrite, ~0ULL - 1, kOldGeneration) ||
            !ProcessCapsGrantLease(&renewed, kCapFsWrite, ~0ULL, kNewGeneration))
            Panic("cap-gate", "lease renewal setup failed");
        if (ProcessCapsRevokeLease(&renewed, kCapFsWrite, kOldGeneration) || !ProcessHasCap(&renewed, kCapFsWrite))
            Panic("cap-gate", "stale lease generation revoked a renewal");
        if (!ProcessCapsRevokeLease(&renewed, kCapFsWrite, kNewGeneration) || ProcessHasCap(&renewed, kCapFsWrite))
            Panic("cap-gate", "current lease generation did not revoke");
        if (ProcessCapsGrantLease(&renewed, kCapFsWrite, duetos::time::MonotonicNs(), 0xCA505))
            Panic("cap-gate", "expired lease grant was accepted");

        static Process expiring{};
        ResetSyntheticAuthorization(expiring, CapSetEmpty(), CapSetTrusted());
        // Generations 0xCA506.. are this row's; the probe uses one per attempt.
        constexpr u64 kExpiringGeneration = 0xCA506;
        constexpr u64 kExpiringWindowNs = 1000000ull;
        constexpr u32 kExpiringAttempts = 8; // windows 1, 2, 4 ... 128 ms
        constexpr u32 kExpiryStalledReads = 1000000;
        // The grant re-reads the clock after the deadline is chosen; a vCPU
        // stalled for over 1 ms in between (QEMU/TCG on a loaded host) makes
        // it refuse an already-expired lease. The probe retries those
        // timing refusals with a wider window and still reports any refusal
        // that happened before the deadline.
        const auto clock = [] { return duetos::time::MonotonicNs(); };
        const auto grant = [](u64 deadline_ns, u64 generation)
        { return ProcessCapsGrantLease(&expiring, kCapDebug, deadline_ns, generation); };
        const AuthorizationLeaseProbeResult lease =
            AuthorizationGrantShortLease(clock, grant, kExpiringWindowNs, kExpiringAttempts, kExpiringGeneration);
        if (!lease.granted)
            Panic("cap-gate", "lazy-expiry lease setup failed");
        if (lease.attempts > 1)
            KLOG_WARN_V("cap-gate", "lazy-expiry lease probe widened its window after a clock stall; attempts",
                        static_cast<u64>(lease.attempts));
        if (!AuthorizationWaitPastDeadline(clock, lease.deadline_ns, kExpiryStalledReads) ||
            ProcessHasCap(&expiring, kCapDebug) || ProcessCapsRevokeLease(&expiring, kCapDebug, lease.generation))
            Panic("cap-gate", "effective snapshot did not lazily expire lease");
        ReleaseSyntheticAuthorization(expiring);
        ReleaseSyntheticAuthorization(renewed);
        ReleaseSyntheticAuthorization(promoted);
    }
    else
    {
        static Process clockless{};
        ResetSyntheticAuthorization(clockless, CapSetEmpty(), CapSetTrusted());
        if (ProcessCapsGrantLease(&clockless, kCapDebug, 1, 0xCA507))
            Panic("cap-gate", "clockless lease grant did not fail closed");
        ReleaseSyntheticAuthorization(clockless);
    }

    // Every row with a non-zero mask must fail with empty caps and
    // pass with trusted caps. A row with mask == 0 (shouldn't be in
    // the table — see cap_table.def — but defensive) must pass for
    // both.
    for (u32 i = 0; i < kSyscallCapTableCount; ++i)
    {
        const SyscallCapEntry& row = kSyscallCapTable[i];
        const Result<void> r_empty = SyscallGate(row.nr, &empty);
        const Result<void> r_trusted = SyscallGate(row.nr, &trusted);

        if (row.required_mask == 0)
        {
            if (!r_empty.has_value() || !r_trusted.has_value())
            {
                Panic("cap-gate", "zero-mask row rejected a caller");
            }
            continue;
        }

        if (r_empty.has_value())
        {
            Panic("cap-gate", "empty-caps process passed gate for table row");
        }
        if (!r_trusted.has_value())
        {
            Panic("cap-gate", "trusted-caps process rejected by gate for table row");
        }
        if (r_empty.error() != ErrorCode::PermissionDenied)
        {
            Panic("cap-gate", "denial returned wrong error code");
        }
    }

    constexpr u64 kSpawnMask = (1ULL << static_cast<u32>(kCapFsRead)) | (1ULL << static_cast<u32>(kCapSpawnThread));
    constexpr u64 kSpawnSyscalls[] = {SYS_SPAWN, SYS_PROCESS_SPAWN, SYS_PROCESS_SPAWN_EX};
    for (const u64 nr : kSpawnSyscalls)
    {
        if (RequiredCapMask(nr) != kSpawnMask)
            Panic("cap-gate", "spawn row is not exactly FsRead|SpawnThread");
    }

    CapSet child_caps = CapSetEmpty();
    CapSet child_ceiling = CapSetEmpty();
    CapSet authority = CapSetEmpty();
    ResetSyntheticAuthorization(empty, CapSet{1ULL << static_cast<u32>(kCapFsRead)}, CapSetTrusted());
    if (ProcessCaptureSpawnAuthority(&empty, kSpawnMask, &child_caps, &child_ceiling, &authority) ||
        child_caps.bits != (1ULL << static_cast<u32>(kCapFsRead)))
        Panic("cap-gate", "FsRead-only spawn authority passed");

    ResetSyntheticAuthorization(empty, CapSet{1ULL << static_cast<u32>(kCapSpawnThread)}, CapSetTrusted());
    if (ProcessCaptureSpawnAuthority(&empty, kSpawnMask, &child_caps, &child_ceiling, &authority) ||
        child_caps.bits != (1ULL << static_cast<u32>(kCapSpawnThread)))
        Panic("cap-gate", "SpawnThread-only spawn authority passed");

    ResetSyntheticAuthorization(empty, CapSet{kSpawnMask}, CapSetTrusted());
    if (!ProcessCaptureSpawnAuthority(&empty, kSpawnMask, &child_caps, &child_ceiling, &authority) ||
        child_caps.bits != kSpawnMask || child_ceiling.bits != CapSetTrusted().bits || authority.bits != kSpawnMask)
        Panic("cap-gate", "exact two-bit spawn authority changed");

    // A temporary lease may authorize spawn but must not become a
    // durable child capability.
    ResetSyntheticAuthorization(empty, CapSet{1ULL << static_cast<u32>(kCapFsRead)}, CapSetTrusted());
    constexpr u64 kSpawnLeaseGeneration = 0xCA502;
    if (lease_clock_available)
    {
        if (!ProcessCapsGrantLease(&empty, kCapSpawnThread, ~0ULL, kSpawnLeaseGeneration) ||
            !ProcessCaptureSpawnAuthority(&empty, kSpawnMask, &child_caps, &child_ceiling, &authority) ||
            child_caps.bits != (1ULL << static_cast<u32>(kCapFsRead)) || authority.bits != kSpawnMask)
            Panic("cap-gate", "spawn lease was rejected or laundered");
        ProcessCapsRevokeLease(&empty, kCapSpawnThread, kSpawnLeaseGeneration);
    }
    ResetSyntheticAuthorization(empty, CapSetEmpty(), CapSetTrusted());

    // Gate must be a no-op for an unknown syscall number. Use a
    // value past the current top of the SyscallNumber enum so we
    // don't accidentally clip a real entry that was added since
    // this test was written.
    const u64 unknown_nr = 0xFFFFFFFFu;
    if (!SyscallGate(unknown_nr, &empty).has_value())
    {
        Panic("cap-gate", "unknown-syscall path rejected by gate");
    }
    if (RequiredCapMask(unknown_nr) != 0)
    {
        Panic("cap-gate", "unknown syscall returned non-zero mask");
    }

    // nullptr-process handling: must pass for zero-mask, fail for
    // any non-zero mask (kernel-thread origin can't satisfy a cap
    // requirement).
    if (!SyscallGate(unknown_nr, nullptr).has_value())
    {
        Panic("cap-gate", "nullptr proc + zero mask rejected");
    }
    bool found_nonzero = false;
    for (u32 i = 0; i < kSyscallCapTableCount; ++i)
    {
        if (kSyscallCapTable[i].required_mask != 0)
        {
            found_nonzero = true;
            if (SyscallGate(kSyscallCapTable[i].nr, nullptr).has_value())
            {
                Panic("cap-gate", "nullptr proc passed non-zero mask");
            }
            break;
        }
    }
    if (!found_nonzero)
    {
        Panic("cap-gate", "kSyscallCapTable has no non-zero rows; nothing tested");
    }

    ReleaseSyntheticAuthorization(empty);
    ReleaseSyntheticAuthorization(trusted);

    g_in_self_test = false;
    duetos::security::CapAuditSuppressJournal(false);
    arch::SerialWrite("[cap-gate] self-test: empty fails, trusted passes, nullptr respects mask. OK.\n");
}

} // namespace duetos::core
