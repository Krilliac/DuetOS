#include "apps/browser/priv_exec.h"

#include "fs/fat32.h"
#include "fs/ramfs.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "proc/desktop_turn.h"
#include "proc/process.h"
#include "proc/spawn.h"

/*
 * DuetOS browser — privileged SPAWN executor (Phase 2b, spec §6 / plan Task C).
 *
 * PrivSpawnExec is the effect leg of `window.duetos.proc.spawn(path)`: the
 * privileged JS binding has already VALIDATED the request against the armed
 * scope and AUDITED it; this executor performs the load + spawn.
 *
 * SECURITY CRUX: the child process is spawned with a cap-set derived STRICTLY
 * from the broker's armed scope — only the bits the armed scope actually holds
 * are mapped onto kernel caps. The child is NEVER CapSetTrusted(); a privileged
 * page can therefore never hand its child more authority than the operator
 * armed it with.
 */

namespace duetos::apps::browser
{

namespace
{
namespace sp = duetos::security::privilege;

// errno values returned to the binding (negative on failure).
constexpr duetos::i64 kErrIo = -5;     // EIO   — FAT32 read short / failed
constexpr duetos::i64 kErrNoEnt = -2;  // ENOENT — path not found / is a directory
constexpr duetos::i64 kErrInval = -22; // EINVAL — empty / oversize / unknown magic
constexpr duetos::i64 kErrNoMem = -12; // ENOMEM — staging-buffer KMalloc failed
constexpr duetos::i64 kErrNoExec = -8; // ENOEXEC — loader accepted nothing (pid == 0)

// 8 MiB matches the files.cpp launch ceiling (MaybeLaunchFat32Entry).
constexpr duetos::u64 kMaxImageSize = 8 * 1024 * 1024;

// Map the privilege-engine armed scope onto a KERNEL cap-set. Only bits the
// armed scope holds are granted — the child is a strict subset of the broker.
//
// The kernel cap type is duetos::core::CapSet ({ u64 bits; }, no .Add()); the
// free functions CapSetEmpty / CapSetAdd from proc/process.h are the only way
// to build it. KernelRead has no kernel-cap analogue (it is a binding-side
// read facade), so it is intentionally not mapped here.
duetos::core::CapSet DeriveChildCaps(const sp::CapSet& s)
{
    duetos::core::CapSet caps = duetos::core::CapSetEmpty();
    if (s.Has(sp::Cap::FsRead))
    {
        duetos::core::CapSetAdd(caps, duetos::core::kCapFsRead);
    }
    if (s.Has(sp::Cap::FsWrite))
    {
        duetos::core::CapSetAdd(caps, duetos::core::kCapFsWrite);
    }
    if (s.Has(sp::Cap::ProcSpawn))
    {
        duetos::core::CapSetAdd(caps, duetos::core::kCapSpawnThread);
    }
    if (s.Has(sp::Cap::Net))
    {
        duetos::core::CapSetAdd(caps, duetos::core::kCapNet);
    }
    return caps;
}

PrivExecAuditRecord g_lastAudit{};

void CopyZ(char* dst, duetos::u32 cap, const char* src)
{
    if (dst == nullptr || cap == 0u)
        return;
    duetos::u32 i = 0u;
    if (src != nullptr)
    {
        for (; src[i] != '\0' && i + 1u < cap; ++i)
            dst[i] = src[i];
    }
    dst[i] = '\0';
}

} // namespace

const PrivExecAuditRecord& PrivExecLastAuditRecord()
{
    return g_lastAudit;
}

void PrivExecResetAuditRecord()
{
    g_lastAudit = PrivExecAuditRecord{};
}

bool PrivExecFormatCmdline(const char* canonPath, const duetos::web::priv::PrivExecArgv& argv, char* out,
                           duetos::u32 outCap)
{
    if (out == nullptr || outCap == 0u)
        return false;
    out[0] = '\0';
    if (canonPath == nullptr || canonPath[0] == '\0' || !argv.valid)
        return false;
    duetos::u32 o = 0u;
    for (duetos::u32 i = 0u; canonPath[i] != '\0'; ++i)
    {
        if (o + 1u >= outCap)
        {
            out[0] = '\0';
            return false;
        }
        out[o++] = canonPath[i];
    }
    for (duetos::u32 a = 0u; a < argv.argc; ++a)
    {
        if (o + 1u >= outCap)
        {
            out[0] = '\0';
            return false;
        }
        out[o++] = ' ';
        const char* s = argv.args[a];
        for (duetos::u32 j = 0u; s[j] != '\0'; ++j)
        {
            if (o + 1u >= outCap)
            {
                out[0] = '\0';
                return false;
            }
            out[o++] = s[j];
        }
    }
    out[o] = '\0';
    return true;
}

duetos::i64 PrivSpawnExec(const char* canonPath, const char* const* argv, duetos::u32 argc,
                          const sp::CapSet& armedScope, void* ctx)
{
    (void)ctx;

    if (canonPath == nullptr || canonPath[0] == '\0')
    {
        return kErrNoEnt;
    }

    // Defense-in-depth argv validation and structured packaging: even direct
    // C++ callers are enforced against argc cap, length bounds, NUL/control
    // bytes, and shell metacharacter injection.
    duetos::web::priv::PrivExecArgv packaged{};
    if (duetos::web::priv::ValidateAndPackagePrivArgv(argv, nullptr, argc, &packaged) !=
        duetos::web::priv::PrivArgvStatus::Ok)
    {
        return kErrInval;
    }

    // Record the validated structured argv payload for audit/test hooks.
    g_lastAudit = PrivExecAuditRecord{};
    CopyZ(g_lastAudit.canonPath, static_cast<duetos::u32>(sizeof(g_lastAudit.canonPath)), canonPath);
    g_lastAudit.argv = packaged;
    g_lastAudit.valid = true;

    const auto* vol = duetos::fs::fat32::Fat32Volume(0);
    if (vol == nullptr)
    {
        return kErrIo;
    }

    // Resolve the canonical (already-contained, by the binding) path.
    duetos::fs::fat32::DirEntry entry{};
    if (!duetos::fs::fat32::Fat32LookupPath(vol, canonPath, &entry))
    {
        return kErrNoEnt;
    }
    // Refuse directories (FAT attribute 0x10) and degenerate sizes.
    if ((entry.attributes & 0x10) != 0)
    {
        return kErrNoEnt;
    }
    if (entry.size_bytes == 0 || entry.size_bytes > kMaxImageSize)
    {
        return kErrInval;
    }

    // Stage the image into a heap buffer (mirrors files.cpp:1028-1040).
    auto* staging = static_cast<duetos::u8*>(duetos::mm::KMalloc(entry.size_bytes));
    if (staging == nullptr)
    {
        return kErrNoMem;
    }
    const auto got = duetos::fs::fat32::Fat32ReadFile(vol, &entry, staging, entry.size_bytes);
    if (got != static_cast<duetos::i64>(entry.size_bytes))
    {
        duetos::mm::KFree(staging);
        return kErrIo;
    }

    // Sniff the image magic: "MZ" => PE/COFF, "\x7fELF" => ELF64.
    const bool is_pe = entry.size_bytes >= 2 && staging[0] == 'M' && staging[1] == 'Z';
    const bool is_elf =
        entry.size_bytes >= 4 && staging[0] == 0x7F && staging[1] == 'E' && staging[2] == 'L' && staging[3] == 'F';
    if (!is_pe && !is_elf)
    {
        duetos::mm::KFree(staging);
        return kErrInval;
    }

    // Child caps are derived strictly from the armed scope — never trusted.
    const duetos::core::CapSet childCaps = DeriveChildCaps(armedScope);

    // Structured `packaged` argv has been validated and recorded in
    // `g_lastAudit`; pass the confined sandbox root and sandbox budgets to the
    // existing SpawnPeFile / SpawnElfFile entry points (preserving their ABI).
    constexpr duetos::u64 kBrokeredSpawnFrames = 512;
    const duetos::fs::RamfsNode* childRoot = duetos::fs::RamfsSandboxRoot();
    duetos::u64 turn = duetos::core::DesktopTurnNow();
    const duetos::u64 pid =
        is_pe ? duetos::core::SpawnPeFile(canonPath, staging, entry.size_bytes, childCaps, childRoot,
                                          kBrokeredSpawnFrames, duetos::core::kTickBudgetSandbox, childCaps,
                                          /*origin_volume=*/0, /*origin_path=*/nullptr, /*origin_incarnation=*/0,
                                          &duetos::core::DesktopTurnPrepareChild, &turn)
              : duetos::core::SpawnElfFile(canonPath, staging, entry.size_bytes, childCaps, childRoot,
                                           kBrokeredSpawnFrames, duetos::core::kTickBudgetSandbox, childCaps,
                                           &duetos::core::DesktopTurnPrepareChild, &turn);

    // Spawn*File copies the bytes into the child's AS during load, so the
    // staging buffer is free to release regardless of spawn success.
    duetos::mm::KFree(staging);

    if (pid == 0)
    {
        return kErrNoExec;
    }
    g_lastAudit.pid = pid;
    return static_cast<duetos::i64>(pid);
}

} // namespace duetos::apps::browser
