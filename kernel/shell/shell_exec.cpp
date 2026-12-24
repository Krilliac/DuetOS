/*
 * DuetOS — kernel shell: executable + low-level read commands.
 *
 * Sibling TU of shell.cpp. Houses the operator-facing windows
 * onto the kernel's loader machinery + the raw block-device peek:
 *
 *   linuxexec   read ELF from FAT32, hand to SpawnElfLinux
 *   exec        validate + dump load plan + SpawnElfFile
 *   readelf     pure decode of an ELF64 header + program headers
 *   read        BlockDeviceRead one sector + hexdump
 *   translate   subsystems::translation hit table
 *
 * TU-private helpers (LeU16 / LeU32 / LeU64 / ElfTypeName /
 * ElfMachineName / ElfPtypeName) stay in this file's anon
 * namespace.
 */

#include "shell/shell_internal.h"

#include "drivers/storage/block.h"
#include "drivers/video/console.h"
#include "fs/fat32.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "mm/address_space.h"
#include "mm/kheap.h"
#include "sched/sched.h"
#include "subsystems/translation/translate.h"
#include "loader/elf_loader.h"
#include "loader/pe_loader.h"
#include "proc/desktop_turn.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "proc/user_launch.h"
#include "util/zip.h"

namespace duetos::core::shell::internal
{

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

// Little-endian u16/u32/u64 readers — the ELF parser walks raw
// bytes, so we don't rely on alignment or struct packing.
u16 LeU16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | static_cast<u16>(static_cast<u16>(p[1]) << 8));
}
u32 LeU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}
u64 LeU64(const u8* p)
{
    u64 lo = LeU32(p);
    u64 hi = LeU32(p + 4);
    return lo | (hi << 32);
}

const char* ElfTypeName(u16 t)
{
    switch (t)
    {
    case 0:
        return "NONE";
    case 1:
        return "REL";
    case 2:
        return "EXEC";
    case 3:
        return "DYN (shared or PIE)";
    case 4:
        return "CORE";
    default:
        return "OTHER";
    }
}

const char* ElfMachineName(u16 m)
{
    switch (m)
    {
    case 0x00:
        return "none";
    case 0x03:
        return "x86 (i386)";
    case 0x28:
        return "arm";
    case 0x3E:
        return "x86_64";
    case 0xB7:
        return "aarch64";
    case 0xF3:
        return "riscv";
    default:
        return "unknown";
    }
}

const char* ElfPtypeName(u32 t)
{
    switch (t)
    {
    case 0:
        return "NULL";
    case 1:
        return "LOAD";
    case 2:
        return "DYNAMIC";
    case 3:
        return "INTERP";
    case 4:
        return "NOTE";
    case 5:
        return "SHLIB";
    case 6:
        return "PHDR";
    case 7:
        return "TLS";
    case 0x6474E550:
        return "GNU_EH_FRAME";
    case 0x6474E551:
        return "GNU_STACK";
    case 0x6474E552:
        return "GNU_RELRO";
    default:
        return "OTHER";
    }
}

duetos::core::CapSet ShellPeerLaunchCaps()
{
    duetos::core::CapSet caps = duetos::core::CapSetEmpty();
    duetos::core::CapSetAdd(caps, duetos::core::kCapSerialConsole);
    duetos::core::CapSetAdd(caps, duetos::core::kCapFsRead);
    duetos::core::CapSetAdd(caps, duetos::core::kCapFsWrite);
    duetos::core::CapSetAdd(caps, duetos::core::kCapSpawnThread);
    return caps;
}

struct ShellPipePrepareContext
{
    const duetos::core::SpawnStdioPipeConfig* stdio = nullptr;
    duetos::core::ScopedProcessRef retained_proc;
    // PEEXEC of a FAT32 program: what it may reach on disk. No grants otherwise.
    duetos::core::UserLaunchContext launch{};
};

// The launch grants of a PE this line starts. The data folder is the line's
// own account's: a serial or remote line gets none from the user signed in at
// the screen.
void ShellUserLaunchInit(duetos::core::UserLaunchContext* launch, const char* fat_path, u64 mount_incarnation)
{
    char user[duetos::core::kAuthNameMax] = {};
    // Read before the name: this line does not hold the desktop still, and a
    // grant for an account that left in between must not count as current.
    const u64 turn = ShellDesktopTurn();
    const u64 epoch = duetos::core::PathGrantEpochNow();
    const duetos::core::AuthSessionSnapshot session = duetos::core::AuthCurrentSessionUser(user, sizeof(user));
    const bool own = duetos::core::AuthSnapshotOwnedByLine(session, ShellLineChannel());
    duetos::core::UserLaunchContextInit(launch, duetos::core::UserLaunchImage::Pe, own ? user : nullptr, 0, fat_path,
                                        mount_incarnation);
    launch->grants.epoch = epoch;
    launch->desktop_turn = turn;
}

bool ShellPreparePipeChild(duetos::core::Process* child, void* raw_context)
{
    auto* ctx = static_cast<ShellPipePrepareContext*>(raw_context);
    if (child == nullptr || ctx == nullptr || ctx->stdio == nullptr)
        return false;
    if (!duetos::core::SpawnAttachPipeStdio(child, *ctx->stdio))
        return false;
    if (!duetos::core::UserLaunchPrepareChild(child, &ctx->launch))
        return false;
    duetos::core::ProcessRetain(child);
    ctx->retained_proc.Reset(child);
    return true;
}

const char* StripFatVolumePrefix(const char* raw_path)
{
    const char* path = raw_path;
    if (const char* leaf = FatLeaf(path); leaf != nullptr && *leaf != '\0')
    {
        return leaf;
    }
    if (path[0] == '/' && path[1] == 'd' && path[2] == 'i' && path[3] == 's' && path[4] == 'k' && path[5] == '/' &&
        path[6] == '0' && path[7] == '/' && path[8] != '\0')
    {
        return path + 8;
    }
    if (path[0] == '/')
        return path + 1;
    return path;
}

void FormatShellPeCmdline(u32 argc, char** argv, const char* arg0_path, char (&cmdline_buf)[384])
{
    u32 cn = 0;
    for (u32 ai = 1; ai < argc && cn < sizeof(cmdline_buf) - 1; ++ai)
    {
        if (ai > 1 && cn < sizeof(cmdline_buf) - 1)
            cmdline_buf[cn++] = ' ';
        const char* a = (ai == 1) ? arg0_path : argv[ai];
        bool has_ws = false;
        for (u32 k = 0; a[k] != '\0'; ++k)
        {
            if (a[k] == ' ' || a[k] == '\t')
            {
                has_ws = true;
                break;
            }
        }
        if (has_ws && cn < sizeof(cmdline_buf) - 1)
            cmdline_buf[cn++] = '"';
        for (u32 k = 0; a[k] != '\0' && cn < sizeof(cmdline_buf) - 1; ++k)
            cmdline_buf[cn++] = a[k];
        if (has_ws && cn < sizeof(cmdline_buf) - 1)
            cmdline_buf[cn++] = '"';
    }
    cmdline_buf[cn] = '\0';
}

bool LoadShellElfBytes(const char* raw_path, u8** out_buf, u64* out_len)
{
    namespace fat = duetos::fs::fat32;
    constexpr u64 kLinuxExecMaxBytes = 32u << 20; // 32 MiB
    *out_buf = nullptr;
    *out_len = 0;

    const char* fat_rel = StripFatVolumePrefix(raw_path);
    const fat::Volume* v = fat::Fat32Volume(0);
    if (v != nullptr)
    {
        fat::DirEntry entry{};
        if (fat::Fat32LookupPath(v, fat_rel, &entry))
        {
            if ((entry.attributes & 0x10) != 0)
            {
                ConsoleWriteln("LINUXEXEC: PATH IS A DIRECTORY");
                return false;
            }
            if (entry.size_bytes == 0 || entry.size_bytes > kLinuxExecMaxBytes)
            {
                ConsoleWriteln("LINUXEXEC: FILE TOO LARGE (>32 MiB) OR EMPTY");
                return false;
            }
            u8* buf = static_cast<u8*>(duetos::mm::KMalloc(entry.size_bytes));
            if (buf == nullptr)
            {
                ConsoleWriteln("LINUXEXEC: OUT OF MEMORY ALLOCATING READ BUFFER");
                return false;
            }
            const i64 n = fat::Fat32ReadFile(v, &entry, buf, entry.size_bytes);
            if (n <= 0)
            {
                duetos::mm::KFree(buf);
                ConsoleWriteln("LINUXEXEC: READ ERROR OR EMPTY");
                return false;
            }
            *out_buf = buf;
            *out_len = static_cast<u64>(n);
            return true;
        }
    }

    if (duetos::core::ReadLinuxElfFile(duetos::fs::RamfsTrustedRoot(), raw_path, out_buf, out_len, kLinuxExecMaxBytes))
    {
        return true;
    }

    const auto* rn = duetos::fs::VfsLookup(duetos::fs::RamfsTrustedRoot(), raw_path, 256);
    if (rn == nullptr)
    {
        ConsoleWrite("LINUXEXEC: NO SUCH FILE: ");
        ConsoleWriteln(raw_path);
        return false;
    }
    if (duetos::fs::RamfsIsDir(rn))
    {
        ConsoleWriteln("LINUXEXEC: PATH IS A DIRECTORY");
        return false;
    }
    const u64 rsz = duetos::fs::RamfsFileSize(rn);
    if (rsz == 0 || rsz > kLinuxExecMaxBytes)
    {
        ConsoleWriteln("LINUXEXEC: FILE TOO LARGE (>32 MiB) OR EMPTY");
        return false;
    }
    u8* buf = static_cast<u8*>(duetos::mm::KMalloc(rsz));
    if (buf == nullptr)
    {
        ConsoleWriteln("LINUXEXEC: OUT OF MEMORY ALLOCATING READ BUFFER");
        return false;
    }
    const u64 copied = duetos::fs::RamfsCopyFileBytes(rn, 0, buf, rsz);
    if (copied == 0)
    {
        duetos::mm::KFree(buf);
        ConsoleWriteln("LINUXEXEC: READ ERROR OR EMPTY");
        return false;
    }
    *out_buf = buf;
    *out_len = copied;
    return true;
}

} // namespace

bool ShellSpawnExternalStage(ShellExternalKind kind, u32 argc, char** argv,
                             const ::duetos::core::SpawnStdioPipeConfig& stdio, u64* out_pid,
                             ::duetos::core::Process** out_retained_proc)
{
    if (out_pid != nullptr)
        *out_pid = 0;
    if (out_retained_proc != nullptr)
        *out_retained_proc = nullptr;
    if (out_pid == nullptr || out_retained_proc == nullptr || argc < 2)
        return false;

    // SEC-008: piped PE stages use CapSetUserLaunch() (excluding kCapFsWrite)
    // to match standalone CmdPeexec; pipe stdio handles attach directly via
    // SpawnAttachPipeStdio without granting filesystem write authority.
    const duetos::core::CapSet caps =
        (kind == ShellExternalKind::PeExec) ? duetos::core::CapSetUserLaunch() : ShellPeerLaunchCaps();
    ShellPipePrepareContext prep_ctx;
    prep_ctx.stdio = &stdio;
    prep_ctx.launch.desktop_turn = ShellDesktopTurn();

    if (kind == ShellExternalKind::LinuxExec)
    {
        const char* raw_path = argv[1];
        u8* elf_buf = nullptr;
        u64 elf_len = 0;
        if (!LoadShellElfBytes(raw_path, &elf_buf, &elf_len))
            return false;

        char exec_path[256] = {};
        u32 ep = 0;
        if (raw_path[0] != '/')
            exec_path[ep++] = '/';
        for (u32 i = 0; raw_path[i] != '\0' && ep + 1 < sizeof(exec_path); ++i)
            exec_path[ep++] = raw_path[i];
        exec_path[ep] = '\0';

        const char* child_argv[32]{};
        u64 child_argc = 0;
        child_argv[child_argc++] = exec_path;
        for (u32 i = 2; i < argc && child_argc < 32; ++i)
            child_argv[child_argc++] = argv[i];

        const u64 pid = duetos::core::SpawnElfLinux(exec_path, elf_buf, elf_len, caps, duetos::fs::RamfsSandboxRoot(),
                                                    duetos::mm::kFrameBudgetTrusted, duetos::core::kTickBudgetSandbox,
                                                    caps, exec_path, child_argv, child_argc, nullptr, 0,
                                                    &ShellPreparePipeChild, &prep_ctx);
        duetos::mm::KFree(elf_buf);
        if (pid == 0 || !prep_ctx.retained_proc)
        {
            ConsoleWriteln("LINUXEXEC: SPAWNELFLINUX FAILED");
            return false;
        }
        *out_pid = pid;
        *out_retained_proc = prep_ctx.retained_proc.Detach();
        return true;
    }

    if (kind == ShellExternalKind::PeExec)
    {
        namespace fat = duetos::fs::fat32;
        const char* raw_path = argv[1];
        const char* fat_path = StripFatVolumePrefix(raw_path);

        char cmdline_buf[384] = {};
        FormatShellPeCmdline(argc, argv, fat_path, cmdline_buf);

        const fat::Volume* v = fat::Fat32Volume(0);
        fat::DirEntry entry{};
        if (v != nullptr && fat::Fat32LookupPath(v, fat_path, &entry))
        {
            if ((entry.attributes & 0x10) != 0)
            {
                ConsoleWriteln("PEEXEC: PATH IS A DIRECTORY");
                return false;
            }
            if (entry.size_bytes == 0 || entry.size_bytes > duetos::core::kSpawnPeMaxFileBytes)
            {
                ConsoleWriteln("PEEXEC: FILE TOO LARGE (>512 MiB) OR EMPTY");
                return false;
            }
            const u64 hdr_len = (entry.size_bytes < duetos::core::kPeStreamHeaderMaxBytes)
                                    ? entry.size_bytes
                                    : duetos::core::kPeStreamHeaderMaxBytes;
            u8* hdr_buf = static_cast<u8*>(duetos::mm::KMalloc(hdr_len));
            if (hdr_buf == nullptr)
            {
                ConsoleWriteln("PEEXEC: OUT OF MEMORY ALLOCATING HEADER BUFFER");
                return false;
            }
            const i64 hdr_n = fat::Fat32ReadAt(v, &entry, 0, hdr_buf, hdr_len);
            if (hdr_n != static_cast<i64>(hdr_len))
            {
                duetos::mm::KFree(hdr_buf);
                ConsoleWriteln("PEEXEC: READ ERROR OR EMPTY");
                return false;
            }
            const auto st = duetos::core::PeStreamValidate(hdr_buf, hdr_len, entry.size_bytes);
            duetos::mm::KFree(hdr_buf);
            if (st != duetos::core::PeStatus::Ok && st != duetos::core::PeStatus::ImportsPresent &&
                st != duetos::core::PeStatus::TlsPresent)
            {
                ConsoleWrite("PEEXEC: NOT A VALID PE: ");
                ConsoleWriteln(duetos::core::PeStatusName(st));
                return false;
            }
            ShellUserLaunchInit(&prep_ctx.launch, fat_path, entry.mount_incarnation);
            const u64 pid = duetos::core::SpawnPeFromFat32(
                fat_path, /*origin_volume=*/0, fat_path, entry.mount_incarnation, caps, duetos::fs::RamfsSandboxRoot(),
                duetos::mm::kFrameBudgetTrusted, duetos::core::kTickBudgetSandbox, caps, &ShellPreparePipeChild,
                &prep_ctx, cmdline_buf, nullptr);
            if (pid == 0 || !prep_ctx.retained_proc)
            {
                ConsoleWriteln("PEEXEC: SPAWNPEFROMFAT32 FAILED (load/import-resolution error — see serial log)");
                return false;
            }
            *out_pid = pid;
            *out_retained_proc = prep_ctx.retained_proc.Detach();
            return true;
        }

        const auto* rn = duetos::fs::VfsLookup(duetos::fs::RamfsTrustedRoot(), raw_path, 256);
        if (rn == nullptr)
        {
            ConsoleWrite("PEEXEC: NO SUCH FILE: ");
            ConsoleWriteln(raw_path);
            return false;
        }
        if (duetos::fs::RamfsIsDir(rn))
        {
            ConsoleWriteln("PEEXEC: PATH IS A DIRECTORY");
            return false;
        }
        const u64 rsz = duetos::fs::RamfsFileSize(rn);
        if (rsz == 0 || rsz > (32ULL << 20))
        {
            ConsoleWriteln("PEEXEC: FILE TOO LARGE OR EMPTY");
            return false;
        }
        u8* pe_buf = static_cast<u8*>(duetos::mm::KMalloc(rsz));
        if (pe_buf == nullptr)
        {
            ConsoleWriteln("PEEXEC: OUT OF MEMORY ALLOCATING READ BUFFER");
            return false;
        }
        const u64 copied = duetos::fs::RamfsCopyFileBytes(rn, 0, pe_buf, rsz);
        if (copied != rsz)
        {
            duetos::mm::KFree(pe_buf);
            ConsoleWriteln("PEEXEC: READ ERROR OR EMPTY");
            return false;
        }
        const auto st = duetos::core::PeStreamValidate(pe_buf, copied, copied);
        if (st != duetos::core::PeStatus::Ok && st != duetos::core::PeStatus::ImportsPresent &&
            st != duetos::core::PeStatus::TlsPresent)
        {
            duetos::mm::KFree(pe_buf);
            ConsoleWrite("PEEXEC: NOT A VALID PE: ");
            ConsoleWriteln(duetos::core::PeStatusName(st));
            return false;
        }
        char ram_cmdline[384] = {};
        FormatShellPeCmdline(argc, argv, raw_path, ram_cmdline);
        const u64 pid = duetos::core::SpawnPeFile(
            raw_path, pe_buf, copied, caps, duetos::fs::RamfsSandboxRoot(), duetos::mm::kFrameBudgetTrusted,
            duetos::core::kTickBudgetSandbox, caps, /*origin_volume=*/0, /*origin_path=*/nullptr,
            /*origin_incarnation=*/0, &ShellPreparePipeChild, &prep_ctx, ram_cmdline, nullptr);
        duetos::mm::KFree(pe_buf);
        if (pid == 0 || !prep_ctx.retained_proc)
        {
            ConsoleWriteln("PEEXEC: SPAWNPEFILE FAILED (load/import-resolution error — see serial log)");
            return false;
        }
        *out_pid = pid;
        *out_retained_proc = prep_ctx.retained_proc.Detach();
        return true;
    }

    return false;
}

void CmdLinuxexec(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("LINUXEXEC: USAGE: LINUXEXEC PATH [ARGS...]");
        return;
    }
    const char* raw_path = argv[1];
    u64 turn = ShellDesktopTurn();
    u8* elf_buf = nullptr;
    u64 elf_len = 0;
    if (!LoadShellElfBytes(raw_path, &elf_buf, &elf_len))
        return;

    // SEC-008: least-privilege capability set (no kCapDebug / kCapDiag) into
    // the sandbox namespace, with usable frame budget for dynamic ELFs.
    const duetos::core::CapSet caps = ShellPeerLaunchCaps();

    char exec_path[256] = {0};
    u32 ep = 0;
    if (raw_path[0] != '/')
        exec_path[ep++] = '/';
    for (u32 i = 0; raw_path[i] != '\0' && ep + 1 < sizeof(exec_path); ++i)
        exec_path[ep++] = raw_path[i];
    exec_path[ep] = '\0';

    const char* child_argv[32]{};
    u64 child_argc = 0;
    child_argv[child_argc++] = exec_path;
    for (u32 i = 2; i < argc && child_argc < 32; ++i)
        child_argv[child_argc++] = argv[i];

    // GAP: no path grants, because `caps` holds kCapFsWrite, so the program reads none of the files beside it -
    // revisit when grants can stand beside that cap (ProcessSetPathGrantsBeforePublish).
    const u64 pid =
        duetos::core::SpawnElfLinux(exec_path, elf_buf, elf_len, caps, duetos::fs::RamfsSandboxRoot(),
                                    duetos::mm::kFrameBudgetTrusted, duetos::core::kTickBudgetSandbox, caps, exec_path,
                                    child_argv, child_argc, nullptr, 0, &duetos::core::DesktopTurnPrepareChild, &turn);
    duetos::mm::KFree(elf_buf);
    if (pid == 0)
    {
        ConsoleWriteln("LINUXEXEC: SPAWNELFLINUX FAILED");
        return;
    }
    ConsoleWrite("LINUXEXEC: SPAWNED PID=");
    WriteU64Dec(pid);
    ConsoleWrite(" PATH=");
    ConsoleWriteln(exec_path);
}

// PEEXEC <path> [args...] — the PE/.exe twin of LINUXEXEC. Validates and
// spawns a Windows executable off FAT32 vol 0 via SpawnPeFromFat32 (buffering
// <= 16 MiB in RAM or streaming > 16 MiB up to 512 MiB directly into user
// frames) or from ramfs `/bin/*.exe`. Preserves nested directory prefixes
// (e.g. /fat/GAMES/APP/FOO.EXE or /disk/0/APPS/FOO.EXE -> GAMES/APP/FOO.EXE)
// so SxS DLLs resolve beside the binary.
void CmdPeexec(u32 argc, char** argv)
{
    namespace fat = duetos::fs::fat32;
    if (argc < 2)
    {
        ConsoleWriteln("PEEXEC: USAGE: PEEXEC PATH [ARGS...]");
        return;
    }
    const char* raw_path = argv[1];
    const char* path = StripFatVolumePrefix(raw_path);
    const fat::Volume* v = fat::Fat32Volume(0);
    fat::DirEntry entry{};
    if (v == nullptr || !fat::Fat32LookupPath(v, path, &entry))
    {
        const auto* rn = duetos::fs::VfsLookup(duetos::fs::RamfsTrustedRoot(), raw_path, 256);
        if (rn != nullptr && !duetos::fs::RamfsIsDir(rn))
        {
            const u64 rsz = duetos::fs::RamfsFileSize(rn);
            if (rsz == 0 || rsz > (32ULL << 20))
            {
                ConsoleWriteln("PEEXEC: FILE TOO LARGE OR EMPTY");
                return;
            }
            u8* pe_buf = static_cast<u8*>(duetos::mm::KMalloc(rsz));
            if (pe_buf == nullptr)
            {
                ConsoleWriteln("PEEXEC: OUT OF MEMORY ALLOCATING READ BUFFER");
                return;
            }
            const u64 copied = duetos::fs::RamfsCopyFileBytes(rn, 0, pe_buf, rsz);
            if (copied != rsz)
            {
                duetos::mm::KFree(pe_buf);
                ConsoleWriteln("PEEXEC: READ ERROR OR EMPTY");
                return;
            }
            const auto st = duetos::core::PeStreamValidate(pe_buf, copied, copied);
            if (st != duetos::core::PeStatus::Ok && st != duetos::core::PeStatus::ImportsPresent &&
                st != duetos::core::PeStatus::TlsPresent)
            {
                duetos::mm::KFree(pe_buf);
                ConsoleWrite("PEEXEC: NOT A VALID PE: ");
                ConsoleWriteln(duetos::core::PeStatusName(st));
                return;
            }
            const duetos::core::CapSet caps = duetos::core::CapSetUserLaunch();
            char ram_cmdline[384] = {0};
            FormatShellPeCmdline(argc, argv, raw_path, ram_cmdline);
            u64 turn = ShellDesktopTurn();
            const u64 pid = duetos::core::SpawnPeFile(
                raw_path, pe_buf, copied, caps, duetos::fs::RamfsSandboxRoot(), duetos::mm::kFrameBudgetTrusted,
                duetos::core::kTickBudgetSandbox, caps, /*origin_volume=*/0, /*origin_path=*/nullptr,
                /*origin_incarnation=*/0, &duetos::core::DesktopTurnPrepareChild, &turn, ram_cmdline, nullptr);
            duetos::mm::KFree(pe_buf);
            if (pid == 0)
            {
                ConsoleWriteln("PEEXEC: SPAWNPEFILE FAILED (load/import-resolution error — see serial log)");
                return;
            }
            ConsoleWrite("PEEXEC: SPAWNED PID=");
            WriteU64Dec(pid);
            ConsoleWrite(" PATH=");
            ConsoleWriteln(raw_path);
            return;
        }
        if (v == nullptr)
        {
            ConsoleWriteln("PEEXEC: FAT32 NOT MOUNTED");
            return;
        }
        ConsoleWrite("PEEXEC: NO SUCH FILE: ");
        ConsoleWriteln(path);
        return;
    }
    if ((entry.attributes & 0x10) != 0)
    {
        ConsoleWriteln("PEEXEC: PATH IS A DIRECTORY");
        return;
    }
    if (entry.size_bytes == 0 || entry.size_bytes > duetos::core::kSpawnPeMaxFileBytes)
    {
        ConsoleWriteln("PEEXEC: FILE TOO LARGE (>512 MiB) OR EMPTY");
        return;
    }
    // Header-only pre-validation (<= 64 KiB) so malformed non-PE files print
    // a clear diagnostic without reading 150 MiB into kheap. Accept Ok,
    // ImportsPresent, and TlsPresent — every real Win32 PE carries imports
    // and/or static TLS.
    const u64 hdr_len = (entry.size_bytes < duetos::core::kPeStreamHeaderMaxBytes)
                            ? entry.size_bytes
                            : duetos::core::kPeStreamHeaderMaxBytes;
    u8* hdr_buf = static_cast<u8*>(duetos::mm::KMalloc(hdr_len));
    if (hdr_buf == nullptr)
    {
        ConsoleWriteln("PEEXEC: OUT OF MEMORY ALLOCATING HEADER BUFFER");
        return;
    }
    const i64 hdr_n = fat::Fat32ReadAt(v, &entry, 0, hdr_buf, hdr_len);
    if (hdr_n != static_cast<i64>(hdr_len))
    {
        duetos::mm::KFree(hdr_buf);
        ConsoleWriteln("PEEXEC: READ ERROR OR EMPTY");
        return;
    }
    const auto st = duetos::core::PeStreamValidate(hdr_buf, hdr_len, entry.size_bytes);
    duetos::mm::KFree(hdr_buf);
    if (st != duetos::core::PeStatus::Ok && st != duetos::core::PeStatus::ImportsPresent &&
        st != duetos::core::PeStatus::TlsPresent)
    {
        ConsoleWrite("PEEXEC: NOT A VALID PE: ");
        ConsoleWriteln(duetos::core::PeStatusName(st));
        return;
    }
    // SEC-008: PEEXEC runs an operator-chosen FAT32 .exe — an UNTRUSTED
    // binary. It must NOT inherit CapSetTrusted() (every bit, incl.
    // kCapDebug cross-proc VM r/w and kCapDiag = SYS_DIAG_FAULT_INJECT,
    // a guest-reachable kernel panic). Grant the canonical least-privilege
    // CapSetUserLaunch() (SerialConsole + FsRead + SpawnThread only) into the
    // SANDBOX namespace.
    const duetos::core::CapSet caps = duetos::core::CapSetUserLaunch();

    char cmdline_buf[384] = {0};
    u32 cn = 0;
    for (u32 ai = 1; ai < argc && cn < sizeof(cmdline_buf) - 1; ++ai)
    {
        if (ai > 1 && cn < sizeof(cmdline_buf) - 1)
            cmdline_buf[cn++] = ' ';
        const char* a = (ai == 1) ? path : argv[ai];
        bool has_ws = false;
        for (u32 k = 0; a[k] != '\0'; ++k)
        {
            if (a[k] == ' ' || a[k] == '\t')
            {
                has_ws = true;
                break;
            }
        }
        if (has_ws && cn < sizeof(cmdline_buf) - 1)
            cmdline_buf[cn++] = '"';
        for (u32 k = 0; a[k] != '\0' && cn < sizeof(cmdline_buf) - 1; ++k)
            cmdline_buf[cn++] = a[k];
        if (has_ws && cn < sizeof(cmdline_buf) - 1)
            cmdline_buf[cn++] = '"';
    }
    cmdline_buf[cn] = '\0';

    duetos::core::UserLaunchContext launch;
    ShellUserLaunchInit(&launch, path, entry.mount_incarnation);
    const u64 pid = duetos::core::SpawnPeFromFat32(path, /*origin_volume=*/0, path, entry.mount_incarnation, caps,
                                                   duetos::fs::RamfsSandboxRoot(), duetos::mm::kFrameBudgetTrusted,
                                                   duetos::core::kTickBudgetSandbox, caps,
                                                   &duetos::core::UserLaunchPrepareChild, &launch, cmdline_buf);
    if (pid == 0)
    {
        ConsoleWriteln("PEEXEC: SPAWNPEFROMFAT32 FAILED (load/import-resolution error — see serial log)");
        return;
    }
    ConsoleWrite("PEEXEC: SPAWNED PID=");
    WriteU64Dec(pid);
    ConsoleWrite(" PATH=");
    ConsoleWriteln(path);
}

void CmdTranslate()
{
    namespace tx = duetos::subsystems::translation;
    const auto& native = tx::NativeHitsRead();
    ConsoleWriteln("TRANSLATION UNIT HIT TABLE");
    ConsoleWriteln("  DIR     NR     HITS");
    for (u32 i = 0; i < 1024; ++i)
    {
        if (native.buckets[i] == 0)
            continue;
        ConsoleWrite("  native  0x");
        WriteU64Hex(i, 3);
        ConsoleWrite("  ");
        WriteU64Dec(native.buckets[i]);
        ConsoleWriteln("");
    }
    ConsoleWriteln("-- end --");
}

void CmdRead(u32 argc, char** argv)
{
    if (argc < 3)
    {
        ConsoleWriteln("READ: USAGE: READ HANDLE LBA [COUNT]");
        ConsoleWriteln("      (count in sectors, default 1, max = 4096/sector_size)");
        return;
    }
    namespace storage = duetos::drivers::storage;
    u64 handle_u64 = 0;
    u64 lba = 0;
    u64 count = 1;
    if (!ParseU64Str(argv[1], &handle_u64) || handle_u64 >= 0x100000000ULL)
    {
        ConsoleWriteln("READ: BAD HANDLE");
        return;
    }
    if (!ParseU64Str(argv[2], &lba))
    {
        ConsoleWriteln("READ: BAD LBA");
        return;
    }
    if (argc >= 4 && !ParseU64Str(argv[3], &count))
    {
        ConsoleWriteln("READ: BAD COUNT");
        return;
    }
    const u32 handle = static_cast<u32>(handle_u64);
    const u32 ssize = storage::BlockDeviceSectorSize(handle);
    if (ssize == 0)
    {
        ConsoleWriteln("READ: INVALID HANDLE (no such block device)");
        return;
    }
    const u32 max_count = 4096u / ssize;
    if (count == 0 || count > max_count)
    {
        ConsoleWrite("READ: COUNT OUT OF RANGE (max ");
        WriteU64Hex(max_count, 0);
        ConsoleWriteln(")");
        return;
    }
    static u8 buf[4096];
    for (u64 i = 0; i < 4096; ++i)
        buf[i] = 0;
    if (storage::BlockDeviceRead(handle, lba, static_cast<u32>(count), buf) != 0)
    {
        ConsoleWriteln("READ: DRIVER RETURNED ERROR");
        return;
    }
    const u32 bytes = static_cast<u32>(count) * ssize;
    ConsoleWrite("READ ");
    WriteU64Hex(bytes, 0);
    ConsoleWrite(" BYTES FROM HANDLE ");
    WriteU64Hex(handle, 0);
    ConsoleWrite(" LBA ");
    WriteU64Hex(lba, 0);
    ConsoleWriteln(":");
    for (u32 row = 0; row < bytes; row += 16)
    {
        WriteU64Hex(row, 8);
        ConsoleWrite("  ");
        for (u32 i = 0; i < 16; ++i)
        {
            if (row + i < bytes)
                WriteU64Hex(buf[row + i], 2);
            else
                ConsoleWrite("  ");
            ConsoleWriteChar(' ');
            if (i == 7)
                ConsoleWriteChar(' ');
        }
        ConsoleWrite(" |");
        for (u32 i = 0; i < 16 && row + i < bytes; ++i)
        {
            const char c = static_cast<char>(buf[row + i]);
            ConsoleWriteChar((c >= 0x20 && c <= 0x7E) ? c : '.');
        }
        ConsoleWriteln("|");
    }
}

void CmdExec(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("EXEC: USAGE: EXEC PATH   (dry-run ELF loader)");
        return;
    }
    ShellFileBody body;
    if (!body.Load("EXEC", argv[1], kShellFileMax, ShellLookup::MountTable))
    {
        return;
    }
    const u32 n = body.Size();
    const u8* file = body.Data();
    const duetos::core::ElfStatus st = duetos::core::ElfValidate(file, n);
    if (st != duetos::core::ElfStatus::Ok)
    {
        ConsoleWrite("EXEC: INVALID ELF: ");
        ConsoleWriteln(duetos::core::ElfStatusName(st));
        return;
    }
    ConsoleWrite("EXEC: OK. ENTRY = ");
    WriteU64Hex(duetos::core::ElfEntry(file));
    ConsoleWriteChar('\n');
    ConsoleWriteln("LOAD PLAN:");
    ConsoleWriteln("  VADDR             FILESZ    MEMSZ     FLAGS   FILE-OFFSET");
    struct Cookie
    {
        u32 count;
    };
    Cookie cookie{0};
    const u32 visited = duetos::core::ElfForEachPtLoad(
        file, n,
        [](const duetos::core::ElfSegment& seg, void* ck)
        {
            auto* c = static_cast<Cookie*>(ck);
            ++c->count;
            ConsoleWrite("  ");
            WriteU64Hex(seg.vaddr);
            ConsoleWrite("  ");
            WriteU64Hex(seg.filesz, 8);
            ConsoleWrite("  ");
            WriteU64Hex(seg.memsz, 8);
            ConsoleWrite("  ");
            ConsoleWriteChar((seg.flags & duetos::core::kElfPfR) ? 'R' : '-');
            ConsoleWriteChar((seg.flags & duetos::core::kElfPfW) ? 'W' : '-');
            ConsoleWriteChar((seg.flags & duetos::core::kElfPfX) ? 'X' : '-');
            ConsoleWrite("     ");
            WriteU64Hex(seg.file_offset, 8);
            ConsoleWriteChar('\n');
        },
        &cookie);
    ConsoleWrite("EXEC: ");
    WriteU64Dec(visited);
    ConsoleWriteln(" PT_LOAD SEGMENTS.");

    // SEC-008: `exec` runs an operator-chosen ELF — UNTRUSTED binary
    // content, exactly like PEEXEC above. It must NOT inherit
    // CapSetTrusted() (every bit, incl. kCapDebug cross-proc VM r/w and
    // kCapDiag = SYS_DIAG_FAULT_INJECT, a guest-reachable kernel panic).
    // Grant the same least-privilege set as the PEEXEC site
    // (SerialConsole + FsRead + SpawnThread) into the SANDBOX namespace
    // with sandbox-class budgets. The command is still RequireAdmin-gated,
    // but the launched bytes are untrusted regardless of who launched them.
    duetos::core::CapSet caps = duetos::core::CapSetEmpty();
    duetos::core::CapSetAdd(caps, duetos::core::kCapSerialConsole);
    duetos::core::CapSetAdd(caps, duetos::core::kCapFsRead);
    duetos::core::CapSetAdd(caps, duetos::core::kCapSpawnThread);
    u64 turn = ShellDesktopTurn();
    const u64 new_pid = duetos::core::SpawnElfFile(argv[1], file, n, caps, duetos::fs::RamfsSandboxRoot(),
                                                   /*frame_budget=*/512, duetos::core::kTickBudgetSandbox, caps,
                                                   &duetos::core::DesktopTurnPrepareChild, &turn);
    if (new_pid == 0)
    {
        ConsoleWriteln("EXEC: SPAWN FAILED (OOM or bad ELF layout).");
        return;
    }
    ConsoleWrite("EXEC: SPAWN pid=");
    WriteU64Dec(new_pid);
    ConsoleWriteln(" queued.");
    ConsoleWriteln("EXEC: (use `ps` to observe, kernel log for entry line.)");
}

// unzip <archive-path> [-l]
//
// Reads a ZIP archive from any readable VFS path (ramfs or FAT32),
// walks the central directory, and either lists entries (-l) or
// extracts each one to the calling process's CWD-relative
// /unzip/<entry-path> via Fat32CreateAtPath + Fat32MkdirAtPath.
// Mirrors `unzip -l` and `unzip -d` from POSIX. v0 limits:
//   - Archive must fit in kShellFileMax (256 KiB).
//   - Extracted entries must fit in a 1 MiB per-entry decompress
//     buffer.
//   - Extract destination is a FAT32 volume (first mounted) —
//     ramfs is read-only.
void CmdUnzip(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("UNZIP: USAGE: unzip <archive> [-l]");
        ConsoleWriteln("       -l     list entries only (no extract)");
        ConsoleWriteln("       (default) extract into /unzip/ on FAT32 vol 0");
        return;
    }
    const bool list_only = (argc >= 3 && argv[2][0] == '-' && argv[2][1] == 'l' && argv[2][2] == '\0');

    ShellFileBody body;
    if (!body.Load("UNZIP", argv[1], kShellFileMax, ShellLookup::MountTable))
    {
        return;
    }
    const u32 n = body.Size();
    if (n == 0)
    {
        ConsoleWriteln("UNZIP: ARCHIVE IS EMPTY");
        return;
    }

    duetos::util::ZipReader r{};
    duetos::util::ZipStatus rc = duetos::util::ZipOpen(body.Data(), n, &r);
    if (rc != duetos::util::ZipStatus::Ok)
    {
        ConsoleWrite("UNZIP: NOT A ZIP / OPEN FAILED: ");
        ConsoleWriteln(duetos::util::ZipStatusName(rc));
        return;
    }

    ConsoleWrite("UNZIP: ");
    WriteU64Dec(r.entry_count);
    ConsoleWrite(" ENTRIES, CENTRAL DIR ");
    WriteU64Dec(r.central_size);
    ConsoleWriteln(" BYTES");

    // The FAT32 destination is only consulted when actually
    // extracting. Resolve it once so missing-volume errors fire
    // before we start decompressing.
    const duetos::fs::fat32::Volume* vol = nullptr;
    if (!list_only)
    {
        vol = duetos::fs::fat32::Fat32Volume(0);
        if (vol == nullptr)
        {
            ConsoleWriteln("UNZIP: NO FAT32 VOLUME MOUNTED — pass -l to list");
            return;
        }
        // Pre-create the top-level /unzip/ directory; if it
        // already exists we ignore the failure (mkdir is
        // idempotent at the consumer level).
        (void)duetos::fs::fat32::Fat32MkdirAtPath(vol, "/unzip");
    }

    constexpr u32 kPerEntryCap = 1u << 20; // 1 MiB
    static u8 entry_buf[kPerEntryCap];
    u32 extracted = 0;
    u32 skipped = 0;
    u32 failed = 0;
    for (u32 i = 0; i < r.entry_count; ++i)
    {
        if (ShellStopRequested())
        {
            return;
        }
        duetos::util::ZipEntryInfo info{};
        rc = duetos::util::ZipReadEntry(r, i, &info);
        if (rc != duetos::util::ZipStatus::Ok)
        {
            ConsoleWrite("UNZIP:   [");
            WriteU64Dec(i);
            ConsoleWrite("] READ ERR: ");
            ConsoleWriteln(duetos::util::ZipStatusName(rc));
            ++failed;
            continue;
        }
        ConsoleWrite("  ");
        WriteU64Dec(info.uncompressed_size);
        ConsoleWrite("\t");
        ConsoleWriteln(info.name);
        if (list_only)
            continue;
        if (info.uncompressed_size > kPerEntryCap)
        {
            ConsoleWriteln("    -> SKIP (entry > 1 MiB)");
            ++skipped;
            continue;
        }
        // Directory entry: just plant the directory.
        if (info.name_len > 0 && info.name[info.name_len - 1] == '/')
        {
            char dirpath[300];
            duetos::u32 di = 0;
            constexpr char prefix[] = "/unzip/";
            while (di < sizeof(prefix) - 1 && di < sizeof(dirpath) - 1 && prefix[di] != '\0')
            {
                dirpath[di] = prefix[di];
                ++di;
            }
            for (duetos::u32 j = 0; j < info.name_len && di < sizeof(dirpath) - 1; ++j)
                dirpath[di++] = info.name[j];
            // Trim trailing slash so Fat32MkdirAtPath sees a
            // bare directory basename.
            if (di > 0 && dirpath[di - 1] == '/')
                --di;
            dirpath[di] = '\0';
            (void)duetos::fs::fat32::Fat32MkdirAtPath(vol, dirpath);
            continue;
        }
        u32 produced = 0;
        rc = duetos::util::ZipExtractEntry(r, i, entry_buf, sizeof(entry_buf), &produced);
        if (rc != duetos::util::ZipStatus::Ok)
        {
            ConsoleWrite("    -> EXTRACT FAIL: ");
            ConsoleWriteln(duetos::util::ZipStatusName(rc));
            ++failed;
            continue;
        }
        // Build /unzip/<name> and recursively mkdir every
        // intermediate path component the entry implies. ZIP
        // entries that nest two levels deep require pre-existing
        // parents (Fat32CreateAtPath calls ResolveParentDir which
        // does NOT auto-mkdir).
        char outpath[300];
        duetos::u32 oi = 0;
        constexpr char prefix[] = "/unzip/";
        while (oi < sizeof(prefix) - 1 && oi < sizeof(outpath) - 1 && prefix[oi] != '\0')
        {
            outpath[oi] = prefix[oi];
            ++oi;
        }
        const duetos::u32 base = oi;
        for (duetos::u32 j = 0; j < info.name_len && oi < sizeof(outpath) - 1; ++j)
            outpath[oi++] = info.name[j];
        outpath[oi] = '\0';
        // Walk forward from `base` and mkdir each "/"-terminated
        // intermediate. /unzip/foo/bar/baz.txt -> mkdir /unzip/foo,
        // mkdir /unzip/foo/bar, then create /unzip/foo/bar/baz.txt.
        for (duetos::u32 j = base; j < oi; ++j)
        {
            if (outpath[j] == '/')
            {
                outpath[j] = '\0';
                (void)duetos::fs::fat32::Fat32MkdirAtPath(vol, outpath);
                outpath[j] = '/';
            }
        }
        const auto wrote = duetos::fs::fat32::Fat32CreateAtPath(vol, outpath, entry_buf, produced);
        if (wrote != static_cast<duetos::i64>(produced))
        {
            ConsoleWrite("    -> CREATE FAIL: ");
            ConsoleWriteln(outpath);
            ++failed;
            continue;
        }
        ++extracted;
    }
    ConsoleWrite("UNZIP: ");
    WriteU64Dec(extracted);
    ConsoleWrite(" EXTRACTED, ");
    WriteU64Dec(skipped);
    ConsoleWrite(" SKIPPED, ");
    WriteU64Dec(failed);
    ConsoleWriteln(" FAILED");
}

void CmdReadelf(u32 argc, char** argv)
{
    if (argc < 2)
    {
        ConsoleWriteln("READELF: USAGE: READELF PATH");
        return;
    }
    ShellFileBody body;
    if (!body.Load("READELF", argv[1], kShellFileMax, ShellLookup::MountTable))
    {
        return;
    }
    const u32 n = body.Size();
    if (n < 64)
    {
        ConsoleWriteln("READELF: FILE TOO SMALL FOR AN ELF HEADER");
        return;
    }
    const u8* b = body.Data();
    if (!(b[0] == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F'))
    {
        ConsoleWriteln("READELF: NOT AN ELF FILE (BAD MAGIC)");
        return;
    }
    const u8 ei_class = b[4];
    const u8 ei_data = b[5];
    if (ei_class != 2)
    {
        ConsoleWriteln("READELF: NOT ELF64 (ei_class != 2)");
        return;
    }
    if (ei_data != 1)
    {
        ConsoleWriteln("READELF: NOT LITTLE-ENDIAN (ei_data != 1)");
        return;
    }
    ConsoleWriteln("-- ELF HEADER --");
    ConsoleWrite("  CLASS:      ELF64\n");
    ConsoleWrite("  DATA:       LSB\n");
    ConsoleWrite("  VERSION:    ");
    WriteU64Dec(b[6]);
    ConsoleWriteChar('\n');
    ConsoleWrite("  OSABI:      ");
    WriteU64Dec(b[7]);
    ConsoleWriteChar('\n');
    const u16 e_type = LeU16(b + 16);
    ConsoleWrite("  TYPE:       ");
    WriteU64Hex(e_type, 4);
    ConsoleWrite("  (");
    ConsoleWrite(ElfTypeName(e_type));
    ConsoleWriteln(")");
    const u16 e_machine = LeU16(b + 18);
    ConsoleWrite("  MACHINE:    ");
    WriteU64Hex(e_machine, 4);
    ConsoleWrite("  (");
    ConsoleWrite(ElfMachineName(e_machine));
    ConsoleWriteln(")");
    const u64 e_entry = LeU64(b + 24);
    ConsoleWrite("  ENTRY:      ");
    WriteU64Hex(e_entry);
    ConsoleWriteChar('\n');
    const u64 e_phoff = LeU64(b + 32);
    const u64 e_shoff = LeU64(b + 40);
    ConsoleWrite("  PHOFF:      ");
    WriteU64Dec(e_phoff);
    ConsoleWrite("   SHOFF: ");
    WriteU64Dec(e_shoff);
    ConsoleWriteChar('\n');
    const u16 e_phentsize = LeU16(b + 54);
    const u16 e_phnum = LeU16(b + 56);
    const u16 e_shentsize = LeU16(b + 58);
    const u16 e_shnum = LeU16(b + 60);
    ConsoleWrite("  PHDRS:      ");
    WriteU64Dec(e_phnum);
    ConsoleWrite(" x ");
    WriteU64Dec(e_phentsize);
    ConsoleWrite(" bytes");
    ConsoleWriteChar('\n');
    ConsoleWrite("  SHDRS:      ");
    WriteU64Dec(e_shnum);
    ConsoleWrite(" x ");
    WriteU64Dec(e_shentsize);
    ConsoleWrite(" bytes");
    ConsoleWriteChar('\n');

    if (e_phnum == 0 || e_phentsize < 56 || e_phoff == 0)
    {
        return;
    }
    ConsoleWriteln("-- PROGRAM HEADERS --");
    ConsoleWriteln("   TYPE       FLAGS  OFFSET           VADDR            FILESZ    MEMSZ     ALIGN");
    const u64 n64 = static_cast<u64>(n);
    for (u16 i = 0; i < e_phnum; ++i)
    {
        if (ShellStopRequested())
        {
            return;
        }
        const u64 step = static_cast<u64>(i) * static_cast<u64>(e_phentsize);
        if (e_phoff > n64 || step > n64 - e_phoff)
        {
            ConsoleWriteln("  <TRUNCATED>");
            break;
        }
        const u64 off = e_phoff + step;
        if (n64 - off < 56u)
        {
            ConsoleWriteln("  <TRUNCATED>");
            break;
        }
        const u8* p = b + off;
        const u32 p_type = LeU32(p + 0);
        const u32 p_flags = LeU32(p + 4);
        const u64 p_offset = LeU64(p + 8);
        const u64 p_vaddr = LeU64(p + 16);
        const u64 p_filesz = LeU64(p + 32);
        const u64 p_memsz = LeU64(p + 40);
        const u64 p_align = LeU64(p + 48);
        ConsoleWrite("  ");
        const char* tn = ElfPtypeName(p_type);
        ConsoleWrite(tn);
        for (u32 k = 0; k < 12; ++k)
        {
            if (tn[k] == '\0')
            {
                for (u32 j = k; j < 12; ++j)
                    ConsoleWriteChar(' ');
                break;
            }
        }
        ConsoleWriteChar((p_flags & 4) ? 'R' : '-');
        ConsoleWriteChar((p_flags & 2) ? 'W' : '-');
        ConsoleWriteChar((p_flags & 1) ? 'X' : '-');
        ConsoleWrite("    ");
        WriteU64Hex(p_offset);
        ConsoleWrite(" ");
        WriteU64Hex(p_vaddr);
        ConsoleWrite(" ");
        WriteU64Hex(p_filesz, 8);
        ConsoleWrite("  ");
        WriteU64Hex(p_memsz, 8);
        ConsoleWrite("  ");
        WriteU64Hex(p_align, 5);
        ConsoleWriteChar('\n');
    }
}

// ---------------------------------------------------------------
// pe-triage — Win32 PE first-run import report.
//
// Reads `Process::win32_iat_misses[]`, the table the PE loader
// populates with every IAT entry that couldn't bind to a real
// stub. With no args, walks every live task with an owning
// process and prints the table for any that have entries — i.e.
// every Win32 PE the kernel has spawned this boot whose import
// surface still has gaps. With a numeric pid, prints just that
// process. The data is the same signal the [win32-miss] runtime
// trampoline emits per call, batched at load-time so the report
// is available BEFORE the PE actually invokes a missing import.
// ---------------------------------------------------------------
namespace
{
// Caller holds ScopedProcessRuntimeAccess. The miss ledger is inline and
// loader-published, but the admission requirement makes triage semantics
// explicitly live-runtime-only and excludes an Exiting teardown race.
void PrintProcessTriage(const duetos::core::Process* p, u64 pid)
{
    ConsoleWrite("[pe-triage] pid=");
    WriteU64Dec(pid);
    ConsoleWrite(" name=");
    ConsoleWrite((p->name != nullptr && p->name[0] != '\0') ? p->name : "(unnamed)");
    ConsoleWrite(" imports-missing=");
    WriteU64Dec(p->win32_iat_miss_count);
    ConsoleWriteChar('\n');
    for (u64 i = 0; i < p->win32_iat_miss_count; ++i)
    {
        ConsoleWrite("  slot=");
        WriteU64Hex(p->win32_iat_misses[i].slot_va);
        ConsoleWrite("  fn=\"");
        // `name` is now an owned inline array, never null — an empty
        // first byte is what "no name recorded" looks like.
        ConsoleWrite(p->win32_iat_misses[i].name[0] != '\0' ? p->win32_iat_misses[i].name : "(unmapped)");
        ConsoleWriteln("\"");
    }
}

// SchedEnumerate visitor cookie — dedupes by pid (one process can
// own several tasks) and forwards each unique process to the
// printer. 64 slots is enough for any plausible PE count under v0;
// any pid past that is silently dropped.
struct TriageCookie
{
    static constexpr u32 kSeenCap = 64;
    u64 seen[kSeenCap];
    u32 seen_count;
    u32 reported;
};

bool TriageSeen(TriageCookie* c, u64 pid)
{
    for (u32 i = 0; i < c->seen_count; ++i)
    {
        if (c->seen[i] == pid)
            return true;
    }
    if (c->seen_count < TriageCookie::kSeenCap)
        c->seen[c->seen_count++] = pid;
    return false;
}
} // namespace

void CmdPeTriage(u32 argc, char** argv)
{
    if (argc >= 2)
    {
        u64 pid = 0;
        bool ok = false;
        for (const char* s = argv[1]; *s != '\0'; ++s)
        {
            if (*s < '0' || *s > '9' || !AccumulateDigit(&pid, 10, static_cast<u64>(*s - '0'), ~0ull))
            {
                ok = false;
                break;
            }
            ok = true;
        }
        if (!ok)
        {
            ConsoleWriteln("PE-TRIAGE: USAGE: PE-TRIAGE [PID]");
            return;
        }
        duetos::core::ScopedProcessRef process_ref(duetos::sched::SchedFindProcessByPidRetained(pid));
        duetos::core::Process* p = process_ref.Get();
        if (p == nullptr)
        {
            ConsoleWrite("PE-TRIAGE: NO SUCH PID: ");
            WriteU64Dec(pid);
            ConsoleWriteChar('\n');
            return;
        }
        duetos::core::ScopedProcessRuntimeAccess runtime_access(p);
        if (!runtime_access)
        {
            ConsoleWrite("PE-TRIAGE: PID EXITING: ");
            WriteU64Dec(pid);
            ConsoleWriteChar('\n');
            return;
        }
        PrintProcessTriage(p, pid);
        return;
    }

    TriageCookie cookie{};
    duetos::sched::SchedEnumerate(
        [](const duetos::sched::SchedTaskInfo& info, void* ck)
        {
            auto* c = static_cast<TriageCookie*>(ck);
            if (!info.has_process || info.owner_pid == 0)
                return;
            (void)TriageSeen(c, info.owner_pid);
        },
        &cookie);
    // SchedEnumerate invokes its callback under g_sched_lock. Resolve and
    // print only after that snapshot walk has returned: retained lookup
    // re-enters the scheduler and console output may block.
    for (u32 i = 0; i < cookie.seen_count; ++i)
    {
        const u64 pid = cookie.seen[i];
        duetos::core::ScopedProcessRef process_ref(duetos::sched::SchedFindProcessByPidRetained(pid));
        duetos::core::Process* p = process_ref.Get();
        if (p == nullptr)
            continue;
        duetos::core::ScopedProcessRuntimeAccess runtime_access(p);
        if (!runtime_access || p->win32_iat_miss_count == 0)
            continue;
        PrintProcessTriage(p, pid);
        ++cookie.reported;
    }
    if (cookie.reported == 0)
        ConsoleWriteln("PE-TRIAGE: NO WIN32 PES WITH UNRESOLVED IMPORTS");
}

} // namespace duetos::core::shell::internal
