#pragma once

// Authorization and path-safety helpers for kernel shell file readers and
// base64 destination writes (Deep Pass FIX-dp-kshell: db:s37:02, gm:s38:01).
//
// Freestanding header included by shell_dispatch.cpp, shell_filesystem.cpp,
// and tests/host/test_shell_dp_kshell.cpp.

#include "drivers/video/console.h"
#include "shell/shell_internal.h"

namespace duetos::core::shell::internal
{

// True only during the one-shot pre-login boot seed window on the Local boot
// task (/etc/profile and ShellSelfTest). Permanently sealed by
// ShellConfigSealBootSeeds() before any login surface opens.
inline bool ShellIsBootSeedLine()
{
    const ShellLineView v = ShellCurrentLineView();
    return v.seed_window_open && v.line_is_local;
}

// True iff `path` names an internal per-chain builtin pipe file
// (`/tmp/__pipeDD__`, matching PipeFileName in shell_pipe.cpp). Public tmpfs
// APIs refuse to create names under `__pipe`, and TmpFsWritePrivate pins each
// slot to ShellChainKey(), so this cannot expose mounted files or another
// session's data.
inline bool ShellPathIsPrivatePipe(const char* path)
{
    if (path == nullptr)
        return false;
    const char* leaf = TmpLeaf(path);
    if (leaf == nullptr)
        return false;
    static constexpr char kPrefix[] = "__pipe";
    for (u32 i = 0; i < 6u; ++i)
    {
        if (leaf[i] != kPrefix[i])
            return false;
    }
    const bool d0 = (leaf[6] >= '0' && leaf[6] <= '9');
    const bool d1 = (leaf[7] >= '0' && leaf[7] <= '9');
    return d0 && d1 && leaf[8] == '_' && leaf[9] == '_' && leaf[10] == '\0';
}

// Enforce kCapFsRead for filesystem read commands outside the boot seed window.
inline bool ShellRequireFsRead(const char* cmd)
{
    if (ShellIsBootSeedLine())
        return true;
    return RequireCap(::duetos::core::kCapFsRead, cmd);
}

// Enforce kCapFsRead unless the command has an exact single-path invocation
// targeting the calling chain's private builtin pipe file (`/tmp/__pipeDD__`).
inline bool ShellRequireFsReadForSinglePath(const char* cmd, u32 argc, char** argv, u32 path_idx)
{
    if (ShellIsBootSeedLine())
        return true;
    if (argc == path_idx + 1u && argv != nullptr && argv[path_idx] != nullptr && ShellPathIsPrivatePipe(argv[path_idx]))
    {
        return true;
    }
    return RequireCap(::duetos::core::kCapFsRead, cmd);
}

// `head` / `tail` accept either `<path>` or `-N <path>`.
inline bool ShellRequireFsReadForHeadTail(const char* cmd, u32 argc, char** argv)
{
    if (ShellIsBootSeedLine())
        return true;
    if (argv != nullptr)
    {
        if (argc == 2u && argv[1] != nullptr && ShellPathIsPrivatePipe(argv[1]))
            return true;
        if (argc == 3u && argv[1] != nullptr && argv[1][0] == '-' && argv[2] != nullptr &&
            ShellPathIsPrivatePipe(argv[2]))
        {
            return true;
        }
    }
    return RequireCap(::duetos::core::kCapFsRead, cmd);
}

// `wc` accepts optional `-l`/`-w`/`-c` flags and one or more paths. Pipe-exempt
// only when at least one path is present and every path is a private pipe file.
inline bool ShellRequireFsReadForWc(u32 argc, char** argv)
{
    if (ShellIsBootSeedLine())
        return true;
    if (argv != nullptr && argc >= 2u)
    {
        u32 path_count = 0u;
        bool all_pipe = true;
        for (u32 i = 1u; i < argc; ++i)
        {
            if (argv[i] == nullptr)
            {
                all_pipe = false;
                break;
            }
            if (argv[i][0] == '-' && argv[i][1] != '\0')
                continue;
            ++path_count;
            if (!ShellPathIsPrivatePipe(argv[i]))
            {
                all_pipe = false;
                break;
            }
        }
        if (path_count > 0u && all_pipe)
            return true;
    }
    return RequireCap(::duetos::core::kCapFsRead, "WC");
}

// Validate a FAT32 destination path before mutating commands create parent
// directories or write files: non-empty, printable ASCII without control chars,
// backslash, colon, or `.` / `..` path components, and not bare `/`.
inline bool ShellFatDstPathValid(const char* path)
{
    if (path == nullptr || path[0] == '\0')
        return false;
    u32 len = 0u;
    u32 comp_start = 0u;
    bool has_component = false;
    for (; path[len] != '\0'; ++len)
    {
        if (len >= 255u)
            return false;
        const unsigned char ch = static_cast<unsigned char>(path[len]);
        if (ch < 0x20u || ch >= 0x7Fu || ch == '\\' || ch == ':')
            return false;
        if (ch == '/')
        {
            const u32 clen = len - comp_start;
            if (clen > 0u)
            {
                if ((clen == 1u && path[comp_start] == '.') ||
                    (clen == 2u && path[comp_start] == '.' && path[comp_start + 1u] == '.'))
                {
                    return false;
                }
                has_component = true;
            }
            comp_start = len + 1u;
        }
    }
    const u32 tail_len = len - comp_start;
    if (tail_len > 0u)
    {
        if ((tail_len == 1u && path[comp_start] == '.') ||
            (tail_len == 2u && path[comp_start] == '.' && path[comp_start + 1u] == '.'))
        {
            return false;
        }
        has_component = true;
    }
    return has_component;
}

// Authorization and destination-path gate for `base64 [-d] <src> [<dst>]`
// (gm:s38:01, db:s37:02). Runs in Dispatch() before CmdBase64():
//   - When <dst> is present (FAT32 volume-0 write + MkdirParents): requires
//     RequireAdmin("BASE64") and a valid destination path.
//   - When <dst> is absent (console encode/decode): requires kCapFsRead unless
//     reading a private builtin pipe file or running in the boot seed window.
inline bool ShellBase64Authorize(u32 argc, char** argv)
{
    if (argc < 2u || argv == nullptr)
        return true; // usage-only form
    u32 arg = 1u;
    if (argv[1] != nullptr && argv[1][0] == '-' && argv[1][1] == 'd' && argv[1][2] == '\0')
    {
        ++arg;
        if (arg >= argc)
            return true; // usage-only form
    }
    const char* src_path = argv[arg];
    const char* dst_path = (arg + 1u < argc) ? argv[arg + 1u] : nullptr;
    if (dst_path != nullptr)
    {
        if (!RequireAdmin("BASE64"))
            return false;
        if (!ShellFatDstPathValid(dst_path))
        {
            ShellSetExit(2);
            duetos::drivers::video::ConsoleWriteln("BASE64: INVALID DESTINATION PATH");
            return false;
        }
        return true;
    }
    if (ShellIsBootSeedLine())
        return true;
    if (src_path != nullptr && ShellPathIsPrivatePipe(src_path))
        return true;
    return RequireCap(::duetos::core::kCapFsRead, "BASE64");
}

} // namespace duetos::core::shell::internal
