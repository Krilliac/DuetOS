/*
 * DuetOS — kernel shell: tab completion.
 *
 * Sibling TU of shell.cpp. Implements the Tab key handler that
 * either completes a command name (when nothing has been typed
 * yet, no whitespace in the buffer) or completes an absolute
 * path argument (when the line is "<known-path-cmd> <partial>").
 *
 * The completer reads a snapshot of the live edit buffer (g_input + g_len) +
 * the canonical command list (kCommandSet) + the ramfs / tmpfs
 * directory listings. On a single match it extends the line via
 * ExtendLine; on multiple matches it prints the candidate list,
 * re-issues the prompt, and re-echoes the typed prefix so the
 * user can keep typing.
 *
 * Public entry point (declared in shell.h):
 *   - ShellTabComplete()    — wired to the Tab key in main.cpp.
 *
 * Everything else is anonymous-namespace TU-private — nothing
 * outside this file calls into ExtendLine / NamePrefixMatch /
 * CompleteCommandName / CompletePath, and we keep that property
 * by hiding them behind the unnamed namespace.
 */

#include "shell/shell.h"

#include "crypto/wipe.h"
#include "drivers/video/console.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "shell/shell_internal.h"

namespace duetos::core
{

using namespace shell::internal;

namespace
{

using duetos::drivers::video::ConsoleWrite;
using duetos::drivers::video::ConsoleWriteChar;
using duetos::drivers::video::ConsoleWriteln;

// The completer works on a private copy of the live line taken under
// g_input_lock at Tab time (`line`, `len`): matching walks the VFS and
// writes the console, neither of which may run under a spinlock, and
// another task (the COM1 pump) can edit the live line meanwhile.
//
// Extend the edit buffer with the tail of `text` starting at
// offset `from`, optionally followed by a single `trailer`
// character. Echoes each byte to the console. Caps at kInputMax
// silently. Used by both command-name and path completion.
// `expected_len` is the line length the completion was computed for:
// if the live line changed length since the snapshot, the completion
// no longer fits it and nothing is appended.
void ExtendLine(const char* text, u32 from, char trailer, u32 expected_len)
{
    u32 text_len = 0;
    while (text[text_len] != '\0')
    {
        ++text_len;
    }
    if (from > text_len)
    {
        return;
    }
    char added[kInputMax];
    u32 added_len = 0;
    {
        duetos::sync::SpinLockGuard input_guard(g_input_lock);
        u32 i = g_len;
        if (i != expected_len || i >= kInputMax)
        {
            return;
        }
        while (text[from] != '\0' && i + 1 < kInputMax)
        {
            g_input[i] = text[from];
            added[added_len++] = text[from];
            ++i;
            ++from;
        }
        if (trailer != '\0' && i + 1 < kInputMax)
        {
            g_input[i] = trailer;
            added[added_len++] = trailer;
            ++i;
        }
        g_input[i] = '\0';
        g_len = i;
    }
    for (u32 k = 0; k < added_len; ++k)
    {
        ConsoleWriteChar(added[k]);
    }
}

// True iff `name` starts with the first `plen` bytes of `prefix`
// (or `plen == 0`, in which case everything matches).
bool NamePrefixMatch(const char* name, const char* prefix, u32 plen)
{
    for (u32 i = 0; i < plen; ++i)
    {
        if (name[i] == '\0' || name[i] != prefix[i])
        {
            return false;
        }
    }
    return true;
}

void CompleteCommandName(const char* line, u32 len)
{
    const u32 kCmdCount = kCommandCount;

    const char* match = nullptr;
    u32 match_count = 0;
    for (u32 i = 0; i < kCmdCount; ++i)
    {
        if (StrStartsWith(kCommandSet[i].name, line))
        {
            match = kCommandSet[i].name;
            ++match_count;
        }
    }
    if (match_count == 0)
    {
        return;
    }
    if (match_count == 1)
    {
        ExtendLine(match, len, ' ', len);
        return;
    }
    ConsoleWriteChar('\n');
    for (u32 i = 0; i < kCmdCount; ++i)
    {
        if (StrStartsWith(kCommandSet[i].name, line))
        {
            ConsoleWrite("  ");
            ConsoleWriteln(kCommandSet[i].name);
        }
    }
    Prompt();
    ShellEchoInputMasked();
}

// Walk-time candidate record used by the path completer. A
// candidate is either a ramfs node (borrowed pointer) or a
// tmpfs slot (name + isdir=false). We decouple from the
// backing storage so /tmp entries and static entries can
// both be matched in the same sweep.
struct CompleteCandidate
{
    const char* name;
    bool is_dir;
};

// Cap matches what a human can usefully scan and matches
// kTmpFsSlotCount + a handful of static entries.
constexpr u32 kCompleteMax = 24;

struct CompleteCollector
{
    CompleteCandidate items[kCompleteMax];
    char owned_names[kCompleteMax][duetos::fs::kTmpFsNameMax];
    u32 count;
    const char* leaf;
    u32 leaf_len;
};

// Complete an absolute path in the tail of the edit buffer. The
// `partial_start` argument is the index into `line` (the Tab-time
// snapshot, `len` bytes) where the path begins (first char AFTER the
// separating whitespace).
// Leading character MUST be '/' for v0 — relative-path support
// lands with a CWD concept.
void CompletePath(const char* line, u32 len, u32 partial_start)
{
    if (partial_start >= len)
    {
        return;
    }
    const u32 partial_len = len - partial_start;
    if (line[partial_start] != '/')
    {
        return;
    }
    u32 last_slash = 0;
    for (u32 i = 0; i < partial_len; ++i)
    {
        if (line[partial_start + i] == '/')
        {
            last_slash = i;
        }
    }
    char parent_buf[96];
    if (last_slash == 0)
    {
        parent_buf[0] = '/';
        parent_buf[1] = '\0';
    }
    else
    {
        u32 j = 0;
        for (; j < last_slash && j + 1 < sizeof(parent_buf); ++j)
        {
            parent_buf[j] = line[partial_start + j];
        }
        parent_buf[j] = '\0';
    }

    const char* leaf = &line[partial_start + last_slash + 1];
    const u32 leaf_len = partial_len - last_slash - 1;

    // Don't value-init the whole struct — `col{}` on a 400-
    // byte local emits a memset call, which doesn't exist in
    // this freestanding environment. Only `count` needs to
    // start at 0; `items[]` entries are written before read.
    CompleteCollector col;
    col.count = 0;
    col.leaf = leaf;
    col.leaf_len = leaf_len;

    // Populate candidates from the appropriate backing. /tmp is
    // the writable tier; everything else is the static ramfs;
    // root additionally surfaces a synthetic "tmp/" entry so
    // Tab at / yields both worlds.
    if (StrEq(parent_buf, "/tmp"))
    {
        auto cb = [](const char* name, u32 /*len*/, void* cookie)
        {
            auto* c = static_cast<CompleteCollector*>(cookie);
            if (c->count >= kCompleteMax)
                return;
            if (!NamePrefixMatch(name, c->leaf, c->leaf_len))
                return;
            // TmpFsEnumerate passes pointers into its local stack snapshot:
            // copy each candidate into owned storage before it returns.
            char* dst = c->owned_names[c->count];
            u32 n = 0;
            for (; n + 1u < duetos::fs::kTmpFsNameMax && name[n] != '\0'; ++n)
            {
                dst[n] = name[n];
            }
            dst[n] = '\0';
            c->items[c->count].name = dst;
            c->items[c->count].is_dir = false;
            ++c->count;
        };
        duetos::fs::TmpFsEnumerate(cb, &col);
    }
    else
    {
        const auto* root = duetos::fs::RamfsTrustedRoot();
        const auto* parent = duetos::fs::VfsLookup(root, parent_buf, sizeof(parent_buf));
        if (parent == nullptr || parent->type != duetos::fs::RamfsNodeType::kDir || parent->children == nullptr)
        {
            return;
        }
        for (u32 i = 0; parent->children[i] != nullptr && col.count < kCompleteMax; ++i)
        {
            const auto* c = parent->children[i];
            if (!NamePrefixMatch(c->name, leaf, leaf_len))
                continue;
            col.items[col.count].name = c->name;
            col.items[col.count].is_dir = (c->type == duetos::fs::RamfsNodeType::kDir);
            ++col.count;
        }
        // Root also offers "tmp/" as a completion target — the
        // tmpfs mount point isn't a static ramfs child.
        if (StrEq(parent_buf, "/"))
        {
            const char* synth = "tmp";
            if (NamePrefixMatch(synth, leaf, leaf_len) && col.count < kCompleteMax)
            {
                col.items[col.count].name = synth;
                col.items[col.count].is_dir = true;
                ++col.count;
            }
        }
    }

    if (col.count == 0)
    {
        return;
    }
    if (col.count == 1)
    {
        const char trailer = col.items[0].is_dir ? '/' : ' ';
        ExtendLine(col.items[0].name, leaf_len, trailer, len);
        return;
    }
    ConsoleWriteChar('\n');
    for (u32 i = 0; i < col.count; ++i)
    {
        ConsoleWrite("  ");
        ConsoleWrite(col.items[i].name);
        if (col.items[i].is_dir)
        {
            ConsoleWriteln("/");
        }
        else
        {
            ConsoleWriteChar('\n');
        }
    }
    Prompt();
    ShellEchoInputMasked();
}

} // namespace

void ShellTabComplete()
{
    // Remote mark (L07) for the whole completion, opened outside g_input_lock
    // (ShellRemoteEditBegin takes the auth ledger lock).
    ShellRemoteEditScope remote_edit;
    // Private NUL-terminated copy of the live line; see ExtendLine.
    char line[kInputMax];
    duetos::crypto::ScopeWipe line_wipe(line, sizeof(line)); // the line may carry a secret argument
    u32 len = 0;
    {
        duetos::sync::SpinLockGuard input_guard(g_input_lock);
        len = (g_len < kInputMax) ? g_len : kInputMax - 1u;
        for (u32 i = 0; i < len; ++i)
        {
            line[i] = g_input[i];
        }
    }
    line[len] = '\0';
    if (len == 0)
    {
        return;
    }

    // GAP: completion splits on whitespace only; inside an open quote it
    // completes the text after the last blank, not the quoted argument -
    // revisit when completion adopts the ShellTokenize rules.
    // Split the buffer at the FIRST whitespace. If there isn't
    // one, this is command-name completion. Otherwise the first
    // token is a command name and we complete the last token as
    // a path — but only for commands that take a path.
    u32 first_ws = 0;
    bool has_ws = false;
    for (u32 i = 0; i < len; ++i)
    {
        if (line[i] == ' ' || line[i] == '\t')
        {
            first_ws = i;
            has_ws = true;
            break;
        }
    }
    if (!has_ws)
    {
        CompleteCommandName(line, len);
        return;
    }

    // Find the LAST whitespace so we know where the last token
    // begins. That's the token we're completing.
    u32 last_ws = first_ws;
    for (u32 i = first_ws + 1; i < len; ++i)
    {
        if (line[i] == ' ' || line[i] == '\t')
        {
            last_ws = i;
        }
    }

    // Temporarily terminate the first token so StrEq can read it.
    const char saved = line[first_ws];
    line[first_ws] = '\0';
    const bool path_cmd =
        StrEq(line, "ls") || StrEq(line, "cat") || StrEq(line, "touch") || StrEq(line, "rm") || StrEq(line, "cp") ||
        StrEq(line, "mv") || StrEq(line, "wc") || StrEq(line, "head") || StrEq(line, "tail") || StrEq(line, "source") ||
        StrEq(line, ".") || StrEq(line, "grep") || StrEq(line, "sort") || StrEq(line, "uniq") ||
        StrEq(line, "readelf") || StrEq(line, "hexdump") || StrEq(line, "stat") || StrEq(line, "tac") ||
        StrEq(line, "nl") || StrEq(line, "rev") || StrEq(line, "checksum") || StrEq(line, "basename") ||
        StrEq(line, "dirname") || StrEq(line, "du") || StrEq(line, "mkdir") || StrEq(line, "rmdir") ||
        StrEq(line, "truncate") || StrEq(line, "realpath") || StrEq(line, "exec") || StrEq(line, "linuxexec") ||
        StrEq(line, "peexec") || StrEq(line, "unzip") || StrEq(line, "sha256sum") || StrEq(line, "shasum") ||
        StrEq(line, "base64") || StrEq(line, "xxd") || StrEq(line, "crc32") || StrEq(line, "cmp") ||
        StrEq(line, "tee") || StrEq(line, "script");
    line[first_ws] = saved;

    if (path_cmd)
    {
        CompletePath(line, len, last_ws + 1);
    }
}

} // namespace duetos::core
