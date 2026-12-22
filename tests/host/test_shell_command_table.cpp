/*
 * Hosted test for the kernel shell's command table
 * (kernel/shell/shell_command_table.h): the single source of `help`,
 * `help <group>`, `help <cmd>`, `help -k`, the `man` fallback, `which` /
 * `type` and tab completion.
 *
 * `help` used to be a hand-written text dump that had drifted from the
 * dispatcher: dozens of dispatched commands (wget, sha256sum, base64, dd,
 * mkfs, install, update, ...) had no help line at all. The table makes a
 * usage line a field of the command itself; this test pins the properties
 * the constexpr validator does not (unique names, no empty group, one
 * screen of groups) and that the once-undocumented commands have a row.
 * tools/test/test-shell-dispatch-commandset-contract.py pins the other
 * half: the rows and the Dispatch branches are the same set.
 */

#include "host_test_helper.h"
#include "shell/shell_command_table.h"
#include "util/types.h"

#include <cstring>
#include <set>
#include <string>

namespace
{

using duetos::u32;
using namespace duetos::core::shell::internal;

void TestValidatorAndUniqueNames()
{
    EXPECT_TRUE(ShellCommandTableValid());
    EXPECT_TRUE(kCommandCount >= 289u);
    std::set<std::string> seen;
    for (u32 i = 0; i < kCommandCount; ++i)
    {
        const bool fresh = seen.insert(kCommandSet[i].name).second;
        if (!fresh)
        {
            std::printf("duplicate command row: %s\n", kCommandSet[i].name);
        }
        EXPECT_TRUE(fresh);
    }
}

void TestRowsFitTheConsole()
{
    // The console is 80 columns; `help` prints "  <synopsis>" and, on the
    // same or the next line, the summary. Detail lines get a 6-column indent.
    for (u32 i = 0; i < kCommandCount; ++i)
    {
        const ShellCommandInfo& c = kCommandSet[i];
        const bool fits = std::strlen(c.synopsis) <= 76 && std::strlen(c.summary) <= 70;
        if (!fits)
        {
            std::printf("row too wide: %s\n", c.name);
        }
        EXPECT_TRUE(fits);
        for (const char* p = c.summary; *p != '\0'; ++p)
        {
            EXPECT_TRUE(*p != '\n');
        }
        if (c.detail == nullptr)
        {
            continue;
        }
        size_t run = 0;
        for (const char* p = c.detail;; ++p)
        {
            if (*p == '\n' || *p == '\0')
            {
                if (run > 72 || run == 0)
                {
                    std::printf("bad detail line in: %s\n", c.name);
                }
                EXPECT_TRUE(run > 0 && run <= 72);
                run = 0;
                if (*p == '\0')
                {
                    break;
                }
                continue;
            }
            ++run;
        }
    }
}

void TestGroups()
{
    // The bare `help` index prints one line per group plus five fixed
    // lines; it has to fit a 24-line screen.
    EXPECT_TRUE(kShellHelpGroupCount + 5u <= 24u);
    std::set<std::string> names;
    for (u32 g = 0; g < kShellHelpGroupCount; ++g)
    {
        const ShellHelpGroupInfo& info = kShellHelpGroups[g];
        EXPECT_TRUE(names.insert(info.name).second);
        EXPECT_TRUE(std::strlen(info.name) <= 11);
        EXPECT_TRUE(info.title != nullptr && info.title[0] != '\0');
        EXPECT_TRUE(ShellHelpGroupFind(info.name) == &info);
        EXPECT_TRUE(ShellCommandFind(info.name) == nullptr);
        u32 members = 0;
        for (u32 i = 0; i < kCommandCount; ++i)
        {
            members += kCommandSet[i].group == info.id ? 1u : 0u;
        }
        if (members == 0)
        {
            std::printf("empty help group: %s\n", info.name);
        }
        EXPECT_TRUE(members > 0u);
    }
    EXPECT_TRUE(ShellHelpGroupFind("nope") == nullptr);
    EXPECT_TRUE(ShellHelpGroupFind(nullptr) == nullptr);
}

void TestFind()
{
    const ShellCommandInfo* ls = ShellCommandFind("ls");
    EXPECT_TRUE(ls != nullptr);
    if (ls != nullptr)
    {
        EXPECT_STREQ(ls->name, "ls");
        EXPECT_TRUE(ls->group == ShellHelpGroup::Files);
    }
    EXPECT_TRUE(ShellCommandFind("l") == nullptr);
    EXPECT_TRUE(ShellCommandFind("lss") == nullptr);
    EXPECT_TRUE(ShellCommandFind("") == nullptr);
    EXPECT_TRUE(ShellCommandFind(nullptr) == nullptr);
    EXPECT_TRUE(ShellCommandFind("hunter2") == nullptr);
    EXPECT_TRUE(ShellCommandFind(".") != nullptr);
    EXPECT_TRUE(ShellCommandFind("mkfs.duetfs") != nullptr);
}

void TestOnceUndocumentedCommandsHaveUsage()
{
    // None of these appeared in the old `help` text.
    const char* const once_hidden[] = {
        "wget",     "curl",         "sha256sum",   "shasum",    "base64",  "xxd",      "tr",       "dd",
        "crc32",    "cmp",          "tee",         "unzip",     "fstrim",  "bootslot", "slotinfo", "pkg",
        "rdp",      "checkpoint",   "mkfs",        "install",   "update",  "firewall", "fwpolicy", "svc",
        "drshd",    "idlelock",     "elevate",     "roles",     "module",  "probe",    "tracer",   "bench",
        "loadtest", "selfthink",    "kpath",       "dfix",      "wrmsr",   "peek",     "poke",     "io",
        "vtop",     "fault-inject", "live-update", "livepatch", "console",
    };
    for (const char* name : once_hidden)
    {
        const ShellCommandInfo* c = ShellCommandFind(name);
        if (c == nullptr)
        {
            std::printf("no table row: %s\n", name);
        }
        EXPECT_TRUE(c != nullptr);
    }
    // Usage text the handlers accept and the old help never mentioned.
    const ShellCommandInfo* wget = ShellCommandFind("wget");
    EXPECT_TRUE(wget != nullptr && std::strstr(wget->synopsis, "URL") != nullptr);
    const ShellCommandInfo* sha = ShellCommandFind("sha256sum");
    EXPECT_TRUE(sha != nullptr && std::strstr(sha->summary, "SHA-256") != nullptr);
    const ShellCommandInfo* grep = ShellCommandFind("grep");
    EXPECT_TRUE(grep != nullptr && grep->group == ShellHelpGroup::Text);
    const ShellCommandInfo* passwd = ShellCommandFind("passwd");
    EXPECT_TRUE(passwd != nullptr && passwd->detail != nullptr && std::strstr(passwd->detail, "--force") != nullptr);
    const ShellCommandInfo* cpufreq = ShellCommandFind("cpufreq");
    EXPECT_TRUE(cpufreq != nullptr && cpufreq->detail != nullptr && std::strstr(cpufreq->detail, "epb") != nullptr);
    const ShellCommandInfo* bright = ShellCommandFind("brightness");
    EXPECT_TRUE(bright != nullptr && bright->detail != nullptr && std::strstr(bright->detail, "acpi") != nullptr);
    // Destructive storage commands say so in the one line a user reads.
    const ShellCommandInfo* mkfs = ShellCommandFind("mkfs");
    EXPECT_TRUE(mkfs != nullptr && std::strstr(mkfs->summary, "DESTRUCTIVE") != nullptr);
}

void TestGfxUsageMatchesDispatch()
{
    // `gfx stats` and `gfx recompose` are ungated (COM1 is never an admin line);
    // only bare `gfx` and `gfx reset` are admin, so the row must not mark the
    // whole command ADMIN.
    const ShellCommandInfo* gfx = ShellCommandFind("gfx");
    EXPECT_TRUE(gfx != nullptr);
    if (gfx == nullptr)
    {
        return;
    }
    EXPECT_TRUE(std::strstr(gfx->synopsis, "stats") != nullptr);
    EXPECT_TRUE(std::strstr(gfx->synopsis, "recompose [N]") != nullptr);
    EXPECT_TRUE(std::strstr(gfx->synopsis, "reset") != nullptr);
    EXPECT_TRUE(std::strstr(gfx->summary, "(ADMIN)") == nullptr);
    EXPECT_TRUE(std::strstr(gfx->summary, "ADMIN") != nullptr);
}

} // namespace

int main()
{
    TestValidatorAndUniqueNames();
    TestRowsFitTheConsole();
    TestGroups();
    TestFind();
    TestOnceUndocumentedCommandsHaveUsage();
    TestGfxUsageMatchesDispatch();
    return duetos_host_test::finish_main("shell_command_table");
}
