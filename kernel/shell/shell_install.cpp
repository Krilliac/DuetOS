/*
 * DuetOS - kernel shell: `install`, the disk installer's front end.
 *
 *   install                      list the disks, ask which one, ask for
 *                                `ERASE <name>`, then install
 *   install NAME                 the same without the list
 *   install NAME|HANDLE INSTALL  one line, for scripts and the boot smoke
 *   flags: --duetfs --replace --replace-media --layout-only
 *
 * Which disk may be erased is fs/installer_plan.h's rule, the wording is
 * fs/installer_report_text.h's, the erase itself fs/installer.cpp's. This file
 * holds the two pieces of state in between:
 *
 *  - The open question (g_prompt, under the leaf g_prompt_lock). The answer is
 *    the next top-level line of the SAME input line (security/auth.h
 *    AuthChannel), console session and auth session that asked, within
 *    kPromptTicks; every other line is an ordinary command. One wrong answer
 *    cancels. The question pins the disk's block generation.
 *  - The running install (g_job, owned by whoever set g_job_busy). It runs on
 *    a kernel task of its own, so the keyboard and the desktop keep working.
 *    That task carries over exactly the authority the line had: it binds its
 *    input channel to the line's, and installer::Install re-checks the live
 *    admin session, its generation and that channel right before it takes the
 *    write grant (which block.cpp binds to this task).
 *
 * Context: task. No lock is held across console output, I/O or the install.
 */

#include "shell/shell_internal.h"

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "drivers/video/console.h"
#include "fs/installer.h"
#include "fs/installer_report_text.h"
#include "fs/system_volume.h"
#include "sched/sched.h"
#include "security/auth.h"
#include "sync/spinlock.h"

namespace duetos::core::shell::internal
{

namespace
{

namespace storage = duetos::drivers::storage;
namespace video = duetos::drivers::video;
namespace inst = duetos::fs::installer;
using video::ConsoleWrite;
using video::ConsoleWriteln;

struct InstallFlags
{
    bool duetfs;
    bool replace;
    bool replace_media;
    bool layout_only;
};

struct InstallPrompt
{
    bool open;
    bool confirm; // false: waiting for a disk name; true: for `ERASE <name>`
    AuthChannel line;
    video::ConsoleSessionId console;
    u64 session; // AuthSessionSnapshot::generation
    u64 deadline;
    InstallFlags flags;
    u32 handle;
    u32 generation;
    char name[24];
};

struct InstallJob
{
    AuthChannel line;
    video::ConsoleSessionId console;
    u64 session;
    InstallFlags flags;
    u32 handle;
    u32 generation;
    char name[24];
    inst::ProgressPacer pace;
};

constexpr u64 kPromptTicks = 12000; // 2 min at 100 Hz

constinit duetos::sync::SpinLock g_prompt_lock{};
constinit InstallPrompt g_prompt{};
constinit u32 g_job_busy = 0; // 1 while g_job belongs to a running install
constinit InstallJob g_job{};

AuthChannel ThisLine()
{
    return duetos::core::AuthTaskChannelOr(duetos::sched::CurrentTaskId(), AuthChannel::Local);
}

void CopyName(char (&out)[24], const char* name)
{
    inst::PlanText(out, sizeof(out)).Add(name);
}

bool InstallRunning()
{
    return __atomic_load_n(&g_job_busy, __ATOMIC_ACQUIRE) != 0u;
}

inst::TargetDisk Describe(u32 handle)
{
    inst::TargetDisk d{};
    duetos::fs::SystemVolumeStoragePassScope pass; // steady GPT registry
    inst::DescribeTarget(handle, &d);
    return d;
}

// A line from the installing task. The person may be typing: overwrite the
// prompt, then draw it and their half-typed line again below.
void AsyncLine(const char* text)
{
    char line[inst::kPlanTextMax];
    inst::PlanText(line, sizeof(line)).Add("\r").Add(text).PadTo(64);
    video::ConsoleWriteSessionln(g_job.console, line);
    if (video::ConsoleActiveSession() == g_job.console)
    {
        Prompt();
        ShellEchoInputMasked();
    }
}

void OnProgress(void*, inst::InstallStep step, u64 done, u64 total)
{
    const u64 now = duetos::sched::SchedNowTicks();
    if (g_job.pace.LineDue(step, now))
    {
        char text[inst::kPlanTextMax];
        inst::ProgressText(step, done, total, text, sizeof(text));
        AsyncLine(text);
        // Release builds log no INFO and a desktop boot has no console mirror:
        // this is the serial record a smoke or a remote operator can follow.
        char serial[inst::kPlanTextMax + 16];
        inst::PlanText(serial, sizeof(serial)).Add("[install] ").Add(text).Add("\n");
        duetos::arch::SerialWrite(serial);
    }
    const u64 rest = g_job.pace.RestDue(now);
    if (rest != 0)
    {
        duetos::sched::SchedSleepTicks(rest);
        g_job.pace.Rested(duetos::sched::SchedNowTicks());
    }
}

void InstallTask(void*)
{
    // Let the command that started this print its prompt first.
    duetos::sched::SchedSleepTicks(10);
    const u64 task = duetos::sched::CurrentTaskId();
    inst::Status st = inst::Status::NotAuthorized;
    inst::Report report{};
    if (duetos::core::AuthTaskChannelBind(task, g_job.line))
    {
        inst::InstallOptions opt{};
        opt.layout_only = g_job.flags.layout_only;
        opt.replace_mounted = g_job.flags.replace;
        opt.replace_media = g_job.flags.replace_media;
        opt.expected_generation = g_job.generation;
        opt.expected_session = g_job.session;
        opt.progress = &OnProgress;
        g_job.pace.Rested(duetos::sched::SchedNowTicks());
        st = inst::InstallWithArtifacts(g_job.handle, g_job.flags.duetfs, nullptr, &report, &opt);
        duetos::core::AuthTaskChannelUnbind(task);
    }
    char text[inst::kPlanTextMax];
    if (st == inst::Status::Ok)
    {
        AsyncLine(inst::ReportHeadline(report));
        for (u32 i = 0; i < inst::kReportDetailLines; ++i)
        {
            inst::ReportDetail(report, g_job.flags.duetfs, g_job.name, i, text, sizeof(text));
            AsyncLine(text);
        }
        duetos::arch::SerialWrite(inst::ReportStartsAlone(report) ? "[install] complete, disk starts alone\n"
                                                                  : "[install] complete, layout only\n");
    }
    else
    {
        inst::PlanText(text, sizeof(text)).Add("Install failed: ").Add(inst::FailureText(st));
        AsyncLine(text);
        AsyncLine(inst::StatusLeavesDiskErased(st)
                      ? "The disk was already erased and will not start. Run install again."
                      : "Nothing on the disk was changed.");
        inst::PlanText(text, sizeof(text)).Add("[install] failed: ").Add(inst::StatusName(st)).Add("\n");
        duetos::arch::SerialWrite(text);
    }
    __atomic_store_n(&g_job_busy, 0u, __ATOMIC_RELEASE);
}

// `d` passed CheckTarget and the erase was confirmed on this line.
void StartInstall(u32 handle, u32 generation, const char* name, u64 session, const InstallFlags& flags)
{
    u32 idle = 0;
    if (!__atomic_compare_exchange_n(&g_job_busy, &idle, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
    {
        ShellSetExit(1);
        ConsoleWriteln("An install is already running.");
        return;
    }
    g_job = InstallJob{};
    g_job.line = ThisLine();
    g_job.console = video::ConsoleActiveSession();
    g_job.session = session;
    g_job.flags = flags;
    g_job.handle = handle;
    g_job.generation = generation;
    CopyName(g_job.name, name);
    ConsoleWrite("Installing DuetOS on ");
    ConsoleWrite(name);
    ConsoleWriteln(". Do not switch off; you can keep using the computer.");
    if (!duetos::sched::SchedCreate(&InstallTask, nullptr, "installer").created)
    {
        __atomic_store_n(&g_job_busy, 0u, __ATOMIC_RELEASE);
        ShellSetExit(1);
        ConsoleWriteln("Install failed: not enough memory. Nothing on the disk was changed.");
    }
}

inst::TargetProblem Check(const inst::TargetDisk& d, const InstallFlags& flags)
{
    return inst::CheckTarget(d, inst::kMinInstallSectors, {flags.replace, flags.replace_media});
}

// The same for the mount points an install needs, whatever the disk.
bool MountPointsFree(u32 disk, const InstallFlags& flags)
{
    inst::Status st;
    {
        duetos::fs::SystemVolumeStoragePassScope pass;
        st = inst::CheckMountPoints(disk, flags.replace);
    }
    if (st == inst::Status::Ok)
        return true;
    ShellSetExit(1);
    ConsoleWrite("Cannot install: ");
    ConsoleWriteln(inst::FailureText(st));
    return false;
}

// Says why and returns false when `d` may not be erased with these flags.
bool TargetAllowed(const inst::TargetDisk& d, const InstallFlags& flags)
{
    const inst::TargetProblem p = Check(d, flags);
    if (p == inst::TargetProblem::None)
        return MountPointsFree(d.handle, flags);
    char why[inst::kPlanTextMax];
    inst::ProblemText(d, p, inst::kMinInstallSectors, why, sizeof(why));
    ShellSetExit(1);
    ConsoleWrite("Cannot install on ");
    ConsoleWrite(d.name[0] != '\0' ? d.name : "that disk");
    ConsoleWrite(": ");
    ConsoleWriteln(why);
    return false;
}

void OpenPrompt(InstallPrompt next)
{
    next.open = true;
    next.line = ThisLine();
    next.console = video::ConsoleActiveSession();
    next.deadline = duetos::sched::SchedNowTicks() + kPromptTicks;
    duetos::sync::SpinLockGuard guard(g_prompt_lock);
    g_prompt = next;
}

void AskToErase(const inst::TargetDisk& d, u64 session, const InstallFlags& flags)
{
    char text[inst::kPlanTextMax];
    char on_disk[inst::kPlanTextMax];
    inst::ContentsText(d, on_disk, sizeof(on_disk));
    inst::PlanText(text, sizeof(text)).Add(d.name).Add(", ").AddSize(d.Bytes()).Add(", ").Add(on_disk);
    ConsoleWriteln(text);
    ConsoleWriteln("Everything on this disk will be erased. There is no way back.");
    ConsoleWrite("To go on, type  ERASE ");
    ConsoleWrite(d.name);
    ConsoleWriteln("  (anything else cancels)");
    InstallPrompt next{};
    next.confirm = true;
    next.session = session;
    next.flags = flags;
    next.handle = d.handle;
    next.generation = d.generation;
    CopyName(next.name, d.name);
    OpenPrompt(next);
}

// Live device called `name`; two of one name are refused rather than guessed.
bool FindByName(const char* name, u32* out)
{
    u32 hits = 0;
    for (u32 i = 0; i < storage::BlockDeviceCount(); ++i)
    {
        if (storage::BlockDeviceIsAlive(i) && StrEq(storage::BlockDeviceName(i), name))
        {
            *out = i;
            ++hits;
        }
    }
    return hits == 1;
}

// Returns how many disks can be chosen with these flags.
u32 ListDisks(const InstallFlags& flags)
{
    ConsoleWriteln("  DISK        SIZE        CONTENTS");
    u32 offered = 0;
    for (u32 pass = 0; pass < 2; ++pass)
    {
        bool header = false;
        for (u32 i = 0; i < storage::BlockDeviceCount(); ++i)
        {
            if (!storage::BlockDeviceIsAlive(i))
                continue;
            const inst::TargetDisk d = Describe(i);
            if (!inst::IsListed(d))
                continue;
            const bool ok = Check(d, flags) == inst::TargetProblem::None;
            if (ok != (pass == 0))
                continue;
            if (ok)
                ++offered;
            else if (!header)
                ConsoleWriteln("Not available:");
            header = true;
            char row[inst::kPlanTextMax];
            inst::TargetRowText(d, inst::kMinInstallSectors, row, sizeof(row));
            ConsoleWriteln(row);
        }
        if (pass == 0 && offered == 0)
            ConsoleWriteln("  (no disk here can take DuetOS)");
    }
    return offered;
}

char* Trim(char* s)
{
    while (*s == ' ')
        ++s;
    u32 n = 0;
    while (s[n] != '\0')
        ++n;
    while (n != 0 && s[n - 1] == ' ')
        s[--n] = '\0';
    return s;
}

} // namespace

bool ShellInstallTakeLine(const char* line)
{
    const AuthChannel channel = ThisLine();
    const video::ConsoleSessionId console = video::ConsoleActiveSession();
    InstallPrompt p{};
    {
        // One claim: two lines can never both answer the same question.
        duetos::sync::SpinLockGuard guard(g_prompt_lock);
        if (!g_prompt.open || g_prompt.line != channel || g_prompt.console != console)
            return false; // someone else's line: the question stays open for its owner
        p = g_prompt;
        g_prompt.open = false;
    }
    if (duetos::core::AuthCurrentSession().generation != p.session || duetos::sched::SchedNowTicks() > p.deadline)
        return false; // stale: this line is an ordinary command
    if (!RequireAdmin("INSTALL"))
        return true;
    if (p.confirm)
    {
        if (inst::IsEraseConfirmation(line, p.name))
            StartInstall(p.handle, p.generation, p.name, p.session, p.flags);
        else
            ConsoleWriteln("Install cancelled. Nothing was changed.");
        return true;
    }
    char answer[kInputMax];
    inst::PlanText(answer, sizeof(answer)).Add(line);
    const char* name = Trim(answer);
    u32 handle = 0;
    if (*name == '\0')
    {
        ConsoleWriteln("Install cancelled. Nothing was changed.");
    }
    else if (!FindByName(name, &handle))
    {
        ConsoleWrite("There is no disk called ");
        ConsoleWrite(name);
        ConsoleWriteln(". Install cancelled, nothing was changed.");
    }
    else
    {
        const inst::TargetDisk d = Describe(handle);
        if (TargetAllowed(d, p.flags))
            AskToErase(d, p.session, p.flags);
    }
    return true;
}

void CmdInstall(u32 argc, char** argv)
{
    if (!RequireAdmin("INSTALL"))
        return;
    InstallFlags flags{};
    const char* words[2] = {nullptr, nullptr};
    u32 word_count = 0;
    bool usage = argv == nullptr;
    for (u32 i = 1; !usage && i < argc; ++i)
    {
        if (StrEq(argv[i], "--duetfs"))
            flags.duetfs = true;
        else if (StrEq(argv[i], "--replace"))
            flags.replace = true;
        else if (StrEq(argv[i], "--replace-media"))
            flags.replace_media = true;
        else if (StrEq(argv[i], "--layout-only"))
            flags.layout_only = true;
        else if (argv[i][0] == '-' || word_count == 2)
            usage = true;
        else
            words[word_count++] = argv[i];
    }
    if (usage || (word_count == 2 && !StrEq(words[1], "INSTALL")))
    {
        ShellSetExit(2);
        ConsoleWriteln("usage: install [DISK] [flags]          asks before it erases");
        ConsoleWriteln("       install DISK INSTALL [flags]    erases without asking");
        ConsoleWriteln("  DISK             name or hex handle from `lsblk`");
        ConsoleWriteln("  --duetfs         DuetFS system partition instead of FAT32");
        ConsoleWriteln("  --replace        erase a disk whose volumes are in use");
        ConsoleWriteln("  --replace-media  erase the DuetOS install stick itself");
        ConsoleWriteln("  --layout-only    partitions only when this build has no kernel to copy");
        return;
    }
    // The installer refuses every network shell; say so before asking.
    if (ThisLine() == AuthChannel::Remote)
    {
        ShellSetExit(1);
        ConsoleWriteln("install works only at this computer's own console, not over a remote shell.");
        return;
    }
    if (InstallRunning())
    {
        ShellSetExit(1);
        ConsoleWriteln("An install is already running.");
        return;
    }
    const inst::Status payload = inst::CheckPayload(nullptr);
    if (payload != inst::Status::Ok && !flags.layout_only)
    {
        ShellSetExit(1);
        ConsoleWrite("Cannot install: ");
        ConsoleWriteln(inst::FailureText(payload));
        return;
    }
    const u64 session = duetos::core::AuthCurrentSession().generation;
    if (word_count == 0)
    {
        if (ListDisks(flags) == 0)
        {
            ShellSetExit(1);
            return;
        }
        ConsoleWriteln("Install on which disk? Type its name, or press Enter to cancel.");
        InstallPrompt next{};
        next.session = session;
        next.flags = flags;
        OpenPrompt(next);
        return;
    }
    u32 handle = 0;
    if (!FindByName(words[0], &handle) && !inst::ParseHandleHex(words[0], &handle))
    {
        ShellSetExit(1);
        ConsoleWrite("There is no disk called ");
        ConsoleWrite(words[0]);
        ConsoleWriteln(". Type install to see the disks.");
        return;
    }
    const inst::TargetDisk d = Describe(handle);
    if (!TargetAllowed(d, flags))
        return;
    if (word_count == 2)
        StartInstall(d.handle, d.generation, d.name, session, flags);
    else
        AskToErase(d, session, flags);
}

} // namespace duetos::core::shell::internal
