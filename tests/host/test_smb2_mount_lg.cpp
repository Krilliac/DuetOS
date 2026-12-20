// tests/host/test_smb2_mount_lg.cpp
//
// LG-netfs U8 (SMB2 half): the shell `mount -t smb2` form.
//   - The parser accepts `mount -t smb2 [-o ro|rw] //[domain;]user@a.b.c.d/share
//     <mount-point> <password>` and refuses malformed sources.
//   - Options come before operands: a -t / -o after the first operand is
//     refused, so the password is always word 5 or later.
//   - The password argument never echoes and the line never enters history:
//     the shell's secret masker (kernel/shell/shell_secret_line.h) covers the
//     password in every word order the parser accepts (checked exhaustively
//     over every arrangement of the option pairs and operands, and with the
//     -t flag typed as a `$NAME` the dispatcher substitutes).

#include "host_test_helper.h"

#include "fs/mount_request.h"
#include "shell/shell_secret_line.h"

#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::fs;
using duetos::core::kShellNoSecret;
using duetos::core::ShellLineHasSecret;
using duetos::core::ShellSecretArgsStart;

bool Parse(std::vector<const char*> args, MountRequest* out)
{
    return ParseMountRequest(static_cast<u32>(args.size()), args.data(), out);
}

// The typed line must be masked from (at or before) the password's first
// character, and must never be recorded in history.
void ExpectPasswordMasked(const char* line, const char* password)
{
    const char* at = std::strstr(line, password);
    EXPECT_TRUE(at != nullptr);
    if (at == nullptr)
    {
        return;
    }
    const u32 pw_off = static_cast<u32>(at - line);
    const u32 len = static_cast<u32>(std::strlen(line));
    const u32 start = ShellSecretArgsStart(line, len, nullptr);
    EXPECT_NE(start, kShellNoSecret);
    EXPECT_TRUE(start <= pw_off);
    // Prefix property: the first password character is already masked when
    // only the words before it (and their separator) have been typed.
    const u32 start_prefix = ShellSecretArgsStart(line, pw_off, nullptr);
    EXPECT_TRUE(start_prefix <= pw_off);
    EXPECT_TRUE(ShellLineHasSecret(line, nullptr));
}

void TestParserAcceptsSmb2()
{
    MountRequest r{};
    const char* pw = "S3cr3t!";
    EXPECT_TRUE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2/share", "/smb/share", pw}, &r));
    EXPECT_TRUE(r.kind == MountRequestKind::Attach);
    EXPECT_TRUE(r.type == FsType::Smb2);
    EXPECT_FALSE(r.read_write); // read-only unless asked
    EXPECT_STREQ(r.user, "alice");
    EXPECT_STREQ(r.domain, "");
    EXPECT_STREQ(r.share, "share");
    EXPECT_STREQ(r.mount_point, "/smb/share");
    EXPECT_EQ(r.server_ip[0], 10u);
    EXPECT_EQ(r.server_ip[1], 0u);
    EXPECT_EQ(r.server_ip[2], 2u);
    EXPECT_EQ(r.server_ip[3], 2u);
    EXPECT_TRUE(r.password == pw); // used in place, never copied

    EXPECT_TRUE(Parse({"mount", "-t", "smb2", "-o", "rw", "//CORP;bob@192.168.1.5/media", "/smb/media", "pw"}, &r));
    EXPECT_TRUE(r.read_write);
    EXPECT_STREQ(r.domain, "CORP");
    EXPECT_STREQ(r.user, "bob");
    EXPECT_STREQ(r.share, "media");
    EXPECT_EQ(r.server_ip[3], 5u);

    EXPECT_TRUE(Parse({"mount", "-o", "ro", "-t", "smb2", "//bob@192.168.1.5/media$", "/smb/media", "pw"}, &r));
    EXPECT_FALSE(r.read_write);
    EXPECT_STREQ(r.share, "media$");

    // Password length bound.
    std::string long_pw(kMountRequestMaxPasswordChars, 'p');
    EXPECT_TRUE(Parse({"mount", "-t", "smb2", "//a@10.0.2.2/s", "/smb/s", long_pw.c_str()}, &r));
    long_pw.push_back('p');
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//a@10.0.2.2/s", "/smb/s", long_pw.c_str()}, &r));
    // User / share length bounds (63 bytes each).
    std::string long_user(64, 'u');
    std::string src = "//" + long_user + "@10.0.2.2/s";
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", src.c_str(), "/smb/s", "pw"}, &r));
    std::string long_share(64, 's');
    src = "//a@10.0.2.2/" + long_share;
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", src.c_str(), "/smb/s", "pw"}, &r));
}

void TestParserRejectsSmb2()
{
    MountRequest r{};
    // No password (guest / anonymous sessions are refused by the client anyway).
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2/share", "/smb/share"}, &r));
    // No user.
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//10.0.2.2/share", "/smb/share", "pw"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//@10.0.2.2/share", "/smb/share", "pw"}, &r));
    // Empty domain before ';'.
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//;alice@10.0.2.2/share", "/smb/share", "pw"}, &r));
    // Missing leading "//".
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "alice@10.0.2.2/share", "/smb/share", "pw"}, &r));
    // Host names are not resolved here.
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@nas.example/share", "/smb/share", "pw"}, &r));
    // Bad IPv4.
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@10.0.2/share", "/smb/share", "pw"}, &r));
    // Share: missing, empty, nested, or with a backslash.
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2", "/smb/share", "pw"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2/", "/smb/share", "pw"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2/a/b", "/smb/share", "pw"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2/a\\b", "/smb/share", "pw"}, &r));
    // Two '@' (a password smuggled into the source).
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice:pw@x@10.0.2.2/share", "/smb/share", "pw"}, &r));
    // Too many positionals; relative mount point.
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2/share", "/smb/share", "pw", "x"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2/share", "smb/share", "pw"}, &r));
    // NFS and foreign volumes still take exactly two positionals.
    EXPECT_FALSE(Parse({"mount", "-t", "nfs", "10.0.2.2:/export", "/nfs/x", "pw"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "fat32", "3", "/mnt/usb", "pw"}, &r));
}

void TestPasswordNeverEchoes()
{
    ExpectPasswordMasked("mount -t smb2 //alice@10.0.2.2/share /smb/share S3cr3t!", "S3cr3t!");
    ExpectPasswordMasked("mount -t smb2 -o rw //CORP;bob@192.168.1.5/media /smb/media Pa55w0rd", "Pa55w0rd");
    ExpectPasswordMasked("mount -o ro -t smb2 //bob@192.168.1.5/media /smb/media Pa55w0rd", "Pa55w0rd");
    ExpectPasswordMasked("mount -o rw -t smb2 //bob@192.168.1.5/media /smb/media Pa55w0rd", "Pa55w0rd");
    // Behind a wrapper that re-dispatches the rest of the line.
    ExpectPasswordMasked("time mount -t smb2 //alice@10.0.2.2/share /smb/share S3cr3t!", "S3cr3t!");
    // Upper case verb (dispatch is case-insensitive for the masker's purposes).
    ExpectPasswordMasked("MOUNT -t smb2 //alice@10.0.2.2/share /smb/share S3cr3t!", "S3cr3t!");
}

void TestOptionsAfterOperandRejected()
{
    MountRequest r{};
    // An option after the first operand is refused (the reviewer's two leaks
    // and their -o variants), for every type.
    EXPECT_FALSE(Parse({"mount", "//alice@10.0.2.2/share", "/smb/share", "S3cr3t!", "-t", "smb2"}, &r));
    EXPECT_FALSE(Parse({"mount", "//alice@10.0.2.2/share", "-t", "smb2", "/smb/share", "S3cr3t!"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2/share", "-o", "rw", "/smb/share", "S3cr3t!"}, &r));
    EXPECT_FALSE(Parse({"mount", "-o", "rw", "//alice@10.0.2.2/share", "-t", "smb2", "/smb/share", "S3cr3t!"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2/share", "/smb/share", "-o", "ro", "S3cr3t!"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2/share", "/smb/share", "S3cr3t!", "-o", "ro"}, &r));
    EXPECT_FALSE(Parse({"mount", "10.0.2.2:/export", "/nfs/x", "-t", "nfs"}, &r));
    EXPECT_FALSE(Parse({"mount", "-t", "nfs", "10.0.2.2:/export", "/nfs/x", "-o", "rw"}, &r));
    EXPECT_FALSE(Parse({"mount", "3", "-t", "fat32", "/mnt/usb"}, &r));
    // Options first, in either order, still parse.
    EXPECT_TRUE(Parse({"mount", "-o", "rw", "-t", "nfs", "10.0.2.2:/export", "/nfs/x"}, &r));
    EXPECT_TRUE(r.read_write);
}

// Every arrangement of the option pairs and the three operands. Each one the
// parser accepts must mask the password from the echo and keep the line out
// of history; the only accepted arrangements are options-then-operands.
void TestEveryAcceptedOrderMasksPassword()
{
    const char* const pw = "S3cr3t!";
    for (int with_opts = 0; with_opts < 2; ++with_opts)
    {
        // Units: 0 = "-t smb2", 1 = "-o rw", 2 = source, 3 = mount point, 4 = password.
        std::vector<int> units = {0, 2, 3, 4};
        if (with_opts != 0)
        {
            units.push_back(1);
        }
        std::sort(units.begin(), units.end());
        u32 accepted = 0u;
        do
        {
            std::vector<const char*> argv = {"mount"};
            for (const int u : units)
            {
                switch (u)
                {
                case 0:
                    argv.push_back("-t");
                    argv.push_back("smb2");
                    break;
                case 1:
                    argv.push_back("-o");
                    argv.push_back("rw");
                    break;
                case 2:
                    argv.push_back("//alice@10.0.2.2/share");
                    break;
                case 3:
                    argv.push_back("/smb/share");
                    break;
                default:
                    argv.push_back(pw);
                    break;
                }
            }
            std::string line;
            for (const char* w : argv)
            {
                if (!line.empty())
                {
                    line.push_back(' ');
                }
                line += w;
            }
            MountRequest r{};
            if (!Parse(argv, &r))
            {
                continue;
            }
            ++accepted;
            EXPECT_TRUE(r.password == pw);
            ExpectPasswordMasked(line.c_str(), pw);
        } while (std::next_permutation(units.begin(), units.end()));
        // -t smb2 [-o rw] <src> <mp> <pw> and -o rw -t smb2 <src> <mp> <pw>.
        EXPECT_EQ(accepted, (with_opts != 0) ? 2u : 1u);
    }
}

// The dispatcher replaces a whole `$NAME` word with its env value (one word
// for one argv entry) before the handler parses it, so `mount $T smb2 ...`
// reaches the parser as `mount -t smb2 ...` while the echo sees `$T`.
const char* EnvLookup(const char* word, u32 len)
{
    if (len == 2u && word[0] == '$' && word[1] == 'T')
    {
        return "-t";
    }
    if (len == 2u && word[0] == '$' && word[1] == 'O')
    {
        return "-o";
    }
    return nullptr;
}

void TestEnvSubstitutedFlagStillMasked()
{
    MountRequest r{};
    EXPECT_TRUE(Parse({"mount", "-t", "smb2", "//alice@10.0.2.2/share", "/smb/share", "S3cr3t!"}, &r));
    const char* lines[] = {
        "mount $T smb2 //alice@10.0.2.2/share /smb/share S3cr3t!",
        "mount $O ro -t smb2 //alice@10.0.2.2/share /smb/share S3cr3t!",
        "mount $O ro $T smb2 //alice@10.0.2.2/share /smb/share S3cr3t!",
    };
    for (const char* line : lines)
    {
        ExpectPasswordMasked(line, "S3cr3t!");
        const u32 len = static_cast<u32>(std::strlen(line));
        const u32 pw_off = static_cast<u32>(std::strstr(line, "S3cr3t!") - line);
        EXPECT_TRUE(ShellSecretArgsStart(line, len, &EnvLookup) <= pw_off);
        EXPECT_TRUE(ShellSecretArgsStart(line, pw_off, &EnvLookup) <= pw_off);
        EXPECT_TRUE(ShellLineHasSecret(line, &EnvLookup));
    }
}

void TestNonSecretMountFormsStillEcho()
{
    // The read-only listing and the detach form carry no secret argument.
    const char* list = "mount";
    EXPECT_EQ(ShellSecretArgsStart(list, static_cast<u32>(std::strlen(list)), nullptr), kShellNoSecret);
    const char* detach = "mount -u /smb/share";
    EXPECT_EQ(ShellSecretArgsStart(detach, static_cast<u32>(std::strlen(detach)), nullptr), kShellNoSecret);
    // The NFS form without options has only five words: nothing is masked.
    const char* nfs = "mount -t nfs 10.0.2.2:/export /nfs/x";
    EXPECT_EQ(ShellSecretArgsStart(nfs, static_cast<u32>(std::strlen(nfs)), nullptr), kShellNoSecret);
}

} // namespace

int main()
{
    TestParserAcceptsSmb2();
    TestParserRejectsSmb2();
    TestPasswordNeverEchoes();
    TestOptionsAfterOperandRejected();
    TestEveryAcceptedOrderMasksPassword();
    TestEnvSubstitutedFlagStillMasked();
    TestNonSecretMountFormsStillEcho();
    return duetos_host_test::finish_main("smb2_mount_lg");
}
