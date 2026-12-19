// test_files_rename_validation.cpp — hosted ASan+UBSan unit tests for
// Files rename filename validation, policy gating (read-only / canary /
// persistence / directory / collision), scoped child path construction,
// and clickable breadcrumb parent segment parsing & hit-testing.

#include "host_test_helper.h"

#include "apps/files_filter.h"

#include <cstring>

using namespace duetos_host_test;
namespace ux = duetos::apps::ux;

using duetos::i32;
using duetos::u32;

int main()
{
    // 1. ValidateNewFilename — valid names.
    EXPECT_EQ(ux::ValidateNewFilename("HELLO.TXT"), ux::RenameRejectReason::Ok);
    EXPECT_EQ(ux::ValidateNewFilename("a"), ux::RenameRejectReason::Ok);
    EXPECT_EQ(ux::ValidateNewFilename("report-2026_v2.txt"), ux::RenameRejectReason::Ok);
    EXPECT_EQ(ux::ValidateNewFilename(".hidden"), ux::RenameRejectReason::Ok);

    char max_name[ux::kFilesNameMaxLen + 1]{};
    std::memset(max_name, 'a', ux::kFilesNameMaxLen);
    max_name[ux::kFilesNameMaxLen] = '\0';
    EXPECT_EQ(ux::ValidateNewFilename(max_name), ux::RenameRejectReason::Ok);

    // 2. ValidateNewFilename — rejected empty, dot/dotdot, separators, CTL, invalid, overflow.
    EXPECT_EQ(ux::ValidateNewFilename(nullptr), ux::RenameRejectReason::Empty);
    EXPECT_EQ(ux::ValidateNewFilename(""), ux::RenameRejectReason::Empty);
    EXPECT_EQ(ux::ValidateNewFilename("   "), ux::RenameRejectReason::Empty);

    EXPECT_EQ(ux::ValidateNewFilename("."), ux::RenameRejectReason::DotOrDotDot);
    EXPECT_EQ(ux::ValidateNewFilename(".."), ux::RenameRejectReason::DotOrDotDot);

    EXPECT_EQ(ux::ValidateNewFilename("a/b"), ux::RenameRejectReason::PathSeparator);
    EXPECT_EQ(ux::ValidateNewFilename("/root"), ux::RenameRejectReason::PathSeparator);
    EXPECT_EQ(ux::ValidateNewFilename("a\\b"), ux::RenameRejectReason::PathSeparator);
    EXPECT_EQ(ux::ValidateNewFilename("\\"), ux::RenameRejectReason::PathSeparator);

    EXPECT_EQ(ux::ValidateNewFilename("bad\nname"), ux::RenameRejectReason::ControlChar);
    EXPECT_EQ(ux::ValidateNewFilename("bad\rname"), ux::RenameRejectReason::ControlChar);
    EXPECT_EQ(ux::ValidateNewFilename("bad\tname"), ux::RenameRejectReason::ControlChar);
    EXPECT_EQ(ux::ValidateNewFilename("bad\x1Fname"), ux::RenameRejectReason::ControlChar);
    EXPECT_EQ(ux::ValidateNewFilename("bad\x7Fname"), ux::RenameRejectReason::ControlChar);
    EXPECT_EQ(ux::ValidateNewFilename("bad\x80name"), ux::RenameRejectReason::ControlChar);

    EXPECT_EQ(ux::ValidateNewFilename("a\"b"), ux::RenameRejectReason::InvalidChar);
    EXPECT_EQ(ux::ValidateNewFilename("a*b"), ux::RenameRejectReason::InvalidChar);
    EXPECT_EQ(ux::ValidateNewFilename("a:b"), ux::RenameRejectReason::InvalidChar);
    EXPECT_EQ(ux::ValidateNewFilename("a<b"), ux::RenameRejectReason::InvalidChar);
    EXPECT_EQ(ux::ValidateNewFilename("a>b"), ux::RenameRejectReason::InvalidChar);
    EXPECT_EQ(ux::ValidateNewFilename("a?b"), ux::RenameRejectReason::InvalidChar);
    EXPECT_EQ(ux::ValidateNewFilename("a|b"), ux::RenameRejectReason::InvalidChar);

    EXPECT_EQ(ux::ValidateNewFilename(" lead.txt"), ux::RenameRejectReason::LeadingOrTrailingDotSpace);
    EXPECT_EQ(ux::ValidateNewFilename("trail.txt "), ux::RenameRejectReason::LeadingOrTrailingDotSpace);
    EXPECT_EQ(ux::ValidateNewFilename("trail."), ux::RenameRejectReason::LeadingOrTrailingDotSpace);

    char too_long[ux::kFilesNameMaxLen + 2]{};
    std::memset(too_long, 'b', ux::kFilesNameMaxLen + 1);
    too_long[ux::kFilesNameMaxLen + 1] = '\0';
    EXPECT_EQ(ux::ValidateNewFilename(too_long), ux::RenameRejectReason::TooLong);
    EXPECT_EQ(ux::ValidateNewFilename("a", 0U), ux::RenameRejectReason::TooLong);

    // 3. ValidateRenameRequest — policy, same-name, and collision gates.
    const char* siblings[] = {"HELLO.TXT", "NOTES.TXT", "SUBDIR"};
    EXPECT_EQ(ux::ValidateRenameRequest("HELLO.TXT", "RENAMED.TXT", siblings, 3U, true, false, false, false),
              ux::RenameRejectReason::ReadOnlyFs);
    EXPECT_EQ(ux::ValidateRenameRequest("SUBDIR", "SUB2", siblings, 3U, false, true, false, false),
              ux::RenameRejectReason::IsDirectory);
    EXPECT_EQ(ux::ValidateRenameRequest("HELLO.TXT", "HELLO.TXT.locked", siblings, 3U, false, false, true, false),
              ux::RenameRejectReason::CanaryBlocked);
    EXPECT_EQ(ux::ValidateRenameRequest("HELLO.TXT", "BOOT.INI", siblings, 3U, false, false, false, true),
              ux::RenameRejectReason::PersistenceBlocked);
    EXPECT_EQ(ux::ValidateRenameRequest("HELLO.TXT", "hello.txt", siblings, 3U, false, false, false, false),
              ux::RenameRejectReason::SameName);
    EXPECT_EQ(ux::ValidateRenameRequest("HELLO.TXT", "notes.txt", siblings, 3U, false, false, false, false),
              ux::RenameRejectReason::Collision);
    EXPECT_EQ(ux::ValidateRenameRequest("HELLO.TXT", "HIDDEN.TXT", siblings, 3U, false, false, false, false, true),
              ux::RenameRejectReason::Collision);
    EXPECT_EQ(ux::ValidateRenameRequest("HELLO.TXT", "FRESH.TXT", siblings, 3U, false, false, false, false, false),
              ux::RenameRejectReason::Ok);

    // 4. BuildScopedChildPath — root, nested, and fail-closed overflow.
    char path[64]{};
    EXPECT_TRUE(ux::BuildScopedChildPath(nullptr, 0U, "HELLO.TXT", path, sizeof(path)));
    EXPECT_EQ(std::strcmp(path, "/HELLO.TXT"), 0);

    const char* dirs[] = {"SUB", "NESTED"};
    EXPECT_TRUE(ux::BuildScopedChildPath(dirs, 2U, "FILE.TXT", path, sizeof(path)));
    EXPECT_EQ(std::strcmp(path, "/SUB/NESTED/FILE.TXT"), 0);

    char tiny[8]{};
    EXPECT_FALSE(ux::BuildScopedChildPath(dirs, 2U, "FILE.TXT", tiny, sizeof(tiny)));
    EXPECT_EQ(tiny[0], '\0');
    EXPECT_FALSE(ux::BuildScopedChildPath(dirs, 1U, "", path, sizeof(path)));
    EXPECT_FALSE(ux::BuildScopedChildPath(nullptr, 1U, "FILE.TXT", path, sizeof(path)));

    // 5. ParseCrumbSegments + HitTestCrumbSegments.
    ux::CrumbSegment segs[ux::kCrumbMaxSegments]{};
    EXPECT_EQ(ux::ParseCrumbSegments("DISK:/", segs, ux::kCrumbMaxSegments), u32(1));
    EXPECT_FALSE(segs[0].clickable);
    EXPECT_EQ(segs[0].target_depth, u32(0));

    const u32 n3 = ux::ParseCrumbSegments("DISK:/ALPHA/BETA/", segs, ux::kCrumbMaxSegments);
    EXPECT_EQ(n3, u32(3));
    EXPECT_TRUE(segs[0].clickable);
    EXPECT_EQ(segs[0].target_depth, u32(0));
    EXPECT_EQ(segs[0].len, u32(6)); // "DISK:/"
    EXPECT_TRUE(segs[1].clickable);
    EXPECT_EQ(segs[1].target_depth, u32(1));
    EXPECT_EQ(segs[1].len, u32(5)); // "ALPHA"
    EXPECT_FALSE(segs[2].clickable);
    EXPECT_EQ(segs[2].target_depth, u32(2));
    EXPECT_EQ(segs[2].len, u32(4)); // "BETA"

    segs[0].x0 = 10U;
    segs[0].x1 = 50U;
    segs[1].x0 = 50U;
    segs[1].x1 = 90U;
    segs[2].x0 = 98U;
    segs[2].x1 = 130U;
    EXPECT_EQ(ux::HitTestCrumbSegments(segs, n3, 25U), i32(0));
    EXPECT_EQ(ux::HitTestCrumbSegments(segs, n3, 70U), i32(1));
    EXPECT_EQ(ux::HitTestCrumbSegments(segs, n3, 110U), i32(-1)); // current leaf is not clickable
    EXPECT_EQ(ux::HitTestCrumbSegments(segs, n3, 5U), i32(-1));

    // 6. StrEqCi bounded-read safety on exact-sized non-NUL buffers (ASan guard).
    {
        const char exact_a[4] = {'a', 'b', 'c', 'd'};
        const char exact_b[4] = {'A', 'B', 'C', 'D'};
        EXPECT_FALSE(ux::StrEqCi(exact_a, exact_b, 4U));
        EXPECT_FALSE(ux::StrEqCi(exact_a, "abcd", 4U));
        EXPECT_TRUE(ux::StrEqCi("abcd", "ABCD", 5U));
        EXPECT_FALSE(ux::StrEqCi("abcd", "ABCD", 4U));
    }

    // 7. Diagnostic messages are non-empty for every enum value.
    for (duetos::u8 r = 0; r <= static_cast<duetos::u8>(ux::RenameRejectReason::PathOverflow); ++r)
    {
        const char* msg = ux::RenameRejectMessage(static_cast<ux::RenameRejectReason>(r));
        EXPECT_TRUE(msg != nullptr && msg[0] != '\0');
    }

    return ::duetos_host_test::finish_main("files_rename_validation");
}
