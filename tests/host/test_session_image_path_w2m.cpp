/*
 * Hosted test for SessionImagePathValid (kernel/core/session_restore.h),
 * wave-2 lane w2m.
 *
 * ImageViewCurrentName returns the volume path ("/PICS/A.BMP") of an image
 * opened from a subdirectory, and session save writes it to
 * `imageview.last=`. Restore only accepted bare names, so it dropped the
 * saved path (or, before the path fix, picked a same-named root image).
 * Restore now accepts a validated volume path and ImageViewSelectByName
 * resolves it. Validation must still refuse traversal and odd bytes.
 */

#include "core/session_restore.h"
#include "host_test_helper.h"

#include <string>

namespace
{

using duetos::core::kSessionMaxImageNameLen;
using duetos::core::SessionImageNameValid;
using duetos::core::SessionImagePathValid;

void TestAcceptsSavedSubdirectoryPaths()
{
    EXPECT_TRUE(SessionImagePathValid("/PICS/A.BMP"));
    EXPECT_TRUE(SessionImagePathValid("/A.BMP"));
    EXPECT_TRUE(SessionImagePathValid("/IVDROPSB/IVDROP.BMP"));
    EXPECT_TRUE(SessionImagePathValid("/a/b/c/shot_0001.tga"));
    EXPECT_TRUE(SessionImagePathValid("/.hidden/A.BMP")); // dot-prefixed name, not "." / ".."
    // The bare-name validator still refuses every path.
    EXPECT_FALSE(SessionImageNameValid("/PICS/A.BMP"));
}

void TestRefusesMalformedPaths()
{
    EXPECT_FALSE(SessionImagePathValid(nullptr));
    EXPECT_FALSE(SessionImagePathValid(""));
    EXPECT_FALSE(SessionImagePathValid("A.BMP"));
    EXPECT_FALSE(SessionImagePathValid("/"));
    EXPECT_FALSE(SessionImagePathValid("/PICS/"));
    EXPECT_FALSE(SessionImagePathValid("//A.BMP"));
    EXPECT_FALSE(SessionImagePathValid("/../A.BMP"));
    EXPECT_FALSE(SessionImagePathValid("/PICS/../A.BMP"));
    EXPECT_FALSE(SessionImagePathValid("/PICS/./A.BMP"));
    EXPECT_FALSE(SessionImagePathValid("/C:/A.BMP"));
    EXPECT_FALSE(SessionImagePathValid("/A\\B.BMP"));
    EXPECT_FALSE(SessionImagePathValid("/bad\x01.BMP"));
    EXPECT_FALSE(SessionImagePathValid("/bad\x7f.BMP"));
}

void TestLengthBound()
{
    // Same bound as a bare name: strictly shorter than kSessionMaxImageNameLen.
    const std::string fits = "/" + std::string(kSessionMaxImageNameLen - 2u, 'A');
    const std::string too_long = "/" + std::string(kSessionMaxImageNameLen - 1u, 'A');
    EXPECT_TRUE(SessionImagePathValid(fits.c_str()));
    EXPECT_FALSE(SessionImagePathValid(too_long.c_str()));
}

} // namespace

int main()
{
    TestAcceptsSavedSubdirectoryPaths();
    TestRefusesMalformedPaths();
    TestLengthBound();
    return ::duetos_host_test::finish_main("session_image_path_w2m");
}
