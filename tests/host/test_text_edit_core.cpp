// Tests for the single-line text editing core the Browser address bar uses
// (kernel/apps/text_edit_core.h; item appux-01-browser-omnibox-editing).

#include "apps/text_edit_core.h"
#include "host_test_helper.h"

#include <cstring>
#include <string>

namespace
{

using duetos::u32;
using duetos::apps::LineEdit;

constexpr u32 kFieldBytes = 32;

struct Field
{
    char buf[kFieldBytes] = {};
    LineEdit e;

    explicit Field(const char* initial = "", u32 cap = kFieldBytes)
    {
        std::strncpy(buf, initial, kFieldBytes - 1);
        e.Attach(buf, cap);
    }

    void Type(const char* s)
    {
        for (; *s != '\0'; ++s)
            e.Insert(*s);
    }

    std::string Text() const { return std::string(buf); }
};

// The discovery item's own case: fix a typo near the start of the line
// without erasing the rest.
void TestCaretInsertInTheMiddle()
{
    Field f;
    f.Type("gogle.com");
    f.e.MoveHome(false);
    f.e.MoveRight(false);
    f.e.MoveRight(false);
    EXPECT_TRUE(f.e.Insert('o'));
    EXPECT_TRUE(f.Text() == "google.com");
    EXPECT_EQ(f.e.caret, 3u);
    EXPECT_EQ(f.e.len, 10u);
    EXPECT_FALSE(f.e.HasSelection());
}

void TestBackspaceAndDeleteAtCaret()
{
    Field f("abcdef");
    f.e.MoveTo(3, false);
    EXPECT_TRUE(f.e.Backspace()); // removes 'c'
    EXPECT_TRUE(f.Text() == "abdef");
    EXPECT_EQ(f.e.caret, 2u);
    EXPECT_TRUE(f.e.DeleteForward()); // removes 'd'
    EXPECT_TRUE(f.Text() == "abef");
    EXPECT_EQ(f.e.caret, 2u);

    f.e.MoveHome(false);
    EXPECT_FALSE(f.e.Backspace()); // nothing left of the caret
    f.e.MoveEnd(false);
    EXPECT_FALSE(f.e.DeleteForward()); // nothing right of it
    EXPECT_TRUE(f.Text() == "abef");
}

void TestHomeEndAndEdges()
{
    Field f("abc");
    EXPECT_EQ(f.e.caret, 3u); // Attach leaves the caret at the end
    f.e.MoveRight(false);
    EXPECT_EQ(f.e.caret, 3u);
    f.e.MoveHome(false);
    EXPECT_EQ(f.e.caret, 0u);
    f.e.MoveLeft(false);
    EXPECT_EQ(f.e.caret, 0u);
    f.e.MoveEnd(false);
    EXPECT_EQ(f.e.caret, 3u);
}

void TestShiftSelection()
{
    Field f("example.com");
    f.e.MoveHome(false);
    for (int i = 0; i < 7; ++i)
        f.e.MoveRight(true); // Shift+Right x7 selects "example"
    EXPECT_TRUE(f.e.HasSelection());
    EXPECT_EQ(f.e.SelStart(), 0u);
    EXPECT_EQ(f.e.SelEnd(), 7u);

    char out[16];
    EXPECT_EQ(f.e.CopySelection(out, sizeof(out)), 7u);
    EXPECT_TRUE(std::strcmp(out, "example") == 0);

    // Selecting backwards gives the same range.
    f.e.MoveEnd(false);
    f.e.MoveHome(true); // Shift+Home
    EXPECT_EQ(f.e.SelStart(), 0u);
    EXPECT_EQ(f.e.SelEnd(), 11u);

    // A plain arrow collapses the selection to the edge it points at.
    f.e.MoveLeft(false);
    EXPECT_FALSE(f.e.HasSelection());
    EXPECT_EQ(f.e.caret, 0u);
    f.e.SelectAll();
    f.e.MoveRight(false);
    EXPECT_FALSE(f.e.HasSelection());
    EXPECT_EQ(f.e.caret, 11u);
}

// The live defect: a new address typed over the old one must replace it,
// not be appended ("https://example.comen.wikipedia.org").
void TestSelectAllThenTypeReplaces()
{
    Field f("https://example.com");
    f.e.SelectAll();
    f.Type("en.wikipedia.org");
    EXPECT_TRUE(f.Text() == "en.wikipedia.org");
    EXPECT_EQ(f.e.caret, 16u);
    EXPECT_FALSE(f.e.HasSelection());
}

void TestSelectionDeleteAndCut()
{
    Field f("one two three");
    f.e.MoveTo(4, false);
    f.e.MoveTo(8, true); // "two "
    char cut[8];
    EXPECT_EQ(f.e.CopySelection(cut, sizeof(cut)), 4u);
    EXPECT_TRUE(f.e.DeleteSelection());
    EXPECT_TRUE(std::strcmp(cut, "two ") == 0);
    EXPECT_TRUE(f.Text() == "one three");
    EXPECT_EQ(f.e.caret, 4u);

    f.e.SelectAll();
    EXPECT_TRUE(f.e.Backspace()); // Backspace on a selection removes it all
    EXPECT_TRUE(f.Text().empty());
    EXPECT_EQ(f.e.len, 0u);

    // Nothing selected: nothing to copy, nothing to delete.
    char none[4] = {'x', 0, 0, 0};
    EXPECT_EQ(f.e.CopySelection(none, sizeof(none)), 0u);
    EXPECT_EQ(none[0], '\0');
    EXPECT_FALSE(f.e.DeleteSelection());
}

void TestPasteAtCaretAndOverSelection()
{
    Field f("ab");
    f.e.MoveTo(1, false);
    EXPECT_EQ(f.e.InsertText("XYZ", 3), 3u);
    EXPECT_TRUE(f.Text() == "aXYZb");
    EXPECT_EQ(f.e.caret, 4u);

    f.e.MoveTo(1, false);
    f.e.MoveTo(4, true);
    EXPECT_EQ(f.e.InsertText("-", 1), 1u);
    EXPECT_TRUE(f.Text() == "a-b");
}

// A pasted address often carries a trailing newline or a tab; none of it may
// reach the buffer, and a paste of only such bytes must not eat the selection.
void TestPasteDropsControlAndNonAscii()
{
    Field f;
    const char dirty[] = "duet\r\nos\t.\x01org\xC3\xA9";
    EXPECT_EQ(f.e.InsertText(dirty, static_cast<u32>(sizeof(dirty) - 1)), 10u);
    EXPECT_TRUE(f.Text() == "duetos.org");

    f.e.SelectAll();
    EXPECT_EQ(f.e.InsertText("\r\n", 2), 0u);
    EXPECT_TRUE(f.Text() == "duetos.org");
    EXPECT_TRUE(f.e.HasSelection());
    EXPECT_FALSE(f.e.Insert('\n'));
}

void TestBoundedByCapacity()
{
    Field f("", 8); // 7 characters + NUL
    f.Type("0123456789");
    EXPECT_TRUE(f.Text() == "0123456");
    EXPECT_EQ(f.e.len, 7u);
    EXPECT_FALSE(f.e.Insert('x'));
    EXPECT_EQ(f.buf[7], '\0');
    EXPECT_EQ(f.buf[8], '\0'); // nothing written past the borrowed capacity

    // A paste is cut to the room left, in the middle of the text too.
    f.e.MoveTo(2, false);
    f.e.MoveTo(5, true); // frees 3
    EXPECT_EQ(f.e.InsertText("abcdefgh", 8), 3u);
    EXPECT_TRUE(f.Text() == "01abc56");
    EXPECT_EQ(f.buf[8], '\0');
}

// The owner replaces the text (a navigation commits a new URL): stale indices
// are pulled back inside it.
void TestClampAfterOwnerRewrite()
{
    Field f("a-long-address");
    f.e.SelectAll();
    f.e.first = 9;
    std::strcpy(f.buf, "ab");
    f.e.len = 2;
    f.e.Clamp();
    EXPECT_EQ(f.e.caret, 2u);
    EXPECT_EQ(f.e.anchor, 0u);
    EXPECT_EQ(f.e.first, 2u);
    f.e.ScrollToCaret(10);
    EXPECT_EQ(f.e.first, 0u);

    LineEdit none;
    none.Clamp(); // no buffer: must not write anywhere
    EXPECT_EQ(none.len, 0u);
    EXPECT_FALSE(none.Insert('a'));
    EXPECT_FALSE(none.Backspace());
}

void TestScrollKeepsCaretVisible()
{
    Field f("0123456789abcdefghij"); // 20 characters, field shows 8 cells
    f.e.ScrollToCaret(8);
    EXPECT_EQ(f.e.first, 13u); // caret 20 in the last cell: 20 - 7
    f.e.MoveHome(false);
    f.e.ScrollToCaret(8);
    EXPECT_EQ(f.e.first, 0u);
    f.e.MoveTo(9, false);
    f.e.ScrollToCaret(8);
    EXPECT_EQ(f.e.first, 2u);
    EXPECT_TRUE(f.e.caret >= f.e.first && f.e.caret - f.e.first <= 7u);

    // Deleting at the end pulls earlier text back instead of leaving a gap.
    f.e.MoveEnd(false);
    f.e.ScrollToCaret(8);
    for (int i = 0; i < 10; ++i)
        f.e.Backspace();
    f.e.ScrollToCaret(8);
    EXPECT_EQ(f.e.first, 3u); // 10 characters left, 7 visible before the caret

    // A click maps a cell back to a caret index, never past the end.
    EXPECT_EQ(f.e.IndexAtCell(2), 5u);
    EXPECT_EQ(f.e.IndexAtCell(500), 10u);

    f.e.ScrollToCaret(0);
    EXPECT_EQ(f.e.first, 0u);
}

} // namespace

int main()
{
    TestCaretInsertInTheMiddle();
    TestBackspaceAndDeleteAtCaret();
    TestHomeEndAndEdges();
    TestShiftSelection();
    TestSelectAllThenTypeReplaces();
    TestSelectionDeleteAndCut();
    TestPasteAtCaretAndOverSelection();
    TestPasteDropsControlAndNonAscii();
    TestBoundedByCapacity();
    TestClampAfterOwnerRewrite();
    TestScrollKeepsCaretVisible();
    return ::duetos_host_test::finish_main("text_edit_core");
}
