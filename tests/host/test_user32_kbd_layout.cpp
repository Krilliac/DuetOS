// Hosted ASan + UBSan tests for userland/libs/user32/user32_kbd_layout.h:
// the layout-aware half of MapVirtualKey(Ex) (HKL -> kernel layout, scan
// code <-> VK, VK -> character) over the 264-byte Win32ExtKbdLayout record
// SYS_WIN32_EXT_OP op 8 returns. Fixtures are small hand-built US QWERTY,
// German QWERTZ and French AZERTY rows (PS/2 set-1 scan codes).

#include "host_test_helper.h"

#include "../../userland/libs/user32/user32_kbd_layout.h"

#include <cstring>

using namespace duetos_host_test;

namespace
{

void Put(User32KbdLayout& kl, unsigned scan, char lo, char up)
{
    kl.lower[scan] = static_cast<unsigned char>(lo);
    kl.upper[scan] = static_cast<unsigned char>(up);
}

// Shared rows: digits 0x02..0x0B, letters QWERTY 0x10.., punctuation.
User32KbdLayout MakeUs()
{
    User32KbdLayout kl;
    std::memset(&kl, 0, sizeof(kl));
    kl.layout_id = USER32_KL_US;
    kl.klid = 0x00000409u;
    const char* digits = "1234567890";
    const char* shifted = "!@#$%^&*()";
    for (unsigned i = 0; i < 10u; ++i)
        Put(kl, 0x02u + i, digits[i], shifted[i]);
    Put(kl, 0x0C, '-', '_');
    Put(kl, 0x0D, '=', '+');
    const char* row1 = "qwertyuiop";
    for (unsigned i = 0; i < 10u; ++i)
        Put(kl, 0x10u + i, row1[i], static_cast<char>(row1[i] - 'a' + 'A'));
    Put(kl, 0x1A, '[', '{');
    Put(kl, 0x1B, ']', '}');
    const char* row2 = "asdfghjkl";
    for (unsigned i = 0; i < 9u; ++i)
        Put(kl, 0x1Eu + i, row2[i], static_cast<char>(row2[i] - 'a' + 'A'));
    Put(kl, 0x27, ';', ':');
    Put(kl, 0x28, '\'', '"');
    Put(kl, 0x29, '`', '~');
    Put(kl, 0x2B, '\\', '|');
    const char* row3 = "zxcvbnm";
    for (unsigned i = 0; i < 7u; ++i)
        Put(kl, 0x2Cu + i, row3[i], static_cast<char>(row3[i] - 'a' + 'A'));
    Put(kl, 0x33, ',', '<');
    Put(kl, 0x34, '.', '>');
    Put(kl, 0x35, '/', '?');
    Put(kl, 0x39, ' ', ' ');
    return kl;
}

// QWERTZ: Y/Z swapped, '+' on 0x1B, '-' on 0x35.
User32KbdLayout MakeDe()
{
    User32KbdLayout kl = MakeUs();
    kl.layout_id = USER32_KL_DE;
    kl.klid = 0x00000407u;
    Put(kl, 0x15, 'z', 'Z');
    Put(kl, 0x2C, 'y', 'Y');
    Put(kl, 0x1B, '+', '*');
    Put(kl, 0x35, '-', '_');
    Put(kl, 0x0C, 0, '?'); // sharp-s: not ASCII in the kernel table
    Put(kl, 0x0D, 0, 0);   // acute dead key: not ASCII either
    return kl;
}

// AZERTY: top row is shifted-digit; A/Q and Z/W swapped.
User32KbdLayout MakeFr()
{
    User32KbdLayout kl = MakeUs();
    kl.layout_id = USER32_KL_FR;
    kl.klid = 0x0000040Cu;
    const char* lower = "&\0\"'(-\0_\0\0";
    const char* digits = "1234567890";
    for (unsigned i = 0; i < 10u; ++i)
        Put(kl, 0x02u + i, lower[i], digits[i]);
    Put(kl, 0x10, 'a', 'A');
    Put(kl, 0x11, 'z', 'Z');
    Put(kl, 0x1E, 'q', 'Q');
    Put(kl, 0x2C, 'w', 'W');
    return kl;
}

void TestHklMapping()
{
    EXPECT_EQ(user32_kl_layout_for_hkl(0x04090409u), USER32_KL_US);
    EXPECT_EQ(user32_kl_layout_for_hkl(0x00000409u), USER32_KL_US);
    EXPECT_EQ(user32_kl_layout_for_hkl(0x08090809u), USER32_KL_UK);
    EXPECT_EQ(user32_kl_layout_for_hkl(0x04070407u), USER32_KL_DE);
    EXPECT_EQ(user32_kl_layout_for_hkl(0x040C040Cu), USER32_KL_FR);
    // es-ES is the kernel's layout 6 (keymaps.h KeyboardLayout::ES, KLID 0000040A).
    EXPECT_EQ(USER32_KL_ES, 6);
    EXPECT_EQ(user32_kl_layout_for_hkl(0x040A040Au), USER32_KL_ES);
    EXPECT_EQ(user32_kl_layout_for_hkl(0x0000040Au), USER32_KL_ES);
    EXPECT_EQ(user32_kl_layout_for_hkl(0x0C0A0C0Au), USER32_KL_ES); // es-ES, modern sort
    EXPECT_EQ(user32_kl_layout_for_hkl(0xF0020409u), USER32_KL_DVORAK);
    EXPECT_EQ(user32_kl_layout_for_hkl(0x00010409u), USER32_KL_DVORAK);
    EXPECT_EQ(user32_kl_layout_for_hkl(0xA0000409u), USER32_KL_COLEMAK);
    EXPECT_EQ(user32_kl_layout_for_hkl(0x04110411u), USER32_KL_ACTIVE); // ja-JP: unmapped
    EXPECT_EQ(user32_kl_layout_for_hkl(0u), USER32_KL_ACTIVE);
    EXPECT_EQ(sizeof(User32KbdLayout), static_cast<size_t>(264u));
}

void TestUsScanVk()
{
    const User32KbdLayout us = MakeUs();
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x10), static_cast<unsigned>('Q'));
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x1E), static_cast<unsigned>('A'));
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x02), static_cast<unsigned>('1'));
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x0B), static_cast<unsigned>('0'));
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x27), 0xBAu); // ;
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x0D), 0xBBu); // =
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x33), 0xBCu); // ,
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x0C), 0xBDu); // -
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x34), 0xBEu); // .
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x35), 0xBFu); // /
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x29), 0xC0u); // `
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x1A), 0xDBu); // [
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x2B), 0xDCu); // backslash
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x1B), 0xDDu); // ]
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x28), 0xDEu); // '
    // Position-only / undefined keys and bounds.
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x39), 0u); // space is not layout-mapped
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0u), 0u);
    EXPECT_EQ(user32_kl_scan_to_vk(&us, USER32_KL_SCAN_MAX + 1u), 0u);
    EXPECT_EQ(user32_kl_scan_to_vk(&us, 0x7Fu), 0u);
    EXPECT_EQ(user32_kl_scan_to_vk(nullptr, 0x10), 0u);

    EXPECT_EQ(user32_kl_vk_to_scan(&us, 'Q'), 0x10u);
    EXPECT_EQ(user32_kl_vk_to_scan(&us, '1'), 0x02u);
    EXPECT_EQ(user32_kl_vk_to_scan(&us, 0xBAu), 0x27u);
    EXPECT_EQ(user32_kl_vk_to_scan(&us, 0x70u), 0u); // VK_F1: not a layout key
    EXPECT_EQ(user32_kl_vk_to_scan(&us, 0u), 0u);
    EXPECT_EQ(user32_kl_vk_to_scan(nullptr, 'Q'), 0u);

    EXPECT_EQ(user32_kl_vk_to_char(&us, 'Q'), static_cast<unsigned>('Q')); // uppercase per Win32
    EXPECT_EQ(user32_kl_vk_to_char(&us, '5'), static_cast<unsigned>('5'));
    EXPECT_EQ(user32_kl_vk_to_char(&us, 0xBFu), static_cast<unsigned>('/'));
    EXPECT_EQ(user32_kl_vk_to_char(&us, 0x70u), 0u);

    // Every defined key round-trips scan -> vk -> scan on US.
    for (unsigned scan = 1; scan <= USER32_KL_SCAN_MAX; ++scan)
    {
        const unsigned vk = user32_kl_scan_to_vk(&us, scan);
        if (vk != 0)
            EXPECT_EQ(user32_kl_vk_to_scan(&us, vk), scan);
    }
}

void TestQwertz()
{
    const User32KbdLayout de = MakeDe();
    EXPECT_EQ(user32_kl_scan_to_vk(&de, 0x15), static_cast<unsigned>('Z'));
    EXPECT_EQ(user32_kl_scan_to_vk(&de, 0x2C), static_cast<unsigned>('Y'));
    EXPECT_EQ(user32_kl_vk_to_scan(&de, 'Y'), 0x2Cu);
    EXPECT_EQ(user32_kl_vk_to_scan(&de, 'Z'), 0x15u);
    EXPECT_EQ(user32_kl_scan_to_vk(&de, 0x1B), 0xBBu); // '+' key -> VK_OEM_PLUS
    EXPECT_EQ(user32_kl_vk_to_char(&de, 0xBBu), static_cast<unsigned>('+'));
    EXPECT_EQ(user32_kl_scan_to_vk(&de, 0x0C), 0u); // non-ASCII key: not mapped
    EXPECT_EQ(user32_kl_vk_to_char(&de, 0xBDu), static_cast<unsigned>('-'));
    EXPECT_EQ(user32_kl_vk_to_scan(&de, 0xBDu), 0x35u);
}

void TestAzerty()
{
    const User32KbdLayout fr = MakeFr();
    // Shifted-digit top row still reads VK_1..VK_0.
    EXPECT_EQ(user32_kl_scan_to_vk(&fr, 0x02), static_cast<unsigned>('1'));
    EXPECT_EQ(user32_kl_scan_to_vk(&fr, 0x0B), static_cast<unsigned>('0'));
    EXPECT_EQ(user32_kl_vk_to_scan(&fr, '1'), 0x02u);
    EXPECT_EQ(user32_kl_vk_to_char(&fr, '1'), static_cast<unsigned>('&')); // unshifted char
    EXPECT_EQ(user32_kl_scan_to_vk(&fr, 0x10), static_cast<unsigned>('A'));
    EXPECT_EQ(user32_kl_vk_to_scan(&fr, 'A'), 0x10u);
    EXPECT_EQ(user32_kl_vk_to_scan(&fr, 'Q'), 0x1Eu);
    EXPECT_EQ(user32_kl_vk_to_scan(&fr, 'W'), 0x2Cu);
    // A VK the layout has no key for.
    User32KbdLayout empty;
    std::memset(&empty, 0, sizeof(empty));
    EXPECT_EQ(user32_kl_vk_to_char(&empty, 'A'), 0u);
    EXPECT_EQ(user32_kl_vk_to_char(&empty, '1'), 0u);
}

} // namespace

int main()
{
    TestHklMapping();
    TestUsScanVk();
    TestQwertz();
    TestAzerty();
    return finish_main("user32_kbd_layout");
}
