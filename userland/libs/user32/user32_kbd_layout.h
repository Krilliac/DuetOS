/*
 * userland/libs/user32/user32_kbd_layout.h
 *
 * Layout-aware half of MapVirtualKey / MapVirtualKeyEx. The kernel's
 * PS/2 / HID translators own the keyboard layouts; SYS_WIN32_EXT_OP op
 * 8 (KbdLayout) hands user32 the scancode -> ASCII tables of the active
 * layout, or of any layout the kernel supports, as a
 * User32KbdLayout record. These helpers turn those tables into the
 * Win32 VK <-> scan code <-> character relations for the keys whose
 * meaning a layout changes (letters, top-row digits and the OEM
 * punctuation keys); position-only keys (modifiers, F-keys, numpad,
 * navigation) keep the fixed US mapping in user32.c, which is what
 * every Windows layout does too.
 *
 * Freestanding, header-only, no state: host-testable as-is.
 */

#ifndef DUETOS_USER32_KBD_LAYOUT_H
#define DUETOS_USER32_KBD_LAYOUT_H

/* Kernel record (compat_ext_syscall.h Win32ExtKbdLayout, 264 bytes). */
typedef struct
{
    unsigned layout_id; /* drivers::input::KeyboardLayout */
    unsigned klid;      /* Win32 KLID, low word = LANGID */
    unsigned char lower[128];
    unsigned char upper[128];
} User32KbdLayout;

typedef char user32_kbd_layout_size_check[(sizeof(User32KbdLayout) == 264) ? 1 : -1];

#define USER32_KL_US 0u
#define USER32_KL_UK 1u
#define USER32_KL_DVORAK 2u
#define USER32_KL_DE 3u
#define USER32_KL_FR 4u
#define USER32_KL_COLEMAK 5u
#define USER32_KL_ES 6u
#define USER32_KL_ACTIVE 0xFFFFFFFFu

/* Highest PS/2 set-1 scan code a layout table can relocate (main block
 * through the 102nd key at 0x56). */
#define USER32_KL_SCAN_MAX 0x56u

/* Map a Win32 HKL / KLID to the kernel layout that implements it.
 * Returns USER32_KL_ACTIVE for "no explicit mapping" so the caller can
 * fall back to the kernel's active layout. The low word is the
 * LANGID; the device word distinguishes Dvorak (0xF002 / KLID
 * 0x00010409) and the custom Colemak KLID 0xA0000409. */
static inline unsigned user32_kl_layout_for_hkl(unsigned hkl)
{
    const unsigned lang = hkl & 0xFFFFu;
    const unsigned dev = hkl >> 16;
    if (hkl == 0xA0000409u)
        return USER32_KL_COLEMAK;
    if (lang == 0x0409u && (dev == 0xF002u || dev == 0x0001u))
        return USER32_KL_DVORAK;
    switch (lang)
    {
    case 0x0409u:
        return USER32_KL_US;
    case 0x0809u:
        return USER32_KL_UK;
    case 0x0407u:
        return USER32_KL_DE;
    case 0x040Cu:
        return USER32_KL_FR;
    case 0x040Au: /* es-ES, traditional sort */
    case 0x0C0Au: /* es-ES, modern sort */
        return USER32_KL_ES;
    default:
        return USER32_KL_ACTIVE;
    }
}

/* The VK a layout gives the key at `scan`, for the keys a layout can
 * move: a letter key reports VK_A..VK_Z of its unshifted letter, a key
 * whose unshifted or shifted character is a digit reports VK_0..VK_9
 * (so AZERTY's shifted-digit top row still reads VK_1..), and the OEM
 * punctuation keys report the US VK of their unshifted character.
 * Returns 0 for a scan code the table does not define. */
static inline unsigned user32_kl_scan_to_vk(const User32KbdLayout* kl, unsigned scan)
{
    if (kl == 0 || scan == 0 || scan > USER32_KL_SCAN_MAX)
        return 0;
    const unsigned lo = kl->lower[scan];
    const unsigned up = kl->upper[scan];
    if (lo >= 'a' && lo <= 'z')
        return lo - 'a' + 'A';
    if (lo >= '0' && lo <= '9')
        return lo;
    if (up >= '0' && up <= '9')
        return up;
    switch (lo)
    {
    case ';':
        return 0xBAu; /* VK_OEM_1 */
    case '=':
    case '+':         /* QWERTZ: the '+' key is VK_OEM_PLUS */
        return 0xBBu; /* VK_OEM_PLUS */
    case ',':
        return 0xBCu; /* VK_OEM_COMMA */
    case '-':
        return 0xBDu; /* VK_OEM_MINUS */
    case '.':
        return 0xBEu; /* VK_OEM_PERIOD */
    case '/':
        return 0xBFu; /* VK_OEM_2 */
    case '`':
        return 0xC0u; /* VK_OEM_3 */
    case '[':
        return 0xDBu; /* VK_OEM_4 */
    case '\\':
        return 0xDCu; /* VK_OEM_5 */
    case ']':
        return 0xDDu; /* VK_OEM_6 */
    case '\'':
        return 0xDEu; /* VK_OEM_7 */
    default:
        return 0;
    }
}

/* Inverse of user32_kl_scan_to_vk: the lowest scan code whose VK is
 * `vk`, or 0 when the layout has no such key. */
static inline unsigned user32_kl_vk_to_scan(const User32KbdLayout* kl, unsigned vk)
{
    if (kl == 0 || vk == 0)
        return 0;
    for (unsigned scan = 1; scan <= USER32_KL_SCAN_MAX; ++scan)
    {
        if (user32_kl_scan_to_vk(kl, scan) == vk)
            return scan;
    }
    return 0;
}

/* MAPVK_VK_TO_CHAR for a layout-mapped VK: letters report their
 * uppercase letter (Win32 documents uppercase), every other key its
 * unshifted character on this layout. Returns 0 when the layout has no
 * key for `vk`. */
static inline unsigned user32_kl_vk_to_char(const User32KbdLayout* kl, unsigned vk)
{
    if (vk >= 'A' && vk <= 'Z')
        return user32_kl_vk_to_scan(kl, vk) != 0 ? vk : 0;
    const unsigned scan = user32_kl_vk_to_scan(kl, vk);
    if (scan == 0)
        return 0;
    return kl->lower[scan];
}

#endif /* DUETOS_USER32_KBD_LAYOUT_H */
