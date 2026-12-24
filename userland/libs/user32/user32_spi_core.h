/*
 * userland/libs/user32/user32_spi_core.h
 *
 * SystemParametersInfo for user32: the desktop-preference store, every
 * SPI_* action that reads or writes it, the NONCLIENTMETRICS /
 * ICONMETRICS / MINIMIZEDMETRICS / LOGFONT structures in both their A
 * and W layouts, and the compact record format the store is persisted
 * in. Shared by the PE32+ DLL (user32.c) and the PE32 DLL (user32_32)
 * and pinned by tests/host/test_user32_spi.cpp.
 *
 * The header is pure: it never issues a syscall. The DLL supplies
 *   - a User32SpiEnv describing the live desktop (screen size, the
 *     compositor's work area, caption / frame metrics, pointer size),
 *   - the registry transport for user32_prefs_serialize /
 *     user32_prefs_deserialize (one REG_BINARY value; the kernel
 *     registry caps a value at 256 bytes, hence the delta encoding:
 *     only settings that differ from the defaults are written).
 *
 * Structures are read and written byte-wise at their documented Win32
 * offsets, so nothing here depends on the host's struct packing and
 * the same code serves i386 and x86_64 callers. Every structure with a
 * cbSize member is size-checked before a single byte is written.
 *
 * What is deliberately NOT accepted (the action returns 0, i.e. FALSE):
 *   - SPI_SETDESKWALLPAPER with a file name, SPI_SETDESKPATTERN: the
 *     compositor only has programmatic, theme-selected backdrops and
 *     no bitmap wallpaper loader. SPI_GETDESKWALLPAPER reports the
 *     empty string (no bitmap wallpaper), and "remove the wallpaper"
 *     (NULL or "") succeeds because there is none.
 *   - SPI_SETWORKAREA: the work area belongs to the compositor's
 *     taskbar; an application cannot move it.
 *   - SPI_SETHIGHCONTRAST and the SERIALKEYS / SOUNDSENTRY pair, which
 *     carry strings or drive devices that do not exist.
 *
 * Ownership / threading: a User32Prefs is plain data owned by the
 * caller; the DLL keeps one per process and serializes access itself.
 * Every function is reentrant, touches only its arguments, and
 * allocates nothing.
 */
#pragma once

/* --- Classic scalar settings (index into User32Prefs.vals) --- */
enum
{
    USER32_PREF_BEEP = 0,
    USER32_PREF_BORDER,
    USER32_PREF_KEYBOARD_SPEED,
    USER32_PREF_SCREENSAVE_TIMEOUT,
    USER32_PREF_SCREENSAVE_ACTIVE,
    USER32_PREF_GRID_GRANULARITY,
    USER32_PREF_KEYBOARD_DELAY,
    USER32_PREF_ICON_TITLE_WRAP,
    USER32_PREF_MENU_DROP_ALIGNMENT,
    USER32_PREF_FAST_TASK_SWITCH,
    USER32_PREF_DRAG_FULL_WINDOWS,
    USER32_PREF_KEYBOARD_PREF,
    USER32_PREF_SCREEN_READER,
    USER32_PREF_FONT_SMOOTHING,
    USER32_PREF_LOW_POWER_TIMEOUT,
    USER32_PREF_POWER_OFF_TIMEOUT,
    USER32_PREF_LOW_POWER_ACTIVE,
    USER32_PREF_POWER_OFF_ACTIVE,
    USER32_PREF_MOUSE_TRAILS,
    USER32_PREF_SNAP_TO_DEF_BUTTON,
    USER32_PREF_MOUSE_HOVER_WIDTH,
    USER32_PREF_MOUSE_HOVER_HEIGHT,
    USER32_PREF_MOUSE_HOVER_TIME,
    USER32_PREF_WHEEL_SCROLL_LINES,
    USER32_PREF_MENU_SHOW_DELAY,
    USER32_PREF_WHEEL_SCROLL_CHARS,
    USER32_PREF_SHOW_IME_UI,
    USER32_PREF_MOUSE_SPEED,
    USER32_PREF_SHOW_SOUNDS,
    USER32_PREF_SCREENSAVE_SECURE,
    USER32_PREF_DOUBLE_CLICK_WIDTH,
    USER32_PREF_DOUBLE_CLICK_HEIGHT,
    USER32_PREF_DOUBLE_CLICK_TIME,
    USER32_PREF_MOUSE_BUTTON_SWAP,
    USER32_PREF_DRAG_WIDTH,
    USER32_PREF_DRAG_HEIGHT,
    USER32_PREF_ICON_HORZ_SPACING,
    USER32_PREF_ICON_VERT_SPACING,
    USER32_PREF_MIN_ANIMATE,
    USER32_PREF_MINIMIZED_WIDTH,
    USER32_PREF_MINIMIZED_HORZ_GAP,
    USER32_PREF_MINIMIZED_VERT_GAP,
    USER32_PREF_MINIMIZED_ARRANGE,
    USER32_PREF_STICKYKEYS_FLAGS,
    USER32_PREF_TOGGLEKEYS_FLAGS,
    USER32_PREF_FILTERKEYS_FLAGS,
    USER32_PREF_MOUSEKEYS_FLAGS,
    USER32_PREF_ACCESSTIMEOUT_FLAGS,
    USER32_PREF_ACCESSTIMEOUT_MSEC,
    USER32_PREF_NC_SCROLL_WIDTH,
    USER32_PREF_NC_SCROLL_HEIGHT,
    USER32_PREF_NC_CAPTION_WIDTH,
    USER32_PREF_NC_CAPTION_HEIGHT,
    USER32_PREF_NC_SMCAPTION_WIDTH,
    USER32_PREF_NC_SMCAPTION_HEIGHT,
    USER32_PREF_NC_MENU_WIDTH,
    USER32_PREF_NC_MENU_HEIGHT,
    USER32_PREF_NC_PADDED_BORDER,
    USER32_PREF_VAL_COUNT
};

/* --- Fonts (index into User32Prefs.fonts) --- */
enum
{
    USER32_PREF_FONT_CAPTION = 0,
    USER32_PREF_FONT_SMCAPTION,
    USER32_PREF_FONT_MENU,
    USER32_PREF_FONT_STATUS,
    USER32_PREF_FONT_MESSAGE,
    USER32_PREF_FONT_ICON_TITLE,
    USER32_PREF_FONT_COUNT
};

#define USER32_SPI_FACE_MAX 32u
#define USER32_SPI_UI_BOOL_COUNT 38u  /* 0x1000 .. 0x104B, one per get/set pair */
#define USER32_SPI_UI_DWORD_COUNT 12u /* 0x2000 .. 0x2017, one per get/set pair */

typedef struct
{
    short height; /* lfHeight (negative = character height in px) */
    unsigned short weight;
    unsigned char italic;
    unsigned char charset;
    char face[USER32_SPI_FACE_MAX];
} User32SpiFont;

typedef struct
{
    int vals[USER32_PREF_VAL_COUNT];
    int mouse[3]; /* SPI_GETMOUSE: threshold1, threshold2, acceleration */
    unsigned int ui_bools[2];
    unsigned int ui_dwords[USER32_SPI_UI_DWORD_COUNT];
    User32SpiFont fonts[USER32_PREF_FONT_COUNT];
} User32Prefs;

/* The live desktop the DLL reads from the compositor. */
typedef struct
{
    int screen_w;
    int screen_h;
    int work_left;
    int work_top;
    int work_right;
    int work_bottom;
    unsigned int ptr_size; /* sizeof(void*) of the CALLING ABI: 4 or 8 */
} User32SpiEnv;

/* Private SYS_WIN_GET_METRIC indices for the area a maximised window fills
 * (kernel: DoWinGetMetric). Two 16-bit coordinates each, because a 32-bit
 * program reads a 32-bit result. */
#define USER32_METRIC_WORK_LT 0xD0E0 /* left | top << 16 */
#define USER32_METRIC_WORK_RB 0xD0E1 /* right | bottom << 16 */

/* Fill the work area from the two metrics. The whole screen when they do not
 * describe a rectangle on it: the mode can change between the two calls. */
static inline void user32_spi_set_work_area(User32SpiEnv* env, unsigned int lt, unsigned int rb)
{
    const int left = (int)(lt & 0xFFFFu);
    const int top = (int)(lt >> 16);
    const int right = (int)(rb & 0xFFFFu);
    const int bottom = (int)(rb >> 16);
    const int ok = left < right && top < bottom && right <= env->screen_w && bottom <= env->screen_h;
    env->work_left = ok ? left : 0;
    env->work_top = ok ? top : 0;
    env->work_right = ok ? right : env->screen_w;
    env->work_bottom = ok ? bottom : env->screen_h;
}

/* SPIF_* (fWinIni). */
#define USER32_SPIF_UPDATEINIFILE 0x0001u
#define USER32_SPIF_SENDCHANGE 0x0002u

/* --- byte-wise little-endian accessors --- */
static inline unsigned int user32_spi_rd32(const unsigned char* p)
{
    return (unsigned int)p[0] | ((unsigned int)p[1] << 8) | ((unsigned int)p[2] << 16) | ((unsigned int)p[3] << 24);
}
static inline void user32_spi_wr32(unsigned char* p, unsigned int v)
{
    p[0] = (unsigned char)v;
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
}

static inline void user32_spi_set_face(User32SpiFont* f, const char* face)
{
    unsigned int i = 0u;
    for (; face && face[i] != '\0' && i + 1u < USER32_SPI_FACE_MAX; ++i)
        f->face[i] = face[i];
    for (; i < USER32_SPI_FACE_MAX; ++i)
        f->face[i] = '\0';
}

static inline void user32_spi_font_default(User32SpiFont* f, int height, unsigned int weight)
{
    f->height = (short)height;
    f->weight = (unsigned short)weight;
    f->italic = 0u;
    f->charset = 1u; /* DEFAULT_CHARSET */
    user32_spi_set_face(f, "Segoe UI");
}

/* The out-of-box desktop: Windows' own defaults wherever DuetOS has no
 * opinion, the compositor's real chrome metrics (22 px caption) where
 * it does. */
static inline void user32_prefs_defaults(User32Prefs* p)
{
    for (unsigned int i = 0u; i < (unsigned int)USER32_PREF_VAL_COUNT; ++i)
        p->vals[i] = 0;
    p->vals[USER32_PREF_BEEP] = 1;
    p->vals[USER32_PREF_BORDER] = 1;
    p->vals[USER32_PREF_KEYBOARD_SPEED] = 31;
    p->vals[USER32_PREF_SCREENSAVE_TIMEOUT] = 900;
    p->vals[USER32_PREF_GRID_GRANULARITY] = 0;
    p->vals[USER32_PREF_KEYBOARD_DELAY] = 1;
    p->vals[USER32_PREF_ICON_TITLE_WRAP] = 1;
    p->vals[USER32_PREF_FAST_TASK_SWITCH] = 1;
    p->vals[USER32_PREF_DRAG_FULL_WINDOWS] = 1;
    p->vals[USER32_PREF_FONT_SMOOTHING] = 1;
    p->vals[USER32_PREF_MOUSE_HOVER_WIDTH] = 4;
    p->vals[USER32_PREF_MOUSE_HOVER_HEIGHT] = 4;
    p->vals[USER32_PREF_MOUSE_HOVER_TIME] = 400;
    p->vals[USER32_PREF_WHEEL_SCROLL_LINES] = 3;
    p->vals[USER32_PREF_MENU_SHOW_DELAY] = 400;
    p->vals[USER32_PREF_WHEEL_SCROLL_CHARS] = 3;
    p->vals[USER32_PREF_MOUSE_SPEED] = 10;
    p->vals[USER32_PREF_DOUBLE_CLICK_WIDTH] = 4;
    p->vals[USER32_PREF_DOUBLE_CLICK_HEIGHT] = 4;
    p->vals[USER32_PREF_DOUBLE_CLICK_TIME] = 500;
    p->vals[USER32_PREF_DRAG_WIDTH] = 4;
    p->vals[USER32_PREF_DRAG_HEIGHT] = 4;
    p->vals[USER32_PREF_ICON_HORZ_SPACING] = 75;
    p->vals[USER32_PREF_ICON_VERT_SPACING] = 75;
    p->vals[USER32_PREF_MIN_ANIMATE] = 1;
    p->vals[USER32_PREF_MINIMIZED_WIDTH] = 154;
    p->vals[USER32_PREF_MINIMIZED_ARRANGE] = 8;    /* ARW_HIDE */
    p->vals[USER32_PREF_STICKYKEYS_FLAGS] = 0x1FE; /* available, not on */
    p->vals[USER32_PREF_TOGGLEKEYS_FLAGS] = 0x3E;
    p->vals[USER32_PREF_FILTERKEYS_FLAGS] = 0x7E;
    p->vals[USER32_PREF_MOUSEKEYS_FLAGS] = 0x3E;
    p->vals[USER32_PREF_ACCESSTIMEOUT_FLAGS] = 0x2;
    p->vals[USER32_PREF_ACCESSTIMEOUT_MSEC] = 300000;
    p->vals[USER32_PREF_NC_SCROLL_WIDTH] = 17;
    p->vals[USER32_PREF_NC_SCROLL_HEIGHT] = 17;
    p->vals[USER32_PREF_NC_CAPTION_WIDTH] = 22;
    p->vals[USER32_PREF_NC_CAPTION_HEIGHT] = 22;
    p->vals[USER32_PREF_NC_SMCAPTION_WIDTH] = 17;
    p->vals[USER32_PREF_NC_SMCAPTION_HEIGHT] = 17;
    p->vals[USER32_PREF_NC_MENU_WIDTH] = 19;
    p->vals[USER32_PREF_NC_MENU_HEIGHT] = 19;
    p->vals[USER32_PREF_NC_PADDED_BORDER] = 4;
    p->mouse[0] = 6;
    p->mouse[1] = 10;
    p->mouse[2] = 1;
    /* UI effect booleans: everything on except the tracking / sonar /
     * click-lock / vanish / overlapped-content group, as on Windows. */
    p->ui_bools[0] = 0u;
    p->ui_bools[1] = 0u;
    {
        static const unsigned short k_on[] = {0x1002, 0x1004, 0x1006, 0x1008, 0x100A, 0x100E, 0x1012, 0x1014,
                                              0x1016, 0x1018, 0x101A, 0x1022, 0x1024, 0x103E, 0x1042, 0x1048};
        for (unsigned int i = 0u; i < sizeof(k_on) / sizeof(k_on[0]); ++i)
        {
            const unsigned int bit = (unsigned int)(k_on[i] - 0x1000u) / 2u;
            p->ui_bools[bit / 32u] |= 1u << (bit % 32u);
        }
    }
    for (unsigned int i = 0u; i < USER32_SPI_UI_DWORD_COUNT; ++i)
        p->ui_dwords[i] = 0u;
    p->ui_dwords[0] = 200000u; /* FOREGROUNDLOCKTIMEOUT */
    p->ui_dwords[2] = 7u;      /* FOREGROUNDFLASHCOUNT */
    p->ui_dwords[3] = 1u;      /* CARETWIDTH */
    p->ui_dwords[4] = 1200u;   /* MOUSECLICKLOCKTIME */
    p->ui_dwords[5] = 2u;      /* FONTSMOOTHINGTYPE = CLEARTYPE */
    p->ui_dwords[6] = 1400u;   /* FONTSMOOTHINGCONTRAST */
    p->ui_dwords[7] = 1u;      /* FOCUSBORDERWIDTH */
    p->ui_dwords[8] = 1u;      /* FOCUSBORDERHEIGHT */
    p->ui_dwords[9] = 1u;      /* FONTSMOOTHINGORIENTATION = RGB */
    p->ui_dwords[11] = 5u;     /* MESSAGEDURATION (seconds) */
    user32_spi_font_default(&p->fonts[USER32_PREF_FONT_CAPTION], -12, 400u);
    user32_spi_font_default(&p->fonts[USER32_PREF_FONT_SMCAPTION], -12, 400u);
    user32_spi_font_default(&p->fonts[USER32_PREF_FONT_MENU], -12, 400u);
    user32_spi_font_default(&p->fonts[USER32_PREF_FONT_STATUS], -12, 400u);
    user32_spi_font_default(&p->fonts[USER32_PREF_FONT_MESSAGE], -12, 400u);
    user32_spi_font_default(&p->fonts[USER32_PREF_FONT_ICON_TITLE], -12, 400u);
}

/* --- LOGFONT (A: 60 bytes, W: 92 bytes) --- */
#define USER32_SPI_LOGFONTA_SIZE 60u
#define USER32_SPI_LOGFONTW_SIZE 92u

static inline unsigned int user32_spi_logfont_size(int wide)
{
    return wide ? USER32_SPI_LOGFONTW_SIZE : USER32_SPI_LOGFONTA_SIZE;
}

static inline void user32_spi_put_logfont(unsigned char* d, const User32SpiFont* f, int wide)
{
    user32_spi_wr32(d + 0, (unsigned int)(int)f->height); /* lfHeight */
    user32_spi_wr32(d + 4, 0u);                           /* lfWidth */
    user32_spi_wr32(d + 8, 0u);                           /* lfEscapement */
    user32_spi_wr32(d + 12, 0u);                          /* lfOrientation */
    user32_spi_wr32(d + 16, f->weight);                   /* lfWeight */
    d[20] = f->italic ? 1u : 0u;                          /* lfItalic */
    d[21] = 0u;                                           /* lfUnderline */
    d[22] = 0u;                                           /* lfStrikeOut */
    d[23] = f->charset;                                   /* lfCharSet */
    d[24] = 0u;                                           /* lfOutPrecision */
    d[25] = 0u;                                           /* lfClipPrecision */
    d[26] = 0u;                                           /* lfQuality = DEFAULT_QUALITY */
    d[27] = 0x22u;                                        /* VARIABLE_PITCH | FF_SWISS */
    {
        unsigned int i = 0u;
        int ended = 0;
        for (; i < USER32_SPI_FACE_MAX; ++i)
        {
            const unsigned char c = ended ? 0u : (unsigned char)f->face[i];
            if (c == 0u)
                ended = 1;
            if (wide)
            {
                d[28u + i * 2u] = c;
                d[29u + i * 2u] = 0u;
            }
            else
            {
                d[28u + i] = c;
            }
        }
    }
}

static inline void user32_spi_get_logfont(const unsigned char* s, User32SpiFont* f, int wide)
{
    int h = (int)user32_spi_rd32(s + 0);
    unsigned int w = user32_spi_rd32(s + 16);
    unsigned int i = 0u;
    if (h > 32767)
        h = 32767;
    if (h < -32768)
        h = -32768;
    if (w > 1000u)
        w = 1000u;
    f->height = (short)h;
    f->weight = (unsigned short)w;
    f->italic = s[20] ? 1u : 0u;
    f->charset = s[23];
    for (; i + 1u < USER32_SPI_FACE_MAX; ++i)
    {
        const unsigned int c =
            wide ? ((unsigned int)s[28u + i * 2u] | ((unsigned int)s[29u + i * 2u] << 8)) : (unsigned int)s[28u + i];
        if (c == 0u)
            break;
        f->face[i] = (c < 0x80u) ? (char)c : '?';
    }
    for (; i < USER32_SPI_FACE_MAX; ++i)
        f->face[i] = '\0';
}

/* --- scalar action table --- */
typedef struct
{
    unsigned short get_action; /* 0 = no getter */
    unsigned short set_action; /* 0 = no setter */
    unsigned char index;       /* USER32_PREF_* */
    unsigned char set_from_pv; /* setter value arrives in pvParam, not uiParam */
    int min_value;
    int max_value;
} User32SpiScalar;

static const User32SpiScalar user32_spi_scalars[] = {
    {0x0001, 0x0002, USER32_PREF_BEEP, 0, 0, 1},
    {0x0005, 0x0006, USER32_PREF_BORDER, 0, 1, 50},
    {0x000A, 0x000B, USER32_PREF_KEYBOARD_SPEED, 0, 0, 31},
    {0x000E, 0x000F, USER32_PREF_SCREENSAVE_TIMEOUT, 0, 0, 0x7FFFFFFF},
    {0x0010, 0x0011, USER32_PREF_SCREENSAVE_ACTIVE, 0, 0, 1},
    {0x0012, 0x0013, USER32_PREF_GRID_GRANULARITY, 0, 0, 0xFFFF},
    {0x0016, 0x0017, USER32_PREF_KEYBOARD_DELAY, 0, 0, 3},
    {0x0019, 0x001A, USER32_PREF_ICON_TITLE_WRAP, 0, 0, 1},
    {0x001B, 0x001C, USER32_PREF_MENU_DROP_ALIGNMENT, 0, 0, 1},
    {0x0000, 0x001D, USER32_PREF_DOUBLE_CLICK_WIDTH, 0, 0, 0xFFFF},
    {0x0000, 0x001E, USER32_PREF_DOUBLE_CLICK_HEIGHT, 0, 0, 0xFFFF},
    {0x0000, 0x0020, USER32_PREF_DOUBLE_CLICK_TIME, 0, 0, 5000},
    {0x0000, 0x0021, USER32_PREF_MOUSE_BUTTON_SWAP, 0, 0, 1},
    {0x0023, 0x0024, USER32_PREF_FAST_TASK_SWITCH, 0, 0, 1},
    {0x0026, 0x0025, USER32_PREF_DRAG_FULL_WINDOWS, 0, 0, 1},
    {0x0038, 0x0039, USER32_PREF_SHOW_SOUNDS, 0, 0, 1},
    {0x0044, 0x0045, USER32_PREF_KEYBOARD_PREF, 0, 0, 1},
    {0x0046, 0x0047, USER32_PREF_SCREEN_READER, 0, 0, 1},
    {0x004A, 0x004B, USER32_PREF_FONT_SMOOTHING, 0, 0, 2},
    {0x0000, 0x004C, USER32_PREF_DRAG_WIDTH, 0, 0, 0xFFFF},
    {0x0000, 0x004D, USER32_PREF_DRAG_HEIGHT, 0, 0, 0xFFFF},
    {0x004F, 0x0051, USER32_PREF_LOW_POWER_TIMEOUT, 0, 0, 0x7FFFFFFF},
    {0x0050, 0x0052, USER32_PREF_POWER_OFF_TIMEOUT, 0, 0, 0x7FFFFFFF},
    {0x0053, 0x0055, USER32_PREF_LOW_POWER_ACTIVE, 0, 0, 1},
    {0x0054, 0x0056, USER32_PREF_POWER_OFF_ACTIVE, 0, 0, 1},
    {0x005E, 0x005D, USER32_PREF_MOUSE_TRAILS, 0, 0, 16},
    {0x005F, 0x0060, USER32_PREF_SNAP_TO_DEF_BUTTON, 0, 0, 1},
    {0x0062, 0x0063, USER32_PREF_MOUSE_HOVER_WIDTH, 0, 0, 0xFFFF},
    {0x0064, 0x0065, USER32_PREF_MOUSE_HOVER_HEIGHT, 0, 0, 0xFFFF},
    {0x0066, 0x0067, USER32_PREF_MOUSE_HOVER_TIME, 0, 0, 0x7FFFFFFF},
    {0x0068, 0x0069, USER32_PREF_WHEEL_SCROLL_LINES, 0, 0, 0x7FFFFFFF},
    {0x006A, 0x006B, USER32_PREF_MENU_SHOW_DELAY, 0, 0, 0x7FFFFFFF},
    {0x006C, 0x006D, USER32_PREF_WHEEL_SCROLL_CHARS, 0, 0, 0x7FFFFFFF},
    {0x006E, 0x006F, USER32_PREF_SHOW_IME_UI, 0, 0, 1},
    {0x0070, 0x0071, USER32_PREF_MOUSE_SPEED, 1, 1, 20},
    {0x0076, 0x0077, USER32_PREF_SCREENSAVE_SECURE, 0, 0, 1},
};
#define USER32_SPI_SCALAR_COUNT ((unsigned int)(sizeof(user32_spi_scalars) / sizeof(user32_spi_scalars[0])))

/* cbSize-prefixed "flags" accessibility structures: { cbSize, dwFlags,
 * zero or more ints the store does not model (returned as 0) }. */
typedef struct
{
    unsigned short get_action;
    unsigned short set_action;
    unsigned char index;
    unsigned char size; /* exact cbSize */
} User32SpiFlagStruct;

static const User32SpiFlagStruct user32_spi_flag_structs[] = {
    {0x0032, 0x0033, USER32_PREF_FILTERKEYS_FLAGS, 24},
    {0x0034, 0x0035, USER32_PREF_TOGGLEKEYS_FLAGS, 8},
    {0x0036, 0x0037, USER32_PREF_MOUSEKEYS_FLAGS, 28},
    {0x003A, 0x003B, USER32_PREF_STICKYKEYS_FLAGS, 8},
};
#define USER32_SPI_FLAG_STRUCT_COUNT                                                                                   \
    ((unsigned int)(sizeof(user32_spi_flag_structs) / sizeof(user32_spi_flag_structs[0])))

/* The 0x1000 block has holes; only the pairs winuser.h defines are
 * settings. `bit` is (action - 0x1000) / 2. */
static inline int user32_spi_ui_bool_known(unsigned int bit)
{
    /* 0x1000..0x100F, 0x1012..0x1027, 0x103E..0x1043, 0x1048..0x104B */
    return bit <= 7u || (bit >= 9u && bit <= 19u) || (bit >= 31u && bit <= 33u) || bit == 36u || bit == 37u;
}

static inline unsigned long long user32_spi_ptr_value(const void* pv)
{
    return (unsigned long long)(__UINTPTR_TYPE__)pv;
}

/* NONCLIENTMETRICS: cbSize, 5 ints, LOGFONT, 2 ints, LOGFONT, 2 ints,
 * 3 LOGFONTs, and (Vista+) iPaddedBorderWidth. Both the pre-Vista and
 * the current size are accepted, as Windows does. */
static inline unsigned int user32_spi_ncm_size(int wide, int with_padded)
{
    return 4u + 20u + user32_spi_logfont_size(wide) + 8u + user32_spi_logfont_size(wide) + 8u +
           3u * user32_spi_logfont_size(wide) + (with_padded ? 4u : 0u);
}

static inline int user32_spi_ncm_get(const User32Prefs* p, unsigned char* d, int wide)
{
    const unsigned int lf = user32_spi_logfont_size(wide);
    const unsigned int cb = user32_spi_rd32(d);
    unsigned int o = 4u;
    if (cb != user32_spi_ncm_size(wide, 0) && cb != user32_spi_ncm_size(wide, 1))
        return 0;
    user32_spi_wr32(d + o, (unsigned int)p->vals[USER32_PREF_BORDER]);
    user32_spi_wr32(d + o + 4u, (unsigned int)p->vals[USER32_PREF_NC_SCROLL_WIDTH]);
    user32_spi_wr32(d + o + 8u, (unsigned int)p->vals[USER32_PREF_NC_SCROLL_HEIGHT]);
    user32_spi_wr32(d + o + 12u, (unsigned int)p->vals[USER32_PREF_NC_CAPTION_WIDTH]);
    user32_spi_wr32(d + o + 16u, (unsigned int)p->vals[USER32_PREF_NC_CAPTION_HEIGHT]);
    o += 20u;
    user32_spi_put_logfont(d + o, &p->fonts[USER32_PREF_FONT_CAPTION], wide);
    o += lf;
    user32_spi_wr32(d + o, (unsigned int)p->vals[USER32_PREF_NC_SMCAPTION_WIDTH]);
    user32_spi_wr32(d + o + 4u, (unsigned int)p->vals[USER32_PREF_NC_SMCAPTION_HEIGHT]);
    o += 8u;
    user32_spi_put_logfont(d + o, &p->fonts[USER32_PREF_FONT_SMCAPTION], wide);
    o += lf;
    user32_spi_wr32(d + o, (unsigned int)p->vals[USER32_PREF_NC_MENU_WIDTH]);
    user32_spi_wr32(d + o + 4u, (unsigned int)p->vals[USER32_PREF_NC_MENU_HEIGHT]);
    o += 8u;
    user32_spi_put_logfont(d + o, &p->fonts[USER32_PREF_FONT_MENU], wide);
    o += lf;
    user32_spi_put_logfont(d + o, &p->fonts[USER32_PREF_FONT_STATUS], wide);
    o += lf;
    user32_spi_put_logfont(d + o, &p->fonts[USER32_PREF_FONT_MESSAGE], wide);
    o += lf;
    if (cb == user32_spi_ncm_size(wide, 1))
        user32_spi_wr32(d + o, (unsigned int)p->vals[USER32_PREF_NC_PADDED_BORDER]);
    return 1;
}

static inline int user32_spi_clamp(int v, int lo, int hi)
{
    return v < lo ? lo : (v > hi ? hi : v);
}

static inline int user32_spi_ncm_set(User32Prefs* p, const unsigned char* s, int wide)
{
    const unsigned int lf = user32_spi_logfont_size(wide);
    const unsigned int cb = user32_spi_rd32(s);
    unsigned int o = 4u;
    if (cb != user32_spi_ncm_size(wide, 0) && cb != user32_spi_ncm_size(wide, 1))
        return 0;
    p->vals[USER32_PREF_BORDER] = user32_spi_clamp((int)user32_spi_rd32(s + o), 1, 50);
    p->vals[USER32_PREF_NC_SCROLL_WIDTH] = user32_spi_clamp((int)user32_spi_rd32(s + o + 4u), 8, 100);
    p->vals[USER32_PREF_NC_SCROLL_HEIGHT] = user32_spi_clamp((int)user32_spi_rd32(s + o + 8u), 8, 100);
    p->vals[USER32_PREF_NC_CAPTION_WIDTH] = user32_spi_clamp((int)user32_spi_rd32(s + o + 12u), 8, 100);
    p->vals[USER32_PREF_NC_CAPTION_HEIGHT] = user32_spi_clamp((int)user32_spi_rd32(s + o + 16u), 8, 100);
    o += 20u;
    user32_spi_get_logfont(s + o, &p->fonts[USER32_PREF_FONT_CAPTION], wide);
    o += lf;
    p->vals[USER32_PREF_NC_SMCAPTION_WIDTH] = user32_spi_clamp((int)user32_spi_rd32(s + o), 8, 100);
    p->vals[USER32_PREF_NC_SMCAPTION_HEIGHT] = user32_spi_clamp((int)user32_spi_rd32(s + o + 4u), 8, 100);
    o += 8u;
    user32_spi_get_logfont(s + o, &p->fonts[USER32_PREF_FONT_SMCAPTION], wide);
    o += lf;
    p->vals[USER32_PREF_NC_MENU_WIDTH] = user32_spi_clamp((int)user32_spi_rd32(s + o), 8, 100);
    p->vals[USER32_PREF_NC_MENU_HEIGHT] = user32_spi_clamp((int)user32_spi_rd32(s + o + 4u), 8, 100);
    o += 8u;
    user32_spi_get_logfont(s + o, &p->fonts[USER32_PREF_FONT_MENU], wide);
    o += lf;
    user32_spi_get_logfont(s + o, &p->fonts[USER32_PREF_FONT_STATUS], wide);
    o += lf;
    user32_spi_get_logfont(s + o, &p->fonts[USER32_PREF_FONT_MESSAGE], wide);
    o += lf;
    if (cb == user32_spi_ncm_size(wide, 1))
        p->vals[USER32_PREF_NC_PADDED_BORDER] = user32_spi_clamp((int)user32_spi_rd32(s + o), 0, 50);
    return 1;
}

/* SystemParametersInfo.
 *   prefs    the store (mutated by SET actions)
 *   env      the live desktop
 *   action   uiAction
 *   ui_param uiParam
 *   pv       pvParam (a buffer for GET actions and struct SETs, a
 *            value for the SET actions that pass one there)
 *   wide     1 for SystemParametersInfoW (LOGFONTW / WCHAR strings)
 *   out_changed  set to 1 when a SET action modified the store, so the
 *                caller knows there is something to persist
 * Returns 1 (TRUE) on success, 0 (FALSE) for an unknown action, a bad
 * buffer or size, or one of the actions listed as not accepted in the
 * header comment. Nothing is written on failure. */
static inline int user32_spi_action(User32Prefs* prefs, const User32SpiEnv* env, unsigned int action,
                                    unsigned int ui_param, void* pv, int wide, int* out_changed)
{
    unsigned char* d = (unsigned char*)pv;
    const unsigned long long pv_value = user32_spi_ptr_value(pv);
    if (out_changed)
        *out_changed = 0;
    if (!prefs || !env)
        return 0;

    /* --- table-driven scalars --- */
    for (unsigned int i = 0u; i < USER32_SPI_SCALAR_COUNT; ++i)
    {
        const User32SpiScalar* sc = &user32_spi_scalars[i];
        if (sc->get_action != 0u && action == sc->get_action)
        {
            if (!d)
                return 0;
            user32_spi_wr32(d, (unsigned int)prefs->vals[sc->index]);
            return 1;
        }
        if (sc->set_action != 0u && action == sc->set_action)
        {
            long long raw = sc->set_from_pv ? (long long)pv_value : (long long)ui_param;
            /* SetDoubleClickTime(0) restores the 500 ms default. */
            if (sc->index == USER32_PREF_DOUBLE_CLICK_TIME && raw == 0)
                raw = 500;
            if (raw < (long long)sc->min_value || raw > (long long)sc->max_value)
                return 0;
            prefs->vals[sc->index] = (int)raw;
            if (out_changed)
                *out_changed = 1;
            return 1;
        }
    }

    /* --- 0x1000 range: BOOL effects; SET passes the value in pvParam --- */
    if (action >= 0x1000u && action < 0x1000u + 2u * USER32_SPI_UI_BOOL_COUNT)
    {
        const unsigned int bit = (action - 0x1000u) / 2u;
        if (!user32_spi_ui_bool_known(bit))
            return 0;
        if ((action & 1u) == 0u)
        {
            if (!d)
                return 0;
            user32_spi_wr32(d, (prefs->ui_bools[bit / 32u] >> (bit % 32u)) & 1u);
            return 1;
        }
        if (pv_value != 0ull)
            prefs->ui_bools[bit / 32u] |= 1u << (bit % 32u);
        else
            prefs->ui_bools[bit / 32u] &= ~(1u << (bit % 32u));
        if (out_changed)
            *out_changed = 1;
        return 1;
    }

    /* --- 0x2000 range: DWORD values; SET passes the value in pvParam --- */
    if (action >= 0x2000u && action < 0x2000u + 2u * USER32_SPI_UI_DWORD_COUNT)
    {
        const unsigned int idx = (action - 0x2000u) / 2u;
        if ((action & 1u) == 0u)
        {
            if (!d)
                return 0;
            user32_spi_wr32(d, prefs->ui_dwords[idx]);
            return 1;
        }
        if (pv_value > 0xFFFFFFFFull)
            return 0;
        prefs->ui_dwords[idx] = (unsigned int)pv_value;
        if (out_changed)
            *out_changed = 1;
        return 1;
    }

    /* --- { cbSize, dwFlags, ... } accessibility structures --- */
    for (unsigned int i = 0u; i < USER32_SPI_FLAG_STRUCT_COUNT; ++i)
    {
        const User32SpiFlagStruct* fs = &user32_spi_flag_structs[i];
        if (action == fs->get_action)
        {
            if (!d || user32_spi_rd32(d) != fs->size)
                return 0;
            user32_spi_wr32(d + 4, (unsigned int)prefs->vals[fs->index]);
            for (unsigned int o = 8u; o < fs->size; ++o)
                d[o] = 0u;
            return 1;
        }
        if (action == fs->set_action)
        {
            if (!d || user32_spi_rd32(d) != fs->size)
                return 0;
            prefs->vals[fs->index] = (int)user32_spi_rd32(d + 4);
            if (out_changed)
                *out_changed = 1;
            return 1;
        }
    }

    switch (action)
    {
    case 0x0003u: /* SPI_GETMOUSE */
        if (!d)
            return 0;
        user32_spi_wr32(d, (unsigned int)prefs->mouse[0]);
        user32_spi_wr32(d + 4, (unsigned int)prefs->mouse[1]);
        user32_spi_wr32(d + 8, (unsigned int)prefs->mouse[2]);
        return 1;
    case 0x0004u: /* SPI_SETMOUSE */
        if (!d)
            return 0;
        prefs->mouse[0] = (int)user32_spi_rd32(d);
        prefs->mouse[1] = (int)user32_spi_rd32(d + 4);
        prefs->mouse[2] = (int)user32_spi_rd32(d + 8);
        if (out_changed)
            *out_changed = 1;
        return 1;
    case 0x000Du: /* SPI_ICONHORIZONTALSPACING */
    case 0x0018u: /* SPI_ICONVERTICALSPACING */
    {
        const int idx = (action == 0x000Du) ? USER32_PREF_ICON_HORZ_SPACING : USER32_PREF_ICON_VERT_SPACING;
        if (d)
        {
            user32_spi_wr32(d, (unsigned int)prefs->vals[idx]);
            return 1;
        }
        prefs->vals[idx] = user32_spi_clamp((int)ui_param, 32, 512);
        if (out_changed)
            *out_changed = 1;
        return 1;
    }
    case 0x0014u: /* SPI_SETDESKWALLPAPER */
        /* NULL / "" removes the (non-existent) bitmap wallpaper. */
        if (!d || (wide ? (d[0] == 0u && d[1] == 0u) : d[0] == 0u))
            return 1;
        return 0;
    case 0x0073u: /* SPI_GETDESKWALLPAPER: uiParam = buffer size in chars */
        if (!d || ui_param == 0u)
            return 0;
        d[0] = 0u;
        if (wide)
            d[1] = 0u;
        return 1;
    case 0x001Fu: /* SPI_GETICONTITLELOGFONT: uiParam = sizeof(LOGFONT) */
        if (!d || ui_param != user32_spi_logfont_size(wide))
            return 0;
        user32_spi_put_logfont(d, &prefs->fonts[USER32_PREF_FONT_ICON_TITLE], wide);
        return 1;
    case 0x0022u: /* SPI_SETICONTITLELOGFONT */
        if (!d || ui_param != user32_spi_logfont_size(wide))
            return 0;
        user32_spi_get_logfont(d, &prefs->fonts[USER32_PREF_FONT_ICON_TITLE], wide);
        if (out_changed)
            *out_changed = 1;
        return 1;
    case 0x0029u: /* SPI_GETNONCLIENTMETRICS */
        return d ? user32_spi_ncm_get(prefs, d, wide) : 0;
    case 0x002Au: /* SPI_SETNONCLIENTMETRICS */
        if (!d || !user32_spi_ncm_set(prefs, d, wide))
            return 0;
        if (out_changed)
            *out_changed = 1;
        return 1;
    case 0x002Bu: /* SPI_GETMINIMIZEDMETRICS */
        if (!d || user32_spi_rd32(d) != 20u)
            return 0;
        user32_spi_wr32(d + 4, (unsigned int)prefs->vals[USER32_PREF_MINIMIZED_WIDTH]);
        user32_spi_wr32(d + 8, (unsigned int)prefs->vals[USER32_PREF_MINIMIZED_HORZ_GAP]);
        user32_spi_wr32(d + 12, (unsigned int)prefs->vals[USER32_PREF_MINIMIZED_VERT_GAP]);
        user32_spi_wr32(d + 16, (unsigned int)prefs->vals[USER32_PREF_MINIMIZED_ARRANGE]);
        return 1;
    case 0x002Cu: /* SPI_SETMINIMIZEDMETRICS */
        if (!d || user32_spi_rd32(d) != 20u)
            return 0;
        prefs->vals[USER32_PREF_MINIMIZED_WIDTH] = user32_spi_clamp((int)user32_spi_rd32(d + 4), 0, 4096);
        prefs->vals[USER32_PREF_MINIMIZED_HORZ_GAP] = user32_spi_clamp((int)user32_spi_rd32(d + 8), 0, 4096);
        prefs->vals[USER32_PREF_MINIMIZED_VERT_GAP] = user32_spi_clamp((int)user32_spi_rd32(d + 12), 0, 4096);
        prefs->vals[USER32_PREF_MINIMIZED_ARRANGE] = (int)(user32_spi_rd32(d + 16) & 0xFu);
        if (out_changed)
            *out_changed = 1;
        return 1;
    case 0x002Du: /* SPI_GETICONMETRICS */
        if (!d || user32_spi_rd32(d) != 16u + user32_spi_logfont_size(wide))
            return 0;
        user32_spi_wr32(d + 4, (unsigned int)prefs->vals[USER32_PREF_ICON_HORZ_SPACING]);
        user32_spi_wr32(d + 8, (unsigned int)prefs->vals[USER32_PREF_ICON_VERT_SPACING]);
        user32_spi_wr32(d + 12, (unsigned int)prefs->vals[USER32_PREF_ICON_TITLE_WRAP]);
        user32_spi_put_logfont(d + 16, &prefs->fonts[USER32_PREF_FONT_ICON_TITLE], wide);
        return 1;
    case 0x002Eu: /* SPI_SETICONMETRICS */
        if (!d || user32_spi_rd32(d) != 16u + user32_spi_logfont_size(wide))
            return 0;
        prefs->vals[USER32_PREF_ICON_HORZ_SPACING] = user32_spi_clamp((int)user32_spi_rd32(d + 4), 32, 512);
        prefs->vals[USER32_PREF_ICON_VERT_SPACING] = user32_spi_clamp((int)user32_spi_rd32(d + 8), 32, 512);
        prefs->vals[USER32_PREF_ICON_TITLE_WRAP] = user32_spi_rd32(d + 12) ? 1 : 0;
        user32_spi_get_logfont(d + 16, &prefs->fonts[USER32_PREF_FONT_ICON_TITLE], wide);
        if (out_changed)
            *out_changed = 1;
        return 1;
    case 0x0030u: /* SPI_GETWORKAREA */
        if (!d)
            return 0;
        user32_spi_wr32(d, (unsigned int)env->work_left);
        user32_spi_wr32(d + 4, (unsigned int)env->work_top);
        user32_spi_wr32(d + 8, (unsigned int)env->work_right);
        user32_spi_wr32(d + 12, (unsigned int)env->work_bottom);
        return 1;
    case 0x003Cu: /* SPI_GETACCESSTIMEOUT */
        if (!d || user32_spi_rd32(d) != 12u)
            return 0;
        user32_spi_wr32(d + 4, (unsigned int)prefs->vals[USER32_PREF_ACCESSTIMEOUT_FLAGS]);
        user32_spi_wr32(d + 8, (unsigned int)prefs->vals[USER32_PREF_ACCESSTIMEOUT_MSEC]);
        return 1;
    case 0x003Du: /* SPI_SETACCESSTIMEOUT */
        if (!d || user32_spi_rd32(d) != 12u)
            return 0;
        prefs->vals[USER32_PREF_ACCESSTIMEOUT_FLAGS] = (int)user32_spi_rd32(d + 4);
        prefs->vals[USER32_PREF_ACCESSTIMEOUT_MSEC] = (int)(user32_spi_rd32(d + 8) & 0x7FFFFFFFu);
        if (out_changed)
            *out_changed = 1;
        return 1;
    case 0x0042u: /* SPI_GETHIGHCONTRAST: { cbSize, dwFlags, LPTSTR scheme } */
        if (!d || user32_spi_rd32(d) != 8u + env->ptr_size)
            return 0;
        user32_spi_wr32(d + 4, 0x2u); /* HCF_AVAILABLE, not on */
        for (unsigned int o = 8u; o < 8u + env->ptr_size; ++o)
            d[o] = 0u; /* no default scheme name */
        return 1;
    case 0x0048u: /* SPI_GETANIMATION: { cbSize, iMinAnimate } */
        if (!d || user32_spi_rd32(d) != 8u)
            return 0;
        user32_spi_wr32(d + 4, (unsigned int)prefs->vals[USER32_PREF_MIN_ANIMATE]);
        return 1;
    case 0x0049u: /* SPI_SETANIMATION */
        if (!d || user32_spi_rd32(d) != 8u)
            return 0;
        prefs->vals[USER32_PREF_MIN_ANIMATE] = user32_spi_rd32(d + 4) ? 1 : 0;
        if (out_changed)
            *out_changed = 1;
        return 1;
    case 0x0057u: /* SPI_SETCURSORS: reload the system cursors */
    case 0x0058u: /* SPI_SETICONS: reload the system icons */
        /* Both sets are built in and immutable; reloading is a no-op. */
        return 1;
    case 0x0059u: /* SPI_GETDEFAULTINPUTLANG: HKL */
        if (!d)
            return 0;
        user32_spi_wr32(d, 0x04090409u); /* US English, US layout */
        for (unsigned int o = 4u; o < env->ptr_size; ++o)
            d[o] = 0u;
        return 1;
    case 0x0072u: /* SPI_GETSCREENSAVERRUNNING */
    case 0x0074u: /* SPI_GETAUDIODESCRIPTION is a struct; handled below */
        if (!d)
            return 0;
        if (action == 0x0074u)
        {
            /* AUDIODESCRIPTION { cbSize, Enabled, Locale } */
            if (user32_spi_rd32(d) != 12u)
                return 0;
            user32_spi_wr32(d + 4, 0u);
            user32_spi_wr32(d + 8, 0x0409u);
            return 1;
        }
        user32_spi_wr32(d, 0u);
        return 1;
    default:
        return 0;
    }
}

/* ------------------------------------------------------------------
 * Persistence: a delta-encoded record list.
 *
 *   [0] 'D'  [1] 'P'  [2] version (1)  [3] reserved (0)
 *   then records: { u8 tag, u8 payload_len, payload }
 *     tag 0x00..0x7F  vals[tag]            payload = i32
 *     tag 0x80..0x8B  ui_dwords[tag-0x80]  payload = u32
 *     tag 0x90, 0x91  ui_bools[tag-0x90]   payload = u32
 *     tag 0xA0        mouse[3]             payload = 3 x i32
 *     tag 0xB0..0xB5  fonts[tag-0xB0]      payload = i16 height,
 *                     u16 weight, u8 italic, u8 charset, face bytes
 *
 * Only settings that differ from user32_prefs_defaults are written.
 * A record that does not fit in `cap` is dropped (and counted in
 * *out_dropped) rather than truncated; scalars are written before
 * fonts, so the small settings survive a crowded value.
 * ------------------------------------------------------------------ */
#define USER32_PREFS_BLOB_MAX 256u
#define USER32_PREFS_BLOB_VERSION 1u

static inline int user32_prefs_put(unsigned char* out, unsigned int cap, unsigned int* off, unsigned int tag,
                                   const unsigned char* payload, unsigned int len)
{
    if (len > 255u || *off > cap || 2u + len > cap - *off)
        return 0;
    out[*off] = (unsigned char)tag;
    out[*off + 1u] = (unsigned char)len;
    for (unsigned int i = 0u; i < len; ++i)
        out[*off + 2u + i] = payload[i];
    *off += 2u + len;
    return 1;
}

static inline unsigned int user32_prefs_serialize(const User32Prefs* p, unsigned char* out, unsigned int cap,
                                                  unsigned int* out_dropped)
{
    /* static: the defaults are ~400 bytes and the freestanding DLLs
     * keep their stack frames small. Written and read under the
     * caller's serialization of the store. */
    static User32Prefs def;
    unsigned int off = 4u;
    unsigned int dropped = 0u;
    unsigned char tmp[8u + USER32_SPI_FACE_MAX];
    if (out_dropped)
        *out_dropped = 0u;
    if (!p || !out || cap < 4u)
        return 0u;
    user32_prefs_defaults(&def);
    out[0] = 'D';
    out[1] = 'P';
    out[2] = (unsigned char)USER32_PREFS_BLOB_VERSION;
    out[3] = 0u;
    for (unsigned int i = 0u; i < (unsigned int)USER32_PREF_VAL_COUNT; ++i)
    {
        if (p->vals[i] == def.vals[i])
            continue;
        user32_spi_wr32(tmp, (unsigned int)p->vals[i]);
        if (!user32_prefs_put(out, cap, &off, i, tmp, 4u))
            ++dropped;
    }
    for (unsigned int i = 0u; i < USER32_SPI_UI_DWORD_COUNT; ++i)
    {
        if (p->ui_dwords[i] == def.ui_dwords[i])
            continue;
        user32_spi_wr32(tmp, p->ui_dwords[i]);
        if (!user32_prefs_put(out, cap, &off, 0x80u + i, tmp, 4u))
            ++dropped;
    }
    for (unsigned int i = 0u; i < 2u; ++i)
    {
        if (p->ui_bools[i] == def.ui_bools[i])
            continue;
        user32_spi_wr32(tmp, p->ui_bools[i]);
        if (!user32_prefs_put(out, cap, &off, 0x90u + i, tmp, 4u))
            ++dropped;
    }
    if (p->mouse[0] != def.mouse[0] || p->mouse[1] != def.mouse[1] || p->mouse[2] != def.mouse[2])
    {
        unsigned char m[12];
        user32_spi_wr32(m, (unsigned int)p->mouse[0]);
        user32_spi_wr32(m + 4, (unsigned int)p->mouse[1]);
        user32_spi_wr32(m + 8, (unsigned int)p->mouse[2]);
        if (!user32_prefs_put(out, cap, &off, 0xA0u, m, 12u))
            ++dropped;
    }
    for (unsigned int i = 0u; i < (unsigned int)USER32_PREF_FONT_COUNT; ++i)
    {
        const User32SpiFont* f = &p->fonts[i];
        const User32SpiFont* g = &def.fonts[i];
        unsigned int n = 0u;
        int same =
            f->height == g->height && f->weight == g->weight && f->italic == g->italic && f->charset == g->charset;
        for (unsigned int k = 0u; same && k < USER32_SPI_FACE_MAX; ++k)
        {
            if (f->face[k] != g->face[k])
                same = 0;
            if (f->face[k] == '\0')
                break;
        }
        if (same)
            continue;
        tmp[0] = (unsigned char)((unsigned short)f->height & 0xFFu);
        tmp[1] = (unsigned char)(((unsigned short)f->height >> 8) & 0xFFu);
        tmp[2] = (unsigned char)(f->weight & 0xFFu);
        tmp[3] = (unsigned char)((f->weight >> 8) & 0xFFu);
        tmp[4] = f->italic;
        tmp[5] = f->charset;
        while (n + 1u < USER32_SPI_FACE_MAX && f->face[n] != '\0')
        {
            tmp[6u + n] = (unsigned char)f->face[n];
            ++n;
        }
        if (!user32_prefs_put(out, cap, &off, 0xB0u + i, tmp, 6u + n))
            ++dropped;
    }
    if (out_dropped)
        *out_dropped = dropped;
    return off;
}

/* Rebuild a store from a blob: defaults first, then every well-formed
 * record. Returns 1 when the blob had a valid header (unknown tags and
 * records of the wrong length are skipped; a record that runs past
 * `len` ends the walk), 0 when it was not a prefs blob at all -- the
 * store then holds plain defaults. Values are range-checked through
 * the same table the SET actions use, so a hand-edited registry value
 * cannot plant an out-of-range setting. */
static inline int user32_prefs_deserialize(User32Prefs* p, const unsigned char* in, unsigned int len)
{
    unsigned int off = 4u;
    if (!p)
        return 0;
    user32_prefs_defaults(p);
    if (!in || len < 4u || in[0] != 'D' || in[1] != 'P' || in[2] != USER32_PREFS_BLOB_VERSION)
        return 0;
    while (off + 2u <= len)
    {
        const unsigned int tag = in[off];
        const unsigned int plen = in[off + 1u];
        const unsigned char* pl = in + off + 2u;
        if (plen > len - off - 2u)
            break;
        off += 2u + plen;
        if (tag < (unsigned int)USER32_PREF_VAL_COUNT && plen == 4u)
        {
            int v = (int)user32_spi_rd32(pl);
            int ok = 1;
            for (unsigned int i = 0u; i < USER32_SPI_SCALAR_COUNT; ++i)
            {
                if (user32_spi_scalars[i].index == tag &&
                    (v < user32_spi_scalars[i].min_value || v > user32_spi_scalars[i].max_value))
                    ok = 0;
            }
            if (ok)
                p->vals[tag] = v;
        }
        else if (tag >= 0x80u && tag < 0x80u + USER32_SPI_UI_DWORD_COUNT && plen == 4u)
        {
            p->ui_dwords[tag - 0x80u] = user32_spi_rd32(pl);
        }
        else if ((tag == 0x90u || tag == 0x91u) && plen == 4u)
        {
            p->ui_bools[tag - 0x90u] = user32_spi_rd32(pl);
        }
        else if (tag == 0xA0u && plen == 12u)
        {
            p->mouse[0] = (int)user32_spi_rd32(pl);
            p->mouse[1] = (int)user32_spi_rd32(pl + 4);
            p->mouse[2] = (int)user32_spi_rd32(pl + 8);
        }
        else if (tag >= 0xB0u && tag < 0xB0u + (unsigned int)USER32_PREF_FONT_COUNT && plen >= 6u &&
                 plen - 6u < USER32_SPI_FACE_MAX)
        {
            User32SpiFont* f = &p->fonts[tag - 0xB0u];
            unsigned int n = 0u;
            unsigned int w = (unsigned int)pl[2] | ((unsigned int)pl[3] << 8);
            f->height = (short)(unsigned short)((unsigned int)pl[0] | ((unsigned int)pl[1] << 8));
            f->weight = (unsigned short)(w > 1000u ? 1000u : w);
            f->italic = pl[4] ? 1u : 0u;
            f->charset = pl[5];
            for (; n < plen - 6u; ++n)
                f->face[n] = (pl[6u + n] >= 0x20u && pl[6u + n] < 0x7Fu) ? (char)pl[6u + n] : '?';
            for (; n < USER32_SPI_FACE_MAX; ++n)
                f->face[n] = '\0';
        }
    }
    return 1;
}
