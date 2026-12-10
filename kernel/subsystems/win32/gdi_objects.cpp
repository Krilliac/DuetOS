/*
 * DuetOS — Win32 GDI objects (DC / brush / pen / bitmap):
 * implementation.
 *
 * Companion to gdi_objects.h — see there for the GDI handle
 * shapes and how the syscall layer (SYS_GDI_*) consumes them.
 *
 * WHAT
 *   Backs every gdi32!* import that builds or consumes a GDI
 *   object handle: CreateCompatibleDC / CreateCompatibleBitmap
 *   / CreateSolidBrush / CreatePen / SelectObject / DeleteDC /
 *   DeleteObject. Plus the DC's colour state (text colour, bg
 *   colour, bg mode) and the stock-object table.
 *
 * HOW
 *   Each GDI handle is a kernel-internal index into a per-kind
 *   object pool (DC pool, brush pool, pen pool, bitmap pool).
 *   SelectObject swaps the DC's slot for the new handle and
 *   returns the previous one — matching Windows' contract.
 *
 *   Drawing primitives consult the DC's currently-selected pen
 *   + brush rather than caller-supplied colours, which is why
 *   Rectangle / Ellipse / FillRect produce the right output
 *   without an explicit colour arg.
 *
 * WHY THIS FILE IS LARGE
 *   ~25 GDI APIs at v0, each with handle validation + pool
 *   bookkeeping + syscall-side error mapping.
 */

#include "subsystems/win32/gdi_objects.h"

#include "subsystems/graphics/font.h"
#include "subsystems/win32/gdi_surface_math.h"

#include "arch/x86_64/serial.h"
#include "proc/process.h"
#include "drivers/video/font8x8.h"
#include "drivers/video/framebuffer.h"
#include "drivers/video/theme.h"
#include "drivers/video/widget.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "subsystems/win32/window_syscall.h"
#include "sync/spinlock.h"
#include "util/nospec.h"

namespace duetos::subsystems::win32
{

// Internal cross-TU pinning & locked-snapshot helpers (declared here and
// forward-declared by gdi_dib.cpp / window_syscall.cpp so no syscall path ever
// touches a Bitmap pixel buffer without pinning its lifetime).
bool GdiPinBitmap(u64 hbmp, Bitmap* out_snapshot, u32* out_slot);
void GdiUnpinBitmap(u32 slot);
bool GdiPinMemDcBitmap(u64 hdc, MemDC* out_dc, Bitmap* out_bmp, u32* out_slot);
bool GdiLookupWindowDcTextColor(u32 public_hwnd, u32* out_rgb);
u64 GdiLookupDcFontHandle(u64 hdc);

namespace
{

// Leaf lock protecting all GDI handle tables, per-window DC states,
// sys-colour brush cache, and bitmap pin/retire state.
//
// Lock-order rule: NEVER acquire CompositorLock, call KMalloc/KFree,
// CopyFromUser/CopyToUser, or SerialWrite while holding g_gdi_lock.
constinit sync::SpinLock g_gdi_lock = {};

struct BitmapPinState
{
    bool reserved;       // slot claimed during KMalloc (alive stays false)
    bool retire_pending; // deleted/reaped while pinned or reserved
    u32 pin_count;       // active pixel-buffer readers/writers
    u64 reserved_owner;  // owner_pid during reservation for quota accounting
    u64 reserved_bytes;  // byte budget reserved during KMalloc
};

constinit MemDC g_mem_dcs[kMaxMemDcs] = {};
constinit Bitmap g_bitmaps[kMaxBitmaps] = {};
constinit BitmapPinState g_bitmap_pins[kMaxBitmaps] = {};
constinit Brush g_brushes[kMaxBrushes] = {};
constinit Pen g_pens[kMaxPens] = {};
constinit GdiFont g_fonts[kMaxFonts] = {};
constinit WindowDcState g_win_dcs[kMaxWindowDcSlots] = {};

// First six brush slots are pre-allocated for stock brushes. Their
// indices (0..5) match the Win32 GetStockObject codes so the
// mapping is trivial.
constinit bool g_init_done = false;

struct BitmapPinGuard
{
    u32 slot = kMaxBitmaps;
    bool pinned = false;
    BitmapPinGuard() = default;
    ~BitmapPinGuard()
    {
        if (pinned)
            GdiUnpinBitmap(slot);
    }
    BitmapPinGuard(const BitmapPinGuard&) = delete;
    BitmapPinGuard& operator=(const BitmapPinGuard&) = delete;
};

u32 HandleIndex(u64 h)
{
    return static_cast<u32>(h & 0xFFFFu);
}

u64 MakeHandle(u64 tag, u32 index)
{
    return tag | static_cast<u64>(index);
}

// The pid GDI objects created on this call belong to. Kernel-context
// callers (no current process) own pid 0, which is also the "shared"
// owner used by the stock and sys-colour objects.
u64 CallerPid()
{
    const duetos::core::Process* proc = duetos::core::CurrentProcess();
    return (proc == nullptr) ? 0u : proc->pid;
}

// May the caller resolve an object owned by `owner_pid`?
//
// pid 0 means "shared / kernel-owned" — the stock brushes and pens,
// which every process legitimately selects. Everything else is
// strictly private to its creator. A kernel-context caller (pid 0)
// sees everything, which is what the compositor's own draw paths and
// the reaper need.
bool OwnerVisibleFor(u64 owner_pid, u64 caller)
{
    if (owner_pid == 0)
        return true;
    return caller == 0 || caller == owner_pid;
}

// How much of its per-process budget `pid` is already using. Counts live,
// in-flight reserved, and deferred-retire bitmaps so concurrent creators
// cannot race past the per-process memory ceiling. Caller holds g_gdi_lock.
void OwnerBitmapUsageLocked(u64 pid, u32* out_count, u64* out_bytes)
{
    u32 count = 0;
    u64 bytes = 0;
    for (u32 i = 0; i < kMaxBitmaps; ++i)
    {
        if (g_bitmaps[i].alive && g_bitmaps[i].owner_pid == pid)
        {
            ++count;
            bytes += static_cast<u64>(g_bitmaps[i].pitch) * g_bitmaps[i].height;
        }
        else if (g_bitmap_pins[i].reserved && g_bitmap_pins[i].reserved_owner == pid)
        {
            ++count;
            bytes += g_bitmap_pins[i].reserved_bytes;
        }
        else if (g_bitmap_pins[i].retire_pending && g_bitmaps[i].owner_pid == pid && g_bitmaps[i].pixels != nullptr)
        {
            ++count;
            bytes += static_cast<u64>(g_bitmaps[i].pitch) * g_bitmaps[i].height;
        }
    }
    *out_count = count;
    *out_bytes = bytes;
}

MemDC* LookupMemDcLocked(u64 h, u64 caller)
{
    if ((h & kGdiTagMask) != kGdiTagMemDC)
        return nullptr;
    u32 idx = HandleIndex(h);
    if (idx >= kMaxMemDcs)
        return nullptr;
    idx = util::MaskedIndex32(idx, kMaxMemDcs);
    if (!g_mem_dcs[idx].alive)
        return nullptr;
    if (!OwnerVisibleFor(g_mem_dcs[idx].owner_pid, caller))
        return nullptr;
    return &g_mem_dcs[idx];
}

u32 LookupBitmapIndexLocked(u64 h, u64 caller)
{
    if ((h & kGdiTagMask) != kGdiTagBitmap)
        return kMaxBitmaps;
    u32 idx = HandleIndex(h);
    if (idx >= kMaxBitmaps)
        return kMaxBitmaps;
    idx = util::MaskedIndex32(idx, kMaxBitmaps);
    if (!g_bitmaps[idx].alive || g_bitmap_pins[idx].retire_pending)
        return kMaxBitmaps;
    if (!OwnerVisibleFor(g_bitmaps[idx].owner_pid, caller))
        return kMaxBitmaps;
    return idx;
}

Brush* LookupBrushLocked(u64 h, u64 caller)
{
    if ((h & kGdiTagMask) != kGdiTagBrush)
        return nullptr;
    u32 idx = HandleIndex(h);
    if (idx >= kMaxBrushes)
        return nullptr;
    idx = util::MaskedIndex32(idx, kMaxBrushes);
    if (!g_brushes[idx].alive)
        return nullptr;
    if (!OwnerVisibleFor(g_brushes[idx].owner_pid, caller))
        return nullptr;
    return &g_brushes[idx];
}

Pen* LookupPenLocked(u64 h, u64 caller)
{
    if ((h & kGdiTagMask) != kGdiTagPen)
        return nullptr;
    u32 idx = HandleIndex(h);
    if (idx >= kMaxPens)
        return nullptr;
    idx = util::MaskedIndex32(idx, kMaxPens);
    if (!g_pens[idx].alive)
        return nullptr;
    if (!OwnerVisibleFor(g_pens[idx].owner_pid, caller))
        return nullptr;
    return &g_pens[idx];
}

GdiFont* LookupFontLocked(u64 h, u64 caller)
{
    if ((h & kGdiTagMask) != kGdiTagFont)
        return nullptr;
    u32 idx = HandleIndex(h);
    if (idx >= kMaxFonts)
        return nullptr;
    idx = util::MaskedIndex32(idx, kMaxFonts);
    if (!g_fonts[idx].alive)
        return nullptr;
    if (!OwnerVisibleFor(g_fonts[idx].owner_pid, caller))
        return nullptr;
    return &g_fonts[idx];
}

// Validate a caller-owned public HWND via CompositorLock (MUST be called
// WITHOUT holding g_gdi_lock). Returns the 0-based slot in [0, kMaxWindowDcSlots)
// on success, or kMaxWindowDcSlots on rejection.
u32 ResolveOwnedWindowDcSlotUnlocked(u32 public_hwnd)
{
    using namespace duetos::drivers::video;
    static_assert(kMaxWindowDcSlots == kMaxWindows);

    if (public_hwnd == 0 || (public_hwnd & ~kWindowHandleAllowedMask) != 0)
        return kMaxWindowDcSlots;
    const u32 biased_slot = public_hwnd & kWindowHandleSlotMask;
    const u32 generation = (public_hwnd >> kWindowHandleGenerationShift) & kWindowHandleGenerationMask;
    if (biased_slot == 0 || biased_slot > kMaxWindowDcSlots || generation == 0)
        return kMaxWindowDcSlots;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
        return kMaxWindowDcSlots;
    CompositorLock();
    const u32 resolved = HwndToCompositorHandleForCaller(public_hwnd, proc->pid);
    CompositorUnlock();
    if (resolved == kWindowInvalid || resolved + 1u != biased_slot)
        return kMaxWindowDcSlots;

    return util::MaskedIndex32(biased_slot - 1u, kMaxWindowDcSlots);
}

WindowDcState* EnsureWindowDcStateLocked(u32 slot, u32 public_hwnd)
{
    WindowDcState* s = &g_win_dcs[slot];
    if (!s->init || s->hwnd_identity != public_hwnd)
    {
        *s = {};
        s->init = true;
        s->hwnd_identity = public_hwnd;
        s->text_color_set = false;
        s->text_color = 0x00000000;
        s->bk_color = 0x00FFFFFF;
        s->bk_mode = kBkModeOpaque;
        s->selected_pen = 0;
        s->selected_brush = 0;
        s->selected_font = 0;
        s->rop2 = kRop2CopyPen;
        s->cur_x = 0;
        s->cur_y = 0;
    }
    return s;
}

} // namespace

bool GdiPinBitmap(u64 hbmp, Bitmap* out_snapshot, u32* out_slot)
{
    if (out_snapshot == nullptr || out_slot == nullptr)
        return false;
    const u64 caller = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);
    const u32 idx = LookupBitmapIndexLocked(hbmp, caller);
    if (idx >= kMaxBitmaps || g_bitmaps[idx].pixels == nullptr || g_bitmap_pins[idx].pin_count == 0xFFFFFFFFu)
        return false;
    ++g_bitmap_pins[idx].pin_count;
    *out_snapshot = g_bitmaps[idx];
    *out_slot = idx;
    return true;
}

void GdiUnpinBitmap(u32 slot)
{
    if (slot >= kMaxBitmaps)
        return;
    u32* to_free = nullptr;
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        if (g_bitmap_pins[slot].pin_count == 0)
            return;
        --g_bitmap_pins[slot].pin_count;
        if (g_bitmap_pins[slot].pin_count == 0 && g_bitmap_pins[slot].retire_pending)
        {
            to_free = g_bitmaps[slot].pixels;
            g_bitmaps[slot] = {};
            g_bitmap_pins[slot] = {};
        }
    }
    if (to_free != nullptr)
        duetos::mm::KFree(to_free);
}

bool GdiPinMemDcBitmap(u64 hdc, MemDC* out_dc, Bitmap* out_bmp, u32* out_slot)
{
    if (out_dc == nullptr || out_bmp == nullptr || out_slot == nullptr)
        return false;
    const u64 caller = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);
    MemDC* dc = LookupMemDcLocked(hdc, caller);
    if (dc == nullptr || dc->selected_bitmap == 0)
        return false;
    const u32 idx = LookupBitmapIndexLocked(dc->selected_bitmap, caller);
    if (idx >= kMaxBitmaps || g_bitmaps[idx].pixels == nullptr || g_bitmap_pins[idx].pin_count == 0xFFFFFFFFu)
        return false;
    ++g_bitmap_pins[idx].pin_count;
    *out_dc = *dc;
    *out_bmp = g_bitmaps[idx];
    *out_slot = idx;
    return true;
}

bool GdiLookupWindowDcTextColor(u32 public_hwnd, u32* out_rgb)
{
    if (out_rgb == nullptr)
        return false;
    const u32 slot = ResolveOwnedWindowDcSlotUnlocked(public_hwnd);
    if (slot >= kMaxWindowDcSlots)
        return false;
    sync::SpinLockGuard guard(g_gdi_lock);
    const WindowDcState* s = EnsureWindowDcStateLocked(slot, public_hwnd);
    if (!s->text_color_set)
        return false;
    *out_rgb = s->text_color;
    return true;
}

u64 GdiLookupDcFontHandle(u64 hdc)
{
    const u64 caller = CallerPid();
    if ((hdc & kGdiTagMask) == kGdiTagMemDC)
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        const MemDC* dc = LookupMemDcLocked(hdc, caller);
        return (dc != nullptr) ? dc->selected_font : 0u;
    }
    if ((hdc & kGdiTagMask) == 0)
    {
        const u32 slot = ResolveOwnedWindowDcSlotUnlocked(static_cast<u32>(hdc));
        if (slot < kMaxWindowDcSlots)
        {
            sync::SpinLockGuard guard(g_gdi_lock);
            const WindowDcState* s = EnsureWindowDcStateLocked(slot, static_cast<u32>(hdc));
            return s->selected_font;
        }
    }
    return 0;
}

u64 GdiHandleType(u64 h)
{
    const u64 tag = h & kGdiTagMask;
    if (tag == kGdiTagMemDC || tag == kGdiTagBitmap || tag == kGdiTagBrush || tag == kGdiTagFont)
        return tag;
    return 0;
}

// Spectre v1 nospec: GDI handle payloads come from user space (the
// low 16 bits of the HANDLE passed by ring 3). The bounds check
// already filters architecturally-out-of-range indices, but a
// misprediction could speculate the `g_*[idx]` load with a wider
// idx. Mask after the runtime check to bound the speculative load
// to the table.
MemDC* GdiLookupMemDC(u64 h)
{
    const u64 caller = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);
    return LookupMemDcLocked(h, caller);
}

Bitmap* GdiLookupBitmap(u64 h)
{
    const u64 caller = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);
    const u32 idx = LookupBitmapIndexLocked(h, caller);
    return (idx < kMaxBitmaps) ? &g_bitmaps[idx] : nullptr;
}

Brush* GdiLookupBrush(u64 h)
{
    const u64 caller = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);
    return LookupBrushLocked(h, caller);
}

Pen* GdiLookupPen(u64 h)
{
    const u64 caller = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);
    return LookupPenLocked(h, caller);
}

GdiFont* GdiLookupFont(u64 h)
{
    const u64 caller = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);
    return LookupFontLocked(h, caller);
}

WindowDcState* GdiWindowDcState(u32 public_hwnd)
{
    const u32 slot = ResolveOwnedWindowDcSlotUnlocked(public_hwnd);
    if (slot >= kMaxWindowDcSlots)
        return nullptr;
    sync::SpinLockGuard guard(g_gdi_lock);
    return EnsureWindowDcStateLocked(slot, public_hwnd);
}

namespace
{

// Win32 Classic-theme palette. 31 slots covers COLOR_SCROLLBAR..
// COLOR_MENUBAR. COLORREF layout: (R) | (G<<8) | (B<<16), Win32
// 0x00BBGGRR byte order in memory. Values lifted from a Windows
// XP Classic theme reference — close enough for PEs that want
// "system-looking" colours without a theming engine.
constexpr u32 kSysColorCount = 31;
constexpr u32 kSysColorMap[kSysColorCount] = {
    0x00D4D0C8, // 0  COLOR_SCROLLBAR
    0x00000000, // 1  COLOR_BACKGROUND / DESKTOP
    0x00000099, // 2  COLOR_ACTIVECAPTION (classic blue title)
    0x00808080, // 3  COLOR_INACTIVECAPTION
    0x00FFFFFF, // 4  COLOR_MENU
    0x00FFFFFF, // 5  COLOR_WINDOW
    0x00000000, // 6  COLOR_WINDOWFRAME
    0x00000000, // 7  COLOR_MENUTEXT
    0x00000000, // 8  COLOR_WINDOWTEXT
    0x00FFFFFF, // 9  COLOR_CAPTIONTEXT
    0x00B4B4B4, // 10 COLOR_ACTIVEBORDER
    0x00B4B4B4, // 11 COLOR_INACTIVEBORDER
    0x00ABABAB, // 12 COLOR_APPWORKSPACE
    0x00C56A31, // 13 COLOR_HIGHLIGHT (classic XP blue selection)
    0x00FFFFFF, // 14 COLOR_HIGHLIGHTTEXT
    0x00F0F0F0, // 15 COLOR_BTNFACE
    0x00A0A0A0, // 16 COLOR_BTNSHADOW
    0x006D6D6D, // 17 COLOR_GRAYTEXT
    0x00000000, // 18 COLOR_BTNTEXT
    0x00000000, // 19 COLOR_INACTIVECAPTIONTEXT
    0x00FFFFFF, // 20 COLOR_BTNHIGHLIGHT
    0x00696969, // 21 COLOR_3DDKSHADOW
    0x00E3E3E3, // 22 COLOR_3DLIGHT
    0x00000000, // 23 COLOR_INFOTEXT
    0x00E1FFFF, // 24 COLOR_INFOBK
    0x00C0C0C0, // 25 (reserved)
    0x0000CC66, // 26 COLOR_HOTLIGHT
    0x00D7E4F2, // 27 COLOR_GRADIENTACTIVECAPTION
    0x00C5C5C5, // 28 COLOR_GRADIENTINACTIVECAPTION
    0x00C56A31, // 29 COLOR_MENUHILIGHT
    0x00F0F0F0, // 30 COLOR_MENUBAR
};

// HBRUSH handle per sys-colour slot, filled lazily the first time
// `GdiSysColorBrush` is queried for that index. Shared system-wide
// and DeleteObject'd as a no-op (the brush slots are ordinary
// non-stock entries in the brush table, so we mark them `.stock =
// true` when we allocate them so DeleteObject ignores them — same
// trick the real stock brushes use).
constinit u64 g_sys_color_brushes[kSysColorCount] = {};

} // namespace

u32 GdiSysColor(u32 index)
{
    if (index >= kSysColorCount)
        return 0x00C0C0C0;
    // Spectre v1 nospec — see GdiLookupMemDC for the rationale.
    index = util::MaskedIndex32(index, kSysColorCount);
    return kSysColorMap[index];
}

u64 GdiSysColorBrush(u32 index)
{
    if (index >= kSysColorCount)
        return 0;
    index = util::MaskedIndex32(index, kSysColorCount);
    sync::SpinLockGuard guard(g_gdi_lock);
    if (g_sys_color_brushes[index] != 0)
        return g_sys_color_brushes[index];

    // Allocate a shared stock brush slot atomically under g_gdi_lock so
    // concurrent callers cannot duplicate slots or expose a temporary
    // non-stock owner_pid that GdiReapByOwner/DeleteObject could reclaim.
    for (u32 i = 6; i < kMaxBrushes; ++i)
    {
        if (!g_brushes[i].alive)
        {
            g_brushes[i].owner_pid = 0;
            g_brushes[i].rgb = kSysColorMap[index];
            g_brushes[i].stock = true;
            g_brushes[i].alive = true;
            const u64 h = MakeHandle(kGdiTagBrush, i);
            g_sys_color_brushes[index] = h;
            return h;
        }
    }
    return 0;
}

void GdiInit()
{
    graphics::FontRegistryInit();
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        if (g_init_done)
            return;
        g_init_done = true;

        // Stock brushes. Indices 0..5 reserved — later CreateSolidBrush
        // allocations start at 6.
        // owner_pid 0 == the shared owner: every process may select a
        // stock object, and GdiReapByOwner never touches them.
        auto stock = [](u32 slot, u32 rgb, bool present)
        {
            g_brushes[slot].owner_pid = 0;
            g_brushes[slot].rgb = rgb;
            g_brushes[slot].stock = true;
            g_brushes[slot].alive = present;
        };
        stock(kStockWhiteBrush, 0x00FFFFFF, true);
        stock(kStockLtGrayBrush, 0x00C0C0C0, true);
        stock(kStockGrayBrush, 0x00808080, true);
        stock(kStockDkGrayBrush, 0x00404040, true);
        stock(kStockBlackBrush, 0x00000000, true);
        stock(kStockNullBrush, 0x00000000, true); // NULL brush — no-op fill

        auto stock_pen = [](u32 slot, u32 rgb, bool present)
        {
            // Stock pen slots live in the pen table at indices matching
            // their GetStockObject codes (6..8). Non-stock CreatePen
            // calls start from slot 9.
            g_pens[slot].owner_pid = 0;
            g_pens[slot].rgb = rgb;
            g_pens[slot].width = 1;
            g_pens[slot].stock = true;
            g_pens[slot].alive = present;
        };
        stock_pen(kStockWhitePen, 0x00FFFFFF, true);
        stock_pen(kStockBlackPen, 0x00000000, true);
        stock_pen(kStockNullPen, 0x00000000, true); // NULL pen — skip draw

        // Stock fonts. SYSTEM_FONT (13) and SYSTEM_FIXED_FONT (16)
        // point at font registry slot 0 (System 8x8).
        auto stock_font = [](u32 slot, u32 reg_idx)
        {
            g_fonts[slot].owner_pid = 0;
            g_fonts[slot].registry_index = reg_idx;
            g_fonts[slot].stock = true;
            g_fonts[slot].alive = true;
        };
        stock_font(kStockSystemFont, 0);
        stock_font(kStockSystemFixedFont, 0);
    }

    arch::SerialWrite("[gdi] stock objects registered (6 brushes, 3 pens, 2 fonts)\n");
}

u64 GdiCreateCompatibleDC()
{
    const u64 pid = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);

    // Per-process ceiling: count what this owner already holds before
    // handing out one more slot from the system-wide table.
    if (pid != 0)
    {
        u32 held = 0;
        for (u32 i = 0; i < kMaxMemDcs; ++i)
        {
            if (g_mem_dcs[i].alive && g_mem_dcs[i].owner_pid == pid)
                ++held;
        }
        if (held >= kMaxMemDcsPerProcess)
            return 0;
    }

    for (u32 i = 0; i < kMaxMemDcs; ++i)
    {
        if (!g_mem_dcs[i].alive)
        {
            g_mem_dcs[i].owner_pid = pid;
            g_mem_dcs[i].selected_bitmap = 0;
            // Win32 DC defaults: text = black, bk = white, bk_mode =
            // OPAQUE. (Our boot-time compositor paints glyphs white
            // on transparent, but the real Win32 default is the
            // opposite — black on white opaque. Match Win32 so PEs
            // that skip SetTextColor still render readably.)
            g_mem_dcs[i].text_color = 0x00000000;
            g_mem_dcs[i].bk_color = 0x00FFFFFF;
            g_mem_dcs[i].bk_mode = kBkModeOpaque;
            g_mem_dcs[i].rop2 = kRop2CopyPen;
            g_mem_dcs[i].selected_pen = 0;   // implicit BLACK_PEN
            g_mem_dcs[i].selected_brush = 0; // implicit WHITE_BRUSH
            g_mem_dcs[i].cur_x = 0;
            g_mem_dcs[i].cur_y = 0;
            g_mem_dcs[i].alive = true;
            return MakeHandle(kGdiTagMemDC, i);
        }
    }
    return 0;
}

u64 GdiCreateCompatibleBitmap(u32 width, u32 height)
{
    // Overflow-checked against the per-surface ceiling. `width` and
    // `height` are guest-supplied 32-bit integers, so this must not be
    // computed in 32-bit math — see gdi_surface_math.h.
    const u64 bytes = SurfaceByteSize(width, height);
    if (bytes == 0)
        return 0;

    // Reserve a slot and account its byte budget atomically BEFORE calling
    // KMalloc so concurrent threads cannot bypass the per-process ceiling,
    // overwrite each other's slot, or observe owner_pid == 0 before publication.
    const u64 pid = CallerPid();
    u32 slot = kMaxBitmaps;
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        if (pid != 0)
        {
            u32 held_count = 0;
            u64 held_bytes = 0;
            OwnerBitmapUsageLocked(pid, &held_count, &held_bytes);
            if (!BudgetAdmits(held_count, held_bytes, bytes, kMaxBitmapsPerProcess, kMaxBitmapBytesPerProcess))
                return 0;
        }
        for (u32 i = 0; i < kMaxBitmaps; ++i)
        {
            if (!g_bitmaps[i].alive && !g_bitmap_pins[i].reserved && !g_bitmap_pins[i].retire_pending &&
                g_bitmap_pins[i].pin_count == 0)
            {
                g_bitmap_pins[i].reserved = true;
                g_bitmap_pins[i].retire_pending = false;
                g_bitmap_pins[i].pin_count = 0;
                g_bitmap_pins[i].reserved_owner = pid;
                g_bitmap_pins[i].reserved_bytes = bytes;
                slot = i;
                break;
            }
        }
    }
    if (slot >= kMaxBitmaps)
        return 0;

    u32* buf = static_cast<u32*>(duetos::mm::KMalloc(bytes));
    if (buf == nullptr)
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        g_bitmap_pins[slot] = {};
        return 0;
    }
    // Zero-init so new bitmaps start fully black/transparent; avoids
    // leaking kernel heap bytes.
    const u64 pixels = bytes / 4;
    for (u64 i = 0; i < pixels; ++i)
        buf[i] = 0;

    bool reaped_in_flight = false;
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        if (g_bitmap_pins[slot].retire_pending)
        {
            // Owner exited while we were allocating — drop the reservation and
            // free the buffer outside the lock rather than leaking it.
            g_bitmap_pins[slot] = {};
            reaped_in_flight = true;
        }
        else
        {
            g_bitmaps[slot].owner_pid = pid;
            g_bitmaps[slot].width = width;
            g_bitmaps[slot].height = height;
            g_bitmaps[slot].pitch = width * 4;
            g_bitmaps[slot].pixels = buf;
            g_bitmaps[slot].alive = true;
            g_bitmap_pins[slot].reserved = false;
            g_bitmap_pins[slot].reserved_owner = 0;
            g_bitmap_pins[slot].reserved_bytes = 0;
        }
    }
    if (reaped_in_flight)
    {
        duetos::mm::KFree(buf);
        return 0;
    }
    return MakeHandle(kGdiTagBitmap, slot);
}

u64 GdiCreateSolidBrush(u32 rgb)
{
    const u64 pid = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);
    if (pid != 0)
    {
        u32 held = 0;
        for (u32 i = 6; i < kMaxBrushes; ++i)
        {
            if (g_brushes[i].alive && !g_brushes[i].stock && g_brushes[i].owner_pid == pid)
                ++held;
        }
        if (held >= kMaxBrushesPerProcess)
            return 0;
    }

    // Search from slot 6 — 0..5 are reserved for stock brushes.
    for (u32 i = 6; i < kMaxBrushes; ++i)
    {
        if (!g_brushes[i].alive)
        {
            g_brushes[i].owner_pid = pid;
            g_brushes[i].rgb = rgb;
            g_brushes[i].stock = false;
            g_brushes[i].alive = true;
            return MakeHandle(kGdiTagBrush, i);
        }
    }
    return 0;
}

u64 GdiGetStockObject(u32 index)
{
    // Brush slots 0..5 live in the brush table; pen slots 6..8 in
    // the pen table. The handle tag lets SelectObject discriminate
    // without a branch here.
    sync::SpinLockGuard guard(g_gdi_lock);
    if (index <= kStockNullBrush)
    {
        if (!g_brushes[index].alive)
            return 0;
        return MakeHandle(kGdiTagBrush, index);
    }
    if (index <= kStockNullPen)
    {
        if (!g_pens[index].alive)
            return 0;
        return MakeHandle(kGdiTagPen, index);
    }
    if (index == kStockSystemFont || index == kStockSystemFixedFont)
    {
        if (!g_fonts[index].alive)
            return 0;
        return MakeHandle(kGdiTagFont, index);
    }
    return 0;
}

u64 GdiCreatePen(u32 style, u32 width, u32 rgb)
{
    (void)style; // styles (PS_DASH / PS_DOT / etc.) ignored in v0
    const u64 pid = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);
    if (pid != 0)
    {
        u32 held = 0;
        for (u32 i = 9; i < kMaxPens; ++i)
        {
            if (g_pens[i].alive && !g_pens[i].stock && g_pens[i].owner_pid == pid)
                ++held;
        }
        if (held >= kMaxPensPerProcess)
            return 0;
    }

    for (u32 i = 9; i < kMaxPens; ++i)
    {
        if (!g_pens[i].alive)
        {
            g_pens[i].owner_pid = pid;
            g_pens[i].rgb = rgb;
            g_pens[i].width = (width == 0) ? 1 : width;
            g_pens[i].stock = false;
            g_pens[i].alive = true;
            return MakeHandle(kGdiTagPen, i);
        }
    }
    return 0;
}

u64 GdiCreateFont(u32 height, u32 weight, bool italic, u8 charset, const char* face_name)
{
    // Look up the best-matching font in the read-only font registry outside g_gdi_lock.
    const char* name = (face_name != nullptr && face_name[0] != '\0') ? face_name : "System";
    const graphics::FontEntry* entry = graphics::FontRegistryLookup(name, height, weight, italic, charset);
    if (entry == nullptr)
        return 0;

    // Compute the registry index from the pointer.
    const u32 reg_idx = static_cast<u32>(entry - graphics::FontRegistryGet(0));

    const u64 pid = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);
    if (pid != 0)
    {
        u32 held = 0;
        for (u32 i = 0; i < kMaxFonts; ++i)
        {
            if (g_fonts[i].alive && !g_fonts[i].stock && g_fonts[i].owner_pid == pid)
                ++held;
        }
        if (held >= kMaxFontsPerProcess)
            return 0;
    }

    // Find a free slot in the GDI font table. Stock fonts occupy
    // slots 13 and 16; non-stock allocations start from 0 but skip
    // occupied stock slots.
    for (u32 i = 0; i < kMaxFonts; ++i)
    {
        if (!g_fonts[i].alive)
        {
            g_fonts[i].owner_pid = pid;
            g_fonts[i].registry_index = reg_idx;
            g_fonts[i].stock = false;
            g_fonts[i].alive = true;
            return MakeHandle(kGdiTagFont, i);
        }
    }
    return 0;
}

u32 GdiSetTextColor(u64 hdc, u32 rgb)
{
    const u64 caller = CallerPid();
    if ((hdc & kGdiTagMask) == kGdiTagMemDC)
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        MemDC* dc = LookupMemDcLocked(hdc, caller);
        if (dc != nullptr)
        {
            const u32 prev = dc->text_color;
            dc->text_color = rgb;
            return prev;
        }
        return rgb;
    }
    if ((hdc & kGdiTagMask) == 0)
    {
        const u32 hwnd = static_cast<u32>(hdc);
        const u32 slot = ResolveOwnedWindowDcSlotUnlocked(hwnd);
        if (slot < kMaxWindowDcSlots)
        {
            sync::SpinLockGuard guard(g_gdi_lock);
            WindowDcState* s = EnsureWindowDcStateLocked(slot, hwnd);
            const u32 prev = s->text_color;
            s->text_color = rgb;
            s->text_color_set = true;
            return prev;
        }
    }
    return rgb;
}

u32 GdiSetBkColor(u64 hdc, u32 rgb)
{
    const u64 caller = CallerPid();
    if ((hdc & kGdiTagMask) == kGdiTagMemDC)
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        MemDC* dc = LookupMemDcLocked(hdc, caller);
        if (dc != nullptr)
        {
            const u32 prev = dc->bk_color;
            dc->bk_color = rgb;
            return prev;
        }
        return rgb;
    }
    if ((hdc & kGdiTagMask) == 0)
    {
        const u32 hwnd = static_cast<u32>(hdc);
        const u32 slot = ResolveOwnedWindowDcSlotUnlocked(hwnd);
        if (slot < kMaxWindowDcSlots)
        {
            sync::SpinLockGuard guard(g_gdi_lock);
            WindowDcState* s = EnsureWindowDcStateLocked(slot, hwnd);
            const u32 prev = s->bk_color;
            s->bk_color = rgb;
            return prev;
        }
    }
    return rgb;
}

u8 GdiSetBkMode(u64 hdc, u8 mode)
{
    if (mode != kBkModeTransparent && mode != kBkModeOpaque)
        return 0;
    const u64 caller = CallerPid();
    if ((hdc & kGdiTagMask) == kGdiTagMemDC)
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        MemDC* dc = LookupMemDcLocked(hdc, caller);
        if (dc != nullptr)
        {
            const u8 prev = dc->bk_mode;
            dc->bk_mode = mode;
            return prev;
        }
        return mode;
    }
    if ((hdc & kGdiTagMask) == 0)
    {
        const u32 hwnd = static_cast<u32>(hdc);
        const u32 slot = ResolveOwnedWindowDcSlotUnlocked(hwnd);
        if (slot < kMaxWindowDcSlots)
        {
            sync::SpinLockGuard guard(g_gdi_lock);
            WindowDcState* s = EnsureWindowDcStateLocked(slot, hwnd);
            const u8 prev = s->bk_mode;
            s->bk_mode = mode;
            return prev;
        }
    }
    return mode;
}

u8 GdiSetRop2(u64 hdc, u8 mode)
{
    if (!Rop2ModeValid(mode))
        return 0;
    const u64 caller = CallerPid();
    if ((hdc & kGdiTagMask) == kGdiTagMemDC)
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        MemDC* dc = LookupMemDcLocked(hdc, caller);
        if (dc != nullptr)
        {
            const u8 prev = dc->rop2;
            dc->rop2 = mode;
            return prev;
        }
        return mode;
    }
    if ((hdc & kGdiTagMask) == 0)
    {
        const u32 hwnd = static_cast<u32>(hdc);
        const u32 slot = ResolveOwnedWindowDcSlotUnlocked(hwnd);
        if (slot < kMaxWindowDcSlots)
        {
            sync::SpinLockGuard guard(g_gdi_lock);
            WindowDcState* s = EnsureWindowDcStateLocked(slot, hwnd);
            const u8 prev = s->rop2;
            s->rop2 = mode;
            return prev;
        }
    }
    return mode;
}

u64 GdiSelectObject(u64 hdc, u64 hobj)
{
    const u64 obj_tag = hobj & kGdiTagMask;
    const u64 caller = CallerPid();
    if ((hdc & kGdiTagMask) == kGdiTagMemDC)
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        MemDC* dc = LookupMemDcLocked(hdc, caller);
        if (dc == nullptr)
            return hobj;
        if (obj_tag == kGdiTagBitmap && LookupBitmapIndexLocked(hobj, caller) < kMaxBitmaps)
        {
            const u64 prev = dc->selected_bitmap;
            dc->selected_bitmap = hobj;
            return prev;
        }
        if (obj_tag == kGdiTagPen && LookupPenLocked(hobj, caller) != nullptr)
        {
            const u64 prev = dc->selected_pen;
            dc->selected_pen = hobj;
            return prev;
        }
        if (obj_tag == kGdiTagBrush && LookupBrushLocked(hobj, caller) != nullptr)
        {
            const u64 prev = dc->selected_brush;
            dc->selected_brush = hobj;
            return prev;
        }
        if (obj_tag == kGdiTagFont && LookupFontLocked(hobj, caller) != nullptr)
        {
            const u64 prev = dc->selected_font;
            dc->selected_font = hobj;
            return prev;
        }
        return hobj;
    }
    // Window-HDC path — look up / lazily init the per-window DC
    // state. Pen, brush, and font selections land in the side
    // table so Rectangle / Ellipse / PatBlt / TextOut can consult them.
    if ((hdc & kGdiTagMask) == 0)
    {
        const u32 hwnd = static_cast<u32>(hdc);
        const u32 slot = ResolveOwnedWindowDcSlotUnlocked(hwnd);
        if (slot < kMaxWindowDcSlots)
        {
            sync::SpinLockGuard guard(g_gdi_lock);
            WindowDcState* s = EnsureWindowDcStateLocked(slot, hwnd);
            if (obj_tag == kGdiTagPen && LookupPenLocked(hobj, caller) != nullptr)
            {
                const u64 prev = s->selected_pen;
                s->selected_pen = hobj;
                return prev;
            }
            if (obj_tag == kGdiTagBrush && LookupBrushLocked(hobj, caller) != nullptr)
            {
                const u64 prev = s->selected_brush;
                s->selected_brush = hobj;
                return prev;
            }
            if (obj_tag == kGdiTagFont && LookupFontLocked(hobj, caller) != nullptr)
            {
                const u64 prev = s->selected_font;
                s->selected_font = hobj;
                return prev;
            }
        }
    }
    return hobj;
}

bool GdiDeleteDC(u64 hdc)
{
    const u64 caller = CallerPid();
    sync::SpinLockGuard guard(g_gdi_lock);
    MemDC* dc = LookupMemDcLocked(hdc, caller);
    if (dc == nullptr)
        return false;
    dc->alive = false;
    dc->owner_pid = 0;
    dc->selected_bitmap = 0;
    dc->selected_pen = 0;
    dc->selected_brush = 0;
    dc->selected_font = 0;
    return true;
}

bool GdiDeleteObject(u64 hobj)
{
    const u64 tag = hobj & kGdiTagMask;
    const u64 caller = CallerPid();
    if (tag == kGdiTagBitmap)
    {
        u32* to_free = nullptr;
        {
            sync::SpinLockGuard guard(g_gdi_lock);
            const u32 idx = LookupBitmapIndexLocked(hobj, caller);
            if (idx >= kMaxBitmaps)
                return false;
            g_bitmaps[idx].alive = false;
            if (g_bitmap_pins[idx].pin_count > 0)
            {
                // Defer KFree + slot reuse until the last concurrent pinner exits.
                g_bitmap_pins[idx].retire_pending = true;
            }
            else
            {
                to_free = g_bitmaps[idx].pixels;
                g_bitmaps[idx] = {};
                g_bitmap_pins[idx] = {};
            }
        }
        if (to_free != nullptr)
            duetos::mm::KFree(to_free);
        return true;
    }
    sync::SpinLockGuard guard(g_gdi_lock);
    if (tag == kGdiTagBrush)
    {
        Brush* b = LookupBrushLocked(hobj, caller);
        if (b == nullptr)
            return false;
        if (b->stock)
            return true; // no-op on stock per Win32 spec
        b->alive = false;
        b->owner_pid = 0;
        return true;
    }
    if (tag == kGdiTagPen)
    {
        Pen* p = LookupPenLocked(hobj, caller);
        if (p == nullptr)
            return false;
        if (p->stock)
            return true;
        p->alive = false;
        p->owner_pid = 0;
        return true;
    }
    if (tag == kGdiTagFont)
    {
        GdiFont* f = LookupFontLocked(hobj, caller);
        if (f == nullptr)
            return false;
        if (f->stock)
            return true; // no-op on stock per Win32 spec
        f->alive = false;
        f->owner_pid = 0;
        return true;
    }
    return false;
}

u32 GdiReapByOwner(u64 pid)
{
    // pid 0 is the shared/kernel owner: the stock brushes and pens
    // live there and must survive every process exit.
    if (pid == 0)
        return 0;

    u32 reaped = 0;
    u64 freed_bytes = 0;
    u32* to_free[kMaxBitmaps] = {};
    u32 to_free_count = 0;

    {
        sync::SpinLockGuard guard(g_gdi_lock);
        for (u32 i = 0; i < kMaxMemDcs; ++i)
        {
            if (g_mem_dcs[i].alive && g_mem_dcs[i].owner_pid == pid)
            {
                g_mem_dcs[i].alive = false;
                g_mem_dcs[i].owner_pid = 0;
                g_mem_dcs[i].selected_bitmap = 0;
                g_mem_dcs[i].selected_pen = 0;
                g_mem_dcs[i].selected_brush = 0;
                g_mem_dcs[i].selected_font = 0;
                ++reaped;
            }
        }
        for (u32 i = 0; i < kMaxBitmaps; ++i)
        {
            if (g_bitmaps[i].alive && g_bitmaps[i].owner_pid == pid)
            {
                freed_bytes += static_cast<u64>(g_bitmaps[i].pitch) * g_bitmaps[i].height;
                g_bitmaps[i].alive = false;
                if (g_bitmap_pins[i].pin_count > 0)
                {
                    g_bitmap_pins[i].retire_pending = true;
                }
                else
                {
                    if (g_bitmaps[i].pixels != nullptr)
                        to_free[to_free_count++] = g_bitmaps[i].pixels;
                    g_bitmaps[i] = {};
                    g_bitmap_pins[i] = {};
                }
                ++reaped;
            }
            else if (g_bitmap_pins[i].reserved && g_bitmap_pins[i].reserved_owner == pid)
            {
                // Mark in-flight creator so it frees its buffer on completion.
                g_bitmap_pins[i].retire_pending = true;
            }
        }
        for (u32 i = 0; i < kMaxBrushes; ++i)
        {
            if (g_brushes[i].alive && !g_brushes[i].stock && g_brushes[i].owner_pid == pid)
            {
                g_brushes[i].alive = false;
                g_brushes[i].owner_pid = 0;
                ++reaped;
            }
        }
        for (u32 i = 0; i < kMaxPens; ++i)
        {
            if (g_pens[i].alive && !g_pens[i].stock && g_pens[i].owner_pid == pid)
            {
                g_pens[i].alive = false;
                g_pens[i].owner_pid = 0;
                ++reaped;
            }
        }
        for (u32 i = 0; i < kMaxFonts; ++i)
        {
            if (g_fonts[i].alive && !g_fonts[i].stock && g_fonts[i].owner_pid == pid)
            {
                g_fonts[i].alive = false;
                g_fonts[i].owner_pid = 0;
                ++reaped;
            }
        }
    }

    for (u32 i = 0; i < to_free_count; ++i)
        duetos::mm::KFree(to_free[i]);

    if (reaped > 0)
    {
        arch::SerialLineGuard guard;
        arch::SerialWrite("[gdi] reap pid=");
        arch::SerialWriteHex(pid);
        arch::SerialWrite(" objects=");
        arch::SerialWriteHex(reaped);
        arch::SerialWrite(" bytes=");
        arch::SerialWriteHex(freed_bytes);
        arch::SerialWrite("\n");
    }
    return reaped;
}

GdiUsage GdiSnapshotUsage()
{
    GdiUsage u{0, 0, 0, 0, 0};
    sync::SpinLockGuard guard(g_gdi_lock);
    for (u32 i = 0; i < kMaxMemDcs; ++i)
    {
        if (g_mem_dcs[i].alive)
            ++u.mem_dcs;
    }
    for (u32 i = 0; i < kMaxBitmaps; ++i)
    {
        if (g_bitmaps[i].alive)
        {
            ++u.bitmaps;
            u.bitmap_bytes += static_cast<u64>(g_bitmaps[i].pitch) * g_bitmaps[i].height;
        }
    }
    for (u32 i = 0; i < kMaxBrushes; ++i)
    {
        if (g_brushes[i].alive && !g_brushes[i].stock)
            ++u.brushes;
    }
    for (u32 i = 0; i < kMaxPens; ++i)
    {
        if (g_pens[i].alive && !g_pens[i].stock)
            ++u.pens;
    }
    return u;
}

// --- Bitmap paint helpers ----------------------------------------
//
// These routines write raw pixels into a bitmap's BGRA8888 buffer.
// They're the "memDC" equivalent of the compositor's display-list
// replay — same output, just landing in a guest-owned off-screen
// buffer rather than the framebuffer.

void GdiPaintRectOnBitmapRop(Bitmap* bmp, i32 x, i32 y, i32 w, i32 h, u32 rgb, u8 rop2)
{
    if (bmp == nullptr || bmp->pixels == nullptr || w <= 0 || h <= 0)
        return;
    if (rop2 == kRop2Nop)
        return; // R2_NOP: destination stays bit-exact — skip the walk.
    // Clip against bitmap extents. Use i64 math so `x + w` can't
    // wrap for bad inputs. Negative starts are advanced to 0.
    i64 x0 = x;
    i64 y0 = y;
    i64 x1 = static_cast<i64>(x) + w;
    i64 y1 = static_cast<i64>(y) + h;
    if (x0 < 0)
        x0 = 0;
    if (y0 < 0)
        y0 = 0;
    if (x1 > static_cast<i64>(bmp->width))
        x1 = bmp->width;
    if (y1 > static_cast<i64>(bmp->height))
        y1 = bmp->height;
    if (x1 <= x0 || y1 <= y0)
        return;

    const u32 stride = bmp->pitch / 4;
    if (!Rop2NeedsDst(rop2))
    {
        // Destination-independent op (BLACK / NOTCOPYPEN / COPYPEN /
        // WHITE): one value, straight stores.
        const u32 value = Rop2Apply(rop2, 0, rgb);
        for (i64 yy = y0; yy < y1; ++yy)
        {
            u32* row = bmp->pixels + static_cast<u64>(yy) * stride;
            for (i64 xx = x0; xx < x1; ++xx)
                row[xx] = value;
        }
        return;
    }
    // Read-modify-write ops (the twelve dst-reading R2_* codes).
    for (i64 yy = y0; yy < y1; ++yy)
    {
        u32* row = bmp->pixels + static_cast<u64>(yy) * stride;
        for (i64 xx = x0; xx < x1; ++xx)
            row[xx] = Rop2Apply(rop2, row[xx], rgb);
    }
}

void GdiPaintRectOnBitmap(Bitmap* bmp, i32 x, i32 y, i32 w, i32 h, u32 rgb)
{
    GdiPaintRectOnBitmapRop(bmp, x, y, w, h, rgb, kRop2CopyPen);
}

void GdiPaintTextOnBitmap(Bitmap* bmp, i32 x, i32 y, const char* text, u32 fg, u32 bg, bool opaque)
{
    if (bmp == nullptr || bmp->pixels == nullptr || text == nullptr)
        return;
    using namespace duetos::drivers::video;
    const u32 stride = bmp->pitch / 4;
    i64 cur_x = x;
    for (u32 i = 0; text[i] != '\0'; ++i)
    {
        if (cur_x + static_cast<i64>(kGlyphWidth) <= 0 || cur_x >= static_cast<i64>(bmp->width))
            break;
        const u8* glyph = Font8x8Lookup(text[i]);
        for (u32 row = 0; row < kGlyphHeight; ++row)
        {
            const i64 py = static_cast<i64>(y) + static_cast<i64>(row);
            if (py < 0 || py >= static_cast<i64>(bmp->height))
                continue;
            const u8 bits = glyph[row];
            u32* dst_row = bmp->pixels + static_cast<u64>(py) * stride;
            for (u32 col = 0; col < kGlyphWidth; ++col)
            {
                const i64 px = cur_x + static_cast<i64>(col);
                if (px < 0 || px >= static_cast<i64>(bmp->width))
                    continue;
                const bool on = (bits & (0x80u >> col)) != 0;
                if (on)
                    dst_row[px] = fg;
                else if (opaque)
                    dst_row[px] = bg;
            }
        }
        cur_x += static_cast<i64>(kGlyphWidth);
    }
}

const graphics::FontEntry* GdiResolveDcFont(u64 font_handle)
{
    if (font_handle != 0)
    {
        bool found = false;
        u32 reg_idx = 0;
        {
            const u64 caller = CallerPid();
            sync::SpinLockGuard guard(g_gdi_lock);
            const GdiFont* gf = LookupFontLocked(font_handle, caller);
            if (gf != nullptr)
            {
                reg_idx = gf->registry_index;
                found = true;
            }
        }
        if (found)
        {
            const graphics::FontEntry* fe = graphics::FontRegistryGet(reg_idx);
            if (fe != nullptr)
                return fe;
        }
    }
    // Fallback: System font at slot 0.
    return graphics::FontRegistryGet(0);
}

void GdiPaintTextOnBitmapWithFont(Bitmap* bmp, i32 x, i32 y, const char* text, u32 fg, u32 bg, bool opaque,
                                  u64 font_handle)
{
    if (bmp == nullptr || bmp->pixels == nullptr || text == nullptr)
        return;

    const graphics::FontEntry* font = GdiResolveDcFont(font_handle);
    if (font == nullptr)
    {
        // No font registry at all — impossible after GdiInit, but
        // fall back to the legacy 8x8 path as a safety net.
        GdiPaintTextOnBitmap(bmp, x, y, text, fg, bg, opaque);
        return;
    }

    if (static_cast<i64>(y) + static_cast<i64>(font->glyph_height) <= 0 ||
        static_cast<i64>(y) >= static_cast<i64>(bmp->height))
    {
        return;
    }

    const u32 stride = bmp->pitch / 4;
    i64 cur_x = x;
    for (u32 i = 0; text[i] != '\0'; ++i)
    {
        if (cur_x + static_cast<i64>(font->glyph_width) <= 0 || cur_x >= static_cast<i64>(bmp->width))
            break;
        graphics::FontDrawChar(font, bmp->pixels, stride, bmp->width, bmp->height, static_cast<i32>(cur_x), y, text[i],
                               fg, bg, opaque);
        cur_x += static_cast<i64>(font->glyph_width);
    }
}

namespace
{

__extension__ using GdiI128 = __int128;
__extension__ using GdiU128 = unsigned __int128;

// Exact truncating (a * num) / den for den > 0 and 0 <= num <= den, avoiding
// 128-bit division libcalls (__divti3 / __udivti3 are not linked in the
// freestanding kernel).
i64 MulDivTrunc64(i64 a, i64 num, i64 den)
{
    if (a == 0 || num == 0 || den <= 0)
        return 0;
    const bool neg = (a < 0) != (num < 0);
    const u64 ua = (a < 0) ? (0ULL - static_cast<u64>(a)) : static_cast<u64>(a);
    const u64 un = (num < 0) ? (0ULL - static_cast<u64>(num)) : static_cast<u64>(num);
    const u64 ud = static_cast<u64>(den);
    const GdiU128 prod = static_cast<GdiU128>(ua) * static_cast<GdiU128>(un);
    const u64 hi = static_cast<u64>(prod >> 64);
    const u64 lo = static_cast<u64>(prod);
    u64 q = 0;
    if (hi == 0)
    {
        q = lo / ud;
    }
    else
    {
        u64 rem = hi % ud;
        for (u32 bit = 64; bit > 0; --bit)
        {
            const u64 next_bit = (lo >> (bit - 1)) & 1ULL;
            const bool carry = (rem >> 63) != 0;
            rem = (rem << 1) | next_bit;
            q <<= 1;
            if (carry || rem >= ud)
            {
                rem -= ud;
                q |= 1ULL;
            }
        }
    }
    if (neg)
        return static_cast<i64>(0ULL - q);
    return static_cast<i64>(q);
}

// Exact O(1) Liang-Barsky clip of a 64-bit integer segment against
// [0, max_x] x [0, max_y] using 128-bit rational comparisons so arbitrary
// user coordinates (including INT32_MIN..INT32_MAX) cannot overflow or
// force a multi-billion-iteration Bresenham walk.
bool ClipLineSegment64(i64* x0, i64* y0, i64* x1, i64* y1, i64 max_x, i64 max_y)
{
    if (max_x < 0 || max_y < 0)
        return false;
    const i64 sx0 = *x0;
    const i64 sy0 = *y0;
    const i64 sx1 = *x1;
    const i64 sy1 = *y1;
    if ((sx0 < 0 && sx1 < 0) || (sx0 > max_x && sx1 > max_x) || (sy0 < 0 && sy1 < 0) || (sy0 > max_y && sy1 > max_y))
        return false;
    // Fast path: endpoints already in-bounds — preserve exact integer endpoints.
    if (sx0 >= 0 && sx0 <= max_x && sy0 >= 0 && sy0 <= max_y && sx1 >= 0 && sx1 <= max_x && sy1 >= 0 && sy1 <= max_y)
        return true;

    const i64 dx = sx1 - sx0;
    const i64 dy = sy1 - sy0;
    i64 n_min = 0;
    i64 d_min = 1;
    i64 n_max = 1;
    i64 d_max = 1;

    auto clip_edge = [&](i64 p, i64 q) -> bool
    {
        if (p == 0)
            return q >= 0;
        if (p < 0)
        {
            const i64 num = -q;
            const i64 den = -p;
            if (num > 0)
            {
                if (static_cast<GdiI128>(num) * d_min > static_cast<GdiI128>(n_min) * den)
                {
                    n_min = num;
                    d_min = den;
                }
            }
        }
        else
        {
            if (q < 0)
                return false;
            if (static_cast<GdiI128>(q) * d_max < static_cast<GdiI128>(n_max) * p)
            {
                n_max = q;
                d_max = p;
            }
        }
        return true;
    };

    if (!clip_edge(-dx, sx0) || !clip_edge(dx, max_x - sx0) || !clip_edge(-dy, sy0) || !clip_edge(dy, max_y - sy0))
        return false;
    if (static_cast<GdiI128>(n_min) * d_max > static_cast<GdiI128>(n_max) * d_min)
        return false;

    i64 cx0 = sx0;
    i64 cy0 = sy0;
    if (n_min > 0)
    {
        cx0 = sx0 + MulDivTrunc64(dx, n_min, d_min);
        cy0 = sy0 + MulDivTrunc64(dy, n_min, d_min);
    }
    i64 cx1 = sx1;
    i64 cy1 = sy1;
    if (n_max < d_max)
    {
        cx1 = sx0 + MulDivTrunc64(dx, n_max, d_max);
        cy1 = sy0 + MulDivTrunc64(dy, n_max, d_max);
    }
    if (cx0 < 0)
        cx0 = 0;
    else if (cx0 > max_x)
        cx0 = max_x;
    if (cy0 < 0)
        cy0 = 0;
    else if (cy0 > max_y)
        cy0 = max_y;
    if (cx1 < 0)
        cx1 = 0;
    else if (cx1 > max_x)
        cx1 = max_x;
    if (cy1 < 0)
        cy1 = 0;
    else if (cy1 > max_y)
        cy1 = max_y;

    *x0 = cx0;
    *y0 = cy0;
    *x1 = cx1;
    *y1 = cy1;
    return true;
}

void DrawLineOnBitmapRop64(Bitmap* bmp, i64 x0, i64 y0, i64 x1, i64 y1, u32 rgb, u8 rop2)
{
    if (bmp == nullptr || bmp->pixels == nullptr || bmp->width == 0 || bmp->height == 0)
        return;
    if (rop2 == kRop2Nop)
        return; // R2_NOP: destination stays bit-exact — skip the walk.

    const i64 max_x = static_cast<i64>(bmp->width) - 1;
    const i64 max_y = static_cast<i64>(bmp->height) - 1;
    if (!ClipLineSegment64(&x0, &y0, &x1, &y1, max_x, max_y))
        return;

    const i64 dx = (x1 > x0) ? (x1 - x0) : (x0 - x1);
    const i64 dy = (y1 > y0) ? -(y1 - y0) : -(y0 - y1);
    const i64 sx = (x0 < x1) ? 1 : -1;
    const i64 sy = (y0 < y1) ? 1 : -1;
    i64 err = dx + dy;
    i64 x = x0;
    i64 y = y0;
    const u32 stride = bmp->pitch / 4;
    const u64 max_steps = static_cast<u64>(bmp->width) + static_cast<u64>(bmp->height) + 4u;
    for (u64 step = 0; step < max_steps; ++step)
    {
        if (x >= 0 && y >= 0 && static_cast<u64>(x) < bmp->width && static_cast<u64>(y) < bmp->height)
        {
            u32* px = bmp->pixels + static_cast<u64>(y) * stride + static_cast<u64>(x);
            *px = Rop2Apply(rop2, *px, rgb);
        }
        if (x == x1 && y == y1)
            break;
        const i64 e2 = 2 * err;
        if (e2 >= dy)
        {
            err += dy;
            x += sx;
        }
        if (e2 <= dx)
        {
            err += dx;
            y += sy;
        }
    }
}

} // namespace

void GdiDrawLineOnBitmapRop(Bitmap* bmp, i32 x0, i32 y0, i32 x1, i32 y1, u32 rgb, u8 rop2)
{
    DrawLineOnBitmapRop64(bmp, x0, y0, x1, y1, rgb, rop2);
}

void GdiDrawLineOnBitmap(Bitmap* bmp, i32 x0, i32 y0, i32 x1, i32 y1, u32 rgb)
{
    GdiDrawLineOnBitmapRop(bmp, x0, y0, x1, y1, rgb, kRop2CopyPen);
}

void GdiBlitIntoBitmap(Bitmap* bmp, i32 dst_x, i32 dst_y, const u32* src, u32 src_w, u32 src_h, u32 src_pitch_px)
{
    if (bmp == nullptr || bmp->pixels == nullptr || src == nullptr || src_w == 0 || src_h == 0)
        return;
    i64 dx0 = dst_x;
    i64 dy0 = dst_y;
    i64 dx1 = static_cast<i64>(dst_x) + src_w;
    i64 dy1 = static_cast<i64>(dst_y) + src_h;
    // Track the src offset implied by left/top clipping so we walk
    // the correct source row even when dst_x/dst_y are negative.
    i64 sx_off = 0;
    i64 sy_off = 0;
    if (dx0 < 0)
    {
        sx_off = -dx0;
        dx0 = 0;
    }
    if (dy0 < 0)
    {
        sy_off = -dy0;
        dy0 = 0;
    }
    if (dx1 > static_cast<i64>(bmp->width))
        dx1 = bmp->width;
    if (dy1 > static_cast<i64>(bmp->height))
        dy1 = bmp->height;
    if (dx1 <= dx0 || dy1 <= dy0)
        return;

    const u32 stride = bmp->pitch / 4;
    for (i64 yy = dy0; yy < dy1; ++yy)
    {
        const u32* src_row = src + static_cast<u64>(yy - dy0 + sy_off) * src_pitch_px + static_cast<u64>(sx_off);
        u32* dst_row = bmp->pixels + static_cast<u64>(yy) * stride;
        for (i64 xx = dx0; xx < dx1; ++xx)
            dst_row[xx] = src_row[xx - dx0];
    }
}

// --- Syscall dispatchers -----------------------------------------

void DoGdiCreateCompatibleDC(arch::TrapFrame* frame)
{
    // rdi = hdc_src (ignored in v0; we don't copy DC colour state)
    (void)frame->rdi;
    frame->rax = GdiCreateCompatibleDC();
}

void DoGdiCreateCompatibleBitmap(arch::TrapFrame* frame)
{
    // rdi = hdc (ignored), rsi = width, rdx = height
    const u32 w = static_cast<u32>(frame->rsi);
    const u32 h = static_cast<u32>(frame->rdx);
    frame->rax = GdiCreateCompatibleBitmap(w, h);
}

void DoGdiCreateSolidBrush(arch::TrapFrame* frame)
{
    // rdi = COLORREF (Win32 layout 0x00BBGGRR)
    const u32 cr = static_cast<u32>(frame->rdi);
    const u32 rgb = ((cr & 0xFF) << 16) | (((cr >> 8) & 0xFF) << 8) | ((cr >> 16) & 0xFF);
    frame->rax = GdiCreateSolidBrush(rgb);
}

void DoGdiGetStockObject(arch::TrapFrame* frame)
{
    frame->rax = GdiGetStockObject(static_cast<u32>(frame->rdi));
}

void DoGdiSelectObject(arch::TrapFrame* frame)
{
    frame->rax = GdiSelectObject(frame->rdi, frame->rsi);
}

void DoGdiDeleteDC(arch::TrapFrame* frame)
{
    frame->rax = GdiDeleteDC(frame->rdi) ? 1 : 0;
}

void DoGdiDeleteObject(arch::TrapFrame* frame)
{
    frame->rax = GdiDeleteObject(frame->rdi) ? 1 : 0;
}

// Packed 9-arg BitBlt struct the user stub builds on its stack.
// Field widths are u64 for every slot; the low 32 bits of each
// integer arg carry the meaningful value (Win64 int passes in
// 32-bit registers, upper 32 bits of the argument register are
// undefined — we tolerate garbage there).
struct BitBltArgs
{
    u64 hdc_dst;
    u64 x;
    u64 y;
    u64 cx;
    u64 cy;
    u64 hdc_src;
    u64 x1;
    u64 y1;
    u64 rop;
};

void DoGdiSetTextColor(arch::TrapFrame* frame)
{
    // rdi = HDC, rsi = COLORREF
    const u32 cr = static_cast<u32>(frame->rsi);
    const u32 rgb = ((cr & 0xFF) << 16) | (((cr >> 8) & 0xFF) << 8) | ((cr >> 16) & 0xFF);
    const u32 prev_rgb = GdiSetTextColor(frame->rdi, rgb);
    // Return value is a COLORREF (Win32 layout). Re-pack.
    const u32 prev_cr = ((prev_rgb & 0xFF) << 16) | (((prev_rgb >> 8) & 0xFF) << 8) | ((prev_rgb >> 16) & 0xFF);
    frame->rax = prev_cr;
}

void DoGdiSetBkColor(arch::TrapFrame* frame)
{
    const u32 cr = static_cast<u32>(frame->rsi);
    const u32 rgb = ((cr & 0xFF) << 16) | (((cr >> 8) & 0xFF) << 8) | ((cr >> 16) & 0xFF);
    const u32 prev_rgb = GdiSetBkColor(frame->rdi, rgb);
    const u32 prev_cr = ((prev_rgb & 0xFF) << 16) | (((prev_rgb >> 8) & 0xFF) << 8) | ((prev_rgb >> 16) & 0xFF);
    frame->rax = prev_cr;
}

void DoGdiSetBkMode(arch::TrapFrame* frame)
{
    frame->rax = GdiSetBkMode(frame->rdi, static_cast<u8>(frame->rsi));
}

void DoGdiSetRop2(arch::TrapFrame* frame)
{
    // rdi = HDC (memDC handle or raw HWND), rsi = R2_* mode.
    frame->rax = GdiSetRop2(frame->rdi, static_cast<u8>(frame->rsi));
}

void DoGdiBitBltDC(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 user_args = frame->rdi;
    if (user_args == 0)
    {
        frame->rax = 0;
        return;
    }
    BitBltArgs args{};
    if (!duetos::mm::CopyFromUser(&args, reinterpret_cast<const void*>(user_args), sizeof(args)))
    {
        frame->rax = 0;
        return;
    }

    // Pull + range-check every dimension.
    const i32 dst_x = static_cast<i32>(static_cast<u32>(args.x));
    const i32 dst_y = static_cast<i32>(static_cast<u32>(args.y));
    const i32 cx = static_cast<i32>(static_cast<u32>(args.cx));
    const i32 cy = static_cast<i32>(static_cast<u32>(args.cy));
    const i32 src_x = static_cast<i32>(static_cast<u32>(args.x1));
    const i32 src_y = static_cast<i32>(static_cast<u32>(args.y1));

    if (cx <= 0 || cy <= 0)
    {
        frame->rax = 0;
        return;
    }
    // Cap by the per-window pool so we don't ever allocate a
    // staging buffer larger than the pool can accept.
    if (static_cast<u64>(cx) * static_cast<u64>(cy) > kWinBlitMaxPx)
    {
        frame->rax = 0;
        return;
    }

    // Source: a memory DC with a selected compatible bitmap. Pin it so
    // concurrent DeleteObject / GdiReapByOwner cannot free `pixels` while
    // we allocate staging memory and copy pixels out.
    BitmapPinGuard src_pin;
    MemDC src_dc{};
    Bitmap src_bmp{};
    if (!GdiPinMemDcBitmap(args.hdc_src, &src_dc, &src_bmp, &src_pin.slot))
    {
        frame->rax = 0;
        return;
    }
    src_pin.pinned = true;

    if (src_x < 0 || src_y < 0 || static_cast<u64>(src_x) + static_cast<u64>(cx) > src_bmp.width ||
        static_cast<u64>(src_y) + static_cast<u64>(cy) > src_bmp.height)
    {
        frame->rax = 0;
        return;
    }

    // Extract the source subrect into a contiguous staging buffer.
    // The per-window blit-pool writer `WindowClientBitBlt` expects
    // row-major tight-packed BGRA pixels (pitch = width*4).
    const u32 bytes = static_cast<u32>(cx) * static_cast<u32>(cy) * 4;
    u32* staging = static_cast<u32*>(duetos::mm::KMalloc(bytes));
    if (staging == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u32* src_rows = src_bmp.pixels;
    const u32 src_stride_px = src_bmp.pitch / 4;
    for (u32 row = 0; row < static_cast<u32>(cy); ++row)
    {
        const u32* src_row = src_rows + static_cast<u64>(static_cast<u32>(src_y) + row) * src_stride_px +
                             static_cast<u64>(static_cast<u32>(src_x));
        u32* dst_row = staging + static_cast<u64>(row) * static_cast<u64>(static_cast<u32>(cx));
        for (u32 col = 0; col < static_cast<u32>(cx); ++col)
            dst_row[col] = src_row[col];
    }
    // Release source pin before dispatching to destination (supports self-blits cleanly).
    GdiUnpinBitmap(src_pin.slot);
    src_pin.pinned = false;
    (void)args.rop; // SRCCOPY assumed in v0

    // Destination can be either a window HWND (display-list Blit
    // prim + compose) or a memDC with a selected bitmap (direct
    // write into the bitmap buffer). Dispatch by handle tag.
    const u64 dst_tag = args.hdc_dst & kGdiTagMask;
    bool ok = false;
    if (dst_tag == kGdiTagMemDC)
    {
        BitmapPinGuard dst_pin;
        MemDC dst_dc{};
        Bitmap dst_bmp{};
        if (GdiPinMemDcBitmap(args.hdc_dst, &dst_dc, &dst_bmp, &dst_pin.slot))
        {
            dst_pin.pinned = true;
            GdiBlitIntoBitmap(&dst_bmp, dst_x, dst_y, staging, static_cast<u32>(cx), static_cast<u32>(cy),
                              static_cast<u32>(cx));
            ok = true;
        }
    }
    else if (dst_tag == 0)
    {
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(args.hdc_dst, proc->pid);
        if (h_comp != kWindowInvalid)
        {
            WindowClientBitBlt(h_comp, dst_x, dst_y, staging, static_cast<u32>(cx), static_cast<u32>(cy));
            const Theme& theme = ThemeCurrent();
            DesktopCompose(theme.desktop_bg, nullptr);
            ok = true;
        }
        CompositorUnlock();
    }

    duetos::mm::KFree(staging);
    frame->rax = ok ? 1 : 0;
}

// Packed 11-arg StretchBlt struct — same convention as BitBltArgs.
struct StretchBltArgs
{
    u64 hdc_dst;
    u64 dst_x;
    u64 dst_y;
    u64 dst_w;
    u64 dst_h;
    u64 hdc_src;
    u64 src_x;
    u64 src_y;
    u64 src_w;
    u64 src_h;
    u64 rop;
};

void DoGdiStretchBltDC(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;

    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 user_args = frame->rdi;
    if (user_args == 0)
    {
        frame->rax = 0;
        return;
    }
    StretchBltArgs args{};
    if (!duetos::mm::CopyFromUser(&args, reinterpret_cast<const void*>(user_args), sizeof(args)))
    {
        frame->rax = 0;
        return;
    }

    const i32 dst_x = static_cast<i32>(static_cast<u32>(args.dst_x));
    const i32 dst_y = static_cast<i32>(static_cast<u32>(args.dst_y));
    const i32 dst_w = static_cast<i32>(static_cast<u32>(args.dst_w));
    const i32 dst_h = static_cast<i32>(static_cast<u32>(args.dst_h));
    const i32 src_x = static_cast<i32>(static_cast<u32>(args.src_x));
    const i32 src_y = static_cast<i32>(static_cast<u32>(args.src_y));
    const i32 src_w = static_cast<i32>(static_cast<u32>(args.src_w));
    const i32 src_h = static_cast<i32>(static_cast<u32>(args.src_h));

    if (dst_w <= 0 || dst_h <= 0 || src_w <= 0 || src_h <= 0)
    {
        frame->rax = 0;
        return;
    }
    if (static_cast<u64>(dst_w) * static_cast<u64>(dst_h) > kWinBlitMaxPx)
    {
        frame->rax = 0;
        return;
    }

    // Source must be a memDC + selected bitmap; pin across staging copy.
    BitmapPinGuard src_pin;
    MemDC src_dc{};
    Bitmap src_bmp{};
    if (!GdiPinMemDcBitmap(args.hdc_src, &src_dc, &src_bmp, &src_pin.slot))
    {
        frame->rax = 0;
        return;
    }
    src_pin.pinned = true;

    if (src_x < 0 || src_y < 0 || static_cast<u64>(src_x) + static_cast<u64>(src_w) > src_bmp.width ||
        static_cast<u64>(src_y) + static_cast<u64>(src_h) > src_bmp.height)
    {
        frame->rax = 0;
        return;
    }

    const u32 bytes = static_cast<u32>(dst_w) * static_cast<u32>(dst_h) * 4;
    u32* staging = static_cast<u32*>(duetos::mm::KMalloc(bytes));
    if (staging == nullptr)
    {
        frame->rax = 0;
        return;
    }

    // Nearest-neighbor scale: for each dst pixel (ox, oy), sample
    // src at `(src_x + ox * src_w / dst_w, src_y + oy * src_h /
    // dst_h)`. Using u64 intermediates keeps the multiplication
    // from overflowing for large src dimensions.
    const u32 src_stride = src_bmp.pitch / 4;
    const u32* src_rows = src_bmp.pixels;
    for (i32 oy = 0; oy < dst_h; ++oy)
    {
        const u32 sy = static_cast<u32>(src_y) +
                       static_cast<u32>((static_cast<u64>(oy) * static_cast<u64>(src_h)) / static_cast<u64>(dst_h));
        const u32* src_row = src_rows + static_cast<u64>(sy) * src_stride;
        u32* dst_row = staging + static_cast<u64>(static_cast<u32>(oy)) * static_cast<u64>(static_cast<u32>(dst_w));
        for (i32 ox = 0; ox < dst_w; ++ox)
        {
            const u32 sx = static_cast<u32>(src_x) +
                           static_cast<u32>((static_cast<u64>(ox) * static_cast<u64>(src_w)) / static_cast<u64>(dst_w));
            dst_row[ox] = src_row[sx];
        }
    }
    GdiUnpinBitmap(src_pin.slot);
    src_pin.pinned = false;
    (void)args.rop;

    // Dispatch by dst handle tag — same shape as BitBlt.
    const u64 dst_tag = args.hdc_dst & kGdiTagMask;
    bool ok = false;
    if (dst_tag == kGdiTagMemDC)
    {
        BitmapPinGuard dst_pin;
        MemDC dst_dc{};
        Bitmap dst_bmp{};
        if (GdiPinMemDcBitmap(args.hdc_dst, &dst_dc, &dst_bmp, &dst_pin.slot))
        {
            dst_pin.pinned = true;
            GdiBlitIntoBitmap(&dst_bmp, dst_x, dst_y, staging, static_cast<u32>(dst_w), static_cast<u32>(dst_h),
                              static_cast<u32>(dst_w));
            ok = true;
        }
    }
    else if (dst_tag == 0)
    {
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(args.hdc_dst, proc->pid);
        if (h_comp != kWindowInvalid)
        {
            WindowClientBitBlt(h_comp, dst_x, dst_y, staging, static_cast<u32>(dst_w), static_cast<u32>(dst_h));
            const Theme& theme = ThemeCurrent();
            DesktopCompose(theme.desktop_bg, nullptr);
            ok = true;
        }
        CompositorUnlock();
    }

    duetos::mm::KFree(staging);
    frame->rax = ok ? 1 : 0;
}

void DoGdiCreatePen(arch::TrapFrame* frame)
{
    // rdi = style, rsi = width, rdx = COLORREF (Win32 0x00BBGGRR).
    const u32 style = static_cast<u32>(frame->rdi);
    const u32 width = static_cast<u32>(frame->rsi);
    const u32 cr = static_cast<u32>(frame->rdx);
    const u32 rgb = ((cr & 0xFF) << 16) | (((cr >> 8) & 0xFF) << 8) | ((cr >> 16) & 0xFF);
    frame->rax = GdiCreatePen(style, width, rgb);
}

// Helper: resolve the current "pen colour" for an HDC. memDC uses
// `selected_pen` on the MemDC; window HDC uses the per-window DC
// state's `selected_pen`; either 0 = implicit BLACK_PEN.
u32 ResolvePenColor(u64 hdc)
{
    const u64 caller = CallerPid();
    if ((hdc & kGdiTagMask) == kGdiTagMemDC)
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        const MemDC* dc = LookupMemDcLocked(hdc, caller);
        const u64 pen = (dc != nullptr) ? dc->selected_pen : 0u;
        if (pen == 0)
            return 0x00000000;
        const Pen* p = LookupPenLocked(pen, caller);
        return (p != nullptr) ? p->rgb : 0x00000000u;
    }
    if ((hdc & kGdiTagMask) == 0)
    {
        const u32 hwnd = static_cast<u32>(hdc);
        const u32 slot = ResolveOwnedWindowDcSlotUnlocked(hwnd);
        if (slot < kMaxWindowDcSlots)
        {
            sync::SpinLockGuard guard(g_gdi_lock);
            const WindowDcState* s = EnsureWindowDcStateLocked(slot, hwnd);
            const u64 pen = s->selected_pen;
            if (pen == 0)
                return 0x00000000;
            const Pen* p = LookupPenLocked(pen, caller);
            return (p != nullptr) ? p->rgb : 0x00000000u;
        }
    }
    return 0x00000000;
}

void DoGdiMoveToEx(arch::TrapFrame* frame)
{
    // rdi = HDC, rsi = x, rdx = y, r10 = optional user LPPOINT out.
    const i32 x = static_cast<i32>(static_cast<u32>(frame->rsi));
    const i32 y = static_cast<i32>(static_cast<u32>(frame->rdx));
    const u64 user_out = frame->r10;
    const u64 caller = CallerPid();

    i32 old_x = 0, old_y = 0;
    bool ok = false;
    if ((frame->rdi & kGdiTagMask) == kGdiTagMemDC)
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        MemDC* dc = LookupMemDcLocked(frame->rdi, caller);
        if (dc != nullptr)
        {
            old_x = dc->cur_x;
            old_y = dc->cur_y;
            dc->cur_x = x;
            dc->cur_y = y;
            ok = true;
        }
    }
    else if ((frame->rdi & kGdiTagMask) == 0)
    {
        const u32 hwnd = static_cast<u32>(frame->rdi);
        const u32 slot = ResolveOwnedWindowDcSlotUnlocked(hwnd);
        if (slot < kMaxWindowDcSlots)
        {
            sync::SpinLockGuard guard(g_gdi_lock);
            WindowDcState* s = EnsureWindowDcStateLocked(slot, hwnd);
            old_x = s->cur_x;
            old_y = s->cur_y;
            s->cur_x = x;
            s->cur_y = y;
            ok = true;
        }
    }
    if (!ok)
    {
        frame->rax = 0;
        return;
    }
    if (user_out != 0)
    {
        // Win32 POINT is { LONG x; LONG y; } — 8 bytes, two i32s.
        i32 pt[2] = {old_x, old_y};
        if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_out), pt, sizeof(pt)))
        {
            frame->rax = 0;
            return;
        }
    }
    frame->rax = 1;
}

// Resolve the DC's current brush colour. Mirrors ResolvePenColor
// — memDC + WindowDcState both feed into a single brush lookup,
// fallback WHITE_BRUSH if none selected.
u32 ResolveBrushColor(u64 hdc)
{
    const u64 caller = CallerPid();
    if ((hdc & kGdiTagMask) == kGdiTagMemDC)
    {
        sync::SpinLockGuard guard(g_gdi_lock);
        const MemDC* dc = LookupMemDcLocked(hdc, caller);
        const u64 brush = (dc != nullptr) ? dc->selected_brush : 0u;
        if (brush == 0)
            return 0x00FFFFFF;
        const Brush* b = LookupBrushLocked(brush, caller);
        return (b != nullptr) ? b->rgb : 0x00FFFFFFu;
    }
    if ((hdc & kGdiTagMask) == 0)
    {
        const u32 hwnd = static_cast<u32>(hdc);
        const u32 slot = ResolveOwnedWindowDcSlotUnlocked(hwnd);
        if (slot < kMaxWindowDcSlots)
        {
            sync::SpinLockGuard guard(g_gdi_lock);
            const WindowDcState* s = EnsureWindowDcStateLocked(slot, hwnd);
            const u64 brush = s->selected_brush;
            if (brush == 0)
                return 0x00FFFFFF;
            const Brush* b = LookupBrushLocked(brush, caller);
            return (b != nullptr) ? b->rgb : 0x00FFFFFFu;
        }
    }
    return 0x00FFFFFF;
}

// Paint a filled ellipse into a bitmap via bounding-box scan.
// Ellipse equation: (x-cx)^2 / a^2 + (y-cy)^2 / b^2 <= 1, equivalent
// to `(x-cx)^2 * b^2 + (y-cy)^2 * a^2 <= a^2 * b^2` — exact 128-bit
// integer math so arbitrary i32 dimensions never overflow a^2 * b^2.
void PaintFilledEllipseOnBitmapRop(Bitmap* bmp, i32 x, i32 y, i32 w, i32 h, u32 rgb, u8 rop2)
{
    if (bmp == nullptr || bmp->pixels == nullptr || w <= 0 || h <= 0)
        return;
    if (rop2 == kRop2Nop)
        return; // R2_NOP: destination stays bit-exact — skip the walk.

    i64 x0 = x;
    i64 y0 = y;
    i64 x1 = static_cast<i64>(x) + w;
    i64 y1 = static_cast<i64>(y) + h;
    if (x0 < 0)
        x0 = 0;
    if (y0 < 0)
        y0 = 0;
    if (x1 > static_cast<i64>(bmp->width))
        x1 = bmp->width;
    if (y1 > static_cast<i64>(bmp->height))
        y1 = bmp->height;
    if (x1 <= x0 || y1 <= y0)
        return;

    const i64 a = static_cast<i64>(w) / 2;
    const i64 b = static_cast<i64>(h) / 2;
    if (a == 0 || b == 0)
        return;
    const i64 cx = static_cast<i64>(x) + a;
    const i64 cy = static_cast<i64>(y) + b;
    const GdiU128 a2 = static_cast<GdiU128>(a) * static_cast<GdiU128>(a);
    const GdiU128 b2 = static_cast<GdiU128>(b) * static_cast<GdiU128>(b);
    const GdiU128 a2b2 = a2 * b2;

    const u32 stride = bmp->pitch / 4;
    const bool needs_dst = Rop2NeedsDst(rop2);
    const u32 flat = needs_dst ? 0u : Rop2Apply(rop2, 0, rgb);
    for (i64 yy = y0; yy < y1; ++yy)
    {
        u32* row = bmp->pixels + static_cast<u64>(yy) * stride;
        const u64 ady = static_cast<u64>((yy >= cy) ? (yy - cy) : (cy - yy));
        const GdiU128 dy2_a2 = static_cast<GdiU128>(ady) * static_cast<GdiU128>(ady) * a2;
        for (i64 xx = x0; xx < x1; ++xx)
        {
            const u64 adx = static_cast<u64>((xx >= cx) ? (xx - cx) : (cx - xx));
            const GdiU128 dx2_b2 = static_cast<GdiU128>(adx) * static_cast<GdiU128>(adx) * b2;
            if (dx2_b2 + dy2_a2 <= a2b2)
                row[xx] = needs_dst ? Rop2Apply(rop2, row[xx], rgb) : flat;
        }
    }
}

// Paint a 1-pixel-thick ellipse outline into a bitmap, matching
// the boundary that PaintFilledEllipseOnBitmapRop would produce.
void PaintEllipseOutlineOnBitmapRop(Bitmap* bmp, i32 x, i32 y, i32 w, i32 h, u32 rgb, u8 rop2)
{
    if (bmp == nullptr || bmp->pixels == nullptr || w <= 0 || h <= 0)
        return;
    if (rop2 == kRop2Nop)
        return; // R2_NOP: destination stays bit-exact — skip the walk.

    i64 x0 = x;
    i64 y0 = y;
    i64 x1 = static_cast<i64>(x) + w;
    i64 y1 = static_cast<i64>(y) + h;
    if (x0 < 0)
        x0 = 0;
    if (y0 < 0)
        y0 = 0;
    if (x1 > static_cast<i64>(bmp->width))
        x1 = bmp->width;
    if (y1 > static_cast<i64>(bmp->height))
        y1 = bmp->height;
    if (x1 <= x0 || y1 <= y0)
        return;

    const i64 a = static_cast<i64>(w) / 2;
    const i64 b = static_cast<i64>(h) / 2;
    if (a == 0 || b == 0)
        return;
    const i64 cx = static_cast<i64>(x) + a;
    const i64 cy = static_cast<i64>(y) + b;
    const GdiU128 a2 = static_cast<GdiU128>(a) * static_cast<GdiU128>(a);
    const GdiU128 b2 = static_cast<GdiU128>(b) * static_cast<GdiU128>(b);
    const GdiU128 a2b2 = a2 * b2;

    auto inside = [&](i64 xx, i64 yy) -> bool
    {
        const u64 adx = static_cast<u64>((xx >= cx) ? (xx - cx) : (cx - xx));
        const u64 ady = static_cast<u64>((yy >= cy) ? (yy - cy) : (cy - yy));
        return static_cast<GdiU128>(adx) * static_cast<GdiU128>(adx) * b2 +
                   static_cast<GdiU128>(ady) * static_cast<GdiU128>(ady) * a2 <=
               a2b2;
    };

    const u32 stride = bmp->pitch / 4;
    const bool needs_dst = Rop2NeedsDst(rop2);
    const u32 flat = needs_dst ? 0u : Rop2Apply(rop2, 0, rgb);
    for (i64 yy = y0; yy < y1; ++yy)
    {
        u32* row = bmp->pixels + static_cast<u64>(yy) * stride;
        for (i64 xx = x0; xx < x1; ++xx)
        {
            if (!inside(xx, yy))
                continue;
            if (!inside(xx - 1, yy) || !inside(xx + 1, yy) || !inside(xx, yy - 1) || !inside(xx, yy + 1))
                row[xx] = needs_dst ? Rop2Apply(rop2, row[xx], rgb) : flat;
        }
    }
}

void DoGdiLineTo(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    // rdi = HDC, rsi = x1 (end), rdx = y1.
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const i32 x1 = static_cast<i32>(static_cast<u32>(frame->rsi));
    const i32 y1 = static_cast<i32>(static_cast<u32>(frame->rdx));
    const u32 rgb = ResolvePenColor(frame->rdi);
    const u64 caller = proc->pid;

    bool ok = false;
    if ((frame->rdi & kGdiTagMask) == kGdiTagMemDC)
    {
        BitmapPinGuard pin;
        MemDC dc_snap{};
        Bitmap bmp_snap{};
        bool has_dc = false;
        bool has_bmp = false;
        {
            sync::SpinLockGuard guard(g_gdi_lock);
            MemDC* dc = LookupMemDcLocked(frame->rdi, caller);
            if (dc != nullptr)
            {
                has_dc = true;
                dc_snap = *dc;
                if (dc->selected_bitmap != 0)
                {
                    const u32 idx = LookupBitmapIndexLocked(dc->selected_bitmap, caller);
                    if (idx < kMaxBitmaps && g_bitmaps[idx].pixels != nullptr &&
                        g_bitmap_pins[idx].pin_count < 0xFFFFFFFFu)
                    {
                        ++g_bitmap_pins[idx].pin_count;
                        pin.slot = idx;
                        pin.pinned = true;
                        bmp_snap = g_bitmaps[idx];
                        has_bmp = true;
                    }
                }
                else
                {
                    // No selected bitmap — still advance the current pos so
                    // a follow-up SelectObject + LineTo loop behaves.
                    dc->cur_x = x1;
                    dc->cur_y = y1;
                    ok = true;
                }
            }
        }
        if (has_dc && has_bmp)
        {
            DrawLineOnBitmapRop64(&bmp_snap, dc_snap.cur_x, dc_snap.cur_y, x1, y1, rgb, dc_snap.rop2);
            sync::SpinLockGuard guard(g_gdi_lock);
            MemDC* dc = LookupMemDcLocked(frame->rdi, caller);
            if (dc != nullptr)
            {
                dc->cur_x = x1;
                dc->cur_y = y1;
            }
            ok = true;
        }
    }
    else if ((frame->rdi & kGdiTagMask) == 0)
    {
        const u32 hwnd = static_cast<u32>(frame->rdi);
        const u32 slot = ResolveOwnedWindowDcSlotUnlocked(hwnd);
        if (slot < kMaxWindowDcSlots)
        {
            i32 x0 = 0;
            i32 y0 = 0;
            {
                sync::SpinLockGuard guard(g_gdi_lock);
                const WindowDcState* s = EnsureWindowDcStateLocked(slot, hwnd);
                x0 = s->cur_x;
                y0 = s->cur_y;
            }
            CompositorLock();
            const u32 h_comp = HwndToCompositorHandleForCaller(frame->rdi, proc->pid);
            if (h_comp != kWindowInvalid)
            {
                WindowClientLine(h_comp, x0, y0, x1, y1, rgb);
                const Theme& theme = ThemeCurrent();
                DesktopCompose(theme.desktop_bg, nullptr);
                ok = true;
            }
            CompositorUnlock();
            {
                sync::SpinLockGuard guard(g_gdi_lock);
                WindowDcState* s = &g_win_dcs[slot];
                if (s->init && s->hwnd_identity == hwnd)
                {
                    s->cur_x = x1;
                    s->cur_y = y1;
                }
            }
        }
    }
    frame->rax = ok ? 1 : 0;
}

void DoGdiGetSysColor(arch::TrapFrame* frame)
{
    const u32 rgb = GdiSysColor(static_cast<u32>(frame->rdi));
    // COLORREF is 0x00BBGGRR in Win32; our internal RGB is already
    // in that same layout (the map was populated in COLORREF form),
    // so we can return directly.
    frame->rax = rgb;
}

void DoGdiGetSysColorBrush(arch::TrapFrame* frame)
{
    frame->rax = GdiSysColorBrush(static_cast<u32>(frame->rdi));
}

// Resolve the window DC's active ROP2 mode (defaults to R2_COPYPEN).
// Acquires and releases g_gdi_lock without holding CompositorLock.
u8 ResolveWindowDcRop2(u64 hdc)
{
    if ((hdc & kGdiTagMask) != 0)
        return kRop2CopyPen;
    const u32 hwnd = static_cast<u32>(hdc);
    const u32 slot = ResolveOwnedWindowDcSlotUnlocked(hwnd);
    if (slot >= kMaxWindowDcSlots)
        return kRop2CopyPen;
    sync::SpinLockGuard guard(g_gdi_lock);
    const WindowDcState* s = EnsureWindowDcStateLocked(slot, hwnd);
    return Rop2ModeValid(s->rop2) ? s->rop2 : kRop2CopyPen;
}

// Clip a caller-supplied rect [x, x+w) x [y, y+h) to a client surface
// [0, client_w) x [0, client_h) using 64-bit arithmetic so arbitrary i32
// coordinates cannot wrap. Returns false if the clipped intersection is empty.
bool ClipRectToClient(i32 x, i32 y, i32 w, i32 h, u32 client_w, u32 client_h, i32* out_x, i32* out_y, u32* out_w,
                      u32* out_h)
{
    if (w <= 0 || h <= 0 || client_w == 0 || client_h == 0)
        return false;
    i64 x0 = x;
    i64 y0 = y;
    i64 x1 = static_cast<i64>(x) + static_cast<i64>(w);
    i64 y1 = static_cast<i64>(y) + static_cast<i64>(h);
    if (x0 < 0)
        x0 = 0;
    if (y0 < 0)
        y0 = 0;
    if (x1 > static_cast<i64>(client_w))
        x1 = static_cast<i64>(client_w);
    if (y1 > static_cast<i64>(client_h))
        y1 = static_cast<i64>(client_h);
    if (x1 <= x0 || y1 <= y0)
        return false;
    *out_x = static_cast<i32>(x0);
    *out_y = static_cast<i32>(y0);
    *out_w = static_cast<u32>(x1 - x0);
    *out_h = static_cast<u32>(y1 - y0);
    return true;
}

// Apply a binary raster op (R2_*) for window-DC PatBlt (is_ellipse == false)
// or window-DC Ellipse (is_ellipse == true). Destination-independent ops map
// the colour directly onto the compositor display-list primitives;
// destination-dependent ops sample the current client pixels from the
// framebuffer into a bounded staging buffer, apply the exact same bitmap ROP2
// rasterizer used by memory DCs, and commit via WindowClientBitBlt.
bool PaintWindowDcWithRop2(u64 hdc, u64 pid, i32 x, i32 y, i32 w, i32 h, u32 fill_rgb, u32 outline_rgb, bool is_ellipse)
{
    using namespace duetos::drivers::video;
    const u8 rop2 = ResolveWindowDcRop2(hdc);

    if (rop2 == kRop2Nop)
    {
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(hdc, pid);
        CompositorUnlock();
        return h_comp != kWindowInvalid;
    }

    if (!Rop2NeedsDst(rop2))
    {
        const u32 eff_fill = Rop2Apply(rop2, 0u, fill_rgb);
        const u32 eff_outline = Rop2Apply(rop2, 0u, outline_rgb);
        bool ok = false;
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(hdc, pid);
        if (h_comp != kWindowInvalid)
        {
            if (is_ellipse)
            {
                WindowClientFilledEllipse(h_comp, x, y, w, h, eff_fill);
                WindowClientEllipse(h_comp, x, y, w, h, eff_outline);
            }
            else
            {
                WindowClientFillRect(h_comp, x, y, w, h, eff_fill);
            }
            const Theme& theme = ThemeCurrent();
            DesktopCompose(theme.desktop_bg, nullptr);
            ok = true;
        }
        CompositorUnlock();
        return ok;
    }

    u32 cx = 0;
    u32 cy = 0;
    u32 cw = 0;
    u32 ch = 0;
    i32 rx0 = 0;
    i32 ry0 = 0;
    u32 rw = 0;
    u32 rh = 0;
    {
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(hdc, pid);
        if (h_comp == kWindowInvalid)
        {
            CompositorUnlock();
            return false;
        }
        if (!WindowGetClientRect(h_comp, &cx, &cy, &cw, &ch))
        {
            CompositorUnlock();
            return false;
        }
        if (!ClipRectToClient(x, y, w, h, cw, ch, &rx0, &ry0, &rw, &rh))
        {
            CompositorUnlock();
            return true;
        }
        CompositorUnlock();
    }

    const u64 staging_bytes = SurfaceByteSize(rw, rh);
    if (staging_bytes == 0)
        return false;
    auto* staging = static_cast<u32*>(duetos::mm::KMalloc(staging_bytes));
    if (staging == nullptr)
        return false;

    const u32 alloc_w = rw;
    const u32 alloc_h = rh;
    bool ok = false;
    CompositorLock();
    const u32 h_comp = HwndToCompositorHandleForCaller(hdc, pid);
    if (h_comp != kWindowInvalid && WindowGetClientRect(h_comp, &cx, &cy, &cw, &ch))
    {
        i32 cur_x = 0;
        i32 cur_y = 0;
        u32 cur_w = 0;
        u32 cur_h = 0;
        if (!ClipRectToClient(x, y, w, h, cw, ch, &cur_x, &cur_y, &cur_w, &cur_h))
        {
            ok = true;
        }
        else
        {
            if (cur_w > alloc_w)
                cur_w = alloc_w;
            if (cur_h > alloc_h)
                cur_h = alloc_h;
            const bool fb_ok = FramebufferAvailable();
            const FramebufferInfo fb = fb_ok ? FramebufferGet() : FramebufferInfo{};
            for (u32 dy = 0; dy < cur_h; ++dy)
            {
                const u32 sy = cy + static_cast<u32>(cur_y) + dy;
                u32* dst_row = staging + static_cast<u64>(dy) * cur_w;
                for (u32 dx = 0; dx < cur_w; ++dx)
                {
                    const u32 sx = cx + static_cast<u32>(cur_x) + dx;
                    if (fb_ok && sx < fb.width && sy < fb.height)
                        dst_row[dx] = FramebufferReadPixel(sx, sy) & 0x00FFFFFFu;
                    else
                        dst_row[dx] = 0x00FFFFFFu;
                }
            }

            Bitmap tmp{};
            tmp.alive = true;
            tmp.owner_pid = pid;
            tmp.width = cur_w;
            tmp.height = cur_h;
            tmp.pitch = cur_w * 4u;
            tmp.pixels = staging;

            if (is_ellipse)
            {
                PaintFilledEllipseOnBitmapRop(&tmp, x - cur_x, y - cur_y, w, h, fill_rgb, rop2);
                PaintEllipseOutlineOnBitmapRop(&tmp, x - cur_x, y - cur_y, w, h, outline_rgb, rop2);
            }
            else
            {
                GdiPaintRectOnBitmapRop(&tmp, 0, 0, static_cast<i32>(cur_w), static_cast<i32>(cur_h), fill_rgb, rop2);
            }

            WindowClientBitBlt(h_comp, cur_x, cur_y, staging, cur_w, cur_h);
            const Theme& theme = ThemeCurrent();
            DesktopCompose(theme.desktop_bg, nullptr);
            ok = true;
        }
    }
    CompositorUnlock();
    duetos::mm::KFree(staging);
    return ok;
}

void DoGdiPatBlt(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 hdc = frame->rdi;
    const i32 x = static_cast<i32>(static_cast<u32>(frame->rsi));
    const i32 y = static_cast<i32>(static_cast<u32>(frame->rdx));
    const i32 w = static_cast<i32>(static_cast<u32>(frame->r10));
    const i32 h = static_cast<i32>(static_cast<u32>(frame->r8));
    if (w <= 0 || h <= 0)
    {
        frame->rax = 0;
        return;
    }
    const u32 brush_rgb = ResolveBrushColor(hdc);

    bool ok = false;
    const u64 tag = hdc & kGdiTagMask;
    if (tag == kGdiTagMemDC)
    {
        BitmapPinGuard pin;
        MemDC dc{};
        Bitmap bmp{};
        if (GdiPinMemDcBitmap(hdc, &dc, &bmp, &pin.slot))
        {
            pin.pinned = true;
            GdiPaintRectOnBitmapRop(&bmp, x, y, w, h, brush_rgb, dc.rop2);
            ok = true;
        }
    }
    else if (tag == 0)
    {
        ok = PaintWindowDcWithRop2(hdc, proc->pid, x, y, w, h, brush_rgb, brush_rgb, /*is_ellipse=*/false);
    }
    frame->rax = ok ? 1 : 0;
}

void DoGdiRectangleFilled(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 hdc = frame->rdi;
    const i32 x = static_cast<i32>(static_cast<u32>(frame->rsi));
    const i32 y = static_cast<i32>(static_cast<u32>(frame->rdx));
    const i32 w = static_cast<i32>(static_cast<u32>(frame->r10));
    const i32 h = static_cast<i32>(static_cast<u32>(frame->r8));
    if (w <= 0 || h <= 0)
    {
        frame->rax = 0;
        return;
    }
    const u32 brush_rgb = ResolveBrushColor(hdc);
    const u32 pen_rgb = ResolvePenColor(hdc);

    bool ok = false;
    const u64 tag = hdc & kGdiTagMask;
    if (tag == kGdiTagMemDC)
    {
        BitmapPinGuard pin;
        MemDC dc{};
        Bitmap bmp{};
        if (GdiPinMemDcBitmap(hdc, &dc, &bmp, &pin.slot))
        {
            pin.pinned = true;
            GdiPaintRectOnBitmapRop(&bmp, x, y, w, h, brush_rgb, dc.rop2);
            // 1-px outline via four clipped i64 Bresenham edges (no i32 x+w-1 wrap).
            const i64 x0 = x;
            const i64 y0 = y;
            const i64 x1 = static_cast<i64>(x) + w - 1;
            const i64 y1 = static_cast<i64>(y) + h - 1;
            DrawLineOnBitmapRop64(&bmp, x0, y0, x1, y0, pen_rgb, dc.rop2);
            DrawLineOnBitmapRop64(&bmp, x1, y0, x1, y1, pen_rgb, dc.rop2);
            DrawLineOnBitmapRop64(&bmp, x1, y1, x0, y1, pen_rgb, dc.rop2);
            DrawLineOnBitmapRop64(&bmp, x0, y1, x0, y0, pen_rgb, dc.rop2);
            ok = true;
        }
    }
    else if (tag == 0)
    {
        CompositorLock();
        const u32 h_comp = HwndToCompositorHandleForCaller(hdc, proc->pid);
        if (h_comp != kWindowInvalid)
        {
            // Record fill + outline as two separate display-list
            // primitives — the replay order (fill then outline)
            // matches Win32 Rectangle semantics.
            WindowClientFillRect(h_comp, x, y, w, h, brush_rgb);
            WindowClientRectangle(h_comp, x, y, w, h, pen_rgb);
            const Theme& theme = ThemeCurrent();
            DesktopCompose(theme.desktop_bg, nullptr);
            ok = true;
        }
        CompositorUnlock();
    }
    frame->rax = ok ? 1 : 0;
}

void DoGdiEllipseFilled(arch::TrapFrame* frame)
{
    using namespace duetos::drivers::video;
    duetos::core::Process* proc = duetos::core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 hdc = frame->rdi;
    const i32 x = static_cast<i32>(static_cast<u32>(frame->rsi));
    const i32 y = static_cast<i32>(static_cast<u32>(frame->rdx));
    const i32 w = static_cast<i32>(static_cast<u32>(frame->r10));
    const i32 h = static_cast<i32>(static_cast<u32>(frame->r8));
    if (w <= 0 || h <= 0)
    {
        frame->rax = 0;
        return;
    }
    const u32 brush_rgb = ResolveBrushColor(hdc);
    const u32 pen_rgb = ResolvePenColor(hdc);

    bool ok = false;
    const u64 tag = hdc & kGdiTagMask;
    if (tag == kGdiTagMemDC)
    {
        BitmapPinGuard pin;
        MemDC dc{};
        Bitmap bmp{};
        if (GdiPinMemDcBitmap(hdc, &dc, &bmp, &pin.slot))
        {
            pin.pinned = true;
            PaintFilledEllipseOnBitmapRop(&bmp, x, y, w, h, brush_rgb, dc.rop2);
            PaintEllipseOutlineOnBitmapRop(&bmp, x, y, w, h, pen_rgb, dc.rop2);
            ok = true;
        }
    }
    else if (tag == 0)
    {
        ok = PaintWindowDcWithRop2(hdc, proc->pid, x, y, w, h, brush_rgb, pen_rgb, /*is_ellipse=*/true);
    }
    frame->rax = ok ? 1 : 0;
}

void DoGdiCreateFont(arch::TrapFrame* frame)
{
    // rdi = pointer to a user-land struct:
    //   { u64 height, u64 weight, u64 italic, u64 charset, char face[32] }
    struct CreateFontArgs
    {
        u64 height;
        u64 weight;
        u64 italic;
        u64 charset;
        char face_name[32];
    };

    const u64 user_args = frame->rdi;
    if (user_args == 0)
    {
        frame->rax = 0;
        return;
    }
    CreateFontArgs args{};
    if (!duetos::mm::CopyFromUser(&args, reinterpret_cast<const void*>(user_args), sizeof(args)))
    {
        frame->rax = 0;
        return;
    }
    // NUL-terminate the face name defensively.
    args.face_name[31] = '\0';

    frame->rax = GdiCreateFont(static_cast<u32>(args.height), static_cast<u32>(args.weight), args.italic != 0,
                               static_cast<u8>(args.charset), args.face_name);
}

void DoGdiGetTextMetrics(arch::TrapFrame* frame)
{
    // rdi = HDC, rsi = pointer to user-land TEXTMETRICA (we write
    // into it). We fill the fixed-size structure expected by Win32.
    struct TextMetricA
    {
        i32 tmHeight;
        i32 tmAscent;
        i32 tmDescent;
        i32 tmInternalLeading;
        i32 tmExternalLeading;
        i32 tmAveCharWidth;
        i32 tmMaxCharWidth;
        i32 tmWeight;
        i32 tmOverhang;
        i32 tmDigitizedAspectX;
        i32 tmDigitizedAspectY;
        u8 tmFirstChar;
        u8 tmLastChar;
        u8 tmDefaultChar;
        u8 tmBreakChar;
        u8 tmItalic;
        u8 tmUnderlined;
        u8 tmStruckOut;
        u8 tmPitchAndFamily;
        u8 tmCharSet;
    };

    const u64 hdc = frame->rdi;
    const u64 user_tm = frame->rsi;
    if (user_tm == 0)
    {
        frame->rax = 0;
        return;
    }

    // Resolve the DC's selected font under g_gdi_lock.
    const u64 font_handle = GdiLookupDcFontHandle(hdc);
    const graphics::FontEntry* font = GdiResolveDcFont(font_handle);
    if (font == nullptr)
    {
        frame->rax = 0;
        return;
    }

    TextMetricA tm{};
    tm.tmHeight = static_cast<i32>(font->glyph_height);
    tm.tmAscent = static_cast<i32>(font->glyph_height);
    tm.tmDescent = 0;
    tm.tmInternalLeading = 0;
    tm.tmExternalLeading = 0;
    tm.tmAveCharWidth = static_cast<i32>(font->glyph_width);
    tm.tmMaxCharWidth = static_cast<i32>(font->glyph_width);
    tm.tmWeight = static_cast<i32>(font->weight);
    tm.tmOverhang = 0;
    tm.tmDigitizedAspectX = 1;
    tm.tmDigitizedAspectY = 1;
    tm.tmFirstChar = 0x20;
    tm.tmLastChar = 0x7E;
    tm.tmDefaultChar = '?';
    tm.tmBreakChar = ' ';
    tm.tmItalic = font->italic ? 1 : 0;
    tm.tmUnderlined = 0;
    tm.tmStruckOut = 0;
    tm.tmPitchAndFamily = 0x31; // FIXED_PITCH | FF_MODERN
    tm.tmCharSet = font->charset;

    if (!duetos::mm::CopyToUser(reinterpret_cast<void*>(user_tm), &tm, sizeof(tm)))
    {
        frame->rax = 0;
        return;
    }
    frame->rax = 1;
}

} // namespace duetos::subsystems::win32
