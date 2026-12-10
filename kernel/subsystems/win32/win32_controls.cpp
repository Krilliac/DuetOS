#include "subsystems/win32/win32_controls.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

namespace duetos::subsystems::win32::controls
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define WIN32_CTRL_NOINLINE __declspec(noinline)
#else
#define WIN32_CTRL_NOINLINE __attribute__((noinline))
#endif

constexpr char AsciiToUpper(char ch) noexcept
{
    if (ch >= 'a' && ch <= 'z')
    {
        return static_cast<char>(ch - 'a' + 'A');
    }
    return ch;
}

constexpr u16 NormalizeVkey(u16 vkey) noexcept
{
    if (vkey >= static_cast<u16>('a') && vkey <= static_cast<u16>('z'))
    {
        return static_cast<u16>(vkey - static_cast<u16>('a') + static_cast<u16>('A'));
    }
    return vkey;
}

u32 StrLen(const char* s) noexcept
{
    if (s == nullptr)
    {
        return 0u;
    }
    u32 n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

void CopyStr(char* dst, u32 cap, const char* src) noexcept
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    u32 i = 0u;
    while (i + 1u < cap && src[i] != '\0')
    {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

bool StrEq(const char* a, const char* b) noexcept
{
    if (a == nullptr || b == nullptr)
    {
        return a == b;
    }
    u32 i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
        {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

constexpr i64 ClampI64(i64 val, i64 lo, i64 hi) noexcept
{
    if (val < lo)
    {
        return lo;
    }
    if (val > hi)
    {
        return hi;
    }
    return val;
}

constexpr bool MsgMatchesFilter(const QueuedMsg& m, u64 hwnd_filter, u32 msg_min, u32 msg_max) noexcept
{
    if (hwnd_filter != 0u && m.hwnd != hwnd_filter)
    {
        return false;
    }
    if (msg_min != 0u || msg_max != 0u)
    {
        if (m.msg < msg_min || m.msg > msg_max)
        {
            return false;
        }
    }
    return true;
}

template <u32 Capacity>
bool RingPeek(QueuedMsg (&ring)[Capacity], u32& head, u32& count, QueuedMsg* out_msg, u64 hwnd_filter, u32 msg_min,
              u32 msg_max, bool remove) noexcept
{
    for (u32 offset = 0u; offset < count; ++offset)
    {
        const u32 idx = (head + offset) % Capacity;
        if (!MsgMatchesFilter(ring[idx], hwnd_filter, msg_min, msg_max))
        {
            continue;
        }
        if (out_msg != nullptr)
        {
            *out_msg = ring[idx];
        }
        if (remove)
        {
            if (offset == 0u)
            {
                head = (head + 1u) % Capacity;
            }
            else
            {
                for (u32 shift = offset; shift + 1u < count; ++shift)
                {
                    const u32 dst_idx = (head + shift) % Capacity;
                    const u32 src_idx = (head + shift + 1u) % Capacity;
                    ring[dst_idx] = ring[src_idx];
                }
            }
            --count;
        }
        return true;
    }
    return false;
}

void EmitPass(const char* label)
{
    arch::SerialWrite("[win32-controls-selftest] PASS (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
}

void EmitFail(const char* label)
{
    arch::SerialWrite("[win32-controls-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2007u);
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Win32 Menubar & Accelerator Tree
// ---------------------------------------------------------------------------

void ExtractMnemonic(const char* raw_label, char* out_display, u32 out_cap, char* out_mnemonic,
                     u8* out_mnemonic_pos) noexcept
{
    char mnemonic = '\0';
    u8 mnemonic_pos = kMnemonicPosNone;

    if (out_display != nullptr && out_cap > 0u)
    {
        out_display[0] = '\0';
    }

    if (raw_label != nullptr)
    {
        u32 src = 0u;
        u32 dst = 0u;
        bool found_mnemonic = false;

        while (raw_label[src] != '\0')
        {
            if (raw_label[src] == '&')
            {
                const char next = raw_label[src + 1u];
                if (next == '&')
                {
                    if (out_display != nullptr && dst + 1u < out_cap)
                    {
                        out_display[dst] = '&';
                    }
                    ++dst;
                    src += 2u;
                }
                else if (next == '\0')
                {
                    ++src;
                }
                else
                {
                    if (!found_mnemonic)
                    {
                        found_mnemonic = true;
                        mnemonic = AsciiToUpper(next);
                        if (out_display == nullptr || dst + 1u < out_cap)
                        {
                            mnemonic_pos = (dst < 0xFFu) ? static_cast<u8>(dst) : kMnemonicPosNone;
                        }
                    }
                    if (out_display != nullptr && dst + 1u < out_cap)
                    {
                        out_display[dst] = next;
                    }
                    ++dst;
                    src += 2u;
                }
            }
            else
            {
                if (out_display != nullptr && dst + 1u < out_cap)
                {
                    out_display[dst] = raw_label[src];
                }
                ++dst;
                ++src;
            }
        }

        if (out_display != nullptr && out_cap > 0u)
        {
            const u32 term = (dst < out_cap) ? dst : (out_cap - 1u);
            out_display[term] = '\0';
        }
    }

    if (out_mnemonic != nullptr)
    {
        *out_mnemonic = mnemonic;
    }
    if (out_mnemonic_pos != nullptr)
    {
        *out_mnemonic_pos = mnemonic_pos;
    }
}

void WinMenuBar::Reset() noexcept
{
    metrics_ = MenuMetrics{};
    for (u32 i = 0u; i < kMaxMenus; ++i)
    {
        menus_[i] = MenuContainer{};
    }
    for (u32 i = 0u; i < kMaxMenuItems; ++i)
    {
        items_[i] = MenuItemNode{};
    }
    for (u32 i = 0u; i < kMaxAccelerators; ++i)
    {
        accels_[i] = AcceleratorEntry{};
    }
    next_hmenu_ = 1u;
    root_hmenu_ = kHmenuInvalid;
    menu_count_ = 0u;
    item_count_ = 0u;
    accel_count_ = 0u;
    active_bar_item_ = kMenuItemInvalid;
    open_depth_ = 0u;
    for (u32 i = 0u; i < kMaxMenuDepth; ++i)
    {
        open_stack_[i] = kHmenuInvalid;
        open_selected_[i] = kMenuItemInvalid;
    }
}

u32 WinMenuBar::CreateMenuBar() noexcept
{
    if (menu_count_ >= kMaxMenus)
    {
        return kHmenuInvalid;
    }
    const u32 h = next_hmenu_++;
    MenuContainer& mc = menus_[menu_count_++];
    mc = MenuContainer{};
    mc.hmenu = h;
    mc.kind = MenuNodeKind::Menu;
    mc.in_use = true;
    root_hmenu_ = h;
    return h;
}

u32 WinMenuBar::CreatePopupMenu() noexcept
{
    if (menu_count_ >= kMaxMenus)
    {
        return kHmenuInvalid;
    }
    const u32 h = next_hmenu_++;
    MenuContainer& mc = menus_[menu_count_++];
    mc = MenuContainer{};
    mc.hmenu = h;
    mc.kind = MenuNodeKind::Submenu;
    mc.in_use = true;
    return h;
}

MenuContainer* WinMenuBar::FindMenuMut(u32 hmenu) noexcept
{
    if (hmenu == kHmenuInvalid)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < menu_count_; ++i)
    {
        if (menus_[i].in_use && menus_[i].hmenu == hmenu)
        {
            return &menus_[i];
        }
    }
    return nullptr;
}

const MenuContainer* WinMenuBar::FindMenu(u32 hmenu) const noexcept
{
    if (hmenu == kHmenuInvalid)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < menu_count_; ++i)
    {
        if (menus_[i].in_use && menus_[i].hmenu == hmenu)
        {
            return &menus_[i];
        }
    }
    return nullptr;
}

bool WinMenuBar::WouldCreateMenuCycle(u32 owner_hmenu, u32 submenu_hmenu) const noexcept
{
    if (owner_hmenu == submenu_hmenu)
    {
        return true;
    }
    u32 cur = owner_hmenu;
    for (u32 hops = 0u; hops < kMaxMenus && cur != kHmenuInvalid; ++hops)
    {
        const MenuContainer* mc = FindMenu(cur);
        if (mc == nullptr)
        {
            break;
        }
        if (mc->parent_hmenu == submenu_hmenu)
        {
            return true;
        }
        cur = mc->parent_hmenu;
    }
    return false;
}

bool WinMenuBar::AppendItem(u32 owner_hmenu, u32 cmd_id, const char* label, u32 flags, u32* out_index) noexcept
{
    if (item_count_ >= kMaxMenuItems || FindMenuMut(owner_hmenu) == nullptr)
    {
        return false;
    }
    const u32 idx = item_count_++;
    MenuItemNode& node = items_[idx];
    node = MenuItemNode{};
    node.owner_hmenu = owner_hmenu;
    node.kind = MenuNodeKind::Item;
    node.cmd_id = cmd_id;
    node.submenu_hmenu = kHmenuInvalid;
    node.flags = flags & ~(kMfPopup | kMfSeparator);
    node.in_use = true;
    ExtractMnemonic(label, node.display_label, kMaxMenuLabelLen, &node.mnemonic, &node.mnemonic_pos);
    if (out_index != nullptr)
    {
        *out_index = idx;
    }
    return true;
}

bool WinMenuBar::AppendSubmenu(u32 owner_hmenu, u32 submenu_hmenu, const char* label, u32 flags,
                               u32* out_index) noexcept
{
    if (item_count_ >= kMaxMenuItems)
    {
        return false;
    }
    MenuContainer* owner = FindMenuMut(owner_hmenu);
    MenuContainer* sub = FindMenuMut(submenu_hmenu);
    if (owner == nullptr || sub == nullptr || sub->kind != MenuNodeKind::Submenu)
    {
        return false;
    }
    if (sub->parent_hmenu != kHmenuInvalid || WouldCreateMenuCycle(owner_hmenu, submenu_hmenu))
    {
        return false;
    }

    const u32 idx = item_count_++;
    MenuItemNode& node = items_[idx];
    node = MenuItemNode{};
    node.owner_hmenu = owner_hmenu;
    node.kind = MenuNodeKind::Submenu;
    node.cmd_id = 0u;
    node.submenu_hmenu = submenu_hmenu;
    node.flags = (flags & ~kMfSeparator) | kMfPopup;
    node.in_use = true;
    ExtractMnemonic(label, node.display_label, kMaxMenuLabelLen, &node.mnemonic, &node.mnemonic_pos);

    sub->parent_hmenu = owner_hmenu;
    sub->parent_item_index = idx;

    if (out_index != nullptr)
    {
        *out_index = idx;
    }
    return true;
}

bool WinMenuBar::AppendSeparator(u32 owner_hmenu, u32* out_index) noexcept
{
    if (item_count_ >= kMaxMenuItems || FindMenuMut(owner_hmenu) == nullptr)
    {
        return false;
    }
    const u32 idx = item_count_++;
    MenuItemNode& node = items_[idx];
    node = MenuItemNode{};
    node.owner_hmenu = owner_hmenu;
    node.kind = MenuNodeKind::Separator;
    node.cmd_id = 0u;
    node.submenu_hmenu = kHmenuInvalid;
    node.flags = kMfSeparator;
    node.in_use = true;
    if (out_index != nullptr)
    {
        *out_index = idx;
    }
    return true;
}

bool WinMenuBar::SetItemFlags(u32 item_index, u32 flags) noexcept
{
    if (item_index >= item_count_ || !items_[item_index].in_use)
    {
        return false;
    }
    MenuItemNode& node = items_[item_index];
    if (node.kind == MenuNodeKind::Separator)
    {
        node.flags = kMfSeparator;
        return true;
    }
    const u32 preserved = (node.kind == MenuNodeKind::Submenu) ? kMfPopup : 0u;
    node.flags = (flags & ~(kMfSeparator | kMfPopup)) | preserved;
    return true;
}

bool WinMenuBar::EnableItem(u32 cmd_id, bool enabled) noexcept
{
    bool updated = false;
    for (u32 i = 0u; i < item_count_; ++i)
    {
        if (items_[i].in_use && items_[i].kind == MenuNodeKind::Item && items_[i].cmd_id == cmd_id)
        {
            if (enabled)
            {
                items_[i].flags &= ~(kMfGrayed | kMfDisabled);
            }
            else
            {
                items_[i].flags |= kMfGrayed;
            }
            updated = true;
        }
    }
    return updated;
}

bool WinMenuBar::CheckItem(u32 cmd_id, bool checked) noexcept
{
    bool updated = false;
    for (u32 i = 0u; i < item_count_; ++i)
    {
        if (items_[i].in_use && items_[i].kind == MenuNodeKind::Item && items_[i].cmd_id == cmd_id)
        {
            if (checked)
            {
                items_[i].flags |= kMfChecked;
            }
            else
            {
                items_[i].flags &= ~kMfChecked;
            }
            updated = true;
        }
    }
    return updated;
}

void WinMenuBar::SetMetrics(const MenuMetrics& metrics) noexcept
{
    metrics_ = metrics;
}

void WinMenuBar::LayoutPopupMenu(u32 hmenu, i32 anchor_x, i32 anchor_y) noexcept
{
    MenuContainer* mc = FindMenuMut(hmenu);
    if (mc == nullptr)
    {
        return;
    }

    i32 content_w = metrics_.popup_min_w;
    i32 content_h = 0;
    for (u32 i = 0u; i < item_count_; ++i)
    {
        if (!items_[i].in_use || items_[i].owner_hmenu != hmenu)
        {
            continue;
        }
        if (items_[i].kind == MenuNodeKind::Separator)
        {
            content_h += metrics_.popup_sep_h;
        }
        else
        {
            const i32 len = static_cast<i32>(StrLen(items_[i].display_label));
            const i32 item_w = len * metrics_.char_w + 2 * metrics_.popup_pad_x;
            if (item_w > content_w)
            {
                content_w = item_w;
            }
            content_h += metrics_.popup_item_h;
        }
    }

    const i32 border = (metrics_.popup_border >= 0) ? metrics_.popup_border : 0;
    mc->popup_rect = Rect{anchor_x, anchor_y, content_w + 2 * border, content_h + 2 * border};

    i32 cur_y = anchor_y + border;
    for (u32 i = 0u; i < item_count_; ++i)
    {
        if (!items_[i].in_use || items_[i].owner_hmenu != hmenu)
        {
            continue;
        }
        const i32 row_h = (items_[i].kind == MenuNodeKind::Separator) ? metrics_.popup_sep_h : metrics_.popup_item_h;
        items_[i].bounds = Rect{anchor_x + border, cur_y, content_w, row_h};
        cur_y += row_h;
    }
}

void WinMenuBar::Layout() noexcept
{
    for (u32 i = 0u; i < menu_count_; ++i)
    {
        menus_[i].popup_rect = Rect{};
    }
    for (u32 i = 0u; i < item_count_; ++i)
    {
        items_[i].bounds = Rect{};
    }

    if (root_hmenu_ != kHmenuInvalid)
    {
        MenuContainer* root = FindMenuMut(root_hmenu_);
        if (root != nullptr)
        {
            root->popup_rect = Rect{metrics_.bar_x, metrics_.bar_y, metrics_.bar_w, metrics_.bar_h};
        }

        i32 cur_x = metrics_.bar_x;
        for (u32 i = 0u; i < item_count_; ++i)
        {
            if (!items_[i].in_use || items_[i].owner_hmenu != root_hmenu_)
            {
                continue;
            }
            i32 item_w = 8;
            if (items_[i].kind != MenuNodeKind::Separator)
            {
                const i32 len = static_cast<i32>(StrLen(items_[i].display_label));
                const i32 eff_len = (len > 0) ? len : 1;
                item_w = eff_len * metrics_.char_w + 2 * metrics_.bar_item_pad_x;
            }
            items_[i].bounds = Rect{cur_x, metrics_.bar_y, item_w, metrics_.bar_h};
            cur_x += item_w;
        }
    }

    for (u32 depth = 0u; depth < open_depth_; ++depth)
    {
        const u32 popup_h = open_stack_[depth];
        const MenuContainer* mc = FindMenu(popup_h);
        if (mc == nullptr)
        {
            break;
        }
        i32 ax = metrics_.bar_x;
        i32 ay = metrics_.bar_y + metrics_.bar_h;
        if (depth == 0u)
        {
            if (active_bar_item_ < item_count_)
            {
                ax = items_[active_bar_item_].bounds.x;
                ay = items_[active_bar_item_].bounds.y + items_[active_bar_item_].bounds.h;
            }
        }
        else if (mc->parent_item_index < item_count_)
        {
            const Rect& pr = items_[mc->parent_item_index].bounds;
            ax = pr.x + pr.w;
            ay = pr.y;
        }
        LayoutPopupMenu(popup_h, ax, ay);
    }
}

u32 WinMenuBar::FirstSelectableItem(u32 owner_hmenu) const noexcept
{
    for (u32 i = 0u; i < item_count_; ++i)
    {
        if (items_[i].owner_hmenu == owner_hmenu && items_[i].IsSelectable())
        {
            return i;
        }
    }
    return kMenuItemInvalid;
}

u32 WinMenuBar::StepSelectableItem(u32 owner_hmenu, u32 current_item, bool forward) const noexcept
{
    if (item_count_ == 0u)
    {
        return kMenuItemInvalid;
    }
    u32 start = current_item;
    if (start >= item_count_ || items_[start].owner_hmenu != owner_hmenu)
    {
        if (forward)
        {
            return FirstSelectableItem(owner_hmenu);
        }
        for (u32 rev = item_count_; rev > 0u; --rev)
        {
            const u32 idx = rev - 1u;
            if (items_[idx].owner_hmenu == owner_hmenu && items_[idx].IsSelectable())
            {
                return idx;
            }
        }
        return kMenuItemInvalid;
    }

    for (u32 step = 1u; step <= item_count_; ++step)
    {
        const u32 idx = forward ? ((start + step) % item_count_) : ((start + item_count_ - step) % item_count_);
        if (items_[idx].owner_hmenu == owner_hmenu && items_[idx].IsSelectable())
        {
            return idx;
        }
    }
    return kMenuItemInvalid;
}

u32 WinMenuBar::StepTopBarItem(u32 current_bar_item, bool forward) const noexcept
{
    return StepSelectableItem(root_hmenu_, current_bar_item, forward);
}

bool WinMenuBar::OpenMenuAt(u32 bar_item_index) noexcept
{
    if (bar_item_index >= item_count_)
    {
        return false;
    }
    const MenuItemNode& item = items_[bar_item_index];
    if (item.owner_hmenu != root_hmenu_ || !item.IsSelectable())
    {
        return false;
    }
    if (item.kind != MenuNodeKind::Submenu || item.submenu_hmenu == kHmenuInvalid)
    {
        return false;
    }

    CloseAll();
    active_bar_item_ = bar_item_index;
    open_stack_[0] = item.submenu_hmenu;
    open_selected_[0] = FirstSelectableItem(item.submenu_hmenu);
    open_depth_ = 1u;
    Layout();
    return true;
}

bool WinMenuBar::OpenSubmenuAt(u32 item_index) noexcept
{
    if (item_index >= item_count_ || open_depth_ == 0u)
    {
        return false;
    }
    const MenuItemNode& item = items_[item_index];
    if (!item.IsSelectable() || item.kind != MenuNodeKind::Submenu || item.submenu_hmenu == kHmenuInvalid)
    {
        return false;
    }

    u32 owner_depth = kMaxMenuDepth;
    for (u32 d = 0u; d < open_depth_; ++d)
    {
        if (open_stack_[d] == item.owner_hmenu)
        {
            owner_depth = d;
            break;
        }
    }
    if (owner_depth >= kMaxMenuDepth || owner_depth + 1u >= kMaxMenuDepth)
    {
        return false;
    }

    open_selected_[owner_depth] = item_index;
    open_stack_[owner_depth + 1u] = item.submenu_hmenu;
    open_selected_[owner_depth + 1u] = FirstSelectableItem(item.submenu_hmenu);
    open_depth_ = owner_depth + 2u;
    for (u32 d = open_depth_; d < kMaxMenuDepth; ++d)
    {
        open_stack_[d] = kHmenuInvalid;
        open_selected_[d] = kMenuItemInvalid;
    }
    Layout();
    return true;
}

void WinMenuBar::CloseAll() noexcept
{
    active_bar_item_ = kMenuItemInvalid;
    open_depth_ = 0u;
    for (u32 i = 0u; i < kMaxMenuDepth; ++i)
    {
        open_stack_[i] = kHmenuInvalid;
        open_selected_[i] = kMenuItemInvalid;
    }
    Layout();
}

u32 WinMenuBar::OpenMenuAtDepth(u32 depth) const noexcept
{
    if (depth >= open_depth_)
    {
        return kHmenuInvalid;
    }
    return open_stack_[depth];
}

u32 WinMenuBar::SelectedItem() const noexcept
{
    if (open_depth_ == 0u)
    {
        return kMenuItemInvalid;
    }
    return open_selected_[open_depth_ - 1u];
}

MenuHitResult WinMenuBar::HitTest(i32 px, i32 py) const noexcept
{
    // Test open popup menus topmost-first (z-order).
    for (u32 rev = open_depth_; rev > 0u; --rev)
    {
        const u32 h = open_stack_[rev - 1u];
        const MenuContainer* mc = FindMenu(h);
        if (mc == nullptr || !mc->popup_rect.Contains(px, py))
        {
            continue;
        }
        for (u32 i = 0u; i < item_count_; ++i)
        {
            if (items_[i].in_use && items_[i].owner_hmenu == h && items_[i].bounds.Contains(px, py))
            {
                return MenuHitResult{true, h, i, items_[i].cmd_id, items_[i].kind, items_[i].IsSelectable(), false};
            }
        }
        return MenuHitResult{true, h, kMenuItemInvalid, 0u, MenuNodeKind::Submenu, false, false};
    }

    // Fall back to top-level horizontal menu bar.
    if (root_hmenu_ != kHmenuInvalid)
    {
        for (u32 i = 0u; i < item_count_; ++i)
        {
            if (items_[i].in_use && items_[i].owner_hmenu == root_hmenu_ && items_[i].bounds.Contains(px, py))
            {
                return MenuHitResult{true, root_hmenu_, i, items_[i].cmd_id, items_[i].kind, items_[i].IsSelectable(),
                                     true};
            }
        }
    }

    return MenuHitResult{};
}

MenuNavResult WinMenuBar::HandleClick(i32 px, i32 py) noexcept
{
    const MenuHitResult hit = HitTest(px, py);
    if (!hit.hit)
    {
        if (open_depth_ > 0u)
        {
            CloseAll();
            return MenuNavResult{true, false, 0u, true};
        }
        return MenuNavResult{};
    }

    if (hit.item_index == kMenuItemInvalid || !hit.is_selectable)
    {
        return MenuNavResult{true, false, 0u, false};
    }

    if (hit.in_menubar)
    {
        if (hit.kind == MenuNodeKind::Submenu)
        {
            if (open_depth_ > 0u && active_bar_item_ == hit.item_index)
            {
                CloseAll();
                return MenuNavResult{true, false, 0u, true};
            }
            OpenMenuAt(hit.item_index);
            return MenuNavResult{true, false, 0u, false};
        }
        const u32 cid = hit.cmd_id;
        CloseAll();
        return MenuNavResult{true, true, cid, true};
    }

    if (hit.kind == MenuNodeKind::Submenu)
    {
        OpenSubmenuAt(hit.item_index);
        return MenuNavResult{true, false, 0u, false};
    }

    const u32 cid = hit.cmd_id;
    CloseAll();
    return MenuNavResult{true, true, cid, true};
}

bool WinMenuBar::FindByMnemonic(u32 owner_hmenu, char key, u32* out_item_index) const noexcept
{
    const char target = AsciiToUpper(key);
    if (target == '\0' || owner_hmenu == kHmenuInvalid)
    {
        return false;
    }
    for (u32 i = 0u; i < item_count_; ++i)
    {
        if (items_[i].owner_hmenu == owner_hmenu && items_[i].IsSelectable() && items_[i].mnemonic == target)
        {
            if (out_item_index != nullptr)
            {
                *out_item_index = i;
            }
            return true;
        }
    }
    return false;
}

MenuNavResult WinMenuBar::HandleKeyDown(u16 vkey, u8 modifiers) noexcept
{
    const u8 mod = static_cast<u8>(modifiers & (kAccelShift | kAccelCtrl | kAccelAlt));

    // Alt+<mnemonic> activates a top-level menu bar entry.
    if (mod == kAccelAlt && vkey >= 0x20u && vkey <= 0x7Fu)
    {
        u32 bar_idx = kMenuItemInvalid;
        if (FindByMnemonic(root_hmenu_, static_cast<char>(vkey), &bar_idx))
        {
            if (items_[bar_idx].kind == MenuNodeKind::Submenu)
            {
                OpenMenuAt(bar_idx);
                return MenuNavResult{true, false, 0u, false};
            }
            const u32 cid = items_[bar_idx].cmd_id;
            CloseAll();
            return MenuNavResult{true, true, cid, true};
        }
    }

    if (open_depth_ == 0u)
    {
        return MenuNavResult{};
    }

    const u32 top_depth = open_depth_ - 1u;
    const u32 top_hmenu = open_stack_[top_depth];
    const u32 sel = open_selected_[top_depth];

    if (vkey == kVkEscape)
    {
        if (open_depth_ > 1u)
        {
            --open_depth_;
            open_stack_[open_depth_] = kHmenuInvalid;
            open_selected_[open_depth_] = kMenuItemInvalid;
            Layout();
            return MenuNavResult{true, false, 0u, false};
        }
        CloseAll();
        return MenuNavResult{true, false, 0u, true};
    }

    if (vkey == kVkDown)
    {
        open_selected_[top_depth] = StepSelectableItem(top_hmenu, sel, true);
        return MenuNavResult{true, false, 0u, false};
    }

    if (vkey == kVkUp)
    {
        open_selected_[top_depth] = StepSelectableItem(top_hmenu, sel, false);
        return MenuNavResult{true, false, 0u, false};
    }

    if (vkey == kVkRight)
    {
        if (sel < item_count_ && items_[sel].kind == MenuNodeKind::Submenu && items_[sel].IsSelectable())
        {
            OpenSubmenuAt(sel);
            return MenuNavResult{true, false, 0u, false};
        }
        const u32 next_bar = StepTopBarItem(active_bar_item_, true);
        if (next_bar != kMenuItemInvalid)
        {
            OpenMenuAt(next_bar);
        }
        return MenuNavResult{true, false, 0u, false};
    }

    if (vkey == kVkLeft)
    {
        if (open_depth_ > 1u)
        {
            --open_depth_;
            open_stack_[open_depth_] = kHmenuInvalid;
            open_selected_[open_depth_] = kMenuItemInvalid;
            Layout();
            return MenuNavResult{true, false, 0u, false};
        }
        const u32 prev_bar = StepTopBarItem(active_bar_item_, false);
        if (prev_bar != kMenuItemInvalid)
        {
            OpenMenuAt(prev_bar);
        }
        return MenuNavResult{true, false, 0u, false};
    }

    if (vkey == kVkReturn || vkey == kVkSpace)
    {
        if (sel < item_count_ && items_[sel].IsSelectable())
        {
            if (items_[sel].kind == MenuNodeKind::Submenu)
            {
                OpenSubmenuAt(sel);
                return MenuNavResult{true, false, 0u, false};
            }
            const u32 cid = items_[sel].cmd_id;
            CloseAll();
            return MenuNavResult{true, true, cid, true};
        }
        return MenuNavResult{true, false, 0u, false};
    }

    // Plain mnemonic dispatch inside the active popup.
    if (mod == 0u && vkey >= 0x20u && vkey <= 0x7Fu)
    {
        u32 hit_idx = kMenuItemInvalid;
        if (FindByMnemonic(top_hmenu, static_cast<char>(vkey), &hit_idx))
        {
            if (items_[hit_idx].kind == MenuNodeKind::Submenu)
            {
                OpenSubmenuAt(hit_idx);
                return MenuNavResult{true, false, 0u, false};
            }
            const u32 cid = items_[hit_idx].cmd_id;
            CloseAll();
            return MenuNavResult{true, true, cid, true};
        }
    }

    return MenuNavResult{};
}

bool WinMenuBar::AddAccelerator(u8 modifiers, u16 vkey, u32 cmd_id) noexcept
{
    const u8 mod = static_cast<u8>(modifiers & (kAccelShift | kAccelCtrl | kAccelAlt));
    const u16 norm_vk = NormalizeVkey(vkey);
    if (norm_vk == 0u || cmd_id == 0u || accel_count_ >= kMaxAccelerators)
    {
        return false;
    }
    for (u32 i = 0u; i < accel_count_; ++i)
    {
        if (accels_[i].modifiers == mod && accels_[i].vkey == norm_vk)
        {
            return false;
        }
    }
    accels_[accel_count_++] = AcceleratorEntry{mod, norm_vk, cmd_id};
    return true;
}

bool WinMenuBar::RemoveAccelerator(u8 modifiers, u16 vkey) noexcept
{
    const u8 mod = static_cast<u8>(modifiers & (kAccelShift | kAccelCtrl | kAccelAlt));
    const u16 norm_vk = NormalizeVkey(vkey);
    for (u32 i = 0u; i < accel_count_; ++i)
    {
        if (accels_[i].modifiers == mod && accels_[i].vkey == norm_vk)
        {
            for (u32 j = i; j + 1u < accel_count_; ++j)
            {
                accels_[j] = accels_[j + 1u];
            }
            accels_[accel_count_ - 1u] = AcceleratorEntry{};
            --accel_count_;
            return true;
        }
    }
    return false;
}

bool WinMenuBar::TranslateAccelerator(u8 modifiers, u16 vkey, u32* out_cmd_id) const noexcept
{
    const u8 mod = static_cast<u8>(modifiers & (kAccelShift | kAccelCtrl | kAccelAlt));
    const u16 norm_vk = NormalizeVkey(vkey);
    if (norm_vk == 0u)
    {
        return false;
    }
    for (u32 i = 0u; i < accel_count_; ++i)
    {
        if (accels_[i].modifiers == mod && accels_[i].vkey == norm_vk)
        {
            const u32 cid = accels_[i].cmd_id;
            const MenuItemNode* item = FindItemByCommand(cid);
            if (item != nullptr && item->IsDisabled())
            {
                return false;
            }
            if (out_cmd_id != nullptr)
            {
                *out_cmd_id = cid;
            }
            return true;
        }
    }
    return false;
}

const MenuItemNode* WinMenuBar::GetItem(u32 item_index) const noexcept
{
    if (item_index >= item_count_ || !items_[item_index].in_use)
    {
        return nullptr;
    }
    return &items_[item_index];
}

const MenuItemNode* WinMenuBar::FindItemByCommand(u32 cmd_id) const noexcept
{
    if (cmd_id == 0u)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < item_count_; ++i)
    {
        if (items_[i].in_use && items_[i].kind == MenuNodeKind::Item && items_[i].cmd_id == cmd_id)
        {
            return &items_[i];
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// 2. Modal Dialog Loop State Machine
// ---------------------------------------------------------------------------

void ModalDialogState::Reset() noexcept
{
    for (u32 i = 0u; i < kMaxDialogControls; ++i)
    {
        controls_[i] = DialogControl{};
    }
    control_count_ = 0u;
    focus_index_ = kDialogCtrlInvalid;
    default_ctrl_id_ = 0u;
    owner_hwnd_ = 0u;
    active_ = false;
    ended_ = false;
    end_result_ = 0;
}

u32 ModalDialogState::FindIndexById(u32 ctrl_id) const noexcept
{
    if (ctrl_id == 0u)
    {
        return kDialogCtrlInvalid;
    }
    for (u32 i = 0u; i < control_count_; ++i)
    {
        if (controls_[i].in_use && controls_[i].ctrl_id == ctrl_id)
        {
            return i;
        }
    }
    return kDialogCtrlInvalid;
}

bool ModalDialogState::AddControl(u32 ctrl_id, DialogControlKind kind, const char* text, Rect bounds, u32 flags,
                                  u32* out_index) noexcept
{
    if (ctrl_id == 0u || control_count_ >= kMaxDialogControls || FindIndexById(ctrl_id) != kDialogCtrlInvalid)
    {
        return false;
    }
    const u32 idx = control_count_++;
    DialogControl& ctrl = controls_[idx];
    ctrl = DialogControl{};
    ctrl.ctrl_id = ctrl_id;
    ctrl.kind = kind;
    ctrl.flags = flags;
    ctrl.bounds = bounds;
    ctrl.in_use = true;
    CopyStr(ctrl.text, kMaxDialogTextLen, text);

    if (kind == DialogControlKind::Button && (flags & kCtrlDefaultButton) != 0u)
    {
        if (default_ctrl_id_ != 0u)
        {
            const u32 old_idx = FindIndexById(default_ctrl_id_);
            if (old_idx != kDialogCtrlInvalid)
            {
                controls_[old_idx].flags &= ~kCtrlDefaultButton;
            }
        }
        default_ctrl_id_ = ctrl_id;
    }

    if (out_index != nullptr)
    {
        *out_index = idx;
    }
    return true;
}

bool ModalDialogState::SetControlEnabled(u32 ctrl_id, bool enabled) noexcept
{
    const u32 idx = FindIndexById(ctrl_id);
    if (idx == kDialogCtrlInvalid)
    {
        return false;
    }
    if (enabled)
    {
        controls_[idx].flags |= kCtrlEnabled;
    }
    else
    {
        controls_[idx].flags &= ~kCtrlEnabled;
        if (focus_index_ == idx)
        {
            if (!AdvanceFocus(false))
            {
                focus_index_ = kDialogCtrlInvalid;
            }
        }
    }
    return true;
}

bool ModalDialogState::SetListBoxConfig(u32 ctrl_id, u32 item_count, i32 selected_index) noexcept
{
    const u32 idx = FindIndexById(ctrl_id);
    if (idx == kDialogCtrlInvalid || controls_[idx].kind != DialogControlKind::ListBox)
    {
        return false;
    }
    controls_[idx].list_count = item_count;
    if (item_count == 0u || selected_index < 0)
    {
        controls_[idx].list_selected = -1;
    }
    else if (static_cast<u32>(selected_index) >= item_count)
    {
        controls_[idx].list_selected = static_cast<i32>(item_count - 1u);
    }
    else
    {
        controls_[idx].list_selected = selected_index;
    }
    return true;
}

void ModalDialogState::FindGroupBounds(u32 index, u32* out_start, u32* out_end) const noexcept
{
    u32 start = index;
    while (start > 0u && (controls_[start].flags & kCtrlGroup) == 0u)
    {
        --start;
    }
    u32 end = index + 1u;
    while (end < control_count_ && (controls_[end].flags & kCtrlGroup) == 0u)
    {
        ++end;
    }
    if (out_start != nullptr)
    {
        *out_start = start;
    }
    if (out_end != nullptr)
    {
        *out_end = end;
    }
}

u32 ModalDialogState::FirstFocusableIndex() const noexcept
{
    for (u32 i = 0u; i < control_count_; ++i)
    {
        if (!controls_[i].IsTabStop())
        {
            continue;
        }
        if (controls_[i].kind == DialogControlKind::RadioButton)
        {
            u32 gs = 0u;
            u32 ge = 0u;
            FindGroupBounds(i, &gs, &ge);
            for (u32 r = gs; r < ge; ++r)
            {
                if (controls_[r].kind == DialogControlKind::RadioButton && controls_[r].IsInteractive() &&
                    controls_[r].checked)
                {
                    return r;
                }
            }
        }
        return i;
    }
    return kDialogCtrlInvalid;
}

bool ModalDialogState::BeginModal(u32 owner_hwnd) noexcept
{
    if (active_)
    {
        return false;
    }
    owner_hwnd_ = owner_hwnd;
    active_ = true;
    ended_ = false;
    end_result_ = 0;

    if (default_ctrl_id_ == 0u)
    {
        const u32 ok_idx = FindIndexById(static_cast<u32>(kIdOk));
        if (ok_idx != kDialogCtrlInvalid && controls_[ok_idx].kind == DialogControlKind::Button)
        {
            default_ctrl_id_ = static_cast<u32>(kIdOk);
            controls_[ok_idx].flags |= kCtrlDefaultButton;
        }
    }

    focus_index_ = FirstFocusableIndex();
    return true;
}

bool ModalDialogState::EndDialog(i32 result) noexcept
{
    if (!active_)
    {
        return false;
    }
    active_ = false;
    ended_ = true;
    end_result_ = result;
    return true;
}

u32 ModalDialogState::GetDefId() const noexcept
{
    if (default_ctrl_id_ == 0u)
    {
        return 0u;
    }
    return (kDcHasDefId << 16u) | (default_ctrl_id_ & 0xFFFFu);
}

bool ModalDialogState::SetDefId(u32 ctrl_id) noexcept
{
    const u32 idx = FindIndexById(ctrl_id);
    if (idx == kDialogCtrlInvalid || controls_[idx].kind != DialogControlKind::Button)
    {
        return false;
    }
    if (default_ctrl_id_ != 0u)
    {
        const u32 old_idx = FindIndexById(default_ctrl_id_);
        if (old_idx != kDialogCtrlInvalid)
        {
            controls_[old_idx].flags &= ~kCtrlDefaultButton;
        }
    }
    default_ctrl_id_ = ctrl_id;
    controls_[idx].flags |= kCtrlDefaultButton;
    return true;
}

u32 ModalDialogState::FocusedControlId() const noexcept
{
    if (focus_index_ >= control_count_ || !controls_[focus_index_].in_use)
    {
        return 0u;
    }
    return controls_[focus_index_].ctrl_id;
}

bool ModalDialogState::SetFocusById(u32 ctrl_id) noexcept
{
    const u32 idx = FindIndexById(ctrl_id);
    if (idx == kDialogCtrlInvalid || !controls_[idx].IsInteractive())
    {
        return false;
    }
    focus_index_ = idx;
    return true;
}

bool ModalDialogState::AdvanceFocus(bool reverse) noexcept
{
    if (control_count_ == 0u)
    {
        focus_index_ = kDialogCtrlInvalid;
        return false;
    }

    if (focus_index_ >= control_count_)
    {
        focus_index_ = FirstFocusableIndex();
        return focus_index_ != kDialogCtrlInvalid;
    }

    bool cur_is_radio = (controls_[focus_index_].kind == DialogControlKind::RadioButton);
    u32 cur_gs = 0u;
    u32 cur_ge = 0u;
    if (cur_is_radio)
    {
        FindGroupBounds(focus_index_, &cur_gs, &cur_ge);
    }

    for (u32 step = 1u; step <= control_count_; ++step)
    {
        const u32 idx = reverse ? ((focus_index_ + control_count_ - step) % control_count_)
                                : ((focus_index_ + step) % control_count_);
        if (!controls_[idx].IsTabStop())
        {
            continue;
        }
        if (controls_[idx].kind == DialogControlKind::RadioButton)
        {
            u32 gs = 0u;
            u32 ge = 0u;
            FindGroupBounds(idx, &gs, &ge);
            if (cur_is_radio && gs == cur_gs && ge == cur_ge)
            {
                continue;
            }
            u32 target = idx;
            for (u32 r = gs; r < ge; ++r)
            {
                if (controls_[r].kind == DialogControlKind::RadioButton && controls_[r].IsInteractive() &&
                    controls_[r].checked)
                {
                    target = r;
                    break;
                }
            }
            focus_index_ = target;
            return true;
        }
        focus_index_ = idx;
        return true;
    }

    return controls_[focus_index_].IsInteractive();
}

bool ModalDialogState::SelectRadio(u32 ctrl_id) noexcept
{
    const u32 idx = FindIndexById(ctrl_id);
    if (idx == kDialogCtrlInvalid || controls_[idx].kind != DialogControlKind::RadioButton ||
        !controls_[idx].IsInteractive())
    {
        return false;
    }
    u32 gs = 0u;
    u32 ge = 0u;
    FindGroupBounds(idx, &gs, &ge);
    for (u32 r = gs; r < ge; ++r)
    {
        if (controls_[r].in_use && controls_[r].kind == DialogControlKind::RadioButton)
        {
            controls_[r].checked = (r == idx);
        }
    }
    focus_index_ = idx;
    return true;
}

bool ModalDialogState::ToggleCheckBox(u32 ctrl_id) noexcept
{
    const u32 idx = FindIndexById(ctrl_id);
    if (idx == kDialogCtrlInvalid || controls_[idx].kind != DialogControlKind::CheckBox ||
        !controls_[idx].IsInteractive())
    {
        return false;
    }
    controls_[idx].checked = !controls_[idx].checked;
    focus_index_ = idx;
    return true;
}

bool ModalDialogState::CycleGroupArrow(bool next) noexcept
{
    if (focus_index_ >= control_count_ || !controls_[focus_index_].IsInteractive())
    {
        return false;
    }

    DialogControl& cur = controls_[focus_index_];
    if (cur.kind == DialogControlKind::RadioButton)
    {
        u32 gs = 0u;
        u32 ge = 0u;
        FindGroupBounds(focus_index_, &gs, &ge);
        const u32 span = ge - gs;
        if (span == 0u)
        {
            return false;
        }
        const u32 rel = focus_index_ - gs;
        for (u32 step = 1u; step <= span; ++step)
        {
            const u32 next_rel = next ? ((rel + step) % span) : ((rel + span - step) % span);
            const u32 cand = gs + next_rel;
            if (controls_[cand].kind == DialogControlKind::RadioButton && controls_[cand].IsInteractive())
            {
                return SelectRadio(controls_[cand].ctrl_id);
            }
        }
        return false;
    }

    if (cur.kind == DialogControlKind::ListBox)
    {
        if (cur.list_count == 0u)
        {
            return false;
        }
        if (cur.list_selected < 0)
        {
            cur.list_selected = 0;
            return true;
        }
        if (next)
        {
            if (static_cast<u32>(cur.list_selected) + 1u < cur.list_count)
            {
                ++cur.list_selected;
            }
        }
        else if (cur.list_selected > 0)
        {
            --cur.list_selected;
        }
        return true;
    }

    return false;
}

DialogEventResult ModalDialogState::ActivateButton(u32 index) noexcept
{
    DialogEventResult res{};
    if (index >= control_count_ || !controls_[index].IsInteractive() ||
        controls_[index].kind != DialogControlKind::Button)
    {
        return res;
    }
    const u32 cid = controls_[index].ctrl_id;
    res.handled = true;
    res.command_ctrl_id = cid;
    res.focused_ctrl_id = FocusedControlId();
    if (cid == static_cast<u32>(kIdOk))
    {
        EndDialog(kIdOk);
        res.ended = true;
        res.end_result = kIdOk;
    }
    else if (cid == static_cast<u32>(kIdCancel))
    {
        EndDialog(kIdCancel);
        res.ended = true;
        res.end_result = kIdCancel;
    }
    return res;
}

DialogEventResult ModalDialogState::HandleKeyDown(u16 vkey, u8 modifiers) noexcept
{
    DialogEventResult res{};
    if (!active_)
    {
        return res;
    }

    if (vkey == kVkTab)
    {
        const bool reverse = (modifiers & kAccelShift) != 0u;
        res.handled = AdvanceFocus(reverse);
        res.focused_ctrl_id = FocusedControlId();
        return res;
    }

    if (vkey == kVkEscape)
    {
        EndDialog(kIdCancel);
        res.handled = true;
        res.ended = true;
        res.end_result = kIdCancel;
        res.command_ctrl_id = static_cast<u32>(kIdCancel);
        res.focused_ctrl_id = FocusedControlId();
        return res;
    }

    if (vkey == kVkReturn)
    {
        if (focus_index_ < control_count_ && controls_[focus_index_].kind == DialogControlKind::Button &&
            controls_[focus_index_].IsInteractive())
        {
            return ActivateButton(focus_index_);
        }
        if (default_ctrl_id_ != 0u)
        {
            const u32 def_idx = FindIndexById(default_ctrl_id_);
            if (def_idx != kDialogCtrlInvalid && controls_[def_idx].IsInteractive())
            {
                return ActivateButton(def_idx);
            }
        }
        const u32 ok_idx = FindIndexById(static_cast<u32>(kIdOk));
        if (ok_idx != kDialogCtrlInvalid && controls_[ok_idx].IsInteractive())
        {
            return ActivateButton(ok_idx);
        }
        return res;
    }

    if (vkey == kVkSpace)
    {
        if (focus_index_ < control_count_ && controls_[focus_index_].IsInteractive())
        {
            const DialogControl& cur = controls_[focus_index_];
            if (cur.kind == DialogControlKind::CheckBox)
            {
                ToggleCheckBox(cur.ctrl_id);
                res.handled = true;
                res.command_ctrl_id = cur.ctrl_id;
                res.focused_ctrl_id = FocusedControlId();
                return res;
            }
            if (cur.kind == DialogControlKind::RadioButton)
            {
                SelectRadio(cur.ctrl_id);
                res.handled = true;
                res.command_ctrl_id = cur.ctrl_id;
                res.focused_ctrl_id = FocusedControlId();
                return res;
            }
            if (cur.kind == DialogControlKind::Button)
            {
                return ActivateButton(focus_index_);
            }
        }
        return res;
    }

    if (vkey == kVkDown || vkey == kVkRight || vkey == kVkUp || vkey == kVkLeft)
    {
        const bool next = (vkey == kVkDown || vkey == kVkRight);
        res.handled = CycleGroupArrow(next);
        res.focused_ctrl_id = FocusedControlId();
        if (res.handled && focus_index_ < control_count_)
        {
            res.command_ctrl_id = controls_[focus_index_].ctrl_id;
        }
        return res;
    }

    return res;
}

DialogEventResult ModalDialogState::HandleClick(i32 px, i32 py) noexcept
{
    DialogEventResult res{};
    if (!active_)
    {
        return res;
    }
    for (u32 i = 0u; i < control_count_; ++i)
    {
        if (!controls_[i].IsInteractive() || !controls_[i].bounds.Contains(px, py))
        {
            continue;
        }
        focus_index_ = i;
        const DialogControlKind kind = controls_[i].kind;
        const u32 cid = controls_[i].ctrl_id;
        if (kind == DialogControlKind::CheckBox)
        {
            ToggleCheckBox(cid);
            res.handled = true;
            res.command_ctrl_id = cid;
            res.focused_ctrl_id = cid;
            return res;
        }
        if (kind == DialogControlKind::RadioButton)
        {
            SelectRadio(cid);
            res.handled = true;
            res.command_ctrl_id = cid;
            res.focused_ctrl_id = cid;
            return res;
        }
        if (kind == DialogControlKind::Button)
        {
            return ActivateButton(i);
        }
        res.handled = true;
        res.focused_ctrl_id = cid;
        return res;
    }
    return res;
}

const DialogControl* ModalDialogState::FindControl(u32 ctrl_id) const noexcept
{
    const u32 idx = FindIndexById(ctrl_id);
    if (idx == kDialogCtrlInvalid)
    {
        return nullptr;
    }
    return &controls_[idx];
}

DialogControl* ModalDialogState::FindControlMut(u32 ctrl_id) noexcept
{
    const u32 idx = FindIndexById(ctrl_id);
    if (idx == kDialogCtrlInvalid)
    {
        return nullptr;
    }
    return &controls_[idx];
}

const DialogControl* ModalDialogState::GetControl(u32 index) const noexcept
{
    if (index >= control_count_ || !controls_[index].in_use)
    {
        return nullptr;
    }
    return &controls_[index];
}

// ---------------------------------------------------------------------------
// 3. Scrollbar Geometry & Tracking Math
// ---------------------------------------------------------------------------

ScrollThumbGeometry ComputeScrollThumb(const ScrollBarInfo& info) noexcept
{
    ScrollThumbGeometry out{};
    out.min_scroll_pos = info.min_pos;
    out.max_scroll_pos = info.min_pos;
    out.clamped_pos = info.min_pos;

    const i32 track_len = (info.orientation == ScrollOrientation::Vertical) ? info.track_bounds.h : info.track_bounds.w;
    if (track_len <= 0 || info.track_bounds.IsEmpty())
    {
        return out;
    }

    // Degenerate range: max <= min -> full-track disabled thumb, no division.
    if (info.max_pos <= info.min_pos)
    {
        out.thumb_size = track_len;
        out.thumb_offset = 0;
        out.track_travel = 0;
        out.thumb_rect = info.track_bounds;
        out.enabled = false;
        return out;
    }

    const i64 span = static_cast<i64>(info.max_pos) - static_cast<i64>(info.min_pos) + 1;
    const i64 page = static_cast<i64>(info.page_size);

    // Degenerate page: page >= range -> content fits without scrolling.
    if (page > 0 && page >= span)
    {
        out.thumb_size = track_len;
        out.thumb_offset = 0;
        out.track_travel = 0;
        out.thumb_rect = info.track_bounds;
        out.enabled = false;
        return out;
    }

    const i64 max_scroll = (page > 0) ? (static_cast<i64>(info.max_pos) - page + 1) : static_cast<i64>(info.max_pos);
    const i64 scrollable = max_scroll - static_cast<i64>(info.min_pos);
    if (scrollable <= 0)
    {
        out.thumb_size = track_len;
        out.thumb_offset = 0;
        out.track_travel = 0;
        out.thumb_rect = info.track_bounds;
        out.enabled = false;
        return out;
    }

    const i64 eff_min_thumb =
        ClampI64((info.min_thumb_px > 0) ? static_cast<i64>(info.min_thumb_px) : 1, 1, static_cast<i64>(track_len));
    const i64 numer_page = (page > 0) ? page : 1;
    // Use overflow-safe scaling when track_len * numer_page could exceed i64.
    const i64 raw_thumb = (static_cast<i64>(track_len) * numer_page) / span;
    const i64 thumb_sz = ClampI64(raw_thumb, eff_min_thumb, static_cast<i64>(track_len));
    const i64 travel = static_cast<i64>(track_len) - thumb_sz;

    const i64 clamped_p = ClampI64(static_cast<i64>(info.pos), static_cast<i64>(info.min_pos), max_scroll);
    i64 offset = 0;
    if (travel > 0)
    {
        const i64 delta_p = clamped_p - static_cast<i64>(info.min_pos);
        // Safe proportional mapping: delta_p / scrollable * travel, rounded to nearest pixel.
        if (delta_p <= (0x7FFFFFFFFFFFFFFFLL - (scrollable / 2)) / travel)
        {
            offset = (delta_p * travel + (scrollable / 2)) / scrollable;
        }
        else
        {
            const i64 q = delta_p / scrollable;
            const i64 r = delta_p % scrollable;
            offset = q * travel + (r * travel + (scrollable / 2)) / scrollable;
        }
        offset = ClampI64(offset, 0, travel);
    }

    out.enabled = true;
    out.min_scroll_pos = info.min_pos;
    out.max_scroll_pos = static_cast<i32>(max_scroll);
    out.clamped_pos = static_cast<i32>(clamped_p);
    out.thumb_size = static_cast<i32>(thumb_sz);
    out.thumb_offset = static_cast<i32>(offset);
    out.track_travel = static_cast<i32>(travel);

    if (info.orientation == ScrollOrientation::Vertical)
    {
        out.thumb_rect =
            Rect{info.track_bounds.x, info.track_bounds.y + out.thumb_offset, info.track_bounds.w, out.thumb_size};
    }
    else
    {
        out.thumb_rect =
            Rect{info.track_bounds.x + out.thumb_offset, info.track_bounds.y, out.thumb_size, info.track_bounds.h};
    }
    return out;
}

ScrollActionResult ApplyScrollCommand(ScrollBarInfo& info, u32 sb_code, i32 thumb_arg) noexcept
{
    const ScrollThumbGeometry geom = ComputeScrollThumb(info);
    const i32 prev_pos = info.pos;
    const i64 lo = static_cast<i64>(geom.min_scroll_pos);
    const i64 hi = static_cast<i64>(geom.max_scroll_pos);

    if (!geom.enabled)
    {
        info.pos = geom.min_scroll_pos;
        return ScrollActionResult{sb_code, info.pos, info.pos != prev_pos};
    }

    const i64 line = (info.line_step > 0) ? static_cast<i64>(info.line_step) : 1;
    const i64 page = (info.page_size > 0u) ? static_cast<i64>(info.page_size) : line;
    i64 next_p = static_cast<i64>(geom.clamped_pos);

    switch (sb_code)
    {
    case kSbLineUp:
        next_p -= line;
        break;
    case kSbLineDown:
        next_p += line;
        break;
    case kSbPageUp:
        next_p -= page;
        break;
    case kSbPageDown:
        next_p += page;
        break;
    case kSbTop:
        next_p = lo;
        break;
    case kSbBottom:
        next_p = hi;
        break;
    case kSbThumbTrack:
    case kSbThumbPosition:
        next_p = static_cast<i64>(thumb_arg);
        break;
    default:
        break;
    }

    const i32 clamped = static_cast<i32>(ClampI64(next_p, lo, hi));
    info.pos = clamped;
    return ScrollActionResult{sb_code, clamped, clamped != prev_pos};
}

bool BeginScrollDrag(const ScrollBarInfo& info, ScrollDragSession& session, i32 pointer_axis_px) noexcept
{
    const ScrollThumbGeometry geom = ComputeScrollThumb(info);
    if (!geom.enabled || geom.track_travel <= 0)
    {
        session = ScrollDragSession{};
        return false;
    }
    session.active = true;
    session.anchor_px = pointer_axis_px;
    session.anchor_pos = geom.clamped_pos;
    session.track_pos = geom.clamped_pos;
    return true;
}

static ScrollActionResult ComputeDragStep(ScrollBarInfo& info, ScrollDragSession& session, i32 pointer_axis_px,
                                          u32 sb_code) noexcept
{
    const ScrollThumbGeometry geom = ComputeScrollThumb(info);
    const i32 prev_pos = info.pos;
    if (!session.active || !geom.enabled || geom.track_travel <= 0)
    {
        return ScrollActionResult{sb_code, info.pos, false};
    }

    const i64 lo = static_cast<i64>(geom.min_scroll_pos);
    const i64 hi = static_cast<i64>(geom.max_scroll_pos);
    const i64 scrollable = hi - lo;
    const i64 travel = static_cast<i64>(geom.track_travel);
    const i64 delta_px = static_cast<i64>(pointer_axis_px) - static_cast<i64>(session.anchor_px);

    i64 target_pos = static_cast<i64>(session.anchor_pos);
    if (delta_px >= travel)
    {
        target_pos = hi;
    }
    else if (delta_px <= -travel)
    {
        target_pos = lo;
    }
    else if (scrollable > 0)
    {
        const i64 delta_pos = (delta_px >= 0) ? ((delta_px * scrollable + (travel / 2)) / travel)
                                              : -(((-delta_px) * scrollable + (travel / 2)) / travel);
        target_pos = static_cast<i64>(session.anchor_pos) + delta_pos;
    }

    const i32 clamped = static_cast<i32>(ClampI64(target_pos, lo, hi));
    info.pos = clamped;
    session.track_pos = clamped;
    return ScrollActionResult{sb_code, clamped, clamped != prev_pos};
}

ScrollActionResult UpdateScrollDrag(ScrollBarInfo& info, ScrollDragSession& session, i32 pointer_axis_px) noexcept
{
    return ComputeDragStep(info, session, pointer_axis_px, kSbThumbTrack);
}

ScrollActionResult EndScrollDrag(ScrollBarInfo& info, ScrollDragSession& session, i32 pointer_axis_px) noexcept
{
    const ScrollActionResult res = ComputeDragStep(info, session, pointer_axis_px, kSbThumbPosition);
    session.active = false;
    return res;
}

// ---------------------------------------------------------------------------
// 4. Multi-Thread Message Queue Routing
// ---------------------------------------------------------------------------

void ThreadQueueRouter::Reset() noexcept
{
    for (u32 i = 0u; i < kMaxThreads; ++i)
    {
        slots_[i] = ThreadSlot{};
    }
    thread_count_ = 0u;
}

u32 ThreadQueueRouter::FindSlot(u32 tid) const noexcept
{
    if (tid == kTidInvalid)
    {
        return kThreadSlotInvalid;
    }
    for (u32 i = 0u; i < kMaxThreads; ++i)
    {
        if (slots_[i].in_use && slots_[i].tid == tid)
        {
            return i;
        }
    }
    return kThreadSlotInvalid;
}

u32 ThreadQueueRouter::ResolveRootSlot(u32 slot) const noexcept
{
    if (slot >= kMaxThreads || !slots_[slot].in_use)
    {
        return kThreadSlotInvalid;
    }
    u32 cur = slot;
    for (u32 hops = 0u; hops < kMaxThreads; ++hops)
    {
        const u32 parent = slots_[cur].attach_parent;
        if (parent == kThreadSlotInvalid || parent >= kMaxThreads || !slots_[parent].in_use)
        {
            return cur;
        }
        cur = parent;
    }
    return cur;
}

bool ThreadQueueRouter::IsReachable(u32 start_slot, u32 target_slot) const noexcept
{
    if (start_slot >= kMaxThreads || target_slot >= kMaxThreads)
    {
        return false;
    }
    u32 cur = start_slot;
    for (u32 hops = 0u; hops <= kMaxThreads; ++hops)
    {
        if (cur == target_slot)
        {
            return true;
        }
        if (cur >= kMaxThreads || !slots_[cur].in_use)
        {
            return false;
        }
        cur = slots_[cur].attach_parent;
        if (cur == kThreadSlotInvalid)
        {
            return false;
        }
    }
    return false;
}

bool ThreadQueueRouter::RegisterThread(u32 tid) noexcept
{
    if (tid == kTidInvalid || FindSlot(tid) != kThreadSlotInvalid || thread_count_ >= kMaxThreads)
    {
        return false;
    }
    for (u32 i = 0u; i < kMaxThreads; ++i)
    {
        if (!slots_[i].in_use)
        {
            slots_[i] = ThreadSlot{};
            slots_[i].tid = tid;
            slots_[i].in_use = true;
            ++thread_count_;
            return true;
        }
    }
    return false;
}

bool ThreadQueueRouter::UnregisterThread(u32 tid) noexcept
{
    const u32 slot = FindSlot(tid);
    if (slot == kThreadSlotInvalid)
    {
        return false;
    }
    const u32 parent = slots_[slot].attach_parent;
    const ThreadInputState old_state = slots_[slot].input_state;

    // Reparent any children attached to this slot so no dangling parent links remain.
    u32 first_child = kThreadSlotInvalid;
    for (u32 i = 0u; i < kMaxThreads; ++i)
    {
        if (i != slot && slots_[i].in_use && slots_[i].attach_parent == slot)
        {
            if (parent != kThreadSlotInvalid)
            {
                slots_[i].attach_parent = parent;
            }
            else if (first_child == kThreadSlotInvalid)
            {
                // Promote first child as new root of the remaining group, preserving shared state.
                slots_[i].attach_parent = kThreadSlotInvalid;
                slots_[i].input_state = old_state;
                first_child = i;
            }
            else
            {
                slots_[i].attach_parent = first_child;
            }
        }
    }

    slots_[slot] = ThreadSlot{};
    --thread_count_;
    return true;
}

bool ThreadQueueRouter::HasThread(u32 tid) const noexcept
{
    return FindSlot(tid) != kThreadSlotInvalid;
}

bool ThreadQueueRouter::SendThreadMessage(u32 target_tid, u32 sender_tid, u64 hwnd, u32 msg, u64 wparam,
                                          u64 lparam) noexcept
{
    const u32 slot = FindSlot(target_tid);
    if (slot == kThreadSlotInvalid || slots_[slot].send_count >= kMaxSendMsgs)
    {
        return false;
    }
    ThreadSlot& ts = slots_[slot];
    const u32 tail = (ts.send_head + ts.send_count) % kMaxSendMsgs;
    ts.send_ring[tail] = QueuedMsg{hwnd, msg, wparam, lparam, sender_tid, kQsSendMessage};
    ++ts.send_count;
    return true;
}

bool ThreadQueueRouter::PostThreadMessage(u32 target_tid, u64 hwnd, u32 msg, u64 wparam, u64 lparam) noexcept
{
    const u32 slot = FindSlot(target_tid);
    if (slot == kThreadSlotInvalid || slots_[slot].post_count >= kMaxQueueMsgs)
    {
        return false;
    }
    ThreadSlot& ts = slots_[slot];
    const u32 tail = (ts.post_head + ts.post_count) % kMaxQueueMsgs;
    ts.post_ring[tail] = QueuedMsg{hwnd, msg, wparam, lparam, kTidInvalid, kQsPostMessage};
    ++ts.post_count;
    return true;
}

bool ThreadQueueRouter::SignalPaint(u32 target_tid, u64 hwnd) noexcept
{
    const u32 slot = FindSlot(target_tid);
    if (slot == kThreadSlotInvalid)
    {
        return false;
    }
    slots_[slot].paint_pending = true;
    slots_[slot].paint_hwnd = hwnd;
    return true;
}

bool ThreadQueueRouter::SignalTimer(u32 target_tid, u64 hwnd, u64 timer_id, u64 tick) noexcept
{
    const u32 slot = FindSlot(target_tid);
    if (slot == kThreadSlotInvalid)
    {
        return false;
    }
    slots_[slot].timer_pending = true;
    slots_[slot].timer_hwnd = hwnd;
    slots_[slot].timer_id = timer_id;
    slots_[slot].timer_tick = tick;
    return true;
}

bool ThreadQueueRouter::PeekMessage(u32 tid, QueuedMsg* out_msg, u64 hwnd_filter, u32 msg_min, u32 msg_max,
                                    u32 remove_flags) noexcept
{
    const u32 slot = FindSlot(tid);
    if (slot == kThreadSlotInvalid)
    {
        return false;
    }
    ThreadSlot& ts = slots_[slot];
    const bool remove = (remove_flags & kPmRemove) != 0u;

    // 1. QS_SENDMESSAGE (highest priority).
    if (RingPeek(ts.send_ring, ts.send_head, ts.send_count, out_msg, hwnd_filter, msg_min, msg_max, remove))
    {
        return true;
    }

    // 2. QS_POSTMESSAGE.
    if (RingPeek(ts.post_ring, ts.post_head, ts.post_count, out_msg, hwnd_filter, msg_min, msg_max, remove))
    {
        return true;
    }

    // 3. QS_PAINT.
    if (ts.paint_pending)
    {
        const QueuedMsg paint_msg{ts.paint_hwnd, kWmPaint, 0u, 0u, kTidInvalid, kQsPaint};
        if (MsgMatchesFilter(paint_msg, hwnd_filter, msg_min, msg_max))
        {
            if (out_msg != nullptr)
            {
                *out_msg = paint_msg;
            }
            if (remove)
            {
                ts.paint_pending = false;
                ts.paint_hwnd = kHwndInvalid;
            }
            return true;
        }
    }

    // 4. QS_TIMER (lowest priority).
    if (ts.timer_pending)
    {
        const QueuedMsg timer_msg{ts.timer_hwnd, kWmTimer, ts.timer_id, ts.timer_tick, kTidInvalid, kQsTimer};
        if (MsgMatchesFilter(timer_msg, hwnd_filter, msg_min, msg_max))
        {
            if (out_msg != nullptr)
            {
                *out_msg = timer_msg;
            }
            if (remove)
            {
                ts.timer_pending = false;
                ts.timer_hwnd = kHwndInvalid;
                ts.timer_id = 0u;
                ts.timer_tick = 0u;
            }
            return true;
        }
    }

    return false;
}

GetMessageResult ThreadQueueRouter::GetMessage(u32 tid, QueuedMsg* out_msg, u64 hwnd_filter, u32 msg_min,
                                               u32 msg_max) noexcept
{
    if (out_msg == nullptr || FindSlot(tid) == kThreadSlotInvalid)
    {
        return GetMessageResult::Error;
    }
    if (!PeekMessage(tid, out_msg, hwnd_filter, msg_min, msg_max, kPmRemove))
    {
        return GetMessageResult::Empty;
    }
    return (out_msg->msg == kWmQuit) ? GetMessageResult::Quit : GetMessageResult::Message;
}

u32 ThreadQueueRouter::GetQueueStatus(u32 tid) const noexcept
{
    const u32 slot = FindSlot(tid);
    if (slot == kThreadSlotInvalid)
    {
        return 0u;
    }
    const ThreadSlot& ts = slots_[slot];
    u32 mask = 0u;
    if (ts.send_count > 0u)
    {
        mask |= kQsSendMessage;
    }
    if (ts.post_count > 0u)
    {
        mask |= kQsPostMessage;
    }
    if (ts.paint_pending)
    {
        mask |= kQsPaint;
    }
    if (ts.timer_pending)
    {
        mask |= kQsTimer;
    }
    return mask;
}

u32 ThreadQueueRouter::SentCount(u32 tid) const noexcept
{
    const u32 slot = FindSlot(tid);
    return (slot != kThreadSlotInvalid) ? slots_[slot].send_count : 0u;
}

u32 ThreadQueueRouter::PostedCount(u32 tid) const noexcept
{
    const u32 slot = FindSlot(tid);
    return (slot != kThreadSlotInvalid) ? slots_[slot].post_count : 0u;
}

bool ThreadQueueRouter::AttachThreadInput(u32 tid_from, u32 tid_to, bool attach) noexcept
{
    if (tid_from == tid_to)
    {
        return false;
    }
    const u32 from_slot = FindSlot(tid_from);
    const u32 to_slot = FindSlot(tid_to);
    if (from_slot == kThreadSlotInvalid || to_slot == kThreadSlotInvalid)
    {
        return false;
    }

    if (attach)
    {
        if (slots_[from_slot].attach_parent == to_slot)
        {
            return true;
        }
        // Reject any edge that would form a cycle (to_slot can already reach from_slot).
        if (IsReachable(to_slot, from_slot))
        {
            return false;
        }
        slots_[from_slot].attach_parent = to_slot;
        return true;
    }

    if (slots_[from_slot].attach_parent != to_slot)
    {
        return false;
    }
    slots_[from_slot].attach_parent = kThreadSlotInvalid;
    slots_[from_slot].input_state = ThreadInputState{};
    return true;
}

bool ThreadQueueRouter::AreThreadsAttached(u32 tid_a, u32 tid_b) const noexcept
{
    const u32 slot_a = FindSlot(tid_a);
    const u32 slot_b = FindSlot(tid_b);
    if (slot_a == kThreadSlotInvalid || slot_b == kThreadSlotInvalid)
    {
        return false;
    }
    return ResolveRootSlot(slot_a) == ResolveRootSlot(slot_b);
}

u32 ThreadQueueRouter::InputGroupRoot(u32 tid) const noexcept
{
    const u32 slot = FindSlot(tid);
    if (slot == kThreadSlotInvalid)
    {
        return kTidInvalid;
    }
    const u32 root = ResolveRootSlot(slot);
    return (root != kThreadSlotInvalid) ? slots_[root].tid : kTidInvalid;
}

bool ThreadQueueRouter::SetForegroundWindow(u32 tid, u64 hwnd) noexcept
{
    const u32 slot = FindSlot(tid);
    if (slot == kThreadSlotInvalid)
    {
        return false;
    }
    const u32 root = ResolveRootSlot(slot);
    slots_[root].input_state.foreground_hwnd = hwnd;
    return true;
}

u64 ThreadQueueRouter::GetForegroundWindow(u32 tid) const noexcept
{
    const u32 slot = FindSlot(tid);
    if (slot == kThreadSlotInvalid)
    {
        return kHwndInvalid;
    }
    return slots_[ResolveRootSlot(slot)].input_state.foreground_hwnd;
}

bool ThreadQueueRouter::SetFocusWindow(u32 tid, u64 hwnd) noexcept
{
    const u32 slot = FindSlot(tid);
    if (slot == kThreadSlotInvalid)
    {
        return false;
    }
    const u32 root = ResolveRootSlot(slot);
    slots_[root].input_state.focus_hwnd = hwnd;
    return true;
}

u64 ThreadQueueRouter::GetFocusWindow(u32 tid) const noexcept
{
    const u32 slot = FindSlot(tid);
    if (slot == kThreadSlotInvalid)
    {
        return kHwndInvalid;
    }
    return slots_[ResolveRootSlot(slot)].input_state.focus_hwnd;
}

bool ThreadQueueRouter::SetCaptureWindow(u32 tid, u64 hwnd) noexcept
{
    const u32 slot = FindSlot(tid);
    if (slot == kThreadSlotInvalid)
    {
        return false;
    }
    const u32 root = ResolveRootSlot(slot);
    slots_[root].input_state.capture_hwnd = hwnd;
    return true;
}

u64 ThreadQueueRouter::GetCaptureWindow(u32 tid) const noexcept
{
    const u32 slot = FindSlot(tid);
    if (slot == kThreadSlotInvalid)
    {
        return kHwndInvalid;
    }
    return slots_[ResolveRootSlot(slot)].input_state.capture_hwnd;
}

bool ThreadQueueRouter::ReleaseCapture(u32 tid) noexcept
{
    return SetCaptureWindow(tid, kHwndInvalid);
}

// ---------------------------------------------------------------------------
// 5. Boot-Time Self-Test
// ---------------------------------------------------------------------------

namespace
{

WIN32_CTRL_NOINLINE bool SelfTestMenuBarAndAccel()
{
    static WinMenuBar bar;
    bar.Reset();

    const u32 root = bar.CreateMenuBar();
    const u32 file_menu = bar.CreatePopupMenu();
    const u32 edit_menu = bar.CreatePopupMenu();
    const u32 recent_menu = bar.CreatePopupMenu();
    if (root == kHmenuInvalid || file_menu == kHmenuInvalid || edit_menu == kHmenuInvalid ||
        recent_menu == kHmenuInvalid)
    {
        return false;
    }

    u32 idx_file = kMenuItemInvalid;
    u32 idx_new = kMenuItemInvalid;
    u32 idx_recent = kMenuItemInvalid;
    if (!bar.AppendSubmenu(root, file_menu, "&File", kMfEnabled, &idx_file) ||
        !bar.AppendSubmenu(root, edit_menu, "&Edit", kMfEnabled, nullptr) ||
        !bar.AppendItem(file_menu, 1001u, "&New", kMfEnabled, &idx_new) || !bar.AppendSeparator(file_menu, nullptr) ||
        !bar.AppendItem(file_menu, 1002u, "&Disabled", kMfGrayed, nullptr) ||
        !bar.AppendSubmenu(file_menu, recent_menu, "&Recent", kMfEnabled, &idx_recent) ||
        !bar.AppendItem(recent_menu, 1003u, "Doc && &1", kMfChecked, nullptr) ||
        !bar.AppendItem(edit_menu, 2001u, "&Copy", kMfEnabled, nullptr))
    {
        return false;
    }

    // Cycle prevention.
    if (bar.AppendSubmenu(recent_menu, file_menu, "Loop", kMfEnabled, nullptr))
    {
        return false;
    }

    const MenuItemNode* doc_item = bar.FindItemByCommand(1003u);
    if (doc_item == nullptr || !StrEq(doc_item->display_label, "Doc & 1") || doc_item->mnemonic != '1' ||
        !doc_item->IsChecked())
    {
        return false;
    }

    bar.Layout();

    // Alt+F opens File menu, Down skips separator & grayed item to land on Recent, Right cascades, Return activates.
    MenuNavResult nav = bar.HandleKeyDown(static_cast<u16>('F'), kAccelAlt);
    if (!nav.handled || !bar.IsMenuOpen() || bar.SelectedItem() != idx_new)
    {
        return false;
    }
    nav = bar.HandleKeyDown(kVkDown, 0u);
    if (!nav.handled || bar.SelectedItem() != idx_recent)
    {
        return false;
    }
    nav = bar.HandleKeyDown(kVkRight, 0u);
    if (!nav.handled || bar.OpenDepth() != 2u)
    {
        return false;
    }
    nav = bar.HandleKeyDown(kVkReturn, 0u);
    if (!nav.activated || nav.cmd_id != 1003u || bar.IsMenuOpen())
    {
        return false;
    }

    // Accelerator translation respects enabled/grayed state.
    if (!bar.AddAccelerator(kAccelCtrl, static_cast<u16>('N'), 1001u) ||
        !bar.AddAccelerator(kAccelCtrl, static_cast<u16>('D'), 1002u))
    {
        return false;
    }
    u32 accel_cmd = 0u;
    if (!bar.TranslateAccelerator(kAccelCtrl, static_cast<u16>('n'), &accel_cmd) || accel_cmd != 1001u)
    {
        return false;
    }
    if (bar.TranslateAccelerator(kAccelCtrl, static_cast<u16>('D'), &accel_cmd))
    {
        return false;
    }
    return true;
}

WIN32_CTRL_NOINLINE bool SelfTestModalDialog()
{
    static ModalDialogState dlg;
    dlg.Reset();

    const u32 vis_en = kCtrlVisible | kCtrlEnabled;
    if (!dlg.AddControl(100u, DialogControlKind::Label, "Name:", Rect{8, 8, 60, 18}, vis_en) ||
        !dlg.AddControl(101u, DialogControlKind::Edit, "", Rect{72, 8, 120, 20}, vis_en | kCtrlTabStop) ||
        !dlg.AddControl(102u, DialogControlKind::RadioButton, "Opt A", Rect{8, 36, 80, 18},
                        vis_en | kCtrlGroup | kCtrlTabStop) ||
        !dlg.AddControl(103u, DialogControlKind::RadioButton, "Opt B", Rect{8, 56, 80, 18}, vis_en) ||
        !dlg.AddControl(104u, DialogControlKind::CheckBox, "Remember", Rect{8, 84, 100, 18},
                        vis_en | kCtrlGroup | kCtrlTabStop) ||
        !dlg.AddControl(static_cast<u32>(kIdOk), DialogControlKind::Button, "OK", Rect{8, 112, 64, 24},
                        vis_en | kCtrlGroup | kCtrlTabStop | kCtrlDefaultButton) ||
        !dlg.AddControl(static_cast<u32>(kIdCancel), DialogControlKind::Button, "Cancel", Rect{80, 112, 64, 24},
                        vis_en | kCtrlTabStop))
    {
        return false;
    }

    if (!dlg.SelectRadio(102u) || !dlg.BeginModal(0x10u))
    {
        return false;
    }
    if (dlg.GetDefId() != ((kDcHasDefId << 16u) | static_cast<u32>(kIdOk)) || dlg.FocusedControlId() != 101u)
    {
        return false;
    }

    // Tab -> Radio 102 -> Down arrow selects Radio 103 (unchecking 102) -> Tab -> CheckBox 104 -> Space toggles.
    DialogEventResult ev = dlg.HandleKeyDown(kVkTab, 0u);
    if (!ev.handled || dlg.FocusedControlId() != 102u)
    {
        return false;
    }
    ev = dlg.HandleKeyDown(kVkDown, 0u);
    const DialogControl* r1 = dlg.FindControl(102u);
    const DialogControl* r2 = dlg.FindControl(103u);
    if (!ev.handled || r1 == nullptr || r2 == nullptr || r1->checked || !r2->checked)
    {
        return false;
    }
    ev = dlg.HandleKeyDown(kVkTab, 0u);
    if (!ev.handled || dlg.FocusedControlId() != 104u)
    {
        return false;
    }
    ev = dlg.HandleKeyDown(kVkSpace, 0u);
    const DialogControl* cb = dlg.FindControl(104u);
    if (!ev.handled || cb == nullptr || !cb->checked)
    {
        return false;
    }

    // Enter activates default OK button and terminates modal loop.
    ev = dlg.HandleKeyDown(kVkReturn, 0u);
    return ev.ended && ev.end_result == kIdOk && !dlg.IsActive() && dlg.HasEnded() && dlg.EndResult() == kIdOk;
}

WIN32_CTRL_NOINLINE bool SelfTestScrollbarMath()
{
    ScrollBarInfo sb{};
    sb.min_pos = 0;
    sb.max_pos = 99;
    sb.page_size = 25u;
    sb.pos = 0;
    sb.line_step = 5;
    sb.min_thumb_px = 16;
    sb.orientation = ScrollOrientation::Vertical;
    sb.track_bounds = Rect{0, 0, 16, 200};

    const ScrollThumbGeometry g0 = ComputeScrollThumb(sb);
    if (!g0.enabled || g0.thumb_size != 50 || g0.thumb_offset != 0 || g0.max_scroll_pos != 75)
    {
        return false;
    }

    ScrollActionResult act = ApplyScrollCommand(sb, kSbPageDown);
    if (!act.changed || act.new_pos != 25)
    {
        return false;
    }
    const ScrollThumbGeometry g1 = ComputeScrollThumb(sb);
    if (g1.thumb_offset != 50)
    {
        return false;
    }

    ScrollDragSession drag{};
    if (!BeginScrollDrag(sb, drag, 50))
    {
        return false;
    }
    act = UpdateScrollDrag(sb, drag, 150);
    if (act.sb_code != kSbThumbTrack || act.new_pos != 75)
    {
        return false;
    }
    act = EndScrollDrag(sb, drag, 250);
    if (act.sb_code != kSbThumbPosition || act.new_pos != 75 || drag.active)
    {
        return false;
    }

    // Degenerate zero-division checks: max <= min and page >= range.
    ScrollBarInfo degen_range = sb;
    degen_range.min_pos = 20;
    degen_range.max_pos = 10;
    const ScrollThumbGeometry gd1 = ComputeScrollThumb(degen_range);
    if (gd1.enabled || gd1.thumb_size != 200 || gd1.thumb_offset != 0)
    {
        return false;
    }

    ScrollBarInfo degen_page = sb;
    degen_page.page_size = 120u;
    const ScrollThumbGeometry gd2 = ComputeScrollThumb(degen_page);
    return !gd2.enabled && gd2.thumb_size == 200 && gd2.thumb_offset == 0;
}

WIN32_CTRL_NOINLINE bool SelfTestThreadQueueRouter()
{
    static ThreadQueueRouter router;
    router.Reset();

    if (!router.RegisterThread(10u) || !router.RegisterThread(20u) || !router.RegisterThread(30u))
    {
        return false;
    }

    // Enqueue in reverse priority order: Timer -> Paint -> Post -> Send.
    if (!router.SignalTimer(10u, 0x100u, 7u, 999u) || !router.SignalPaint(10u, 0x100u) ||
        !router.PostThreadMessage(10u, 0x100u, 0x0401u, 1u, 2u) ||
        !router.SendThreadMessage(10u, 20u, 0x100u, 0x0402u, 3u, 4u))
    {
        return false;
    }

    if (router.GetQueueStatus(10u) != kQsAllEvents)
    {
        return false;
    }

    QueuedMsg m{};
    if (router.GetMessage(10u, &m) != GetMessageResult::Message || m.qs_kind != kQsSendMessage || m.msg != 0x0402u)
    {
        return false;
    }
    if (router.GetMessage(10u, &m) != GetMessageResult::Message || m.qs_kind != kQsPostMessage || m.msg != 0x0401u)
    {
        return false;
    }
    if (router.GetMessage(10u, &m) != GetMessageResult::Message || m.qs_kind != kQsPaint || m.msg != kWmPaint)
    {
        return false;
    }
    if (router.GetMessage(10u, &m) != GetMessageResult::Message || m.qs_kind != kQsTimer || m.msg != kWmTimer)
    {
        return false;
    }

    // AttachThreadInput sharing & cycle rejection.
    if (router.AttachThreadInput(10u, 10u, true))
    {
        return false;
    }
    if (!router.AttachThreadInput(10u, 20u, true) || !router.AttachThreadInput(20u, 30u, true))
    {
        return false;
    }
    if (router.AttachThreadInput(30u, 10u, true))
    {
        return false;
    }
    if (!router.SetFocusWindow(10u, 0xBEEFu) || router.GetFocusWindow(30u) != 0xBEEFu)
    {
        return false;
    }
    if (!router.AttachThreadInput(10u, 20u, false) || router.AreThreadsAttached(10u, 30u))
    {
        return false;
    }
    return router.GetFocusWindow(30u) == 0xBEEFu && router.GetFocusWindow(10u) == kHwndInvalid;
}

} // namespace

void Win32ControlsSelfTest()
{
    if (!SelfTestMenuBarAndAccel())
    {
        EmitFail("menubar-accel");
        return;
    }
    EmitPass("menubar-accel");

    if (!SelfTestModalDialog())
    {
        EmitFail("modal-dialog");
        return;
    }
    EmitPass("modal-dialog");

    if (!SelfTestScrollbarMath())
    {
        EmitFail("scrollbar-math");
        return;
    }
    EmitPass("scrollbar-math");

    if (!SelfTestThreadQueueRouter())
    {
        EmitFail("thread-queue-router");
        return;
    }
    EmitPass("thread-queue-router");

    EmitPass("all");
}

} // namespace duetos::subsystems::win32::controls
