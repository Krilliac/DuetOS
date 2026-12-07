#include "subsystems/win32/controls_dispatch.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"

#if defined(DUETOS_HOST_TEST)
#include <atomic>
#if defined(_MSC_VER) && !defined(__clang__) && (defined(_M_X64) || defined(_M_IX86))
#include <intrin.h>
#endif
#else
#include "sync/spinlock.h"
#endif

namespace duetos::subsystems::win32::controls
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define WIN32_DISP_NOINLINE __declspec(noinline)
#else
#define WIN32_DISP_NOINLINE __attribute__((noinline))
#endif

inline constexpr u8 kMenuHandleTag = 0x4Du;   // 'M'
inline constexpr u8 kDialogHandleTag = 0x44u; // 'D'

// Handle bit layout:
//   bits  0.. 7 : slot_index
//   bits  8..23 : local_hmenu (menu handles) or 0 (dialog handles)
//   bits 24..55 : 32-bit non-zero monotonic generation
//   bits 56..63 : type tag byte (kMenuHandleTag / kDialogHandleTag)
[[nodiscard]] constexpr u64 EncodeMenuHandle(u32 slot_idx, u32 local_hmenu, u32 generation) noexcept
{
    return (static_cast<u64>(kMenuHandleTag) << 56u) | (static_cast<u64>(generation) << 24u) |
           (static_cast<u64>(local_hmenu & 0xFFFFu) << 8u) | static_cast<u64>(slot_idx & 0xFFu);
}

[[nodiscard]] constexpr bool DecodeMenuHandle(u64 handle, u32* out_slot_idx, u32* out_local_hmenu,
                                              u32* out_generation) noexcept
{
    if (handle == kInvalidControlHandle)
    {
        return false;
    }
    const u8 tag = static_cast<u8>((handle >> 56u) & 0xFFu);
    if (tag != kMenuHandleTag)
    {
        return false;
    }
    const u32 slot_idx = static_cast<u32>(handle & 0xFFu);
    const u32 local_hmenu = static_cast<u32>((handle >> 8u) & 0xFFFFu);
    const u32 generation = static_cast<u32>((handle >> 24u) & 0xFFFFFFFFu);
    if (slot_idx >= kMaxAttachedMenuBars || local_hmenu == kHmenuInvalid || generation == 0u)
    {
        return false;
    }
    if (out_slot_idx != nullptr)
    {
        *out_slot_idx = slot_idx;
    }
    if (out_local_hmenu != nullptr)
    {
        *out_local_hmenu = local_hmenu;
    }
    if (out_generation != nullptr)
    {
        *out_generation = generation;
    }
    return true;
}

[[nodiscard]] constexpr u64 EncodeDialogHandle(u32 slot_idx, u32 generation) noexcept
{
    return (static_cast<u64>(kDialogHandleTag) << 56u) | (static_cast<u64>(generation) << 24u) |
           static_cast<u64>(slot_idx & 0xFFu);
}

[[nodiscard]] constexpr bool DecodeDialogHandle(u64 handle, u32* out_slot_idx, u32* out_generation) noexcept
{
    if (handle == kInvalidControlHandle)
    {
        return false;
    }
    const u8 tag = static_cast<u8>((handle >> 56u) & 0xFFu);
    const u32 reserved = static_cast<u32>((handle >> 8u) & 0xFFFFu);
    if (tag != kDialogHandleTag || reserved != 0u)
    {
        return false;
    }
    const u32 slot_idx = static_cast<u32>(handle & 0xFFu);
    const u32 generation = static_cast<u32>((handle >> 24u) & 0xFFFFFFFFu);
    if (slot_idx >= kMaxModalDialogs || generation == 0u)
    {
        return false;
    }
    if (out_slot_idx != nullptr)
    {
        *out_slot_idx = slot_idx;
    }
    if (out_generation != nullptr)
    {
        *out_generation = generation;
    }
    return true;
}

void CopyFixedStr(char* dst, u32 dst_cap, const char* src) noexcept
{
    if (dst == nullptr || dst_cap == 0u)
    {
        return;
    }
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    u32 idx = 0u;
    while (idx + 1u < dst_cap && src[idx] != '\0')
    {
        dst[idx] = src[idx];
        ++idx;
    }
    dst[idx] = '\0';
}

// Reconstruct a Win32 raw menu label (with `&` before mnemonic_pos and literal
// `&` escaped as `&&`) so migrating a standalone popup into a menubar preserves
// display text and mnemonic metadata verbatim.
void ReconstructRawMenuLabel(const MenuItemNode& node, char* out_buf, u32 out_cap) noexcept
{
    if (out_buf == nullptr || out_cap == 0u)
    {
        return;
    }
    u32 dst = 0u;
    for (u32 src = 0u; src < kMaxMenuLabelLen && node.display_label[src] != '\0'; ++src)
    {
        if (node.mnemonic != '\0' && node.mnemonic_pos != kMnemonicPosNone &&
            src == static_cast<u32>(node.mnemonic_pos))
        {
            if (dst + 1u < out_cap)
            {
                out_buf[dst++] = '&';
            }
        }
        const char ch = node.display_label[src];
        if (ch == '&')
        {
            if (dst + 2u < out_cap)
            {
                out_buf[dst++] = '&';
                out_buf[dst++] = '&';
            }
        }
        else if (dst + 1u < out_cap)
        {
            out_buf[dst++] = ch;
        }
    }
    out_buf[dst] = '\0';
}

[[nodiscard]] bool IsMenuOrDescendant(const WinMenuBar& bar, u32 candidate_hmenu, u32 ancestor_hmenu) noexcept
{
    if (candidate_hmenu == kHmenuInvalid || ancestor_hmenu == kHmenuInvalid)
    {
        return false;
    }
    u32 cur = candidate_hmenu;
    for (u32 hops = 0u; hops < kMaxMenus && cur != kHmenuInvalid; ++hops)
    {
        if (cur == ancestor_hmenu)
        {
            return true;
        }
        const MenuContainer* mc = bar.FindMenu(cur);
        if (mc == nullptr)
        {
            return false;
        }
        cur = mc->parent_hmenu;
    }
    return false;
}

void FillMenuItemSnapshot(const MenuItemNode& node, MenuItemSnapshot* out_item) noexcept
{
    if (out_item == nullptr)
    {
        return;
    }
    out_item->found = true;
    out_item->cmd_id = node.cmd_id;
    out_item->flags = node.flags;
    out_item->kind = node.kind;
    out_item->bounds = node.bounds;
    out_item->disabled = node.IsDisabled();
    out_item->checked = node.IsChecked();
    out_item->selectable = node.IsSelectable();
    CopyFixedStr(out_item->display_label, kMaxMenuLabelLen, node.display_label);
    out_item->mnemonic = node.mnemonic;
}

[[nodiscard]] constexpr bool IsValidScrollBarKind(u32 bar_kind) noexcept
{
    return bar_kind <= kSbCtl;
}

// ---------------------------------------------------------------------------
// Global Static BSS Registry & Spinlock Guard
// ---------------------------------------------------------------------------

#if defined(DUETOS_HOST_TEST)
struct HostTicketLock
{
    std::atomic<u32> next_ticket{0u};
    std::atomic<u32> now_serving{0u};
};

HostTicketLock g_controls_lock{};

class ControlsLockGuard
{
  public:
    explicit ControlsLockGuard(HostTicketLock& lock) noexcept
        : lock_(lock), ticket_(lock.next_ticket.fetch_add(1u, std::memory_order_acquire))
    {
        while (lock_.now_serving.load(std::memory_order_acquire) != ticket_)
        {
#if defined(_MSC_VER) && !defined(__clang__) && (defined(_M_X64) || defined(_M_IX86))
            _mm_pause();
#elif defined(__x86_64__) || defined(__i386__)
            __builtin_ia32_pause();
#endif
        }
    }

    ~ControlsLockGuard() noexcept { lock_.now_serving.store(ticket_ + 1u, std::memory_order_release); }

    ControlsLockGuard(const ControlsLockGuard&) = delete;
    ControlsLockGuard& operator=(const ControlsLockGuard&) = delete;

  private:
    HostTicketLock& lock_;
    u32 ticket_;
};
#else
sync::SpinLock g_controls_lock{};

class ControlsLockGuard
{
  public:
    explicit ControlsLockGuard(sync::SpinLock& lock) noexcept : guard_(lock) {}
    ~ControlsLockGuard() noexcept = default;

    ControlsLockGuard(const ControlsLockGuard&) = delete;
    ControlsLockGuard& operator=(const ControlsLockGuard&) = delete;

  private:
    sync::SpinLockGuard guard_;
};
#endif

// Allocated in static BSS — NEVER placed on kernel stack.
ControlsDispatchRegistry g_controls_registry{};

void EmitSelfTestFail(const char* stage) noexcept
{
    arch::SerialWrite("[controls-dispatch-selftest] FAIL (");
    arch::SerialWrite(stage);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2107u);
}

} // namespace

// ---------------------------------------------------------------------------
// ControlsDispatchRegistry — Internal Helpers
// ---------------------------------------------------------------------------

u32 ControlsDispatchRegistry::NextGeneration() noexcept
{
    u32 gen = next_generation_++;
    if (gen == 0u)
    {
        gen = next_generation_++;
    }
    return gen;
}

void ControlsDispatchRegistry::Reset() noexcept
{
    for (u32 i = 0u; i < kMaxAttachedMenuBars; ++i)
    {
        ReleaseMenuSlot(menu_bars_[i]);
        menu_bars_[i].generation = 0u;
    }
    for (u32 i = 0u; i < kMaxModalDialogs; ++i)
    {
        ReleaseDialogSlot(dialogs_[i]);
        dialogs_[i].generation = 0u;
    }
    for (u32 i = 0u; i < kMaxScrollBars; ++i)
    {
        scrollbars_[i].in_use = false;
        scrollbars_[i].owner_pid = kInvalidPid;
        scrollbars_[i].hwnd = kHwndInvalid;
        scrollbars_[i].bar_kind = kSbVert;
        scrollbars_[i].target_tid = kTidInvalid;
        scrollbars_[i].info = ScrollBarInfo{};
        scrollbars_[i].drag = ScrollDragSession{};
    }
    for (u32 i = 0u; i < kMaxGuiThreads; ++i)
    {
        thread_owners_[i].in_use = false;
        thread_owners_[i].owner_pid = kInvalidPid;
        thread_owners_[i].tid = kTidInvalid;
    }
    thread_router_.Reset();
    next_generation_ = 1u;
}

bool ControlsDispatchRegistry::IsThreadOwnedBy(u64 owner_pid, u32 tid) const noexcept
{
    if (owner_pid == kInvalidPid || tid == kTidInvalid)
    {
        return false;
    }
    for (u32 i = 0u; i < kMaxGuiThreads; ++i)
    {
        if (thread_owners_[i].in_use && thread_owners_[i].tid == tid)
        {
            return thread_owners_[i].owner_pid == owner_pid && thread_router_.HasThread(tid);
        }
    }
    return false;
}

bool ControlsDispatchRegistry::IsThreadRegistered(u32 tid) const noexcept
{
    if (tid == kTidInvalid)
    {
        return false;
    }
    for (u32 i = 0u; i < kMaxGuiThreads; ++i)
    {
        if (thread_owners_[i].in_use && thread_owners_[i].tid == tid)
        {
            return true;
        }
    }
    return false;
}

ControlsDispatchRegistry::MenuBarSlot* ControlsDispatchRegistry::ResolveMenuSlotMut(u64 owner_pid, u64 menu_handle,
                                                                                    u32* out_local_hmenu) noexcept
{
    if (owner_pid == kInvalidPid)
    {
        return nullptr;
    }
    u32 slot_idx = 0u;
    u32 local_hmenu = kHmenuInvalid;
    u32 gen = 0u;
    if (!DecodeMenuHandle(menu_handle, &slot_idx, &local_hmenu, &gen))
    {
        return nullptr;
    }
    MenuBarSlot& slot = menu_bars_[slot_idx];
    if (!slot.in_use || slot.generation != gen || slot.owner_pid != owner_pid)
    {
        return nullptr;
    }
    if (slot.bar.FindMenu(local_hmenu) == nullptr)
    {
        return nullptr;
    }
    if (out_local_hmenu != nullptr)
    {
        *out_local_hmenu = local_hmenu;
    }
    return &slot;
}

const ControlsDispatchRegistry::MenuBarSlot* ControlsDispatchRegistry::ResolveMenuSlot(
    u64 owner_pid, u64 menu_handle, u32* out_local_hmenu) const noexcept
{
    if (owner_pid == kInvalidPid)
    {
        return nullptr;
    }
    u32 slot_idx = 0u;
    u32 local_hmenu = kHmenuInvalid;
    u32 gen = 0u;
    if (!DecodeMenuHandle(menu_handle, &slot_idx, &local_hmenu, &gen))
    {
        return nullptr;
    }
    const MenuBarSlot& slot = menu_bars_[slot_idx];
    if (!slot.in_use || slot.generation != gen || slot.owner_pid != owner_pid)
    {
        return nullptr;
    }
    if (slot.bar.FindMenu(local_hmenu) == nullptr)
    {
        return nullptr;
    }
    if (out_local_hmenu != nullptr)
    {
        *out_local_hmenu = local_hmenu;
    }
    return &slot;
}

ControlsDispatchRegistry::MenuBarSlot* ControlsDispatchRegistry::FindMenuSlotByHwndMut(u64 owner_pid, u64 hwnd) noexcept
{
    if (owner_pid == kInvalidPid || hwnd == kHwndInvalid)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxAttachedMenuBars; ++i)
    {
        if (menu_bars_[i].in_use && menu_bars_[i].owner_pid == owner_pid && menu_bars_[i].bound_hwnd == hwnd)
        {
            return &menu_bars_[i];
        }
    }
    return nullptr;
}

bool ControlsDispatchRegistry::IsHwndMenuOwnedByOtherPid(u64 owner_pid, u64 hwnd) const noexcept
{
    if (hwnd == kHwndInvalid)
    {
        return false;
    }
    for (u32 i = 0u; i < kMaxAttachedMenuBars; ++i)
    {
        if (menu_bars_[i].in_use && menu_bars_[i].bound_hwnd == hwnd && menu_bars_[i].owner_pid != owner_pid)
        {
            return true;
        }
    }
    return false;
}

void ControlsDispatchRegistry::ReleaseMenuSlot(MenuBarSlot& slot) noexcept
{
    slot.in_use = false;
    slot.is_standalone_popup = false;
    slot.owner_pid = kInvalidPid;
    slot.bound_hwnd = kHwndInvalid;
    slot.target_tid = kTidInvalid;
    slot.anchor_bar_item = kMenuItemInvalid;
    slot.draw_generation = 0u;
    slot.metrics = MenuMetrics{};
    slot.bar.Reset();
}

ControlsDispatchRegistry::ModalDialogSlot* ControlsDispatchRegistry::ResolveDialogSlotMut(u64 owner_pid,
                                                                                          u64 dialog_handle) noexcept
{
    if (owner_pid == kInvalidPid)
    {
        return nullptr;
    }
    u32 slot_idx = 0u;
    u32 gen = 0u;
    if (!DecodeDialogHandle(dialog_handle, &slot_idx, &gen))
    {
        return nullptr;
    }
    ModalDialogSlot& slot = dialogs_[slot_idx];
    if (!slot.in_use || slot.generation != gen || slot.owner_pid != owner_pid)
    {
        return nullptr;
    }
    return &slot;
}

const ControlsDispatchRegistry::ModalDialogSlot* ControlsDispatchRegistry::ResolveDialogSlot(
    u64 owner_pid, u64 dialog_handle) const noexcept
{
    if (owner_pid == kInvalidPid)
    {
        return nullptr;
    }
    u32 slot_idx = 0u;
    u32 gen = 0u;
    if (!DecodeDialogHandle(dialog_handle, &slot_idx, &gen))
    {
        return nullptr;
    }
    const ModalDialogSlot& slot = dialogs_[slot_idx];
    if (!slot.in_use || slot.generation != gen || slot.owner_pid != owner_pid)
    {
        return nullptr;
    }
    return &slot;
}

bool ControlsDispatchRegistry::HasDialogForOwnerHwnd(u64 owner_hwnd) const noexcept
{
    if (owner_hwnd == kHwndInvalid)
    {
        return false;
    }
    for (u32 i = 0u; i < kMaxModalDialogs; ++i)
    {
        if (dialogs_[i].in_use && dialogs_[i].owner_hwnd == owner_hwnd)
        {
            return true;
        }
    }
    return false;
}

bool ControlsDispatchRegistry::HasDialogForPidOwnerHwnd(u64 owner_pid, u64 owner_hwnd) const noexcept
{
    if (owner_pid == kInvalidPid || owner_hwnd == kHwndInvalid)
    {
        return false;
    }
    for (u32 i = 0u; i < kMaxModalDialogs; ++i)
    {
        if (dialogs_[i].in_use && dialogs_[i].owner_pid == owner_pid && dialogs_[i].owner_hwnd == owner_hwnd)
        {
            return true;
        }
    }
    return false;
}

void ControlsDispatchRegistry::ReleaseDialogSlot(ModalDialogSlot& slot) noexcept
{
    slot.in_use = false;
    slot.init_dispatched = false;
    slot.owner_pid = kInvalidPid;
    slot.owner_hwnd = kHwndInvalid;
    slot.dialog_hwnd = kHwndInvalid;
    slot.target_tid = kTidInvalid;
    slot.state.Reset();
}

ControlsDispatchRegistry::ScrollBarSlot* ControlsDispatchRegistry::FindScrollBarSlotMut(u64 owner_pid, u64 hwnd,
                                                                                        u32 bar_kind) noexcept
{
    if (owner_pid == kInvalidPid || hwnd == kHwndInvalid || !IsValidScrollBarKind(bar_kind))
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxScrollBars; ++i)
    {
        if (scrollbars_[i].in_use && scrollbars_[i].owner_pid == owner_pid && scrollbars_[i].hwnd == hwnd &&
            scrollbars_[i].bar_kind == bar_kind)
        {
            return &scrollbars_[i];
        }
    }
    return nullptr;
}

const ControlsDispatchRegistry::ScrollBarSlot* ControlsDispatchRegistry::FindScrollBarSlot(u64 owner_pid, u64 hwnd,
                                                                                           u32 bar_kind) const noexcept
{
    if (owner_pid == kInvalidPid || hwnd == kHwndInvalid || !IsValidScrollBarKind(bar_kind))
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxScrollBars; ++i)
    {
        if (scrollbars_[i].in_use && scrollbars_[i].owner_pid == owner_pid && scrollbars_[i].hwnd == hwnd &&
            scrollbars_[i].bar_kind == bar_kind)
        {
            return &scrollbars_[i];
        }
    }
    return nullptr;
}

bool ControlsDispatchRegistry::IsHwndScrollOwnedByOtherPid(u64 owner_pid, u64 hwnd) const noexcept
{
    if (hwnd == kHwndInvalid)
    {
        return false;
    }
    for (u32 i = 0u; i < kMaxScrollBars; ++i)
    {
        if (scrollbars_[i].in_use && scrollbars_[i].hwnd == hwnd && scrollbars_[i].owner_pid != owner_pid)
        {
            return true;
        }
    }
    return false;
}

void ControlsDispatchRegistry::EmitScrollMessage(const ScrollBarSlot& slot, u32 sb_code, i32 new_pos) noexcept
{
    if (slot.target_tid == kTidInvalid || !IsThreadOwnedBy(slot.owner_pid, slot.target_tid))
    {
        return;
    }
    u32 msg = kWmVScroll;
    u64 lparam = 0u;
    if (slot.bar_kind == kSbHorz)
    {
        msg = kWmHScroll;
    }
    else if (slot.bar_kind == kSbCtl)
    {
        msg = (slot.info.orientation == ScrollOrientation::Horizontal) ? kWmHScroll : kWmVScroll;
        lparam = slot.hwnd;
    }
    const u64 wparam = PackScrollWParam(sb_code, new_pos);
    (void)thread_router_.PostThreadMessage(slot.target_tid, slot.hwnd, msg, wparam, lparam);
}

// ---------------------------------------------------------------------------
// 1. Menubar & Popup Dispatch
// ---------------------------------------------------------------------------

u64 ControlsDispatchRegistry::CreateMenuForCaller(u64 owner_pid, u32 max_menus_for_pid) noexcept
{
    if (owner_pid == kInvalidPid)
    {
        return kInvalidControlHandle;
    }
    if (max_menus_for_pid > 0u && StatsForPid(owner_pid).active_menus >= max_menus_for_pid)
    {
        return kInvalidControlHandle;
    }
    for (u32 i = 0u; i < kMaxAttachedMenuBars; ++i)
    {
        if (!menu_bars_[i].in_use)
        {
            MenuBarSlot& slot = menu_bars_[i];
            ReleaseMenuSlot(slot);
            const u32 root_h = slot.bar.CreateMenuBar();
            if (root_h == kHmenuInvalid)
            {
                return kInvalidControlHandle;
            }
            slot.in_use = true;
            slot.is_standalone_popup = false;
            slot.generation = NextGeneration();
            slot.owner_pid = owner_pid;
            slot.metrics = MenuMetrics{};
            slot.bar.SetMetrics(slot.metrics);
            return EncodeMenuHandle(i, root_h, slot.generation);
        }
    }
    return kInvalidControlHandle;
}

u64 ControlsDispatchRegistry::CreatePopupMenuForCaller(u64 owner_pid, u64 parent_menu, u32 max_menus_for_pid) noexcept
{
    if (owner_pid == kInvalidPid)
    {
        return kInvalidControlHandle;
    }

    // When a parent menu handle is supplied, allocate the popup inside the
    // parent's WinMenuBar slot so submenus consume zero extra menubar slots.
    if (parent_menu != kInvalidControlHandle)
    {
        u32 slot_idx = 0u;
        u32 parent_local = kHmenuInvalid;
        u32 gen = 0u;
        if (!DecodeMenuHandle(parent_menu, &slot_idx, &parent_local, &gen))
        {
            return kInvalidControlHandle;
        }
        MenuBarSlot& slot = menu_bars_[slot_idx];
        if (!slot.in_use || slot.generation != gen || slot.owner_pid != owner_pid ||
            slot.bar.FindMenu(parent_local) == nullptr)
        {
            return kInvalidControlHandle;
        }
        const u32 popup_h = slot.bar.CreatePopupMenu();
        if (popup_h == kHmenuInvalid)
        {
            return kInvalidControlHandle;
        }
        return EncodeMenuHandle(slot_idx, popup_h, slot.generation);
    }

    if (max_menus_for_pid > 0u && StatsForPid(owner_pid).active_menus >= max_menus_for_pid)
    {
        return kInvalidControlHandle;
    }

    // Standalone popup menu: allocate a dedicated slot with an internal anchor
    // bar item so WinMenuBar::OpenMenuAt / Layout / HitTest / HandleClick /
    // HandleKeyDown all work natively at any TrackPopupMenu anchor coordinate.
    for (u32 i = 0u; i < kMaxAttachedMenuBars; ++i)
    {
        if (!menu_bars_[i].in_use)
        {
            MenuBarSlot& slot = menu_bars_[i];
            ReleaseMenuSlot(slot);
            const u32 anchor_root = slot.bar.CreateMenuBar();
            const u32 popup_h = slot.bar.CreatePopupMenu();
            u32 anchor_idx = kMenuItemInvalid;
            if (anchor_root == kHmenuInvalid || popup_h == kHmenuInvalid ||
                !slot.bar.AppendSubmenu(anchor_root, popup_h, "", kMfEnabled, &anchor_idx))
            {
                ReleaseMenuSlot(slot);
                return kInvalidControlHandle;
            }
            slot.in_use = true;
            slot.is_standalone_popup = true;
            slot.generation = NextGeneration();
            slot.owner_pid = owner_pid;
            slot.anchor_bar_item = anchor_idx;
            slot.metrics = MenuMetrics{};
            slot.bar.SetMetrics(slot.metrics);
            return EncodeMenuHandle(i, popup_h, slot.generation);
        }
    }
    return kInvalidControlHandle;
}

bool ControlsDispatchRegistry::DestroyMenuForCaller(u64 owner_pid, u64 menu_handle) noexcept
{
    u32 local_hmenu = kHmenuInvalid;
    MenuBarSlot* slot = ResolveMenuSlotMut(owner_pid, menu_handle, &local_hmenu);
    if (slot == nullptr)
    {
        return false;
    }
    // Releasing a root menubar or a standalone popup frees the entire slot.
    // A child submenu inside a live menubar shares its parent's slot lifetime,
    // so destroying the child handle is a safe no-op until the root is destroyed.
    if (slot->is_standalone_popup || local_hmenu == slot->bar.RootHmenu())
    {
        ReleaseMenuSlot(*slot);
    }
    return true;
}

bool ControlsDispatchRegistry::AppendMenuItemForCaller(u64 owner_pid, u64 menu_handle, u64 cmd_or_submenu,
                                                       const char* label, u32 flags, u32* out_item_index,
                                                       u64* out_submenu_handle) noexcept
{
    if (out_submenu_handle != nullptr)
    {
        *out_submenu_handle = kInvalidControlHandle;
    }
    u32 local_hmenu = kHmenuInvalid;
    MenuBarSlot* slot = ResolveMenuSlotMut(owner_pid, menu_handle, &local_hmenu);
    if (slot == nullptr)
    {
        return false;
    }

    if ((flags & kMfSeparator) != 0u)
    {
        return slot->bar.AppendSeparator(local_hmenu, out_item_index);
    }

    if ((flags & kMfPopup) != 0u)
    {
        u32 sub_local = kHmenuInvalid;
        MenuBarSlot* sub_slot = ResolveMenuSlotMut(owner_pid, cmd_or_submenu, &sub_local);
        if (sub_slot == nullptr)
        {
            return false;
        }
        if (sub_slot == slot)
        {
            if (!slot->bar.AppendSubmenu(local_hmenu, sub_local, label, flags, out_item_index))
            {
                return false;
            }
            if (out_submenu_handle != nullptr)
            {
                *out_submenu_handle = cmd_or_submenu;
            }
            return true;
        }

        // Cross-slot same-PID attachment of a standalone popup into a menubar:
        // verify capacity and flat item set up front so we never partially mutate.
        if (!sub_slot->is_standalone_popup || sub_slot->bound_hwnd != kHwndInvalid)
        {
            return false;
        }
        u32 copy_count = 0u;
        const u32 sub_items = sub_slot->bar.ItemCount();
        for (u32 i = 0u; i < sub_items; ++i)
        {
            const MenuItemNode* node = sub_slot->bar.GetItem(i);
            if (node == nullptr || node->owner_hmenu != sub_local)
            {
                continue;
            }
            if (node->kind == MenuNodeKind::Submenu)
            {
                return false;
            }
            ++copy_count;
        }
        if (slot->bar.MenuCount() + 1u > kMaxMenus || slot->bar.ItemCount() + copy_count + 1u > kMaxMenuItems)
        {
            return false;
        }

        const u32 migrated_sub = slot->bar.CreatePopupMenu();
        if (migrated_sub == kHmenuInvalid)
        {
            return false;
        }
        char raw_buf[kMaxMenuLabelLen * 2u + 2u] = {};
        for (u32 i = 0u; i < sub_items; ++i)
        {
            const MenuItemNode* node = sub_slot->bar.GetItem(i);
            if (node == nullptr || node->owner_hmenu != sub_local)
            {
                continue;
            }
            if (node->kind == MenuNodeKind::Separator)
            {
                if (!slot->bar.AppendSeparator(migrated_sub, nullptr))
                {
                    return false;
                }
            }
            else
            {
                ReconstructRawMenuLabel(*node, raw_buf, static_cast<u32>(sizeof(raw_buf)));
                if (!slot->bar.AppendItem(migrated_sub, node->cmd_id, raw_buf, node->flags, nullptr))
                {
                    return false;
                }
            }
        }
        if (!slot->bar.AppendSubmenu(local_hmenu, migrated_sub, label, flags, out_item_index))
        {
            return false;
        }
        const u32 parent_slot_idx = static_cast<u32>(slot - &menu_bars_[0]);
        const u64 migrated_handle = EncodeMenuHandle(parent_slot_idx, migrated_sub, slot->generation);
        ReleaseMenuSlot(*sub_slot);
        if (out_submenu_handle != nullptr)
        {
            *out_submenu_handle = migrated_handle;
        }
        return true;
    }

    if (cmd_or_submenu > 0xFFFFFFFFULL)
    {
        return false;
    }
    return slot->bar.AppendItem(local_hmenu, static_cast<u32>(cmd_or_submenu), label, flags, out_item_index);
}

bool ControlsDispatchRegistry::SetMenuForHwnd(u64 owner_pid, u64 hwnd, u64 menu_handle, u32 target_tid,
                                              bool pid_scoped_hwnd) noexcept
{
    if (owner_pid == kInvalidPid || hwnd == kHwndInvalid)
    {
        return false;
    }
    if (!pid_scoped_hwnd && IsHwndMenuOwnedByOtherPid(owner_pid, hwnd))
    {
        return false;
    }

    // Passing kInvalidControlHandle detaches any menu currently bound by owner_pid.
    if (menu_handle == kInvalidControlHandle)
    {
        MenuBarSlot* existing = FindMenuSlotByHwndMut(owner_pid, hwnd);
        if (existing != nullptr)
        {
            existing->bound_hwnd = kHwndInvalid;
            existing->target_tid = kTidInvalid;
            existing->bar.CloseAll();
        }
        return true;
    }

    if (target_tid != kTidInvalid && !IsThreadOwnedBy(owner_pid, target_tid))
    {
        return false;
    }

    u32 local_hmenu = kHmenuInvalid;
    MenuBarSlot* slot = ResolveMenuSlotMut(owner_pid, menu_handle, &local_hmenu);
    if (slot == nullptr || slot->is_standalone_popup || local_hmenu != slot->bar.RootHmenu())
    {
        return false;
    }

    MenuBarSlot* prev = FindMenuSlotByHwndMut(owner_pid, hwnd);
    if (prev != nullptr && prev != slot)
    {
        prev->bound_hwnd = kHwndInvalid;
        prev->target_tid = kTidInvalid;
        prev->bar.CloseAll();
    }

    slot->bound_hwnd = hwnd;
    if (target_tid != kTidInvalid)
    {
        slot->target_tid = target_tid;
    }
    slot->bar.Layout();
    return true;
}

bool ControlsDispatchRegistry::DrawMenuBarForHwnd(u64 owner_pid, u64 hwnd, const MenuMetrics* metrics_opt,
                                                  MenuBarLayoutSnapshot* out_snapshot) noexcept
{
    MenuBarSlot* slot = FindMenuSlotByHwndMut(owner_pid, hwnd);
    if (slot == nullptr)
    {
        return false;
    }
    if (metrics_opt != nullptr)
    {
        slot->metrics = *metrics_opt;
        slot->bar.SetMetrics(slot->metrics);
    }
    slot->bar.Layout();
    ++slot->draw_generation;

    if (out_snapshot != nullptr)
    {
        const MenuContainer* root = slot->bar.FindMenu(slot->bar.RootHmenu());
        out_snapshot->bar_rect = (root != nullptr) ? root->popup_rect : Rect{};
        out_snapshot->root_hmenu = slot->bar.RootHmenu();
        out_snapshot->menu_count = slot->bar.MenuCount();
        out_snapshot->item_count = slot->bar.ItemCount();
        out_snapshot->open_depth = slot->bar.OpenDepth();
        out_snapshot->draw_generation = slot->draw_generation;
        out_snapshot->open = slot->bar.IsMenuOpen();
    }
    return true;
}

bool ControlsDispatchRegistry::EnableMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id,
                                                       bool enabled) noexcept
{
    MenuBarSlot* slot = ResolveMenuSlotMut(owner_pid, menu_handle, nullptr);
    if (slot == nullptr || cmd_id == 0u)
    {
        return false;
    }
    return slot->bar.EnableItem(cmd_id, enabled);
}

bool ControlsDispatchRegistry::CheckMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id, bool checked) noexcept
{
    MenuBarSlot* slot = ResolveMenuSlotMut(owner_pid, menu_handle, nullptr);
    if (slot == nullptr || cmd_id == 0u)
    {
        return false;
    }
    return slot->bar.CheckItem(cmd_id, checked);
}

bool ControlsDispatchRegistry::AddMenuAcceleratorForCaller(u64 owner_pid, u64 menu_handle, u8 modifiers, u16 vkey,
                                                           u32 cmd_id) noexcept
{
    MenuBarSlot* slot = ResolveMenuSlotMut(owner_pid, menu_handle, nullptr);
    if (slot == nullptr)
    {
        return false;
    }
    return slot->bar.AddAccelerator(modifiers, vkey, cmd_id);
}

bool ControlsDispatchRegistry::ValidatePopupMenuForCaller(u64 owner_pid, u64 popup_menu, u32 target_tid) const noexcept
{
    u32 local_hmenu = kHmenuInvalid;
    const MenuBarSlot* slot = ResolveMenuSlot(owner_pid, popup_menu, &local_hmenu);
    if (slot == nullptr)
    {
        return false;
    }
    if (target_tid != kTidInvalid && !IsThreadOwnedBy(owner_pid, target_tid))
    {
        return false;
    }
    const MenuContainer* mc = slot->bar.FindMenu(local_hmenu);
    return mc != nullptr && mc->kind == MenuNodeKind::Submenu;
}

u32 ControlsDispatchRegistry::TrackPopupMenuForCaller(u64 owner_pid, u64 popup_menu,
                                                      const TrackPopupParams& params) noexcept
{
    u32 local_hmenu = kHmenuInvalid;
    MenuBarSlot* slot = ResolveMenuSlotMut(owner_pid, popup_menu, &local_hmenu);
    if (slot == nullptr)
    {
        return 0u;
    }
    if (params.target_tid != kTidInvalid && !IsThreadOwnedBy(owner_pid, params.target_tid))
    {
        return 0u;
    }
    const MenuContainer* mc = slot->bar.FindMenu(local_hmenu);
    if (mc == nullptr || mc->kind != MenuNodeKind::Submenu)
    {
        return 0u;
    }

    const MenuMetrics saved_metrics = slot->metrics;
    bool opened = false;
    if (slot->is_standalone_popup)
    {
        constexpr i64 kI32Min = -2147483648LL;
        constexpr i64 kI32Max = 2147483647LL;
        constexpr i64 kLayoutHeadroom = 65536LL;
        MenuMetrics popup_metrics = saved_metrics;
        const i64 bar_h_i64 = static_cast<i64>(popup_metrics.bar_h);
        const i64 min_bar_y = kI32Min + ((bar_h_i64 < 0) ? -bar_h_i64 : 0);
        const i64 max_bar_y = kI32Max - kLayoutHeadroom - ((bar_h_i64 > 0) ? bar_h_i64 : 0);
        i64 raw_bar_y = static_cast<i64>(params.anchor_y) - bar_h_i64;
        if (raw_bar_y < min_bar_y)
        {
            raw_bar_y = min_bar_y;
        }
        else if (raw_bar_y > max_bar_y)
        {
            raw_bar_y = max_bar_y;
        }
        i64 raw_bar_x = static_cast<i64>(params.anchor_x);
        if (raw_bar_x > kI32Max - kLayoutHeadroom)
        {
            raw_bar_x = kI32Max - kLayoutHeadroom;
        }
        popup_metrics.bar_x = static_cast<i32>(raw_bar_x);
        popup_metrics.bar_y = static_cast<i32>(raw_bar_y);
        slot->bar.SetMetrics(popup_metrics);
        opened = slot->bar.OpenMenuAt(slot->anchor_bar_item);
    }
    else if (mc->parent_hmenu == slot->bar.RootHmenu() && mc->parent_item_index != kMenuItemInvalid)
    {
        slot->bar.Layout();
        opened = slot->bar.OpenMenuAt(mc->parent_item_index);
    }

    u32 chosen_cmd = 0u;
    switch (params.mode)
    {
    case PopupSelectionMode::Cancel:
        chosen_cmd = 0u;
        break;

    case PopupSelectionMode::ClickPoint:
        if (opened)
        {
            const MenuNavResult nav = slot->bar.HandleClick(params.click_x, params.click_y);
            if (nav.activated && nav.cmd_id != 0u)
            {
                chosen_cmd = nav.cmd_id;
            }
        }
        break;

    case PopupSelectionMode::KeySequence:
        if (opened)
        {
            const u32 steps = (params.key_count < kMaxPopupKeySteps) ? params.key_count : kMaxPopupKeySteps;
            for (u32 i = 0u; i < steps; ++i)
            {
                const MenuNavResult nav = slot->bar.HandleKeyDown(params.keys[i].vkey, params.keys[i].modifiers);
                if (nav.activated && nav.cmd_id != 0u)
                {
                    chosen_cmd = nav.cmd_id;
                    break;
                }
                if (nav.closed)
                {
                    break;
                }
            }
        }
        break;

    case PopupSelectionMode::CommandId:
        if (params.select_cmd_id != 0u)
        {
            const u32 count = slot->bar.ItemCount();
            for (u32 i = 0u; i < count; ++i)
            {
                const MenuItemNode* node = slot->bar.GetItem(i);
                if (node == nullptr || node->kind != MenuNodeKind::Item || node->cmd_id != params.select_cmd_id)
                {
                    continue;
                }
                if (!node->IsSelectable())
                {
                    continue;
                }
                if (IsMenuOrDescendant(slot->bar, node->owner_hmenu, local_hmenu))
                {
                    chosen_cmd = node->cmd_id;
                    break;
                }
            }
        }
        break;
    }

    slot->bar.CloseAll();
    slot->bar.SetMetrics(saved_metrics);
    slot->bar.Layout();

    if (chosen_cmd != 0u && (params.flags & kTpmNonotify) == 0u)
    {
        u32 effective_tid = params.target_tid;
        if (effective_tid == kTidInvalid && slot->target_tid != kTidInvalid &&
            IsThreadOwnedBy(owner_pid, slot->target_tid))
        {
            effective_tid = slot->target_tid;
        }
        if (effective_tid != kTidInvalid)
        {
            const u64 msg_hwnd = (params.hwnd != kHwndInvalid) ? params.hwnd : slot->bound_hwnd;
            (void)thread_router_.PostThreadMessage(effective_tid, msg_hwnd, kWmCommand, static_cast<u64>(chosen_cmd),
                                                   0u);
        }
    }

    return chosen_cmd;
}

MenuNavResult ControlsDispatchRegistry::MenuMouseClickForHwnd(u64 owner_pid, u64 hwnd, i32 px, i32 py) noexcept
{
    MenuBarSlot* slot = FindMenuSlotByHwndMut(owner_pid, hwnd);
    if (slot == nullptr)
    {
        return MenuNavResult{};
    }
    const MenuNavResult nav = slot->bar.HandleClick(px, py);
    if (nav.activated && nav.cmd_id != 0u && slot->target_tid != kTidInvalid &&
        IsThreadOwnedBy(owner_pid, slot->target_tid))
    {
        (void)thread_router_.PostThreadMessage(slot->target_tid, hwnd, kWmCommand, static_cast<u64>(nav.cmd_id), 0u);
    }
    return nav;
}

MenuNavResult ControlsDispatchRegistry::MenuKeyDownForHwnd(u64 owner_pid, u64 hwnd, u16 vkey, u8 modifiers) noexcept
{
    MenuBarSlot* slot = FindMenuSlotByHwndMut(owner_pid, hwnd);
    if (slot == nullptr)
    {
        return MenuNavResult{};
    }

    // Translate bound accelerators when no menu popup is currently open.
    if (!slot->bar.IsMenuOpen())
    {
        u32 accel_cmd = 0u;
        if (slot->bar.TranslateAccelerator(modifiers, vkey, &accel_cmd) && accel_cmd != 0u)
        {
            if (slot->target_tid != kTidInvalid && IsThreadOwnedBy(owner_pid, slot->target_tid))
            {
                // Win32 WM_COMMAND: HIWORD(wParam) == 1 for accelerator, LOWORD == cmd_id.
                const u64 wparam = (1ULL << 16u) | static_cast<u64>(accel_cmd & 0xFFFFu);
                (void)thread_router_.PostThreadMessage(slot->target_tid, hwnd, kWmCommand, wparam, 0u);
            }
            return MenuNavResult{true, true, accel_cmd, false};
        }
    }

    const MenuNavResult nav = slot->bar.HandleKeyDown(vkey, modifiers);
    if (nav.activated && nav.cmd_id != 0u && slot->target_tid != kTidInvalid &&
        IsThreadOwnedBy(owner_pid, slot->target_tid))
    {
        (void)thread_router_.PostThreadMessage(slot->target_tid, hwnd, kWmCommand, static_cast<u64>(nav.cmd_id), 0u);
    }
    return nav;
}

bool ControlsDispatchRegistry::QueryMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id,
                                                      MenuItemSnapshot* out_item) const noexcept
{
    if (out_item == nullptr)
    {
        return false;
    }
    *out_item = MenuItemSnapshot{};
    const MenuBarSlot* slot = ResolveMenuSlot(owner_pid, menu_handle, nullptr);
    if (slot == nullptr || cmd_id == 0u)
    {
        return false;
    }
    const MenuItemNode* node = slot->bar.FindItemByCommand(cmd_id);
    if (node == nullptr)
    {
        return false;
    }
    FillMenuItemSnapshot(*node, out_item);
    return true;
}

bool ControlsDispatchRegistry::QueryMenuItemByIndexForCaller(u64 owner_pid, u64 menu_handle, u32 item_index,
                                                             MenuItemSnapshot* out_item) const noexcept
{
    if (out_item == nullptr)
    {
        return false;
    }
    *out_item = MenuItemSnapshot{};
    const MenuBarSlot* slot = ResolveMenuSlot(owner_pid, menu_handle, nullptr);
    if (slot == nullptr)
    {
        return false;
    }
    const MenuItemNode* node = slot->bar.GetItem(item_index);
    if (node == nullptr)
    {
        return false;
    }
    FillMenuItemSnapshot(*node, out_item);
    return true;
}

// ---------------------------------------------------------------------------
// 2. Modal Dialog Dispatch
// ---------------------------------------------------------------------------

u64 ControlsDispatchRegistry::BeginModalDialogForCaller(u64 owner_pid, const BeginDialogParams& params) noexcept
{
    if (owner_pid == kInvalidPid || params.owner_hwnd == kHwndInvalid)
    {
        return kInvalidControlHandle;
    }
    if (params.control_count > kMaxDialogControls || (params.control_count > 0u && params.controls == nullptr))
    {
        return kInvalidControlHandle;
    }
    if (params.target_tid != kTidInvalid && !IsThreadOwnedBy(owner_pid, params.target_tid))
    {
        return kInvalidControlHandle;
    }
    if (params.pid_scoped_hwnd)
    {
        if (HasDialogForPidOwnerHwnd(owner_pid, params.owner_hwnd))
        {
            return kInvalidControlHandle;
        }
    }
    else if (HasDialogForOwnerHwnd(params.owner_hwnd))
    {
        return kInvalidControlHandle;
    }
    if (params.max_dialogs_for_pid > 0u && StatsForPid(owner_pid).active_dialogs >= params.max_dialogs_for_pid)
    {
        return kInvalidControlHandle;
    }

    for (u32 i = 0u; i < kMaxModalDialogs; ++i)
    {
        if (dialogs_[i].in_use)
        {
            continue;
        }
        ModalDialogSlot& slot = dialogs_[i];
        ReleaseDialogSlot(slot);

        for (u32 c = 0u; c < params.control_count; ++c)
        {
            const DialogControlDesc& desc = params.controls[c];
            if (!slot.state.AddControl(desc.ctrl_id, desc.kind, desc.text, desc.bounds, desc.flags, nullptr))
            {
                ReleaseDialogSlot(slot);
                return kInvalidControlHandle;
            }
            if (desc.kind == DialogControlKind::ListBox && desc.list_item_count > 0u)
            {
                if (!slot.state.SetListBoxConfig(desc.ctrl_id, desc.list_item_count, desc.list_selected))
                {
                    ReleaseDialogSlot(slot);
                    return kInvalidControlHandle;
                }
            }
        }

        if (params.default_ctrl_id != 0u && !slot.state.SetDefId(params.default_ctrl_id))
        {
            ReleaseDialogSlot(slot);
            return kInvalidControlHandle;
        }

        if (!slot.state.BeginModal(static_cast<u32>(params.owner_hwnd & 0xFFFFFFFFu)))
        {
            ReleaseDialogSlot(slot);
            return kInvalidControlHandle;
        }

        const u32 gen = NextGeneration();
        const u64 dlg_handle = EncodeDialogHandle(i, gen);
        slot.in_use = true;
        slot.generation = gen;
        slot.owner_pid = owner_pid;
        slot.owner_hwnd = params.owner_hwnd;
        slot.dialog_hwnd = (params.dialog_hwnd != kHwndInvalid) ? params.dialog_hwnd : dlg_handle;
        slot.target_tid = params.target_tid;
        slot.init_dispatched = true;

        if (slot.target_tid != kTidInvalid)
        {
            const u64 focus_wparam = static_cast<u64>(slot.state.FocusedControlId());
            (void)thread_router_.PostThreadMessage(slot.target_tid, slot.dialog_hwnd, kWmInitDialog, focus_wparam,
                                                   params.init_lparam);
        }
        return dlg_handle;
    }
    return kInvalidControlHandle;
}

bool ControlsDispatchRegistry::DialogSendControlMsg(u64 owner_pid, u64 dialog_handle, u32 msg, u64 wparam, u64 lparam,
                                                    u64* out_result) noexcept
{
    (void)lparam;
    if (out_result != nullptr)
    {
        *out_result = 0u;
    }
    ModalDialogSlot* slot = ResolveDialogSlotMut(owner_pid, dialog_handle);
    if (slot == nullptr || !slot->state.IsActive())
    {
        return false;
    }

    if (msg == kDmGetDefId)
    {
        if (out_result != nullptr)
        {
            *out_result = static_cast<u64>(slot->state.GetDefId());
        }
        return true;
    }
    if (msg == kDmSetDefId)
    {
        const u32 target_id = static_cast<u32>(wparam & 0xFFFFu);
        const bool ok = slot->state.SetDefId(target_id);
        if (out_result != nullptr)
        {
            *out_result = ok ? 1u : 0u;
        }
        return ok;
    }
    return false;
}

bool ControlsDispatchRegistry::DialogToggleCheckBox(u64 owner_pid, u64 dialog_handle, u32 ctrl_id,
                                                    bool* out_checked) noexcept
{
    ModalDialogSlot* slot = ResolveDialogSlotMut(owner_pid, dialog_handle);
    if (slot == nullptr || !slot->state.IsActive())
    {
        return false;
    }
    if (!slot->state.ToggleCheckBox(ctrl_id))
    {
        return false;
    }
    if (out_checked != nullptr)
    {
        const DialogControl* ctrl = slot->state.FindControl(ctrl_id);
        *out_checked = (ctrl != nullptr) && ctrl->checked;
    }
    return true;
}

bool ControlsDispatchRegistry::DialogSelectRadio(u64 owner_pid, u64 dialog_handle, u32 ctrl_id) noexcept
{
    ModalDialogSlot* slot = ResolveDialogSlotMut(owner_pid, dialog_handle);
    if (slot == nullptr || !slot->state.IsActive())
    {
        return false;
    }
    return slot->state.SelectRadio(ctrl_id);
}

bool ControlsDispatchRegistry::DialogSetCheckStateForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id,
                                                            bool want_checked, bool* out_checked) noexcept
{
    ModalDialogSlot* slot = ResolveDialogSlotMut(owner_pid, dialog_handle);
    if (slot == nullptr || !slot->state.IsActive())
    {
        return false;
    }
    DialogControl* ctrl = slot->state.FindControlMut(ctrl_id);
    if (ctrl == nullptr)
    {
        return false;
    }
    if (ctrl->kind == DialogControlKind::CheckBox)
    {
        if (ctrl->checked != want_checked && !slot->state.ToggleCheckBox(ctrl_id))
        {
            return false;
        }
        if (out_checked != nullptr)
        {
            *out_checked = ctrl->checked;
        }
        return true;
    }
    if (ctrl->kind == DialogControlKind::RadioButton)
    {
        if (want_checked && !slot->state.SelectRadio(ctrl_id))
        {
            return false;
        }
        if (out_checked != nullptr)
        {
            *out_checked = ctrl->checked;
        }
        return true;
    }
    return false;
}

bool ControlsDispatchRegistry::DialogClickButtonForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id,
                                                          bool* out_checked) noexcept
{
    ModalDialogSlot* slot = ResolveDialogSlotMut(owner_pid, dialog_handle);
    if (slot == nullptr || !slot->state.IsActive())
    {
        return false;
    }
    DialogControl* ctrl = slot->state.FindControlMut(ctrl_id);
    if (ctrl == nullptr)
    {
        return false;
    }
    if (ctrl->kind == DialogControlKind::CheckBox)
    {
        if (!slot->state.ToggleCheckBox(ctrl_id))
        {
            return false;
        }
        if (out_checked != nullptr)
        {
            *out_checked = ctrl->checked;
        }
        return true;
    }
    if (ctrl->kind == DialogControlKind::RadioButton)
    {
        if (!slot->state.SelectRadio(ctrl_id))
        {
            return false;
        }
        if (out_checked != nullptr)
        {
            *out_checked = true;
        }
        return true;
    }
    return false;
}

DialogEventResult ControlsDispatchRegistry::DialogDispatchInput(u64 owner_pid, u64 dialog_handle,
                                                                const DialogInputEvent& ev) noexcept
{
    ModalDialogSlot* slot = ResolveDialogSlotMut(owner_pid, dialog_handle);
    if (slot == nullptr || !slot->state.IsActive())
    {
        return DialogEventResult{};
    }

    const u32 target_tid = slot->target_tid;
    const u64 dlg_hwnd = slot->dialog_hwnd;
    DialogEventResult res{};
    if (ev.kind == DialogInputKind::Click)
    {
        res = slot->state.HandleClick(ev.click_x, ev.click_y);
    }
    else
    {
        res = slot->state.HandleKeyDown(ev.vkey, ev.modifiers);
    }

    if (res.handled && res.command_ctrl_id != 0u && target_tid != kTidInvalid && IsThreadOwnedBy(owner_pid, target_tid))
    {
        (void)thread_router_.PostThreadMessage(target_tid, dlg_hwnd, kWmCommand, static_cast<u64>(res.command_ctrl_id),
                                               0u);
    }

    // Release the modal slot immediately when IDOK / IDCANCEL closes the dialog.
    if (res.ended)
    {
        ReleaseDialogSlot(*slot);
    }
    return res;
}

bool ControlsDispatchRegistry::EndDialogForCaller(u64 owner_pid, u64 dialog_handle, i32 result,
                                                  i32* out_result) noexcept
{
    ModalDialogSlot* slot = ResolveDialogSlotMut(owner_pid, dialog_handle);
    if (slot == nullptr || !slot->state.IsActive())
    {
        return false;
    }
    if (!slot->state.EndDialog(result))
    {
        return false;
    }
    if (out_result != nullptr)
    {
        *out_result = slot->state.EndResult();
    }
    ReleaseDialogSlot(*slot);
    return true;
}

bool ControlsDispatchRegistry::QueryDialogStateForCaller(u64 owner_pid, u64 dialog_handle,
                                                         DialogStateSnapshot* out_state) const noexcept
{
    if (out_state == nullptr)
    {
        return false;
    }
    *out_state = DialogStateSnapshot{};
    const ModalDialogSlot* slot = ResolveDialogSlot(owner_pid, dialog_handle);
    if (slot == nullptr)
    {
        return false;
    }
    out_state->active = slot->state.IsActive();
    out_state->init_dispatched = slot->init_dispatched;
    out_state->owner_hwnd = slot->owner_hwnd;
    out_state->dialog_hwnd = slot->dialog_hwnd;
    out_state->control_count = slot->state.ControlCount();
    out_state->focused_ctrl_id = slot->state.FocusedControlId();
    out_state->default_ctrl_id = slot->state.DefaultControlId();
    out_state->def_id_word = slot->state.GetDefId();
    return true;
}

bool ControlsDispatchRegistry::QueryDialogControlForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id,
                                                           DialogControlSnapshot* out_ctrl) const noexcept
{
    if (out_ctrl == nullptr)
    {
        return false;
    }
    *out_ctrl = DialogControlSnapshot{};
    const ModalDialogSlot* slot = ResolveDialogSlot(owner_pid, dialog_handle);
    if (slot == nullptr)
    {
        return false;
    }
    const DialogControl* ctrl = slot->state.FindControl(ctrl_id);
    if (ctrl == nullptr)
    {
        return false;
    }
    out_ctrl->found = true;
    out_ctrl->ctrl_id = ctrl->ctrl_id;
    out_ctrl->kind = ctrl->kind;
    out_ctrl->flags = ctrl->flags;
    out_ctrl->checked = ctrl->checked;
    out_ctrl->list_selected = ctrl->list_selected;
    out_ctrl->list_count = ctrl->list_count;
    return true;
}

// ---------------------------------------------------------------------------
// 3. Per-Window Scrollbar Dispatch (SB_HORZ / SB_VERT / SB_CTL)
// ---------------------------------------------------------------------------

bool ControlsDispatchRegistry::SetScrollInfoForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, const ScrollBarInfo& info,
                                                    u32 target_tid, ScrollThumbGeometry* out_geom, bool pid_scoped_hwnd,
                                                    u32 max_scrollbars_for_pid) noexcept
{
    if (owner_pid == kInvalidPid || hwnd == kHwndInvalid || !IsValidScrollBarKind(bar_kind))
    {
        return false;
    }
    if (target_tid != kTidInvalid && !IsThreadOwnedBy(owner_pid, target_tid))
    {
        return false;
    }
    if (!pid_scoped_hwnd && IsHwndScrollOwnedByOtherPid(owner_pid, hwnd))
    {
        return false;
    }

    ScrollBarSlot* slot = FindScrollBarSlotMut(owner_pid, hwnd, bar_kind);
    if (slot == nullptr)
    {
        if (max_scrollbars_for_pid > 0u && StatsForPid(owner_pid).active_scrollbars >= max_scrollbars_for_pid)
        {
            return false;
        }
        for (u32 i = 0u; i < kMaxScrollBars; ++i)
        {
            if (!scrollbars_[i].in_use)
            {
                slot = &scrollbars_[i];
                slot->in_use = true;
                slot->owner_pid = owner_pid;
                slot->hwnd = hwnd;
                slot->bar_kind = bar_kind;
                slot->target_tid = kTidInvalid;
                slot->drag = ScrollDragSession{};
                break;
            }
        }
        if (slot == nullptr)
        {
            return false;
        }
    }

    ScrollBarInfo normalized = info;
    if (bar_kind == kSbVert)
    {
        normalized.orientation = ScrollOrientation::Vertical;
    }
    else if (bar_kind == kSbHorz)
    {
        normalized.orientation = ScrollOrientation::Horizontal;
    }

    const ScrollThumbGeometry geom = ComputeScrollThumb(normalized);
    normalized.pos = geom.enabled ? geom.clamped_pos : geom.min_scroll_pos;
    slot->info = normalized;
    if (target_tid != kTidInvalid)
    {
        slot->target_tid = target_tid;
    }
    if (out_geom != nullptr)
    {
        *out_geom = ComputeScrollThumb(slot->info);
    }
    return true;
}

bool ControlsDispatchRegistry::GetScrollInfoForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, ScrollBarInfo* out_info,
                                                    ScrollThumbGeometry* out_geom) const noexcept
{
    if (out_info == nullptr)
    {
        return false;
    }
    const ScrollBarSlot* slot = FindScrollBarSlot(owner_pid, hwnd, bar_kind);
    if (slot == nullptr)
    {
        return false;
    }
    *out_info = slot->info;
    if (out_geom != nullptr)
    {
        *out_geom = ComputeScrollThumb(slot->info);
    }
    return true;
}

bool ControlsDispatchRegistry::DispatchScrollActionForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, u32 sb_code,
                                                           i32 thumb_arg, ScrollActionResult* out_result) noexcept
{
    ScrollBarSlot* slot = FindScrollBarSlotMut(owner_pid, hwnd, bar_kind);
    if (slot == nullptr)
    {
        return false;
    }
    const ScrollActionResult res = ApplyScrollCommand(slot->info, sb_code, thumb_arg);
    EmitScrollMessage(*slot, res.sb_code, res.new_pos);
    if (out_result != nullptr)
    {
        *out_result = res;
    }
    return true;
}

bool ControlsDispatchRegistry::BeginScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind,
                                                      i32 pointer_axis_px) noexcept
{
    ScrollBarSlot* slot = FindScrollBarSlotMut(owner_pid, hwnd, bar_kind);
    if (slot == nullptr)
    {
        return false;
    }
    return BeginScrollDrag(slot->info, slot->drag, pointer_axis_px);
}

bool ControlsDispatchRegistry::UpdateScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, i32 pointer_axis_px,
                                                       ScrollActionResult* out_result) noexcept
{
    ScrollBarSlot* slot = FindScrollBarSlotMut(owner_pid, hwnd, bar_kind);
    if (slot == nullptr || !slot->drag.active)
    {
        return false;
    }
    const ScrollActionResult res = UpdateScrollDrag(slot->info, slot->drag, pointer_axis_px);
    EmitScrollMessage(*slot, res.sb_code, res.new_pos);
    if (out_result != nullptr)
    {
        *out_result = res;
    }
    return true;
}

bool ControlsDispatchRegistry::EndScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, i32 pointer_axis_px,
                                                    ScrollActionResult* out_result) noexcept
{
    ScrollBarSlot* slot = FindScrollBarSlotMut(owner_pid, hwnd, bar_kind);
    if (slot == nullptr || !slot->drag.active)
    {
        return false;
    }
    const ScrollActionResult res = EndScrollDrag(slot->info, slot->drag, pointer_axis_px);
    EmitScrollMessage(*slot, res.sb_code, res.new_pos);
    if (out_result != nullptr)
    {
        *out_result = res;
    }
    return true;
}

// ---------------------------------------------------------------------------
// 4. ThreadQueueRouter per-PID Wrappers
// ---------------------------------------------------------------------------

bool ControlsDispatchRegistry::RegisterGuiThreadForCaller(u64 owner_pid, u32 tid, u32 max_threads_for_pid) noexcept
{
    if (owner_pid == kInvalidPid || tid == kTidInvalid || IsThreadRegistered(tid))
    {
        return false;
    }
    if (max_threads_for_pid > 0u && StatsForPid(owner_pid).active_threads >= max_threads_for_pid)
    {
        return false;
    }
    for (u32 i = 0u; i < kMaxGuiThreads; ++i)
    {
        if (!thread_owners_[i].in_use)
        {
            if (!thread_router_.RegisterThread(tid))
            {
                return false;
            }
            thread_owners_[i].in_use = true;
            thread_owners_[i].owner_pid = owner_pid;
            thread_owners_[i].tid = tid;
            return true;
        }
    }
    return false;
}

bool ControlsDispatchRegistry::UnregisterGuiThreadForCaller(u64 owner_pid, u32 tid) noexcept
{
    if (!IsThreadOwnedBy(owner_pid, tid))
    {
        return false;
    }
    for (u32 i = 0u; i < kMaxGuiThreads; ++i)
    {
        if (thread_owners_[i].in_use && thread_owners_[i].tid == tid && thread_owners_[i].owner_pid == owner_pid)
        {
            thread_owners_[i].in_use = false;
            thread_owners_[i].owner_pid = kInvalidPid;
            thread_owners_[i].tid = kTidInvalid;
            break;
        }
    }
    for (u32 i = 0u; i < kMaxAttachedMenuBars; ++i)
    {
        if (menu_bars_[i].in_use && menu_bars_[i].owner_pid == owner_pid && menu_bars_[i].target_tid == tid)
        {
            menu_bars_[i].target_tid = kTidInvalid;
        }
    }
    for (u32 i = 0u; i < kMaxModalDialogs; ++i)
    {
        if (dialogs_[i].in_use && dialogs_[i].owner_pid == owner_pid && dialogs_[i].target_tid == tid)
        {
            dialogs_[i].target_tid = kTidInvalid;
        }
    }
    for (u32 i = 0u; i < kMaxScrollBars; ++i)
    {
        if (scrollbars_[i].in_use && scrollbars_[i].owner_pid == owner_pid && scrollbars_[i].target_tid == tid)
        {
            scrollbars_[i].target_tid = kTidInvalid;
        }
    }
    return thread_router_.UnregisterThread(tid);
}

bool ControlsDispatchRegistry::PostThreadMessageForCaller(u64 owner_pid, u32 target_tid, u64 hwnd, u32 msg, u64 wparam,
                                                          u64 lparam) noexcept
{
    if (!IsThreadOwnedBy(owner_pid, target_tid))
    {
        return false;
    }
    return thread_router_.PostThreadMessage(target_tid, hwnd, msg, wparam, lparam);
}

bool ControlsDispatchRegistry::PeekThreadMessageForCaller(u64 owner_pid, u32 tid, QueuedMsg* out_msg, u64 hwnd_filter,
                                                          u32 msg_min, u32 msg_max, u32 remove_flags) noexcept
{
    if (!IsThreadOwnedBy(owner_pid, tid))
    {
        return false;
    }
    return thread_router_.PeekMessage(tid, out_msg, hwnd_filter, msg_min, msg_max, remove_flags);
}

GetMessageResult ControlsDispatchRegistry::GetThreadMessageForCaller(u64 owner_pid, u32 tid, QueuedMsg* out_msg,
                                                                     u64 hwnd_filter, u32 msg_min, u32 msg_max) noexcept
{
    if (!IsThreadOwnedBy(owner_pid, tid))
    {
        return GetMessageResult::Error;
    }
    return thread_router_.GetMessage(tid, out_msg, hwnd_filter, msg_min, msg_max);
}

bool ControlsDispatchRegistry::AttachThreadInputForCaller(u64 owner_pid, u32 tid_from, u32 tid_to, bool attach) noexcept
{
    if (!IsThreadOwnedBy(owner_pid, tid_from) || !IsThreadOwnedBy(owner_pid, tid_to))
    {
        return false;
    }
    return thread_router_.AttachThreadInput(tid_from, tid_to, attach);
}

bool ControlsDispatchRegistry::AreThreadsAttachedForCaller(u64 owner_pid, u32 tid_a, u32 tid_b) const noexcept
{
    if (!IsThreadOwnedBy(owner_pid, tid_a) || !IsThreadOwnedBy(owner_pid, tid_b))
    {
        return false;
    }
    return thread_router_.AreThreadsAttached(tid_a, tid_b);
}

bool ControlsDispatchRegistry::SetFocusWindowForCaller(u64 owner_pid, u32 tid, u64 hwnd) noexcept
{
    if (!IsThreadOwnedBy(owner_pid, tid))
    {
        return false;
    }
    return thread_router_.SetFocusWindow(tid, hwnd);
}

u64 ControlsDispatchRegistry::GetFocusWindowForCaller(u64 owner_pid, u32 tid) const noexcept
{
    if (!IsThreadOwnedBy(owner_pid, tid))
    {
        return kHwndInvalid;
    }
    return thread_router_.GetFocusWindow(tid);
}

// ---------------------------------------------------------------------------
// 5. Process Cleanup & Telemetry
// ---------------------------------------------------------------------------

u32 ControlsDispatchRegistry::CleanupProcess(u64 pid, ControlsCleanupSummary* out_summary) noexcept
{
    ControlsCleanupSummary summary{};
    if (pid == kInvalidPid)
    {
        if (out_summary != nullptr)
        {
            *out_summary = summary;
        }
        return 0u;
    }

    for (u32 i = 0u; i < kMaxAttachedMenuBars; ++i)
    {
        if (menu_bars_[i].in_use && menu_bars_[i].owner_pid == pid)
        {
            ReleaseMenuSlot(menu_bars_[i]);
            ++summary.menus_reaped;
        }
    }

    for (u32 i = 0u; i < kMaxModalDialogs; ++i)
    {
        if (dialogs_[i].in_use && dialogs_[i].owner_pid == pid)
        {
            ReleaseDialogSlot(dialogs_[i]);
            ++summary.dialogs_reaped;
        }
    }

    for (u32 i = 0u; i < kMaxScrollBars; ++i)
    {
        if (scrollbars_[i].in_use && scrollbars_[i].owner_pid == pid)
        {
            scrollbars_[i].in_use = false;
            scrollbars_[i].owner_pid = kInvalidPid;
            scrollbars_[i].hwnd = kHwndInvalid;
            scrollbars_[i].bar_kind = kSbVert;
            scrollbars_[i].target_tid = kTidInvalid;
            scrollbars_[i].info = ScrollBarInfo{};
            scrollbars_[i].drag = ScrollDragSession{};
            ++summary.scrollbars_reaped;
        }
    }

    for (u32 i = 0u; i < kMaxGuiThreads; ++i)
    {
        if (thread_owners_[i].in_use && thread_owners_[i].owner_pid == pid)
        {
            const u32 tid = thread_owners_[i].tid;
            thread_owners_[i].in_use = false;
            thread_owners_[i].owner_pid = kInvalidPid;
            thread_owners_[i].tid = kTidInvalid;
            (void)thread_router_.UnregisterThread(tid);
            ++summary.threads_reaped;
        }
    }

    if (out_summary != nullptr)
    {
        *out_summary = summary;
    }
    return summary.Total();
}

ControlsRegistryStats ControlsDispatchRegistry::Stats() const noexcept
{
    ControlsRegistryStats s{};
    for (u32 i = 0u; i < kMaxAttachedMenuBars; ++i)
    {
        if (menu_bars_[i].in_use)
        {
            ++s.active_menus;
        }
    }
    for (u32 i = 0u; i < kMaxModalDialogs; ++i)
    {
        if (dialogs_[i].in_use)
        {
            ++s.active_dialogs;
        }
    }
    for (u32 i = 0u; i < kMaxScrollBars; ++i)
    {
        if (scrollbars_[i].in_use)
        {
            ++s.active_scrollbars;
        }
    }
    s.active_threads = thread_router_.ThreadCount();
    return s;
}

ControlsRegistryStats ControlsDispatchRegistry::StatsForPid(u64 owner_pid) const noexcept
{
    ControlsRegistryStats s{};
    if (owner_pid == kInvalidPid)
    {
        return s;
    }
    for (u32 i = 0u; i < kMaxAttachedMenuBars; ++i)
    {
        if (menu_bars_[i].in_use && menu_bars_[i].owner_pid == owner_pid)
        {
            ++s.active_menus;
        }
    }
    for (u32 i = 0u; i < kMaxModalDialogs; ++i)
    {
        if (dialogs_[i].in_use && dialogs_[i].owner_pid == owner_pid)
        {
            ++s.active_dialogs;
        }
    }
    for (u32 i = 0u; i < kMaxScrollBars; ++i)
    {
        if (scrollbars_[i].in_use && scrollbars_[i].owner_pid == owner_pid)
        {
            ++s.active_scrollbars;
        }
    }
    for (u32 i = 0u; i < kMaxGuiThreads; ++i)
    {
        if (thread_owners_[i].in_use && thread_owners_[i].owner_pid == owner_pid)
        {
            ++s.active_threads;
        }
    }
    return s;
}

// ---------------------------------------------------------------------------
// Global Spinlock-Guarded Kernel Wrappers
// ---------------------------------------------------------------------------

u64 CreateMenuForCaller(u64 owner_pid, u32 max_menus_for_pid) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.CreateMenuForCaller(owner_pid, max_menus_for_pid);
}

u64 CreatePopupMenuForCaller(u64 owner_pid, u64 parent_menu, u32 max_menus_for_pid) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.CreatePopupMenuForCaller(owner_pid, parent_menu, max_menus_for_pid);
}

bool DestroyMenuForCaller(u64 owner_pid, u64 menu_handle) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.DestroyMenuForCaller(owner_pid, menu_handle);
}

bool AppendMenuItemForCaller(u64 owner_pid, u64 menu_handle, u64 cmd_or_submenu, const char* label, u32 flags,
                             u32* out_item_index, u64* out_submenu_handle) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.AppendMenuItemForCaller(owner_pid, menu_handle, cmd_or_submenu, label, flags,
                                                       out_item_index, out_submenu_handle);
}

bool SetMenuForHwnd(u64 owner_pid, u64 hwnd, u64 menu_handle, u32 target_tid, bool pid_scoped_hwnd) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.SetMenuForHwnd(owner_pid, hwnd, menu_handle, target_tid, pid_scoped_hwnd);
}

bool DrawMenuBarForHwnd(u64 owner_pid, u64 hwnd, const MenuMetrics* metrics_opt,
                        MenuBarLayoutSnapshot* out_snapshot) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.DrawMenuBarForHwnd(owner_pid, hwnd, metrics_opt, out_snapshot);
}

bool EnableMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id, bool enabled) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.EnableMenuItemForCaller(owner_pid, menu_handle, cmd_id, enabled);
}

bool CheckMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id, bool checked) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.CheckMenuItemForCaller(owner_pid, menu_handle, cmd_id, checked);
}

bool AddMenuAcceleratorForCaller(u64 owner_pid, u64 menu_handle, u8 modifiers, u16 vkey, u32 cmd_id) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.AddMenuAcceleratorForCaller(owner_pid, menu_handle, modifiers, vkey, cmd_id);
}

bool ValidatePopupMenuForCaller(u64 owner_pid, u64 popup_menu, u32 target_tid) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.ValidatePopupMenuForCaller(owner_pid, popup_menu, target_tid);
}

u32 TrackPopupMenuForCaller(u64 owner_pid, u64 popup_menu, const TrackPopupParams& params) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.TrackPopupMenuForCaller(owner_pid, popup_menu, params);
}

MenuNavResult MenuMouseClickForHwnd(u64 owner_pid, u64 hwnd, i32 px, i32 py) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.MenuMouseClickForHwnd(owner_pid, hwnd, px, py);
}

MenuNavResult MenuKeyDownForHwnd(u64 owner_pid, u64 hwnd, u16 vkey, u8 modifiers) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.MenuKeyDownForHwnd(owner_pid, hwnd, vkey, modifiers);
}

bool QueryMenuItemForCaller(u64 owner_pid, u64 menu_handle, u32 cmd_id, MenuItemSnapshot* out_item) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.QueryMenuItemForCaller(owner_pid, menu_handle, cmd_id, out_item);
}

bool QueryMenuItemByIndexForCaller(u64 owner_pid, u64 menu_handle, u32 item_index, MenuItemSnapshot* out_item) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.QueryMenuItemByIndexForCaller(owner_pid, menu_handle, item_index, out_item);
}

u64 BeginModalDialogForCaller(u64 owner_pid, const BeginDialogParams& params) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.BeginModalDialogForCaller(owner_pid, params);
}

bool DialogSendControlMsg(u64 owner_pid, u64 dialog_handle, u32 msg, u64 wparam, u64 lparam, u64* out_result) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.DialogSendControlMsg(owner_pid, dialog_handle, msg, wparam, lparam, out_result);
}

bool DialogToggleCheckBox(u64 owner_pid, u64 dialog_handle, u32 ctrl_id, bool* out_checked) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.DialogToggleCheckBox(owner_pid, dialog_handle, ctrl_id, out_checked);
}

bool DialogSelectRadio(u64 owner_pid, u64 dialog_handle, u32 ctrl_id) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.DialogSelectRadio(owner_pid, dialog_handle, ctrl_id);
}

bool DialogSetCheckStateForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id, bool want_checked,
                                  bool* out_checked) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.DialogSetCheckStateForCaller(owner_pid, dialog_handle, ctrl_id, want_checked,
                                                            out_checked);
}

bool DialogClickButtonForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id, bool* out_checked) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.DialogClickButtonForCaller(owner_pid, dialog_handle, ctrl_id, out_checked);
}

DialogEventResult DialogDispatchInput(u64 owner_pid, u64 dialog_handle, const DialogInputEvent& ev) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.DialogDispatchInput(owner_pid, dialog_handle, ev);
}

bool EndDialogForCaller(u64 owner_pid, u64 dialog_handle, i32 result, i32* out_result) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.EndDialogForCaller(owner_pid, dialog_handle, result, out_result);
}

bool QueryDialogStateForCaller(u64 owner_pid, u64 dialog_handle, DialogStateSnapshot* out_state) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.QueryDialogStateForCaller(owner_pid, dialog_handle, out_state);
}

bool QueryDialogControlForCaller(u64 owner_pid, u64 dialog_handle, u32 ctrl_id,
                                 DialogControlSnapshot* out_ctrl) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.QueryDialogControlForCaller(owner_pid, dialog_handle, ctrl_id, out_ctrl);
}

bool SetScrollInfoForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, const ScrollBarInfo& info, u32 target_tid,
                          ScrollThumbGeometry* out_geom, bool pid_scoped_hwnd, u32 max_scrollbars_for_pid) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.SetScrollInfoForHwnd(owner_pid, hwnd, bar_kind, info, target_tid, out_geom,
                                                    pid_scoped_hwnd, max_scrollbars_for_pid);
}

bool GetScrollInfoForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, ScrollBarInfo* out_info,
                          ScrollThumbGeometry* out_geom) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.GetScrollInfoForHwnd(owner_pid, hwnd, bar_kind, out_info, out_geom);
}

bool DispatchScrollActionForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, u32 sb_code, i32 thumb_arg,
                                 ScrollActionResult* out_result) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.DispatchScrollActionForHwnd(owner_pid, hwnd, bar_kind, sb_code, thumb_arg, out_result);
}

bool BeginScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, i32 pointer_axis_px) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.BeginScrollDragForHwnd(owner_pid, hwnd, bar_kind, pointer_axis_px);
}

bool UpdateScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, i32 pointer_axis_px,
                             ScrollActionResult* out_result) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.UpdateScrollDragForHwnd(owner_pid, hwnd, bar_kind, pointer_axis_px, out_result);
}

bool EndScrollDragForHwnd(u64 owner_pid, u64 hwnd, u32 bar_kind, i32 pointer_axis_px,
                          ScrollActionResult* out_result) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.EndScrollDragForHwnd(owner_pid, hwnd, bar_kind, pointer_axis_px, out_result);
}

bool RegisterGuiThreadForCaller(u64 owner_pid, u32 tid, u32 max_threads_for_pid) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.RegisterGuiThreadForCaller(owner_pid, tid, max_threads_for_pid);
}

bool UnregisterGuiThreadForCaller(u64 owner_pid, u32 tid) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.UnregisterGuiThreadForCaller(owner_pid, tid);
}

bool PostThreadMessageForCaller(u64 owner_pid, u32 target_tid, u64 hwnd, u32 msg, u64 wparam, u64 lparam) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.PostThreadMessageForCaller(owner_pid, target_tid, hwnd, msg, wparam, lparam);
}

bool PeekThreadMessageForCaller(u64 owner_pid, u32 tid, QueuedMsg* out_msg, u64 hwnd_filter, u32 msg_min, u32 msg_max,
                                u32 remove_flags) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.PeekThreadMessageForCaller(owner_pid, tid, out_msg, hwnd_filter, msg_min, msg_max,
                                                          remove_flags);
}

GetMessageResult GetThreadMessageForCaller(u64 owner_pid, u32 tid, QueuedMsg* out_msg, u64 hwnd_filter, u32 msg_min,
                                           u32 msg_max) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.GetThreadMessageForCaller(owner_pid, tid, out_msg, hwnd_filter, msg_min, msg_max);
}

bool AttachThreadInputForCaller(u64 owner_pid, u32 tid_from, u32 tid_to, bool attach) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.AttachThreadInputForCaller(owner_pid, tid_from, tid_to, attach);
}

bool AreThreadsAttachedForCaller(u64 owner_pid, u32 tid_a, u32 tid_b) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.AreThreadsAttachedForCaller(owner_pid, tid_a, tid_b);
}

bool SetFocusWindowForCaller(u64 owner_pid, u32 tid, u64 hwnd) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.SetFocusWindowForCaller(owner_pid, tid, hwnd);
}

u64 GetFocusWindowForCaller(u64 owner_pid, u32 tid) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.GetFocusWindowForCaller(owner_pid, tid);
}

u32 ControlsCleanupProcess(u64 pid, ControlsCleanupSummary* out_summary) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.CleanupProcess(pid, out_summary);
}

void ControlsDispatchReset() noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    g_controls_registry.Reset();
}

ControlsRegistryStats ControlsDispatchStats() noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.Stats();
}

ControlsRegistryStats ControlsDispatchStatsForPid(u64 owner_pid) noexcept
{
    ControlsLockGuard guard(g_controls_lock);
    return g_controls_registry.StatsForPid(owner_pid);
}

// ---------------------------------------------------------------------------
// Boot-Time Self-Test (dedicated static BSS registry; zero locks during log)
// ---------------------------------------------------------------------------

namespace
{

ControlsDispatchRegistry g_selftest_registry{};

WIN32_DISP_NOINLINE bool SelfTestMenus() noexcept
{
    constexpr u64 kPidA = 100u;
    constexpr u64 kPidB = 200u;
    constexpr u32 kTidA = 1001u;
    constexpr u64 kHwndA = 0x1001u;

    if (!g_selftest_registry.RegisterGuiThreadForCaller(kPidA, kTidA))
    {
        return false;
    }

    const u64 root = g_selftest_registry.CreateMenuForCaller(kPidA);
    const u64 file_sub = g_selftest_registry.CreatePopupMenuForCaller(kPidA, root);
    if (root == kInvalidControlHandle || file_sub == kInvalidControlHandle)
    {
        return false;
    }

    u32 bar_file_idx = kMenuItemInvalid;
    if (!g_selftest_registry.AppendMenuItemForCaller(kPidA, root, file_sub, "&File", kMfPopup, &bar_file_idx) ||
        !g_selftest_registry.AppendMenuItemForCaller(kPidA, file_sub, 101u, "&Open", kMfEnabled, nullptr) ||
        !g_selftest_registry.AppendMenuItemForCaller(kPidA, file_sub, 0u, nullptr, kMfSeparator, nullptr) ||
        !g_selftest_registry.AppendMenuItemForCaller(kPidA, file_sub, 102u, "&Save", kMfGrayed, nullptr))
    {
        return false;
    }

    if (!g_selftest_registry.SetMenuForHwnd(kPidA, kHwndA, root, kTidA))
    {
        return false;
    }
    MenuBarLayoutSnapshot snap{};
    if (!g_selftest_registry.DrawMenuBarForHwnd(kPidA, kHwndA, nullptr, &snap) || snap.draw_generation != 1u ||
        snap.item_count != 4u)
    {
        return false;
    }

    if (!g_selftest_registry.EnableMenuItemForCaller(kPidA, root, 102u, true) ||
        !g_selftest_registry.CheckMenuItemForCaller(kPidA, root, 102u, true))
    {
        return false;
    }
    MenuItemSnapshot item_snap{};
    if (!g_selftest_registry.QueryMenuItemForCaller(kPidA, root, 102u, &item_snap) || item_snap.disabled ||
        !item_snap.checked)
    {
        return false;
    }

    // Cross-PID menu tamper must fail.
    if (g_selftest_registry.EnableMenuItemForCaller(kPidB, root, 102u, false) ||
        g_selftest_registry.CheckMenuItemForCaller(kPidB, root, 102u, false) ||
        g_selftest_registry.DrawMenuBarForHwnd(kPidB, kHwndA, nullptr, nullptr))
    {
        return false;
    }

    // TrackPopupMenu select + WM_COMMAND verification, plus cancel returning 0.
    const u64 ctx_popup = g_selftest_registry.CreatePopupMenuForCaller(kPidA);
    if (ctx_popup == kInvalidControlHandle ||
        !g_selftest_registry.AppendMenuItemForCaller(kPidA, ctx_popup, 301u, "&Copy", kMfEnabled, nullptr))
    {
        return false;
    }
    TrackPopupParams tp{};
    tp.hwnd = kHwndA;
    tp.target_tid = kTidA;
    tp.anchor_x = 40;
    tp.anchor_y = 60;
    tp.mode = PopupSelectionMode::CommandId;
    tp.select_cmd_id = 301u;
    if (g_selftest_registry.TrackPopupMenuForCaller(kPidA, ctx_popup, tp) != 301u)
    {
        return false;
    }
    QueuedMsg qm{};
    if (!g_selftest_registry.PeekThreadMessageForCaller(kPidA, kTidA, &qm, kHwndA, kWmCommand, kWmCommand, kPmRemove) ||
        qm.msg != kWmCommand || qm.wparam != 301u)
    {
        return false;
    }
    tp.mode = PopupSelectionMode::Cancel;
    if (g_selftest_registry.TrackPopupMenuForCaller(kPidA, ctx_popup, tp) != 0u)
    {
        return false;
    }

    // MenuMouseClick + MenuKeyDown path via attached menubar.
    MenuItemSnapshot bar_snap{};
    if (!g_selftest_registry.QueryMenuItemByIndexForCaller(kPidA, root, bar_file_idx, &bar_snap))
    {
        return false;
    }
    const MenuNavResult open_res =
        g_selftest_registry.MenuMouseClickForHwnd(kPidA, kHwndA, bar_snap.bounds.x + 2, bar_snap.bounds.y + 2);
    if (!open_res.handled || open_res.activated)
    {
        return false;
    }
    const MenuNavResult key_res = g_selftest_registry.MenuKeyDownForHwnd(kPidA, kHwndA, kVkReturn, 0u);
    if (!key_res.handled || !key_res.activated || key_res.cmd_id != 101u)
    {
        return false;
    }
    return g_selftest_registry.PeekThreadMessageForCaller(kPidA, kTidA, &qm, kHwndA, kWmCommand, kWmCommand,
                                                          kPmRemove) &&
           qm.wparam == 101u;
}

WIN32_DISP_NOINLINE bool SelfTestDialogs() noexcept
{
    constexpr u64 kPidA = 100u;
    constexpr u64 kPidB = 200u;
    constexpr u32 kTidA = 1001u;
    constexpr u64 kOwnerHwnd = 0x1001u;
    constexpr u64 kDlgHwnd = 0x1100u;

    const DialogControlDesc ctrls[4] = {
        {101u, DialogControlKind::CheckBox, "Enable", Rect{10, 10, 80, 20}, kCtrlVisible | kCtrlEnabled | kCtrlTabStop,
         0u, -1},
        {102u, DialogControlKind::RadioButton, "Opt A", Rect{10, 40, 80, 20},
         kCtrlVisible | kCtrlEnabled | kCtrlTabStop | kCtrlGroup, 0u, -1},
        {103u, DialogControlKind::RadioButton, "Opt B", Rect{10, 65, 80, 20}, kCtrlVisible | kCtrlEnabled, 0u, -1},
        {static_cast<u32>(kIdOk), DialogControlKind::Button, "OK", Rect{100, 100, 60, 24},
         kCtrlVisible | kCtrlEnabled | kCtrlTabStop | kCtrlDefaultButton, 0u, -1},
    };
    BeginDialogParams bp{};
    bp.owner_hwnd = kOwnerHwnd;
    bp.dialog_hwnd = kDlgHwnd;
    bp.target_tid = kTidA;
    bp.controls = ctrls;
    bp.control_count = 4u;
    bp.init_lparam = 0xABCDu;

    const u64 dlg = g_selftest_registry.BeginModalDialogForCaller(kPidA, bp);
    if (dlg == kInvalidControlHandle)
    {
        return false;
    }

    // Verify WM_INITDIALOG arrived.
    QueuedMsg qm{};
    if (!g_selftest_registry.PeekThreadMessageForCaller(kPidA, kTidA, &qm, kDlgHwnd, kWmInitDialog, kWmInitDialog,
                                                        kPmRemove) ||
        qm.msg != kWmInitDialog || qm.lparam != 0xABCDu)
    {
        return false;
    }

    // DM_GETDEFID + cross-PID reject.
    u64 def_res = 0u;
    if (!g_selftest_registry.DialogSendControlMsg(kPidA, dlg, kDmGetDefId, 0u, 0u, &def_res) ||
        def_res != ((static_cast<u64>(kDcHasDefId) << 16u) | static_cast<u64>(kIdOk)))
    {
        return false;
    }
    if (g_selftest_registry.DialogSendControlMsg(kPidB, dlg, kDmGetDefId, 0u, 0u, &def_res))
    {
        return false;
    }

    bool checked = false;
    if (!g_selftest_registry.DialogToggleCheckBox(kPidA, dlg, 101u, &checked) || !checked ||
        !g_selftest_registry.DialogSelectRadio(kPidA, dlg, 103u))
    {
        return false;
    }

    // Enter activates default OK button, emits WM_COMMAND, and closes cleanly.
    DialogInputEvent enter_ev{};
    enter_ev.kind = DialogInputKind::KeyDown;
    enter_ev.vkey = kVkReturn;
    const DialogEventResult ev_res = g_selftest_registry.DialogDispatchInput(kPidA, dlg, enter_ev);
    if (!ev_res.handled || !ev_res.ended || ev_res.end_result != kIdOk)
    {
        return false;
    }
    return g_selftest_registry.PeekThreadMessageForCaller(kPidA, kTidA, &qm, kDlgHwnd, kWmCommand, kWmCommand,
                                                          kPmRemove) &&
           qm.wparam == static_cast<u64>(kIdOk);
}

WIN32_DISP_NOINLINE bool SelfTestScrollAndThreads() noexcept
{
    constexpr u64 kPidA = 100u;
    constexpr u64 kPidB = 200u;
    constexpr u32 kTidA1 = 1001u;
    constexpr u32 kTidA2 = 1002u;
    constexpr u32 kTidB1 = 2001u;
    constexpr u64 kHwndA = 0x1001u;

    if (!g_selftest_registry.RegisterGuiThreadForCaller(kPidA, kTidA2) ||
        !g_selftest_registry.RegisterGuiThreadForCaller(kPidB, kTidB1))
    {
        return false;
    }

    // Same-PID AttachThreadInput succeeds; cross-PID fails.
    if (!g_selftest_registry.AttachThreadInputForCaller(kPidA, kTidA1, kTidA2, true) ||
        g_selftest_registry.AttachThreadInputForCaller(kPidA, kTidA1, kTidB1, true) ||
        !g_selftest_registry.SetFocusWindowForCaller(kPidA, kTidA1, kHwndA) ||
        g_selftest_registry.GetFocusWindowForCaller(kPidA, kTidA2) != kHwndA)
    {
        return false;
    }

    ScrollBarInfo vinfo{};
    vinfo.min_pos = 0;
    vinfo.max_pos = 99;
    vinfo.page_size = 25u;
    vinfo.pos = 0;
    vinfo.line_step = 5;
    vinfo.track_bounds = Rect{0, 0, 16, 200};
    if (!g_selftest_registry.SetScrollInfoForHwnd(kPidA, kHwndA, kSbVert, vinfo, kTidA1, nullptr))
    {
        return false;
    }
    if (g_selftest_registry.SetScrollInfoForHwnd(kPidB, kHwndA, kSbHorz, vinfo, kTidB1, nullptr))
    {
        return false;
    }

    ScrollActionResult act{};
    if (!g_selftest_registry.DispatchScrollActionForHwnd(kPidA, kHwndA, kSbVert, kSbPageDown, 0, &act) ||
        !act.changed || act.new_pos != 25)
    {
        return false;
    }
    QueuedMsg qm{};
    if (!g_selftest_registry.PeekThreadMessageForCaller(kPidA, kTidA1, &qm, kHwndA, kWmVScroll, kWmVScroll,
                                                        kPmRemove) ||
        qm.wparam != PackScrollWParam(kSbPageDown, 25))
    {
        return false;
    }

    if (!g_selftest_registry.BeginScrollDragForHwnd(kPidA, kHwndA, kSbVert, 50) ||
        !g_selftest_registry.UpdateScrollDragForHwnd(kPidA, kHwndA, kSbVert, 100, &act) ||
        act.sb_code != kSbThumbTrack || !g_selftest_registry.EndScrollDragForHwnd(kPidA, kHwndA, kSbVert, 150, &act) ||
        act.sb_code != kSbThumbPosition)
    {
        return false;
    }

    // Cleanup PID A must leave PID B intact, then cleanup PID B leaves zero active entries.
    ControlsCleanupSummary sum_a{};
    const u32 reaped_a = g_selftest_registry.CleanupProcess(kPidA, &sum_a);
    if (reaped_a == 0u || sum_a.menus_reaped != 2u || sum_a.scrollbars_reaped != 1u || sum_a.threads_reaped != 2u)
    {
        return false;
    }
    const ControlsRegistryStats after_a = g_selftest_registry.Stats();
    if (after_a.active_menus != 0u || after_a.active_dialogs != 0u || after_a.active_scrollbars != 0u ||
        after_a.active_threads != 1u)
    {
        return false;
    }
    ControlsCleanupSummary sum_b{};
    (void)g_selftest_registry.CleanupProcess(kPidB, &sum_b);
    const ControlsRegistryStats after_b = g_selftest_registry.Stats();
    return sum_b.threads_reaped == 1u && after_b.active_menus == 0u && after_b.active_dialogs == 0u &&
           after_b.active_scrollbars == 0u && after_b.active_threads == 0u;
}

} // namespace

void ControlsDispatchSelfTest()
{
    g_selftest_registry.Reset();

    if (!SelfTestMenus())
    {
        EmitSelfTestFail("menus");
        return;
    }
    if (!SelfTestDialogs())
    {
        EmitSelfTestFail("dialogs");
        return;
    }
    if (!SelfTestScrollAndThreads())
    {
        EmitSelfTestFail("scroll-threads-cleanup");
        return;
    }

    g_selftest_registry.Reset();
    arch::SerialWrite("[controls-dispatch-selftest] PASS (menu+dialog+scroll+thread+isolation+cleanup)\n");
}

} // namespace duetos::subsystems::win32::controls
