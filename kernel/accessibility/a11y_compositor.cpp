#include "accessibility/a11y_compositor.h"

#include "sync/spinlock.h"

namespace duetos::accessibility
{

namespace
{

constinit sync::SpinLock g_compositor_lock{};
constinit A11yCompositorBridge g_global_compositor{};

struct PendingLabelRefresh
{
    u32 node_id = kInvalidNodeId;
    u32 session_id = 0u;
    i18n::MsgId msg_id = i18n::MsgId::Ok;
};

void CopyStrBounded(char* dst, u32 cap, const char* src) noexcept
{
    if (dst == nullptr || cap == 0u)
    {
        return;
    }
    u32 i = 0u;
    if (src != nullptr)
    {
        while (i + 1u < cap && src[i] != '\0')
        {
            dst[i] = src[i];
            ++i;
        }
    }
    dst[i] = '\0';
}

} // namespace

WindowA11yBinding* A11yCompositorBridge::FindWindowLocked(u32 window_id) noexcept
{
    if (window_id == kInvalidWindowId)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxCompositorWindows; ++i)
    {
        if (m_windows[i].active && m_windows[i].window_id == window_id)
        {
            return &m_windows[i];
        }
    }
    return nullptr;
}

const WindowA11yBinding* A11yCompositorBridge::FindWindowLocked(u32 window_id) const noexcept
{
    if (window_id == kInvalidWindowId)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxCompositorWindows; ++i)
    {
        if (m_windows[i].active && m_windows[i].window_id == window_id)
        {
            return &m_windows[i];
        }
    }
    return nullptr;
}

WidgetA11yBinding* A11yCompositorBridge::FindWidgetLocked(WindowA11yBinding& win, u32 widget_id) noexcept
{
    if (widget_id == kInvalidWidgetId)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxWidgetsPerWindow; ++i)
    {
        if (win.widgets[i].active && win.widgets[i].widget_id == widget_id)
        {
            return &win.widgets[i];
        }
    }
    return nullptr;
}

const WidgetA11yBinding* A11yCompositorBridge::FindWidgetLocked(const WindowA11yBinding& win,
                                                                u32 widget_id) const noexcept
{
    if (widget_id == kInvalidWidgetId)
    {
        return nullptr;
    }
    for (u32 i = 0u; i < kMaxWidgetsPerWindow; ++i)
    {
        if (win.widgets[i].active && win.widgets[i].widget_id == widget_id)
        {
            return &win.widgets[i];
        }
    }
    return nullptr;
}

void A11yCompositorBridge::Reset(bool reset_screen_reader, bool screen_reader_enabled)
{
    if (reset_screen_reader)
    {
        {
            sync::SpinLockGuard guard(g_compositor_lock);
            for (u32 i = 0u; i < kMaxCompositorWindows; ++i)
            {
                m_windows[i] = WindowA11yBinding{};
            }
            m_screen_reader_enabled = screen_reader_enabled;
        }
        ScreenReaderReset(screen_reader_enabled);
        return;
    }

    // Tear down one window per pass to keep stack usage tiny and avoid nested locks.
    for (u32 wi = 0u; wi < kMaxCompositorWindows; ++wi)
    {
        u32 destroy_ids[kMaxWidgetsPerWindow + 1u] = {};
        u32 destroy_count = 0u;
        {
            sync::SpinLockGuard guard(g_compositor_lock);
            if (m_windows[wi].active)
            {
                for (u32 ci = 0u; ci < kMaxWidgetsPerWindow; ++ci)
                {
                    if (m_windows[wi].widgets[ci].active && m_windows[wi].widgets[ci].node_id != kInvalidNodeId)
                    {
                        destroy_ids[destroy_count++] = m_windows[wi].widgets[ci].node_id;
                    }
                }
                if (m_windows[wi].root_node_id != kInvalidNodeId)
                {
                    destroy_ids[destroy_count++] = m_windows[wi].root_node_id;
                }
                m_windows[wi] = WindowA11yBinding{};
            }
        }
        for (u32 di = 0u; di < destroy_count; ++di)
        {
            (void)DestroyNode(destroy_ids[di]);
        }
    }

    const bool sr_now = ScreenReaderIsEnabled();
    sync::SpinLockGuard guard(g_compositor_lock);
    m_screen_reader_enabled = sr_now;
}

u32 A11yCompositorBridge::RegisterWindow(u32 window_id, const char* title, A11yRect bounds, u32 session_id, u32 states)
{
    if (window_id == kInvalidWindowId)
    {
        return kInvalidNodeId;
    }

    // Fast pre-check under lock so we don't allocate an a11y node when full or duplicate.
    {
        sync::SpinLockGuard guard(g_compositor_lock);
        if (FindWindowLocked(window_id) != nullptr)
        {
            return kInvalidNodeId;
        }
        bool has_free = false;
        for (u32 i = 0u; i < kMaxCompositorWindows; ++i)
        {
            if (!m_windows[i].active)
            {
                has_free = true;
                break;
            }
        }
        if (!has_free)
        {
            return kInvalidNodeId;
        }
    }

    const u32 root_node_id = CreateNode(A11yRole::Window, title, kInvalidNodeId, bounds, states);
    if (root_node_id == kInvalidNodeId)
    {
        return kInvalidNodeId;
    }

    bool committed = false;
    {
        sync::SpinLockGuard guard(g_compositor_lock);
        if (FindWindowLocked(window_id) == nullptr)
        {
            for (u32 i = 0u; i < kMaxCompositorWindows; ++i)
            {
                if (!m_windows[i].active)
                {
                    WindowA11yBinding& slot = m_windows[i];
                    slot = WindowA11yBinding{};
                    slot.active = true;
                    slot.window_id = window_id;
                    slot.root_node_id = root_node_id;
                    slot.session_id = session_id;
                    committed = true;
                    break;
                }
            }
        }
    }

    if (!committed)
    {
        (void)DestroyNode(root_node_id);
        return kInvalidNodeId;
    }
    return root_node_id;
}

u32 A11yCompositorBridge::RegisterWindowLocalized(u32 window_id, u32 session_id, i18n::MsgId title_msg_id,
                                                  A11yRect bounds, u32 states)
{
    if (session_id >= i18n::kMaxLocaleSessions || !i18n::IsValidMsgId(title_msg_id))
    {
        return kInvalidNodeId;
    }
    const char* title = i18n::LookupSessionString(session_id, title_msg_id);
    const u32 root_node_id = RegisterWindow(window_id, title, bounds, session_id, states);
    if (root_node_id == kInvalidNodeId)
    {
        return kInvalidNodeId;
    }
    {
        sync::SpinLockGuard guard(g_compositor_lock);
        WindowA11yBinding* win = FindWindowLocked(window_id);
        if (win != nullptr && win->root_node_id == root_node_id)
        {
            win->has_localized_title = true;
            win->title_msg_id = title_msg_id;
        }
    }
    return root_node_id;
}

bool A11yCompositorBridge::CloseWindow(u32 window_id)
{
    if (window_id == kInvalidWindowId)
    {
        return false;
    }

    u32 destroy_ids[kMaxWidgetsPerWindow + 1u] = {};
    u32 destroy_count = 0u;
    bool found = false;
    {
        sync::SpinLockGuard guard(g_compositor_lock);
        WindowA11yBinding* win = FindWindowLocked(window_id);
        if (win != nullptr)
        {
            found = true;
            // Collect child widgets first, then the window root node.
            for (u32 i = 0u; i < kMaxWidgetsPerWindow; ++i)
            {
                if (win->widgets[i].active && win->widgets[i].node_id != kInvalidNodeId)
                {
                    destroy_ids[destroy_count++] = win->widgets[i].node_id;
                }
            }
            if (win->root_node_id != kInvalidNodeId)
            {
                destroy_ids[destroy_count++] = win->root_node_id;
            }
            *win = WindowA11yBinding{};
        }
    }

    if (!found)
    {
        return false;
    }

    for (u32 i = 0u; i < destroy_count; ++i)
    {
        (void)DestroyNode(destroy_ids[i]);
    }
    return true;
}

u32 A11yCompositorBridge::RegisterWidget(u32 window_id, u32 widget_id, A11yRole role, const char* name, A11yRect bounds,
                                         u32 states, u32 parent_widget_id)
{
    if (window_id == kInvalidWindowId || widget_id == kInvalidWidgetId)
    {
        return kInvalidNodeId;
    }

    u32 parent_node_id = kInvalidNodeId;
    u32 expected_root_id = kInvalidNodeId;
    {
        sync::SpinLockGuard guard(g_compositor_lock);
        WindowA11yBinding* win = FindWindowLocked(window_id);
        if (win == nullptr || FindWidgetLocked(*win, widget_id) != nullptr)
        {
            return kInvalidNodeId;
        }
        bool has_free = false;
        for (u32 i = 0u; i < kMaxWidgetsPerWindow; ++i)
        {
            if (!win->widgets[i].active)
            {
                has_free = true;
                break;
            }
        }
        if (!has_free)
        {
            return kInvalidNodeId;
        }
        expected_root_id = win->root_node_id;
        if (parent_widget_id == kInvalidWidgetId)
        {
            parent_node_id = win->root_node_id;
        }
        else
        {
            const WidgetA11yBinding* parent_w = FindWidgetLocked(*win, parent_widget_id);
            if (parent_w == nullptr)
            {
                return kInvalidNodeId;
            }
            parent_node_id = parent_w->node_id;
        }
    }

    const u32 node_id = CreateNode(role, name, parent_node_id, bounds, states);
    if (node_id == kInvalidNodeId)
    {
        return kInvalidNodeId;
    }

    bool committed = false;
    {
        sync::SpinLockGuard guard(g_compositor_lock);
        WindowA11yBinding* win = FindWindowLocked(window_id);
        if (win != nullptr && win->root_node_id == expected_root_id && FindWidgetLocked(*win, widget_id) == nullptr)
        {
            for (u32 i = 0u; i < kMaxWidgetsPerWindow; ++i)
            {
                if (!win->widgets[i].active)
                {
                    WidgetA11yBinding& slot = win->widgets[i];
                    slot = WidgetA11yBinding{};
                    slot.active = true;
                    slot.widget_id = widget_id;
                    slot.node_id = node_id;
                    committed = true;
                    break;
                }
            }
        }
    }

    if (!committed)
    {
        (void)DestroyNode(node_id);
        return kInvalidNodeId;
    }
    return node_id;
}

bool A11yCompositorBridge::DestroyWidget(u32 window_id, u32 widget_id)
{
    if (window_id == kInvalidWindowId || widget_id == kInvalidWidgetId)
    {
        return false;
    }

    u32 node_id = kInvalidNodeId;
    {
        sync::SpinLockGuard guard(g_compositor_lock);
        WindowA11yBinding* win = FindWindowLocked(window_id);
        if (win == nullptr)
        {
            return false;
        }
        WidgetA11yBinding* widget = FindWidgetLocked(*win, widget_id);
        if (widget == nullptr)
        {
            return false;
        }
        node_id = widget->node_id;
        *widget = WidgetA11yBinding{};
    }

    return DestroyNode(node_id);
}

u32 A11yCompositorBridge::ResolveNode(u32 window_id, u32 widget_id)
{
    sync::SpinLockGuard guard(g_compositor_lock);
    const WindowA11yBinding* win = FindWindowLocked(window_id);
    if (win == nullptr)
    {
        return kInvalidNodeId;
    }
    if (widget_id == kInvalidWidgetId)
    {
        return win->root_node_id;
    }
    const WidgetA11yBinding* widget = FindWidgetLocked(*win, widget_id);
    return (widget != nullptr) ? widget->node_id : kInvalidNodeId;
}

u32 A11yCompositorBridge::WindowCount()
{
    sync::SpinLockGuard guard(g_compositor_lock);
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxCompositorWindows; ++i)
    {
        if (m_windows[i].active)
        {
            ++count;
        }
    }
    return count;
}

u32 A11yCompositorBridge::WidgetCount(u32 window_id)
{
    sync::SpinLockGuard guard(g_compositor_lock);
    const WindowA11yBinding* win = FindWindowLocked(window_id);
    if (win == nullptr)
    {
        return 0u;
    }
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxWidgetsPerWindow; ++i)
    {
        if (win->widgets[i].active)
        {
            ++count;
        }
    }
    return count;
}

u32 A11yCompositorBridge::TotalBoundNodeCount()
{
    sync::SpinLockGuard guard(g_compositor_lock);
    u32 total = 0u;
    for (u32 wi = 0u; wi < kMaxCompositorWindows; ++wi)
    {
        if (!m_windows[wi].active)
        {
            continue;
        }
        ++total;
        for (u32 ci = 0u; ci < kMaxWidgetsPerWindow; ++ci)
        {
            if (m_windows[wi].widgets[ci].active)
            {
                ++total;
            }
        }
    }
    return total;
}

bool A11yCompositorBridge::FocusWindow(u32 window_id)
{
    const u32 node_id = ResolveNode(window_id, kInvalidWidgetId);
    if (node_id == kInvalidNodeId)
    {
        return false;
    }
    return SetFocus(node_id);
}

bool A11yCompositorBridge::FocusWidget(u32 window_id, u32 widget_id)
{
    const u32 node_id = ResolveNode(window_id, widget_id);
    if (node_id == kInvalidNodeId)
    {
        return false;
    }
    return SetFocus(node_id);
}

bool A11yCompositorBridge::ClearFocus()
{
    return SetFocus(kInvalidNodeId);
}

bool A11yCompositorBridge::FocusIsInWindow(u32 window_id)
{
    const u32 focused = GetFocusedNode(); // takes the tree's lock, so before ours
    if (focused == kInvalidNodeId)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_compositor_lock);
    const WindowA11yBinding* win = FindWindowLocked(window_id);
    if (win == nullptr)
    {
        return false;
    }
    if (win->root_node_id == focused)
    {
        return true;
    }
    for (const WidgetA11yBinding& widget : win->widgets)
    {
        if (widget.active && widget.node_id == focused)
        {
            return true;
        }
    }
    return false;
}

bool A11yCompositorBridge::UpdateWidgetValue(u32 window_id, u32 widget_id, const char* value)
{
    const u32 node_id = ResolveNode(window_id, widget_id);
    if (node_id == kInvalidNodeId)
    {
        return false;
    }
    return UpdateValue(node_id, value);
}

bool A11yCompositorBridge::SetWidgetStates(u32 window_id, u32 widget_id, u32 states)
{
    const u32 node_id = ResolveNode(window_id, widget_id);
    if (node_id == kInvalidNodeId)
    {
        return false;
    }
    return SetNodeStates(node_id, states);
}

bool A11yCompositorBridge::SetWidgetBounds(u32 window_id, u32 widget_id, A11yRect bounds)
{
    const u32 node_id = ResolveNode(window_id, widget_id);
    if (node_id == kInvalidNodeId)
    {
        return false;
    }
    return SetNodeBounds(node_id, bounds);
}

bool A11yCompositorBridge::SetWindowBounds(u32 window_id, A11yRect bounds)
{
    return SetWidgetBounds(window_id, kInvalidWidgetId, bounds);
}

bool A11yCompositorBridge::SetWidgetName(u32 window_id, u32 widget_id, const char* name)
{
    u32 node_id = kInvalidNodeId;
    {
        sync::SpinLockGuard guard(g_compositor_lock);
        WindowA11yBinding* win = FindWindowLocked(window_id);
        if (win == nullptr)
        {
            return false;
        }
        if (widget_id == kInvalidWidgetId)
        {
            win->has_localized_title = false;
            node_id = win->root_node_id;
        }
        else
        {
            WidgetA11yBinding* widget = FindWidgetLocked(*win, widget_id);
            if (widget == nullptr)
            {
                return false;
            }
            widget->has_localized_label = false;
            node_id = widget->node_id;
        }
    }
    return SetNodeName(node_id, name);
}

bool A11yCompositorBridge::Announce(const char* text, LivePoliteness politeness)
{
    return AnnounceLiveRegion(text, politeness);
}

bool A11yCompositorBridge::Announce(const char* text, bool assertive)
{
    return AnnounceLiveRegion(text, assertive);
}

bool A11yCompositorBridge::AnnounceLocalized(u32 session_id, i18n::MsgId msg_id, LivePoliteness politeness)
{
    if (session_id >= i18n::kMaxLocaleSessions || !i18n::IsValidMsgId(msg_id))
    {
        return false;
    }
    const char* text = i18n::LookupSessionString(session_id, msg_id);
    return AnnounceLiveRegion(text, politeness);
}

bool A11yCompositorBridge::BindLocalizedLabel(u32 window_id, u32 widget_id, u32 session_id, i18n::MsgId msg_id)
{
    if (window_id == kInvalidWindowId || session_id >= i18n::kMaxLocaleSessions || !i18n::IsValidMsgId(msg_id))
    {
        return false;
    }

    const char* localized = i18n::LookupSessionString(session_id, msg_id);
    u32 node_id = kInvalidNodeId;
    {
        sync::SpinLockGuard guard(g_compositor_lock);
        WindowA11yBinding* win = FindWindowLocked(window_id);
        if (win == nullptr)
        {
            return false;
        }
        if (widget_id == kInvalidWidgetId)
        {
            win->session_id = session_id;
            win->has_localized_title = true;
            win->title_msg_id = msg_id;
            node_id = win->root_node_id;
        }
        else
        {
            WidgetA11yBinding* widget = FindWidgetLocked(*win, widget_id);
            if (widget == nullptr)
            {
                return false;
            }
            widget->has_localized_label = true;
            widget->locale_session_id = session_id;
            widget->msg_id = msg_id;
            node_id = widget->node_id;
        }
    }

    return SetNodeName(node_id, localized);
}

u32 A11yCompositorBridge::RefreshLocalizedLabelsImpl(bool filter_session, u32 session_id)
{
    u32 refreshed = 0u;
    for (u32 wi = 0u; wi < kMaxCompositorWindows; ++wi)
    {
        PendingLabelRefresh batch[kMaxWidgetsPerWindow + 1u] = {};
        u32 batch_count = 0u;
        {
            sync::SpinLockGuard guard(g_compositor_lock);
            const WindowA11yBinding& win = m_windows[wi];
            if (!win.active)
            {
                continue;
            }
            if (win.has_localized_title && (!filter_session || win.session_id == session_id))
            {
                batch[batch_count++] = PendingLabelRefresh{win.root_node_id, win.session_id, win.title_msg_id};
            }
            for (u32 ci = 0u; ci < kMaxWidgetsPerWindow; ++ci)
            {
                const WidgetA11yBinding& w = win.widgets[ci];
                if (w.active && w.has_localized_label && (!filter_session || w.locale_session_id == session_id))
                {
                    batch[batch_count++] = PendingLabelRefresh{w.node_id, w.locale_session_id, w.msg_id};
                }
            }
        }

        for (u32 bi = 0u; bi < batch_count; ++bi)
        {
            const char* localized = i18n::LookupSessionString(batch[bi].session_id, batch[bi].msg_id);
            if (SetNodeName(batch[bi].node_id, localized))
            {
                ++refreshed;
            }
        }
    }
    return refreshed;
}

u32 A11yCompositorBridge::RefreshLocalizedLabels(u32 session_id)
{
    if (session_id >= i18n::kMaxLocaleSessions)
    {
        return 0u;
    }
    return RefreshLocalizedLabelsImpl(true, session_id);
}

u32 A11yCompositorBridge::RefreshAllLocalizedLabels()
{
    return RefreshLocalizedLabelsImpl(false, 0u);
}

bool A11yCompositorBridge::DrainNextNarration(char* out, u32 cap, bool* out_assertive)
{
    return accessibility::DrainNextNarration(out, cap, out_assertive);
}

void A11yCompositorBridge::SetScreenReaderEnabled(bool enabled)
{
    ScreenReaderSetEnabled(enabled);
    if (!enabled)
    {
        ScreenReaderClearQueue();
    }
    sync::SpinLockGuard guard(g_compositor_lock);
    m_screen_reader_enabled = enabled;
}

bool A11yCompositorBridge::IsScreenReaderEnabled()
{
    const bool enabled = ScreenReaderIsEnabled();
    sync::SpinLockGuard guard(g_compositor_lock);
    m_screen_reader_enabled = enabled;
    return enabled;
}

bool A11yCompositorBridge::SyncScreenReaderToggle(u32 window_id, u32 checkbox_widget_id, bool enabled)
{
    SetScreenReaderEnabled(enabled);

    const u32 node_id = ResolveNode(window_id, checkbox_widget_id);
    if (node_id == kInvalidNodeId)
    {
        return false;
    }

    A11yNode snap{};
    if (!GetNode(node_id, &snap))
    {
        return false;
    }
    u32 new_states = snap.states & ~kA11yStateChecked;
    if (enabled)
    {
        new_states |= kA11yStateChecked;
    }
    return SetNodeStates(node_id, new_states);
}

A11yCompositorBridge& GlobalA11yCompositor() noexcept
{
    return g_global_compositor;
}

bool DrainNextNarration(char* out, u32 cap, bool* out_assertive)
{
    if (out == nullptr || cap == 0u)
    {
        return false;
    }
    Utterance utt{};
    if (!ScreenReaderPopUtterance(&utt))
    {
        out[0] = '\0';
        if (out_assertive != nullptr)
        {
            *out_assertive = false;
        }
        return false;
    }
    CopyStrBounded(out, cap, utt.text);
    if (out_assertive != nullptr)
    {
        *out_assertive = utt.assertive;
    }
    return true;
}

} // namespace duetos::accessibility
