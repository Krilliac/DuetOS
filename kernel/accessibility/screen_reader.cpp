#include "accessibility/screen_reader.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/input/ime.h"
#include "i18n/locale_table.h"
#include "sync/spinlock.h"

namespace duetos::accessibility
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define A11Y_NOINLINE __declspec(noinline)
#else
#define A11Y_NOINLINE __attribute__((noinline))
#endif

constinit sync::SpinLock g_a11y_lock{};
constinit A11yNode g_nodes[kMaxA11yNodes] = {};
constinit u32 g_focused_node = kInvalidNodeId;
constinit bool g_sr_enabled = true;

constinit Utterance g_ring[kMaxUtterances] = {};
constinit u32 g_ring_head = 0u;
constinit u32 g_ring_count = 0u;
constinit u64 g_next_seq = 1u;
constinit u64 g_preempted_count = 0u;
constinit u64 g_dropped_count = 0u;

void CopyStrBounded(char* dst, u32 cap, const char* src) noexcept
{
    if (cap == 0u)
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

void AppendStrBounded(char* dst, u32 cap, u32& pos, const char* src) noexcept
{
    if (src == nullptr || cap == 0u)
    {
        return;
    }
    u32 i = 0u;
    while (pos + 1u < cap && src[i] != '\0')
    {
        dst[pos++] = src[i++];
    }
    dst[pos] = '\0';
}

bool StrEqLocal(const char* a, const char* b) noexcept
{
    if (a == nullptr || b == nullptr)
    {
        return false;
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
    return a[i] == '\0' && b[i] == '\0';
}

bool StrContainsLocal(const char* haystack, const char* needle) noexcept
{
    if (haystack == nullptr || needle == nullptr)
    {
        return false;
    }
    if (needle[0] == '\0')
    {
        return true;
    }
    for (u32 h = 0u; haystack[h] != '\0'; ++h)
    {
        u32 i = 0u;
        while (needle[i] != '\0' && haystack[h + i] == needle[i])
        {
            ++i;
        }
        if (needle[i] == '\0')
        {
            return true;
        }
    }
    return false;
}

A11yNode* FindActiveNodeLocked(u32 node_id) noexcept
{
    if (node_id == kInvalidNodeId || node_id > kMaxA11yNodes)
    {
        return nullptr;
    }
    A11yNode& n = g_nodes[node_id - 1u];
    return n.active ? &n : nullptr;
}

void EnqueueUtteranceLocked(u32 node_id, A11yRole role, UtteranceKind kind, bool assertive, const char* text) noexcept
{
    if (!g_sr_enabled || text == nullptr || text[0] == '\0')
    {
        return;
    }

    if (assertive)
    {
        // Priority preemption: compact the ring in-place to keep only prior assertive
        // utterances in FIFO order, flushing superseded polite/focus/value items.
        u32 kept = 0u;
        u32 flushed = 0u;
        for (u32 i = 0u; i < g_ring_count; ++i)
        {
            const u32 src_idx = (g_ring_head + i) % kMaxUtterances;
            if (g_ring[src_idx].assertive)
            {
                const u32 dst_idx = (g_ring_head + kept) % kMaxUtterances;
                if (dst_idx != src_idx)
                {
                    g_ring[dst_idx] = g_ring[src_idx];
                }
                ++kept;
            }
            else
            {
                ++flushed;
            }
        }
        g_ring_count = kept;
        g_preempted_count += static_cast<u64>(flushed);
    }

    if (g_ring_count == kMaxUtterances)
    {
        g_ring_head = (g_ring_head + 1u) % kMaxUtterances;
        --g_ring_count;
        ++g_dropped_count;
    }

    const u32 slot_idx = (g_ring_head + g_ring_count) % kMaxUtterances;
    Utterance& u = g_ring[slot_idx];
    u.seq = g_next_seq++;
    u.node_id = node_id;
    u.role = role;
    u.kind = kind;
    u.assertive = assertive;
    CopyStrBounded(u.text, kUtteranceTextCap, text);
    ++g_ring_count;
}

// Replace a protected node's value with one `*` per code point, so no later
// reader of the node (utterance formatters, GetNode snapshots) can see it.
void MaskProtectedValueLocked(A11yNode& node) noexcept
{
    u32 chars = 0u;
    for (u32 i = 0u; i < kA11yValueCap && node.value[i] != '\0'; ++i)
    {
        if ((static_cast<u8>(node.value[i]) & 0xC0u) != 0x80u)
        {
            ++chars;
        }
    }
    for (u32 i = 0u; i < kA11yValueCap; ++i)
    {
        node.value[i] = (i < chars) ? '*' : '\0';
    }
}

const char* SpokenRoleName(const A11yNode& node) noexcept
{
    return (node.states & kA11yStateProtected) != 0u ? "password field" : RoleName(node.role);
}

// A protected value is spoken as its length only.
void AppendSpokenValue(const A11yNode& node, char* out, u32 cap, u32& pos) noexcept
{
    if ((node.states & kA11yStateProtected) == 0u)
    {
        AppendStrBounded(out, cap, pos, node.value);
        return;
    }
    u32 chars = 0u;
    while (chars < kA11yValueCap && node.value[chars] != '\0')
    {
        ++chars;
    }
    char digits[4] = {};
    u32 n = 0u;
    u32 rest = chars;
    do
    {
        digits[n++] = static_cast<char>('0' + (rest % 10u));
        rest /= 10u;
    } while (rest != 0u && n < 3u);
    char text[4] = {};
    for (u32 i = 0u; i < n; ++i)
    {
        text[i] = digits[n - 1u - i];
    }
    AppendStrBounded(out, cap, pos, text);
    AppendStrBounded(out, cap, pos, chars == 1u ? " character" : " characters");
}

void FormatFocusUtterance(const A11yNode& node, char* out, u32 cap) noexcept
{
    u32 pos = 0u;
    out[0] = '\0';
    if (node.name[0] != '\0')
    {
        AppendStrBounded(out, cap, pos, node.name);
        AppendStrBounded(out, cap, pos, ", ");
    }
    AppendStrBounded(out, cap, pos, SpokenRoleName(node));

    if (node.role == A11yRole::CheckBox)
    {
        AppendStrBounded(out, cap, pos, (node.states & kA11yStateChecked) != 0u ? ", checked" : ", unchecked");
    }
    else if ((node.states & kA11yStateChecked) != 0u)
    {
        AppendStrBounded(out, cap, pos, ", checked");
    }

    if ((node.states & kA11yStateExpanded) != 0u)
    {
        AppendStrBounded(out, cap, pos, ", expanded");
    }
    if ((node.states & kA11yStateDisabled) != 0u)
    {
        AppendStrBounded(out, cap, pos, ", disabled");
    }
    if (node.value[0] != '\0')
    {
        AppendStrBounded(out, cap, pos, ", ");
        AppendSpokenValue(node, out, cap, pos);
    }
}

void FormatValueUtterance(const A11yNode& node, char* out, u32 cap) noexcept
{
    u32 pos = 0u;
    out[0] = '\0';
    if (node.name[0] != '\0')
    {
        AppendStrBounded(out, cap, pos, node.name);
        AppendStrBounded(out, cap, pos, ", ");
    }
    AppendStrBounded(out, cap, pos, SpokenRoleName(node));
    AppendStrBounded(out, cap, pos, ": ");
    if (node.value[0] != '\0')
    {
        AppendSpokenValue(node, out, cap, pos);
    }
    else
    {
        AppendStrBounded(out, cap, pos, "empty");
    }
}

void FormatStateUtterance(const A11yNode& node, u32 changed_mask, char* out, u32 cap) noexcept
{
    u32 pos = 0u;
    out[0] = '\0';
    if (node.name[0] != '\0')
    {
        AppendStrBounded(out, cap, pos, node.name);
        AppendStrBounded(out, cap, pos, ", ");
    }
    AppendStrBounded(out, cap, pos, SpokenRoleName(node));
    if ((changed_mask & kA11yStateChecked) != 0u)
    {
        AppendStrBounded(out, cap, pos, (node.states & kA11yStateChecked) != 0u ? ", checked" : ", unchecked");
    }
    if ((changed_mask & kA11yStateExpanded) != 0u)
    {
        AppendStrBounded(out, cap, pos, (node.states & kA11yStateExpanded) != 0u ? ", expanded" : ", collapsed");
    }
    if ((changed_mask & kA11yStateDisabled) != 0u)
    {
        AppendStrBounded(out, cap, pos, (node.states & kA11yStateDisabled) != 0u ? ", disabled" : ", enabled");
    }
}

void EmitSelfTestPass(const char* label)
{
    arch::SerialWrite("[i18n-ime-a11y-selftest] PASS (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
}

void EmitSelfTestFail(const char* label)
{
    arch::SerialWrite("[i18n-ime-a11y-selftest] FAIL (");
    arch::SerialWrite(label);
    arch::SerialWrite(")\n");
    KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x200Fu);
}

A11Y_NOINLINE bool SelfTestI18nCatalog()
{
    using namespace duetos::i18n;
    ResetLocaleState();

    // Verify exact BCP-47 tags + primary language fallback + default EnUs.
    if (ParseLocaleTag("en-US") != LocaleId::EnUs || ParseLocaleTag("es-ES") != LocaleId::EsEs ||
        ParseLocaleTag("fr-FR") != LocaleId::FrFr || ParseLocaleTag("de-DE") != LocaleId::DeDe ||
        ParseLocaleTag("ja-JP") != LocaleId::JaJp)
    {
        return false;
    }
    if (ParseLocaleTag("es-MX") != LocaleId::EsEs || ParseLocaleTag("FR_ca") != LocaleId::FrFr ||
        ParseLocaleTag("de_AT.UTF-8") != LocaleId::DeDe || ParseLocaleTag("xx-YY") != LocaleId::EnUs ||
        ParseLocaleTag(nullptr) != LocaleId::EnUs)
    {
        return false;
    }

    // Every locale x message entry must be non-null and non-empty.
    for (u32 loc = 0u; loc < kLocaleCount; ++loc)
    {
        const LocaleId lid = static_cast<LocaleId>(loc);
        for (u32 m = 0u; m < kMsgCount; ++m)
        {
            const char* s = LookupString(lid, static_cast<MsgId>(m));
            if (s == nullptr || s[0] == '\0')
            {
                return false;
            }
        }
    }

    // Spot-check localized strings and per-session override isolation.
    if (!StrEqLocal(LookupString(LocaleId::EsEs, MsgId::Ok), "Aceptar") ||
        !StrEqLocal(LookupString(LocaleId::FrFr, MsgId::Settings), "Param\xC3\xA8tres") ||
        !StrEqLocal(LookupString(LocaleId::DeDe, MsgId::DeviceManager), "Ger\xC3\xA4te-Manager") ||
        !StrEqLocal(LookupString(LocaleId::JaJp, MsgId::Settings), "\xE8\xA8\xAD\xE5\xAE\x9A"))
    {
        return false;
    }

    if (!SetActiveLocale(LocaleId::DeDe) || GetActiveLocale() != LocaleId::DeDe)
    {
        return false;
    }
    if (!SetSessionLocale(2u, LocaleId::JaJp) || GetSessionLocale(2u) != LocaleId::JaJp ||
        GetSessionLocale(3u) != LocaleId::DeDe)
    {
        return false;
    }

    ResetLocaleState();
    return GetActiveLocale() == LocaleId::EnUs;
}

A11Y_NOINLINE bool SelfTestImeEngine()
{
    using namespace duetos::drivers::input::ime;
    // Static storage keeps the boot self-test stack frame well below 2 KiB.
    static ImeContext ctx{};

    // 1. Dead-key Latin combinations, non-combining emit, and Esc cancellation.
    ImeSetMode(ctx, ImeMode::DeadKeyLatin);
    ImeResult r = ImeFeedChar(ctx, '\'');
    if (r.outcome != ImeOutcome::Composing || !ctx.IsComposing())
    {
        return false;
    }
    r = ImeFeedChar(ctx, 'e');
    if (r.outcome != ImeOutcome::Committed || !StrEqLocal(r.committed, "\xC3\xA9"))
    {
        return false;
    }

    r = ImeFeedChar(ctx, '~');
    if (r.outcome != ImeOutcome::Composing)
    {
        return false;
    }
    r = ImeFeedChar(ctx, 'n');
    if (r.outcome != ImeOutcome::Committed || !StrEqLocal(r.committed, "\xC3\xB1"))
    {
        return false;
    }

    r = ImeFeedChar(ctx, '"');
    if (r.outcome != ImeOutcome::Composing)
    {
        return false;
    }
    r = ImeFeedChar(ctx, 'u');
    if (r.outcome != ImeOutcome::Committed || !StrEqLocal(r.committed, "\xC3\xBC"))
    {
        return false;
    }

    r = ImeFeedChar(ctx, '\'');
    if (r.outcome != ImeOutcome::Composing)
    {
        return false;
    }
    r = ImeFeedChar(ctx, 'k'); // non-combining -> "'k"
    if (r.outcome != ImeOutcome::Committed || !StrEqLocal(r.committed, "'k"))
    {
        return false;
    }

    r = ImeFeedChar(ctx, '^');
    if (r.outcome != ImeOutcome::Composing)
    {
        return false;
    }
    r = ImeFeedKey(ctx, kImeKeyEsc);
    if (r.outcome != ImeOutcome::Cancelled || ctx.IsComposing())
    {
        return false;
    }

    // 2. Romaji->Kana trie, candidate selection, Backspace edit, and Esc cancel.
    ImeSetMode(ctx, ImeMode::RomajiKana);
    (void)ImeFeedChar(ctx, 'k');
    (void)ImeFeedChar(ctx, 'a');
    if (!StrEqLocal(ctx.preedit, "\xE3\x81\x8B") || ctx.candidate_count < 3u)
    {
        return false;
    }
    // Select candidate '2' (Katakana KA, U+30AB).
    r = ImeFeedChar(ctx, '2');
    if (r.outcome != ImeOutcome::Committed || !StrEqLocal(r.committed, "\xE3\x82\xAB") || ctx.IsComposing())
    {
        return false;
    }

    // "shi" -> Hiragana SI (U+3057), commit via Enter.
    (void)ImeFeedChar(ctx, 's');
    (void)ImeFeedChar(ctx, 'h');
    (void)ImeFeedChar(ctx, 'i');
    if (!StrEqLocal(ctx.preedit, "\xE3\x81\x97"))
    {
        return false;
    }
    r = ImeFeedKey(ctx, kImeKeyEnter);
    if (r.outcome != ImeOutcome::Committed || !StrEqLocal(r.committed, "\xE3\x81\x97"))
    {
        return false;
    }

    // Backspace edits pending romaji and Esc cancels remaining composition.
    (void)ImeFeedChar(ctx, 'k');
    (void)ImeFeedChar(ctx, 'i');
    (void)ImeFeedChar(ctx, 's');
    (void)ImeFeedKey(ctx, kImeKeyBackspace);
    if (!StrEqLocal(ctx.preedit, "\xE3\x81\x8D"))
    {
        return false;
    }
    r = ImeFeedKey(ctx, kImeKeyEsc);
    if (r.outcome != ImeOutcome::Cancelled || ctx.IsComposing())
    {
        return false;
    }

    ImeGlobalReset();
    return true;
}

A11Y_NOINLINE bool SelfTestA11yScreenReader()
{
    ScreenReaderReset(true);

    const u32 win = CreateNode(A11yRole::Window, "Settings", kInvalidNodeId, A11yRect{0, 0, 800u, 600u});
    const u32 chk = CreateNode(A11yRole::CheckBox, "Screen Reader", win, A11yRect{16, 40, 180u, 24u}, kA11yStateNone);
    const u32 field = CreateNode(A11yRole::TextField, "Locale", win, A11yRect{16, 72, 180u, 24u}, kA11yStateNone);
    if (win == kInvalidNodeId || chk == kInvalidNodeId || field == kInvalidNodeId || NodeCount() != 3u)
    {
        return false;
    }

    if (!SetFocus(chk) || GetFocusedNode() != chk)
    {
        return false;
    }
    if (!SetNodeStates(chk, kA11yStateChecked) || !UpdateValue(field, "ja-JP"))
    {
        return false;
    }

    // Expect 3 utterances queued: Focus(chk), StateChange(chk checked), ValueChange(field).
    if (ScreenReaderPendingCount() != 3u)
    {
        return false;
    }

    Utterance u{};
    if (!ScreenReaderPopUtterance(&u) || u.kind != UtteranceKind::Focus || !StrContainsLocal(u.text, "Screen Reader") ||
        !StrContainsLocal(u.text, "unchecked"))
    {
        return false;
    }
    if (!ScreenReaderPopUtterance(&u) || u.kind != UtteranceKind::StateChange || !StrContainsLocal(u.text, "checked"))
    {
        return false;
    }

    // Assertive live announcement must preempt the remaining queued ValueChange utterance.
    if (!AnnounceLiveRegion("Battery critical", LivePoliteness::Assertive))
    {
        return false;
    }
    if (ScreenReaderPendingCount() != 1u || ScreenReaderPreemptedCount() < 1u)
    {
        return false;
    }
    if (!ScreenReaderPopUtterance(&u) || !u.assertive || !StrEqLocal(u.text, "Battery critical"))
    {
        return false;
    }

    // Disabled toggle suppresses new utterances while preserving focus state.
    ScreenReaderSetEnabled(false);
    if (!SetFocus(field) || GetFocusedNode() != field || ScreenReaderPendingCount() != 0u)
    {
        return false;
    }

    ScreenReaderReset(false);
    return NodeCount() == 0u;
}

} // namespace

const char* RoleName(A11yRole role) noexcept
{
    switch (role)
    {
    case A11yRole::Window:
        return "window";
    case A11yRole::Button:
        return "button";
    case A11yRole::TextField:
        return "text field";
    case A11yRole::Menu:
        return "menu";
    case A11yRole::MenuItem:
        return "menu item";
    case A11yRole::CheckBox:
        return "checkbox";
    case A11yRole::Label:
        return "label";
    case A11yRole::ListItem:
        return "list item";
    case A11yRole::Unknown:
    default:
        return "control";
    }
}

void ScreenReaderReset(bool enabled)
{
    sync::SpinLockGuard guard(g_a11y_lock);
    for (u32 i = 0u; i < kMaxA11yNodes; ++i)
    {
        g_nodes[i] = A11yNode{};
    }
    g_focused_node = kInvalidNodeId;
    g_sr_enabled = enabled;
    g_ring_head = 0u;
    g_ring_count = 0u;
    g_next_seq = 1u;
    g_preempted_count = 0u;
    g_dropped_count = 0u;
}

void ScreenReaderSetEnabled(bool enabled)
{
    sync::SpinLockGuard guard(g_a11y_lock);
    g_sr_enabled = enabled;
}

bool ScreenReaderIsEnabled()
{
    sync::SpinLockGuard guard(g_a11y_lock);
    return g_sr_enabled;
}

u32 CreateNode(A11yRole role, const char* name, u32 parent_id, A11yRect bounds, u32 states)
{
    sync::SpinLockGuard guard(g_a11y_lock);
    A11yNode* parent = nullptr;
    if (parent_id != kInvalidNodeId)
    {
        parent = FindActiveNodeLocked(parent_id);
        if (parent == nullptr)
        {
            return kInvalidNodeId;
        }
    }

    u32 free_slot = kMaxA11yNodes;
    for (u32 i = 0u; i < kMaxA11yNodes; ++i)
    {
        if (!g_nodes[i].active)
        {
            free_slot = i;
            break;
        }
    }
    if (free_slot == kMaxA11yNodes)
    {
        return kInvalidNodeId;
    }

    const u32 id = free_slot + 1u;
    A11yNode& node = g_nodes[free_slot];
    node = A11yNode{};
    node.id = id;
    node.active = true;
    node.role = role;
    // Focus is exclusively controlled via SetFocus() so only one node can be focused.
    node.states = states & ~kA11yStateFocused;
    node.parent_id = parent_id;
    node.first_child_id = kInvalidNodeId;
    node.next_sibling_id = kInvalidNodeId;
    node.bounds = bounds;
    CopyStrBounded(node.name, kA11yNameCap, name);

    if (parent != nullptr)
    {
        if (parent->first_child_id == kInvalidNodeId)
        {
            parent->first_child_id = id;
        }
        else
        {
            u32 tail_id = parent->first_child_id;
            u32 guard_steps = 0u;
            while (guard_steps < kMaxA11yNodes)
            {
                A11yNode* tail = FindActiveNodeLocked(tail_id);
                if (tail == nullptr)
                {
                    break;
                }
                if (tail->next_sibling_id == kInvalidNodeId)
                {
                    tail->next_sibling_id = id;
                    break;
                }
                tail_id = tail->next_sibling_id;
                ++guard_steps;
            }
        }
    }

    return id;
}

bool DestroyNode(u32 node_id)
{
    sync::SpinLockGuard guard(g_a11y_lock);
    A11yNode* node = FindActiveNodeLocked(node_id);
    if (node == nullptr)
    {
        return false;
    }

    // Unlink from parent's child sibling chain.
    if (node->parent_id != kInvalidNodeId)
    {
        A11yNode* parent = FindActiveNodeLocked(node->parent_id);
        if (parent != nullptr)
        {
            if (parent->first_child_id == node_id)
            {
                parent->first_child_id = node->next_sibling_id;
            }
            else
            {
                u32 cur_id = parent->first_child_id;
                u32 steps = 0u;
                while (cur_id != kInvalidNodeId && steps < kMaxA11yNodes)
                {
                    A11yNode* cur = FindActiveNodeLocked(cur_id);
                    if (cur == nullptr)
                    {
                        break;
                    }
                    if (cur->next_sibling_id == node_id)
                    {
                        cur->next_sibling_id = node->next_sibling_id;
                        break;
                    }
                    cur_id = cur->next_sibling_id;
                    ++steps;
                }
            }
        }
    }

    // Detach direct children cleanly so no dangling parent/sibling links remain.
    u32 child_id = node->first_child_id;
    u32 child_steps = 0u;
    while (child_id != kInvalidNodeId && child_steps < kMaxA11yNodes)
    {
        A11yNode* child = FindActiveNodeLocked(child_id);
        if (child == nullptr)
        {
            break;
        }
        const u32 next_id = child->next_sibling_id;
        child->parent_id = kInvalidNodeId;
        child->next_sibling_id = kInvalidNodeId;
        child_id = next_id;
        ++child_steps;
    }

    if (g_focused_node == node_id)
    {
        g_focused_node = kInvalidNodeId;
    }

    *node = A11yNode{};
    return true;
}

bool GetNode(u32 node_id, A11yNode* out)
{
    if (out == nullptr)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_a11y_lock);
    const A11yNode* node = FindActiveNodeLocked(node_id);
    if (node == nullptr)
    {
        return false;
    }
    *out = *node;
    return true;
}

u32 NodeCount()
{
    sync::SpinLockGuard guard(g_a11y_lock);
    u32 count = 0u;
    for (u32 i = 0u; i < kMaxA11yNodes; ++i)
    {
        if (g_nodes[i].active)
        {
            ++count;
        }
    }
    return count;
}

u32 GetFocusedNode()
{
    sync::SpinLockGuard guard(g_a11y_lock);
    return g_focused_node;
}

bool SetNodeName(u32 node_id, const char* name)
{
    sync::SpinLockGuard guard(g_a11y_lock);
    A11yNode* node = FindActiveNodeLocked(node_id);
    if (node == nullptr)
    {
        return false;
    }
    CopyStrBounded(node->name, kA11yNameCap, name);
    return true;
}

bool SetNodeBounds(u32 node_id, A11yRect bounds)
{
    sync::SpinLockGuard guard(g_a11y_lock);
    A11yNode* node = FindActiveNodeLocked(node_id);
    if (node == nullptr)
    {
        return false;
    }
    node->bounds = bounds;
    return true;
}

bool SetNodeStates(u32 node_id, u32 states)
{
    sync::SpinLockGuard guard(g_a11y_lock);
    A11yNode* node = FindActiveNodeLocked(node_id);
    if (node == nullptr)
    {
        return false;
    }
    const u32 old_states = node->states;
    const u32 focus_bit = old_states & kA11yStateFocused;
    const u32 new_states = (states & ~kA11yStateFocused) | focus_bit;
    node->states = new_states;
    if ((new_states & kA11yStateProtected) != 0u)
    {
        MaskProtectedValueLocked(*node);
    }

    const u32 changed = (old_states ^ new_states) & (kA11yStateChecked | kA11yStateExpanded | kA11yStateDisabled);
    if (changed != 0u && g_sr_enabled)
    {
        char buf[kUtteranceTextCap] = {};
        FormatStateUtterance(*node, changed, buf, kUtteranceTextCap);
        EnqueueUtteranceLocked(node->id, node->role, UtteranceKind::StateChange, false, buf);
    }
    return true;
}

bool SetFocus(u32 node_id)
{
    sync::SpinLockGuard guard(g_a11y_lock);
    if (node_id == kInvalidNodeId)
    {
        if (g_focused_node != kInvalidNodeId)
        {
            A11yNode* prev = FindActiveNodeLocked(g_focused_node);
            if (prev != nullptr)
            {
                prev->states &= ~kA11yStateFocused;
            }
            g_focused_node = kInvalidNodeId;
        }
        return true;
    }

    A11yNode* target = FindActiveNodeLocked(node_id);
    if (target == nullptr)
    {
        return false;
    }

    if (g_focused_node != kInvalidNodeId && g_focused_node != node_id)
    {
        A11yNode* prev = FindActiveNodeLocked(g_focused_node);
        if (prev != nullptr)
        {
            prev->states &= ~kA11yStateFocused;
        }
    }

    g_focused_node = node_id;
    target->states |= kA11yStateFocused;

    if (g_sr_enabled)
    {
        char buf[kUtteranceTextCap] = {};
        FormatFocusUtterance(*target, buf, kUtteranceTextCap);
        EnqueueUtteranceLocked(target->id, target->role, UtteranceKind::Focus, false, buf);
    }
    return true;
}

bool UpdateValue(u32 node_id, const char* value)
{
    sync::SpinLockGuard guard(g_a11y_lock);
    A11yNode* node = FindActiveNodeLocked(node_id);
    if (node == nullptr)
    {
        return false;
    }
    CopyStrBounded(node->value, kA11yValueCap, value);
    if ((node->states & kA11yStateProtected) != 0u)
    {
        MaskProtectedValueLocked(*node);
    }
    if (g_sr_enabled)
    {
        char buf[kUtteranceTextCap] = {};
        FormatValueUtterance(*node, buf, kUtteranceTextCap);
        EnqueueUtteranceLocked(node->id, node->role, UtteranceKind::ValueChange, false, buf);
    }
    return true;
}

bool AnnounceLiveRegion(const char* text, LivePoliteness politeness)
{
    if (text == nullptr || text[0] == '\0' || politeness == LivePoliteness::Off)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_a11y_lock);
    if (!g_sr_enabled)
    {
        return false;
    }
    const bool assertive = (politeness == LivePoliteness::Assertive);
    const UtteranceKind kind = assertive ? UtteranceKind::LiveAssertive : UtteranceKind::LivePolite;
    EnqueueUtteranceLocked(kInvalidNodeId, A11yRole::Unknown, kind, assertive, text);
    return true;
}

bool AnnounceLiveRegion(const char* text, bool assertive)
{
    return AnnounceLiveRegion(text, assertive ? LivePoliteness::Assertive : LivePoliteness::Polite);
}

bool ScreenReaderPopUtterance(Utterance* out)
{
    if (out == nullptr)
    {
        return false;
    }
    sync::SpinLockGuard guard(g_a11y_lock);
    if (g_ring_count == 0u)
    {
        return false;
    }
    *out = g_ring[g_ring_head];
    g_ring_head = (g_ring_head + 1u) % kMaxUtterances;
    --g_ring_count;
    return true;
}

u32 ScreenReaderPendingCount()
{
    sync::SpinLockGuard guard(g_a11y_lock);
    return g_ring_count;
}

u64 ScreenReaderPreemptedCount()
{
    sync::SpinLockGuard guard(g_a11y_lock);
    return g_preempted_count;
}

u64 ScreenReaderDroppedCount()
{
    sync::SpinLockGuard guard(g_a11y_lock);
    return g_dropped_count;
}

void ScreenReaderClearQueue()
{
    sync::SpinLockGuard guard(g_a11y_lock);
    g_ring_head = 0u;
    g_ring_count = 0u;
}

void I18nImeA11ySelfTest()
{
    if (!SelfTestI18nCatalog())
    {
        EmitSelfTestFail("i18n-locale-catalog");
        return;
    }
    EmitSelfTestPass("i18n-locale-catalog");

    if (!SelfTestImeEngine())
    {
        EmitSelfTestFail("ime-deadkey-romaji");
        return;
    }
    EmitSelfTestPass("ime-deadkey-romaji");

    if (!SelfTestA11yScreenReader())
    {
        EmitSelfTestFail("a11y-screen-reader");
        return;
    }
    EmitSelfTestPass("a11y-screen-reader");

    EmitSelfTestPass("all");
}

} // namespace duetos::accessibility
