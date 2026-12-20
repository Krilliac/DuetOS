#pragma once

#include "util/types.h"

/*
 * DuetOS - Accessibility Tree & Screen Reader Narrator Queue (Wave 20 Track 15).
 *
 * Implements an AT-SPI-equivalent fixed-capacity accessibility node tree
 * (`kMaxA11yNodes = 64`) with semantic roles, state bitmasks, parent/child
 * hierarchy, bounding rectangles, and a spinlock-guarded bounded narrator
 * utterance ring (`kMaxUtterances = 32`) featuring focus/value/state mutation
 * narration, polite and assertive live-region announcements with assertive
 * priority preemption, and an enable/disable runtime toggle.
 *
 * Also declares the Wave 20 Track 15 combined boot self-test
 * `I18nImeA11ySelfTest()`.
 */

namespace duetos::accessibility
{

inline constexpr u32 kMaxA11yNodes = 64u;
inline constexpr u32 kA11yNameCap = 64u;
inline constexpr u32 kA11yValueCap = 64u;
inline constexpr u32 kMaxUtterances = 32u;
inline constexpr u32 kUtteranceTextCap = 128u;
inline constexpr u32 kInvalidNodeId = 0u;

enum class A11yRole : u8
{
    Unknown = 0,
    Window = 1,
    Button = 2,
    TextField = 3,
    Menu = 4,
    MenuItem = 5,
    CheckBox = 6,
    Label = 7,
    ListItem = 8,
};

// State bitmask flags for `A11yNode::states`.
inline constexpr u32 kA11yStateNone = 0u;
inline constexpr u32 kA11yStateFocused = 1u << 0;
inline constexpr u32 kA11yStateChecked = 1u << 1;
inline constexpr u32 kA11yStateDisabled = 1u << 2;
inline constexpr u32 kA11yStateExpanded = 1u << 3;
// Password / masked field. The node's value is stored as one `*` per
// character from the moment the bit is set, and the narrator says "password
// field" and the character count, never the characters. Clearing the bit
// does not bring the text back.
inline constexpr u32 kA11yStateProtected = 1u << 4;

struct A11yRect
{
    i32 x = 0;
    i32 y = 0;
    u32 w = 0u;
    u32 h = 0u;
};

struct A11yNode
{
    u32 id = kInvalidNodeId;
    bool active = false;
    A11yRole role = A11yRole::Unknown;
    u32 states = kA11yStateNone;
    u32 parent_id = kInvalidNodeId;
    u32 first_child_id = kInvalidNodeId;
    u32 next_sibling_id = kInvalidNodeId;
    A11yRect bounds = {};
    char name[kA11yNameCap] = {};
    char value[kA11yValueCap] = {};
};

enum class LivePoliteness : u8
{
    Off = 0,
    Polite = 1,
    Assertive = 2,
};

enum class UtteranceKind : u8
{
    Focus = 0,
    ValueChange = 1,
    StateChange = 2,
    LivePolite = 3,
    LiveAssertive = 4,
};

struct Utterance
{
    u64 seq = 0u;
    u32 node_id = kInvalidNodeId;
    A11yRole role = A11yRole::Unknown;
    UtteranceKind kind = UtteranceKind::Focus;
    bool assertive = false;
    char text[kUtteranceTextCap] = {};
};

/// Human-readable role label (e.g. "button", "checkbox", "text field").
[[nodiscard]] const char* RoleName(A11yRole role) noexcept;

/// Reset accessibility tree, focus state, and narrator ring.
void ScreenReaderReset(bool enabled = true);

/// Enable or disable screen reader utterance generation.
/// When disabled, tree mutations still update node state but do not enqueue utterances.
void ScreenReaderSetEnabled(bool enabled);
[[nodiscard]] bool ScreenReaderIsEnabled();

/// Allocate a node in the accessibility tree (`1..kMaxA11yNodes`).
/// Returns `kInvalidNodeId` if the pool is full or `parent_id` is invalid.
u32 CreateNode(A11yRole role, const char* name, u32 parent_id = kInvalidNodeId, A11yRect bounds = {},
               u32 states = kA11yStateNone);

/// Remove `node_id` from the tree, unlinking it from its parent and detaching its children.
bool DestroyNode(u32 node_id);

/// Copy a snapshot of `node_id` into `*out`. Returns false if inactive or invalid.
bool GetNode(u32 node_id, A11yNode* out);

/// Active node count and currently focused node id (`kInvalidNodeId` if none).
[[nodiscard]] u32 NodeCount();
[[nodiscard]] u32 GetFocusedNode();

/// Update node metadata / state bits.
bool SetNodeName(u32 node_id, const char* name);
bool SetNodeBounds(u32 node_id, A11yRect bounds);

/// Update non-focus state flags (`Checked`, `Disabled`, `Expanded`); preserves the
/// current `Focused` bit owned by `SetFocus`. Enqueues a state-change utterance when
/// `Checked` or `Expanded` changes and the screen reader is enabled.
bool SetNodeStates(u32 node_id, u32 states);

/// Move accessibility focus to `node_id` (or clear focus if `node_id == kInvalidNodeId`).
/// Enqueues a structured focus utterance when enabled.
bool SetFocus(u32 node_id);

/// Mutate `node_id`'s value string and enqueue a value-change utterance when enabled.
bool UpdateValue(u32 node_id, const char* value);

/// Enqueue a live-region announcement (`Polite` appends to ring; `Assertive` preempts
/// pending non-assertive utterances so the alert is spoken immediately).
bool AnnounceLiveRegion(const char* text, LivePoliteness politeness);
bool AnnounceLiveRegion(const char* text, bool assertive);

/// Pop the next utterance from the narrator ring into `*out`. Returns false if empty.
bool ScreenReaderPopUtterance(Utterance* out);

/// Narrator ring inspection & maintenance helpers.
[[nodiscard]] u32 ScreenReaderPendingCount();
[[nodiscard]] u64 ScreenReaderPreemptedCount();
[[nodiscard]] u64 ScreenReaderDroppedCount();
void ScreenReaderClearQueue();

/// Wave 20 Track 15 combined boot self-test covering I18N locale catalog,
/// Dead-Key + Romaji->Kana IME, and Accessibility Tree + Screen Reader.
void I18nImeA11ySelfTest();

} // namespace duetos::accessibility
