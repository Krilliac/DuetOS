#pragma once

#include "drivers/gpu/edid.h"
#include "util/types.h"

/*
 * DuetOS — Multi-monitor display connector & hotplug (HPD) topology manager.
 *
 * Tracks up to 4 physical or virtual display connectors (eDP, DisplayPort,
 * HDMI, Virtual/QEMU scanout), performs time-based HPD connect/disconnect
 * debouncing, selects EDID preferred timings with VESA CVT-RBv1 fallback,
 * computes multi-head spanning or mirror desktop layout coordinates, and
 * performs deterministic primary-connector failover on unplug.
 *
 * Freestanding, zero-heap, portable across bare-metal x86_64 Clang, host
 * Clang-18 ASan+UBSan, and MSVC /W4 /WX.
 */

namespace duetos::drivers::gpu
{

inline constexpr u32 kDisplayMaxConnectors = 4u;
inline constexpr u32 kDisplayDefaultHpdDebounceMs = 50u;
inline constexpr u32 kDisplayInvalidConnector = 0xFFFFFFFFu;
inline constexpr u16 kDisplayFallbackWidth = 1024u;
inline constexpr u16 kDisplayFallbackHeight = 768u;
inline constexpr u32 kDisplayFallbackRefreshMhz = 60000u;

enum class DisplayConnectorKind : u8
{
    None = 0u,
    Edp,
    DisplayPort,
    Hdmi,
    Virtual,
};

enum class DisplayConnectionState : u8
{
    Disconnected = 0u,
    Connected,
};

enum class DisplayLayoutMode : u8
{
    SinglePrimary = 0u,
    ExtendHorizontal,
    ExtendVertical,
    Mirror,
};

enum class DisplayModeSource : u8
{
    FallbackCvt = 0u,
    EdidPreferredDtd,
    EdidStandardTiming,
    EdidEstablishedTiming,
    ExplicitOverride,
};

struct DisplayConnectorTiming
{
    bool valid = false;
    u16 width = 0u;
    u16 height = 0u;
    u32 refresh_mhz = 0u;
    DisplayModeSource source = DisplayModeSource::FallbackCvt;
    EdidDtd dtd{};
};

struct DisplayConnectorRect
{
    i32 x = 0;
    i32 y = 0;
    u32 width = 0u;
    u32 height = 0u;
    bool active = false;
};

struct DisplayConnector
{
    bool registered = false;
    u32 id = 0u;
    DisplayConnectorKind kind = DisplayConnectorKind::None;
    u8 ddi_port = 0u;
    DisplayConnectionState state = DisplayConnectionState::Disconnected;
    bool hpd_pending = false;
    DisplayConnectionState hpd_pending_state = DisplayConnectionState::Disconnected;
    u64 hpd_pending_since_ms = 0ull;
    bool edid_valid = false;
    char name[16]{};
    DisplayConnectorTiming preferred_mode{};
    DisplayConnectorTiming active_mode{};
    DisplayConnectorRect layout{};
};

struct DisplayTopologySnapshot
{
    u32 registered_count = 0u;
    u32 connected_count = 0u;
    u32 primary_index = kDisplayInvalidConnector;
    bool has_primary = false;
    DisplayLayoutMode layout_mode = DisplayLayoutMode::ExtendHorizontal;
    u32 virtual_width = 0u;
    u32 virtual_height = 0u;
    u32 generation = 0u;
    u32 failover_count = 0u;
};

struct DisplayTopologyManager
{
    DisplayConnector connectors[kDisplayMaxConnectors]{};
    DisplayLayoutMode layout_mode = DisplayLayoutMode::ExtendHorizontal;
    u32 primary_index = kDisplayInvalidConnector;
    u32 debounce_ms = kDisplayDefaultHpdDebounceMs;
    u32 virtual_width = 0u;
    u32 virtual_height = 0u;
    u32 generation = 0u;
    u32 failover_count = 0u;
};

const char* DisplayConnectorKindName(DisplayConnectorKind kind);

// Pure freestanding CVT-RBv1 progressive timing generator used as fallback
// when a connector has no valid EDID or only provides WxH@Hz metadata.
EdidDtd DisplaySynthesizeCvtRbTiming(u16 width, u16 height, u32 refresh_mhz);

// Pure freestanding 128-byte EDID base block preferred mode selector.
// Validates 8-byte EDID header and modulo-256 checksum, extracts DTD1 (or
// first valid DTD / standard / established timing), or returns CVT fallback.
DisplayConnectorTiming DisplaySelectModeFromEdidBytes(const u8* edid_bytes, u32 edid_len,
                                                      u16 fallback_w = kDisplayFallbackWidth,
                                                      u16 fallback_h = kDisplayFallbackHeight,
                                                      u32 fallback_refresh_mhz = kDisplayFallbackRefreshMhz);

// Select preferred mode from an already-parsed `EdidBaseBlock`.
DisplayConnectorTiming DisplaySelectModeFromEdidBlock(const EdidBaseBlock& blk, u16 fallback_w = kDisplayFallbackWidth,
                                                      u16 fallback_h = kDisplayFallbackHeight,
                                                      u32 fallback_refresh_mhz = kDisplayFallbackRefreshMhz);

// Topology manager operations.
void DisplayTopologyInit(DisplayTopologyManager* mgr, u32 debounce_ms = kDisplayDefaultHpdDebounceMs);

// Register a connector slot (0..kDisplayMaxConnectors-1). Returns index or
// `kDisplayInvalidConnector` if full or invalid.
u32 DisplayTopologyRegisterConnector(DisplayTopologyManager* mgr, DisplayConnectorKind kind, u8 ddi_port,
                                     const char* name);

// Report raw HPD line edge (`asserted` == cable/sink present) at monotonic
// timestamp `now_ms`. Starts or resets debounce timer; returns true iff
// committed connection state changed immediately (e.g. `debounce_ms == 0`).
bool DisplayTopologyNotifyHpd(DisplayTopologyManager* mgr, u32 connector_idx, bool asserted, u64 now_ms);

// Advance debounce timers at monotonic timestamp `now_ms`. Commits any
// pending HPD transitions whose age >= `debounce_ms`, updates primary
// failover, and recomputes multi-head layout coordinates. Returns true iff
// at least one connector transitioned.
bool DisplayTopologyPollHpd(DisplayTopologyManager* mgr, u64 now_ms);

// Apply raw 128-byte EDID bytes (or clear EDID when `edid_bytes == nullptr`)
// to a connector and refresh its preferred/active timing and layout.
bool DisplayTopologyApplyEdid(DisplayTopologyManager* mgr, u32 connector_idx, const u8* edid_bytes, u32 edid_len);

// Explicitly override the active mode on a connected connector.
bool DisplayTopologySetConnectorMode(DisplayTopologyManager* mgr, u32 connector_idx, u16 width, u16 height,
                                     u32 refresh_mhz);

// Change multi-head layout policy and recompute connector coordinates.
bool DisplayTopologySetLayoutMode(DisplayTopologyManager* mgr, DisplayLayoutMode mode);

// Explicitly designate a connected connector as primary.
bool DisplayTopologySetPrimary(DisplayTopologyManager* mgr, u32 connector_idx);

// Read-only summary snapshot & connector lookup.
DisplayTopologySnapshot DisplayTopologyGetSnapshot(const DisplayTopologyManager& mgr);
const DisplayConnector* DisplayTopologyGetConnector(const DisplayTopologyManager& mgr, u32 connector_idx);

// Kernel-global default topology instance consumed by `modeset.cpp`.
DisplayTopologyManager& DisplayTopologyGlobal();

// Pure boot self-test.
void DisplayConnectorSelfTest();

} // namespace duetos::drivers::gpu
