#pragma once

#include "security/rbac.h"
#include "security/seal_key.h"
#include "util/types.h"

/*
 * Private interface between kernel/security/rbac.cpp and
 * kernel/security/rbac_persist.cpp. Not a public API; include nowhere else.
 */

namespace duetos::security::rbac_internal
{

inline constexpr u32 kRbacMaxMemberships = duetos::core::kAuthMaxAccounts;
inline constexpr u32 kRoleRecordBytes = 64;
inline constexpr u32 kMembershipRecordBytes = 40;
inline constexpr u32 kSubHeaderBytes = 32;
inline constexpr u32 kRbacMaxPayloadBytes =
    kSubHeaderBytes + kRbacMaxRoles * kRoleRecordBytes + kRbacMaxMemberships * kMembershipRecordBytes;
static_assert(kRbacMaxPayloadBytes <= seal::kStoreMaxPayloadBytes, "RBAC table outgrows the sealed RBAC.DUE payload");

bool ExportPlainPayload(u8* payload, u32 cap, u32* out_len);
bool ImportPlainPayload(const u8* payload, u32 payload_len);
void MarkInitialized();

// True when the durable RBAC.DUE store is attached but unusable this boot
// (RbacSealedAttach::Blocked: unreadable, rolled back, counter or I/O error).
// The live table then lacks whatever rows RBAC.DUE still holds, and no save can
// rewrite it. Not set by RbacSealedStoreUnavailable: that mode is always paired
// with auth's, so nothing durable is written this boot. Takes g_persist_lock;
// call with g_rbac_lock released.
bool DurableStoreBlocked();

} // namespace duetos::security::rbac_internal
