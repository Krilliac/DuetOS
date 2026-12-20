#pragma once

/*
 * DuetOS - boot-time binding of the sealed install root key and the durable
 * auth and RBAC stores (AUTH.DUE and RBAC.DUE) to the install-recorded system
 * volume (sealing slice 4 + W4-2; the format and rules live in
 * security/seal_key.h, the design in wiki/security/Sealing.md).
 *
 * SealBootAttach runs once, from BootBringupDevices right after the boot
 * storage pass selected the system volume:
 *   - SEALKEY.DAT present: unlock it (TPM unseal, or the boot passphrase on
 *     COM1 / the PS/2 keyboard, at most seal::kPassphraseMaxAttempts tries,
 *     60 s each), then hand AUTH.DUE to auth (AuthAttachSealedStore) and
 *     RBAC.DUE to rbac (RbacAttachSealedStore).
 *   - SEALKEY.DAT absent: provision. With a TPM, silently - unless the TPM
 *     already holds the DuetOS rollback counter (the key file was deleted):
 *     then RAM-only, and only `sealkey=reprovision` on the command line plus
 *     typing REPROVISION on the machine's own (PS/2) keyboard starts a new
 *     store; a confirmation over COM1 or a remote console is refused. Without a TPM
 *     only when the boot command line carries `sealpass=set` (choose +
 *     repeat a passphrase); otherwise the accounts and RBAC stay RAM-only and
 *     the boot says so, so an unattended boot never waits on a prompt.
 *   - an unbound key file while the TPM holds a rollback counter (substituted):
 *     refused before any prompt, RAM-only; the same operator re-provision
 *     discards it.
 *   - a confirmed re-provision removes the old AUTH.DUE and RBAC.DUE
 *     (unopenable without the old key) and starts new stores this boot.
 *   - every seal file lookup keeps "absent" apart from a failed directory
 *     read (fs::SystemVolumeLookupRootFile); a read error is never "no file".
 *   - anything that fails (unseal refused, wrong passphrase, tampered or
 *     foreign key file, counter error, selection unavailable): RAM-only,
 *     every file kept, loud WARN; neither auth nor rbac falls back to a
 *     constant-key or RamVol store (AuthSealedStoreUnavailable,
 *     RbacSealedStoreUnavailable).
 * A store without rollback protection (counter_bound = false) prints a
 * visible WARNING line on every boot.
 *
 * Secrets: the passphrase is never echoed or logged; every buffer holding it
 * or key material is wiped after use.
 *
 * Context: kernel, boot task (kboot), task context; never yields (the
 * prompts, security/seal_console.h, busy-wait with `pause`, like the guard
 * prompt). The AUTH.DUE and RBAC.DUE callbacks it installs run later under
 * auth's and rbac's persist mutexes.
 */

#include "util/types.h"

namespace duetos::fs::fat32
{
struct Volume;
}

namespace duetos::security
{

/// Unlock or provision the sealed key and attach the durable auth and RBAC
/// stores. Once per boot, after the FAT32 probe-all pass. Never panics, never
/// refuses to boot.
void SealBootAttach();

/// The system volume the sealed key is bound to, if it is still the selected
/// one with the same identity; nullptr when no store is attached or the
/// selection changed (callers fail closed). Boot task or later.
const fs::fat32::Volume* SealBootBoundVolume();

/// out = HMAC-SHA256(K_auth, label). False (out untouched) unless the sealed
/// store is unlocked this boot. Only security/seal_update_floor.cpp uses it
/// (the update-floor record MAC key), so no second sealed key file exists.
bool SealBootDeriveSubkey(const char* label, u8 out[32]);

} // namespace duetos::security
