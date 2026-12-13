#pragma once

#include "util/types.h"

/*
 * DuetOS - the boot console prompts of the sealed auth store (sealing
 * slice 4; split out of security/seal_boot.cpp, its only caller).
 *
 * Every prompt reads COM1 and the raw PS/2 keyboard ring directly (the
 * serial input pump and the keyboard reader start after BootBringupDevices),
 * one byte from each per pass, never echoes, waits 60 s per line and ends on
 * an empty line or Ctrl-C. A COM1 line-status register reading 0xFF (no UART
 * at 0x3F8) is never data. The keyboard half is the i8042 scancode ring
 * only: a PS/2 or i8042-emulated keyboard can answer, a USB (HID) keyboard
 * cannot (HID is not up at this boot stage).
 * Each prints a fixed `[seal] ...: ` sentinel for scripted consoles
 * (tools/test/seal-passphrase-smoke.sh). Secrets never reach serial or
 * klog; every buffer that held one is wiped before return.
 *
 * Context: kernel, boot task, task context; never yields (busy-waits with
 * `pause`, like the guard prompt). No state of its own.
 */

namespace duetos::core
{
enum class AuthChannel : u8; // security/auth.h
} // namespace duetos::core

namespace duetos::security
{

/// seal::SealPassphrasePrompt for SealKeyUnlock: one boot-passphrase line
/// into `out` (`cap` bytes). False on timeout, an empty line or Ctrl-C.
bool SealPromptUnlock(void* ctx, u32 attempt, char* out, u32 cap, u32* out_len);

/// Choose + repeat a new boot passphrase (at most 3 rounds). True with a
/// confirmed passphrase of legal length in `out`; false leaves `out` wiped.
bool SealPromptNewPassphrase(char* out, u32 cap, u32* out_len);

/// The operator types REPROVISION to confirm discarding the old key file and
/// auth store. Not a secret, read unechoed like the passphrase. True when the
/// line was REPROVISION; `*channel` (always set) says where it was typed:
/// Local only when every byte of the line, Enter included, came from the
/// i8042 (PS/2) scancode ring, Serial when any byte came from COM1. The caller decides
/// which channel may confirm (security/seal_boot.cpp: Local only).
bool SealConfirmReprovision(core::AuthChannel* channel);

} // namespace duetos::security
