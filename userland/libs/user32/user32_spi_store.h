/*
 * userland/libs/user32/user32_spi_store.h
 *
 * The desktop-preference store behind SystemParametersInfoA/W: the
 * per-process copy of the settings (user32_spi_core.h's User32Prefs),
 * loaded lazily from the registry and written back when a caller asks
 * for it with SPIF_UPDATEINIFILE.
 *
 * Shared by the PE32+ user32.dll (user32.c) and its PE32 companion
 * (user32_32_dlg.c). It is a private part of those translation units,
 * not a standalone header: the includer defines user32_spi_reg
 * (declared below), which issues SYS_REGISTRY (130) with `op` and five
 * arguments in the DLL's own syscall convention and returns the
 * NTSTATUS (0 = success).
 *
 * Persistence: one REG_BINARY value, "DuetDesktopPrefs", under
 * HKEY_CURRENT_USER\Control Panel\Desktop, holding the delta-encoded
 * blob user32_prefs_serialize produces (at most 256 bytes, the kernel
 * registry's value limit). Settings left at their defaults are not
 * stored. Writing needs the registry write capability; a process
 * without it still gets the setting applied for its own lifetime.
 *
 * Scope: a setting changed by one process is seen by another only
 * after it was persisted and only when that other process first
 * touches the store -- there is no WM_SETTINGCHANGE broadcast.
 *
 * Ownership / threading: process-global, unsynchronized, like the rest
 * of user32's tables (owned by the thread that runs the message loop).
 * No allocation; the largest local is the 256-byte blob.
 */
#pragma once

#include "user32_spi_core.h"

/* One syscall argument: pointer-sized in either DLL. */
typedef __UINTPTR_TYPE__ user32_spi_word;

static int user32_spi_reg(unsigned op, user32_spi_word a1, user32_spi_word a2, user32_spi_word a3, user32_spi_word a4,
                          user32_spi_word a5);

#define USER32_SPI_REG_OP_CLOSE 2u
#define USER32_SPI_REG_OP_QUERY_VALUE 3u
#define USER32_SPI_REG_OP_SET_VALUE 4u
#define USER32_SPI_REG_OP_CREATE_KEY 10u
#define USER32_SPI_REG_OP_OPEN 1u
#define USER32_SPI_HKCU 0x80000001u
#define USER32_SPI_REG_BINARY 3u

static const char user32_spi_reg_path[] = "Control Panel\\Desktop";
static const char user32_spi_reg_value[] = "DuetDesktopPrefs";

static User32Prefs s_user32_prefs;
static int s_user32_prefs_loaded;

/* Read the persisted blob over the defaults. Runs once per process;
 * a missing key, a missing value or a foreign blob all leave the
 * defaults in place. */
static void user32_spi_store_load(void)
{
    /* Every u64 the kernel writes is staged as two u32s: an 8-byte
     * local would force stack realignment on i386 and starve the
     * six-argument syscall of EBP (see advapi32_32_reg.c). */
    unsigned key[2] = {0u, 0u};
    unsigned packed[2] = {0u, 0u};
    unsigned char blob[USER32_PREFS_BLOB_MAX];
    if (s_user32_prefs_loaded)
        return;
    s_user32_prefs_loaded = 1;
    user32_prefs_defaults(&s_user32_prefs);
    if (user32_spi_reg(USER32_SPI_REG_OP_OPEN, (user32_spi_word)USER32_SPI_HKCU, (user32_spi_word)user32_spi_reg_path,
                       (user32_spi_word)key, 0, 0) != 0)
        return;
    if (user32_spi_reg(USER32_SPI_REG_OP_QUERY_VALUE, (user32_spi_word)key[0], (user32_spi_word)user32_spi_reg_value,
                       (user32_spi_word)blob, (user32_spi_word)sizeof(blob), (user32_spi_word)packed) == 0 &&
        packed[0] == USER32_SPI_REG_BINARY && packed[1] <= (unsigned)sizeof(blob))
        (void)user32_prefs_deserialize(&s_user32_prefs, blob, packed[1]);
    (void)user32_spi_reg(USER32_SPI_REG_OP_CLOSE, (user32_spi_word)key[0], 0, 0, 0, 0);
}

/* Write the store to the registry. Returns 1 when the value was
 * written. */
static int user32_spi_store_save(void)
{
    unsigned key[2] = {0u, 0u};
    unsigned disposition = 0u;
    unsigned char blob[USER32_PREFS_BLOB_MAX];
    unsigned dropped = 0u;
    unsigned n;
    int ok;
    user32_spi_store_load();
    n = user32_prefs_serialize(&s_user32_prefs, blob, (unsigned)sizeof(blob), &dropped);
    if (n == 0u)
        return 0;
    if (user32_spi_reg(USER32_SPI_REG_OP_CREATE_KEY, (user32_spi_word)USER32_SPI_HKCU,
                       (user32_spi_word)user32_spi_reg_path, (user32_spi_word)key, (user32_spi_word)&disposition,
                       0) != 0)
        return 0;
    ok = user32_spi_reg(USER32_SPI_REG_OP_SET_VALUE, (user32_spi_word)key[0], (user32_spi_word)user32_spi_reg_value,
                        (user32_spi_word)blob, (user32_spi_word)n, (user32_spi_word)USER32_SPI_REG_BINARY) == 0;
    (void)user32_spi_reg(USER32_SPI_REG_OP_CLOSE, (user32_spi_word)key[0], 0, 0, 0, 0);
    return ok;
}

/* SystemParametersInfo. `env` describes the screen and the caller's
 * ABI; `wide` selects the W structure layouts. A setter that changed
 * something is persisted when fWinIni carries SPIF_UPDATEINIFILE; the
 * change is applied to this process either way, so a failed write
 * does not fail the call. */
static int user32_spi_store_action(const User32SpiEnv* env, unsigned action, unsigned ui_param, void* pv, int wide,
                                   unsigned win_ini)
{
    int changed = 0;
    int ok;
    user32_spi_store_load();
    ok = user32_spi_action(&s_user32_prefs, env, action, ui_param, pv, wide, &changed);
    if (ok && changed && (win_ini & USER32_SPIF_UPDATEINIFILE) != 0u)
        (void)user32_spi_store_save();
    return ok;
}

/* GetDoubleClickTime: the value SPI_SETDOUBLECLICKTIME stored. */
static unsigned user32_spi_store_double_click_time(void)
{
    user32_spi_store_load();
    return (unsigned)s_user32_prefs.vals[USER32_PREF_DOUBLE_CLICK_TIME];
}
