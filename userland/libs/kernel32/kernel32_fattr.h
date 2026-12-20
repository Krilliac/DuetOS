/*
 * userland/libs/kernel32/kernel32_fattr.h - SetFileAttributes decision logic.
 *
 * Freestanding, header-only. FILE_ATTRIBUTE_READONLY maps onto DuetFS
 * permission bits through SYS_FILE_SET_MODE (kernel/fs/win32_attrs.h is the
 * kernel twin): GetFileAttributes reports READONLY when owner-write (0200) is
 * clear, so setting READONLY clears every write bit (0222) and clearing it
 * sets owner-write back. A syscall is issued only when the READONLY state has
 * to flip: NORMAL / ARCHIVE calls on a file that already has the requested
 * READONLY state stay an honest TRUE on every filesystem, including the ones
 * that store no mode.
 */
#ifndef DUETOS_KERNEL32_FATTR_H
#define DUETOS_KERNEL32_FATTR_H

#define K32_FILE_ATTRIBUTE_READONLY 0x00000001u
#define K32_FILE_ATTRIBUTE_DIRECTORY 0x00000010u
#define K32_MODE_ALL_WRITE 0222u
#define K32_MODE_OWNER_WRITE 0200u

/* NT statuses SYS_FILE_SET_MODE returns (kernel/syscall/syscall.h). */
#define K32_STATUS_INVALID_PARAMETER 0xC000000Dull
#define K32_STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034ull
#define K32_STATUS_ACCESS_DENIED 0xC0000022ull
#define K32_STATUS_NOT_SUPPORTED 0xC00000BBull

/* Returns 0 when the requested READONLY state already holds (nothing to
 * store, TRUE is truthful) and 1 when SYS_FILE_SET_MODE must run, with the
 * masks to pass. */
static inline int k32_plan_attr_update(unsigned current, unsigned requested, unsigned* clear_bits, unsigned* set_bits)
{
    const unsigned want_ro = requested & K32_FILE_ATTRIBUTE_READONLY;
    const unsigned have_ro = current & K32_FILE_ATTRIBUTE_READONLY;
    *clear_bits = 0u;
    *set_bits = 0u;
    /* Windows ignores READONLY on a directory. GetFileAttributes reports it
     * only for files, so a directory flip could never be read back or undone
     * through Win32: treat it as already satisfied and store nothing. */
    if ((current & K32_FILE_ATTRIBUTE_DIRECTORY) != 0u)
        return 0;
    if (want_ro == have_ro)
        return 0;
    if (want_ro != 0u)
        *clear_bits = K32_MODE_ALL_WRITE;
    else
        *set_bits = K32_MODE_OWNER_WRITE;
    return 1;
}

/* Win32 error for a failed SYS_FILE_SET_MODE status. */
static inline unsigned k32_set_mode_status_to_win32(unsigned long long status)
{
    if (status == K32_STATUS_OBJECT_NAME_NOT_FOUND)
        return 2u; /* ERROR_FILE_NOT_FOUND */
    if (status == K32_STATUS_ACCESS_DENIED)
        return 5u; /* ERROR_ACCESS_DENIED */
    if (status == K32_STATUS_NOT_SUPPORTED)
        return 50u; /* ERROR_NOT_SUPPORTED */
    if (status == K32_STATUS_INVALID_PARAMETER)
        return 87u; /* ERROR_INVALID_PARAMETER */
    return 31u;     /* ERROR_GEN_FAILURE */
}

#endif /* DUETOS_KERNEL32_FATTR_H */
