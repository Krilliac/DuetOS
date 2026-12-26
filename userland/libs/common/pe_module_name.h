#ifndef DUETOS_USERLAND_PE_MODULE_NAME_H
#define DUETOS_USERLAND_PE_MODULE_NAME_H

/*
 * The name a mapped module gives itself: the Name field of its export
 * directory. The kernel's image table is keyed by the same string, so it is
 * the one name GetModuleHandle and GetModuleFileName agree on. Shared by the
 * x86_64 and i386 kernel32. Bounds as in pe_resources.h: every read resolves
 * through the module's own mapped sections.
 */

#include "pe_resources.h"

/* Copy the export name of the module at `module_base` to `out` (`cap` bytes).
 * Returns its length, or 0 when the module has no export directory, the name
 * is empty, does not fit, or holds a path separator or a control byte. */
DUET_RES_INLINE unsigned int duet_pe_module_name(const void* module_base, char* out, unsigned int cap)
{
    DUET_RES_VIEW view;
    unsigned int dir_rva = 0u;
    unsigned int dir_size = 0u;
    unsigned int name_rva;
    unsigned int i;
    const unsigned char* dir;
    if (!duet_res_open_directory(module_base, 0u, &view, &dir_rva, &dir_size) || dir_rva == 0u)
        return 0u;
    dir = duet_res_at(&view, dir_rva, 16u);
    if (dir == (const unsigned char*)0)
        return 0u;
    name_rva = duet_res_u32(dir + 12u);
    for (i = 0u; i < cap; ++i)
    {
        const unsigned char* c = duet_res_at(&view, name_rva + i, 1u);
        if (c == (const unsigned char*)0)
            return 0u;
        if (*c == 0u)
        {
            out[i] = 0;
            return i;
        }
        if (*c < 0x20u || *c == '\\' || *c == '/' || *c == ':')
            return 0u;
        out[i] = (char)*c;
    }
    return 0u;
}

#endif /* DUETOS_USERLAND_PE_MODULE_NAME_H */
