#ifndef DUETOS_USERLAND_CRT_FPCONTROL_H
#define DUETOS_USERLAND_CRT_FPCONTROL_H

/*
 * The CRT's floating-point control and status words over MXCSR, the only FP
 * unit x64 Windows code uses. The word layouts are the <float.h> ones
 * (_MCW_EM, _MCW_RC, _MCW_DN, _SW_*); MXCSR is per thread, so there is no
 * state here. The precision field is fixed at _PC_53, as on x64 Windows.
 */

#define CRT_FP_EM_X64 0x0008001Fu /* _MCW_EM */
#define CRT_FP_EM_DENORMAL 0x00080000u
#define CRT_FP_RC 0x00000300u /* _MCW_RC */
#define CRT_FP_DN 0x03000000u /* _MCW_DN */
#define CRT_FP_PC_53 0x00010000u

/* CRT exception order (inexact, underflow, overflow, zero divide, invalid)
 * mapped to MXCSR flag bits; the mask bit is the flag shifted by 7. */
static inline unsigned int crt_fp_flags_to_crt(unsigned int flags)
{
    return ((flags >> 5) & 1u) | ((flags >> 3) & 2u) | ((flags >> 1) & 4u) | ((flags << 1) & 8u) |
           ((flags << 4) & 0x10u) | ((flags & 2u) != 0u ? CRT_FP_EM_DENORMAL : 0u);
}

static inline unsigned int crt_fp_flags_from_crt(unsigned int crt)
{
    return ((crt & 1u) << 5) | ((crt & 2u) << 3) | ((crt & 4u) << 1) | ((crt & 8u) >> 1) | ((crt & 0x10u) >> 4) |
           ((crt & CRT_FP_EM_DENORMAL) != 0u ? 2u : 0u);
}

static inline unsigned int crt_fp_read_mxcsr(void)
{
    unsigned int v = 0;
    __asm__ volatile("stmxcsr %0" : "=m"(v));
    return v;
}

static inline void crt_fp_write_mxcsr(unsigned int v)
{
    __asm__ volatile("ldmxcsr %0" : : "m"(v));
}

static inline unsigned int crt_fp_control(void)
{
    const unsigned int m = crt_fp_read_mxcsr();
    const int daz = (m & 0x0040u) != 0u;
    const int ftz = (m & 0x8000u) != 0u;
    /* _DN_FLUSH, _DN_FLUSH_OPERANDS_SAVE_RESULTS, _DN_SAVE_OPERANDS_FLUSH_RESULTS */
    const unsigned int dn = (daz && ftz) ? 0x01000000u : daz ? 0x02000000u : ftz ? 0x03000000u : 0u;
    return crt_fp_flags_to_crt((m >> 7) & 0x3Fu) | (((m >> 13) & 3u) << 8) | dn | CRT_FP_PC_53;
}

/* _controlfp: replace the bits of the control word selected by `mask` and
 * return the new word. The denormal-operand mask is not its to change. */
static inline unsigned int crt_fp_control_set(unsigned int value, unsigned int mask)
{
    mask &= (CRT_FP_EM_X64 & ~CRT_FP_EM_DENORMAL) | CRT_FP_RC | CRT_FP_DN;
    if (mask != 0u)
    {
        const unsigned int cw = (crt_fp_control() & ~mask) | (value & mask);
        const unsigned int dn = cw & CRT_FP_DN;
        unsigned int m = crt_fp_read_mxcsr() & ~0xFFC0u; /* masks, rounding, DAZ and FTZ */
        m |= crt_fp_flags_from_crt(cw) << 7;
        m |= ((cw & CRT_FP_RC) >> 8) << 13;
        if (dn == 0x01000000u || dn == 0x02000000u)
            m |= 0x0040u;
        if (dn == 0x01000000u || dn == 0x03000000u)
            m |= 0x8000u;
        crt_fp_write_mxcsr(m);
    }
    return crt_fp_control();
}

static inline unsigned int crt_fp_status(void)
{
    return crt_fp_flags_to_crt(crt_fp_read_mxcsr() & 0x3Fu);
}

static inline unsigned int crt_fp_status_clear(void)
{
    const unsigned int old = crt_fp_status();
    crt_fp_write_mxcsr(crt_fp_read_mxcsr() & ~0x3Fu);
    return old;
}

#endif /* DUETOS_USERLAND_CRT_FPCONTROL_H */
