/* tests/host/dxbc_build.h -- assembles a DXBC container (ISGN, OSGN, SHEX) from
 * a signature table and instruction words, so a host test can give the shipping
 * DLL sources the register layouts that a real compiler writes. The numbers are
 * the published ones, never the DXBC_OP_* macros of the code under test. */
#ifndef DUETOS_DXBC_BUILD_H
#define DUETOS_DXBC_BUILD_H

#include <string.h>

typedef struct SigEl
{
    const char* name;
    unsigned index;
    unsigned sysval; /* D3D_NAME: 1 position, 6 vertex id, 8 instance id */
    unsigned comp;   /* 1 uint, 2 int, 3 float */
    unsigned reg;
    unsigned char mask;
} SigEl;

#define OP(num, len) ((unsigned)(num) | ((unsigned)(len) << 24))
#define F(x) dxbc_f2u(x)
#define DST(reg) 0x001000F2u, (unsigned)(reg)                                    /* r#.xyzw */
#define DSTM(reg, mask) (0x00100002u | ((unsigned)(mask) << 4)), (unsigned)(reg) /* r#.<mask> */
#define OUT(reg) 0x001020F2u, (unsigned)(reg)                                    /* o#.xyzw */
#define OUTM(reg, mask) (0x00102002u | ((unsigned)(mask) << 4)), (unsigned)(reg)
#define SRC(reg) 0x00100E46u, (unsigned)(reg)  /* r#.xyzw */
#define SRCX(reg) 0x00100006u, (unsigned)(reg) /* r#.xxxx */
#define IN(reg) 0x00101E46u, (unsigned)(reg)   /* v#.xyzw */
#define INX(reg) 0x00101006u, (unsigned)(reg)  /* v#.xxxx */
#define CB(slot, vec) 0x00208E46u, (unsigned)(slot), (unsigned)(vec)
#define IMM(bits) 0x00004001u, (unsigned)(bits) /* l(x) */
#define IMM4(x, y, z, w) 0x00004E46u, F(x), F(y), F(z), F(w)
#define MOV(dst, src) OP(54, 5), dst, src
#define RET OP(62, 1)

static void sig_put(unsigned char* p, unsigned v)
{
    memcpy(p, &v, 4);
}

/* Header, 24-byte entries, names. Returns the chunk's payload size. */
static unsigned sig_chunk(unsigned char* out, const SigEl* el, unsigned n)
{
    unsigned at = 8u + n * 24u;
    sig_put(out, n);
    sig_put(out + 4, 8);
    for (unsigned i = 0; i < n; ++i)
    {
        unsigned char* e = out + 8 + i * 24u;
        sig_put(e, at);
        sig_put(e + 4, el[i].index);
        sig_put(e + 8, el[i].sysval);
        sig_put(e + 12, el[i].comp);
        sig_put(e + 16, el[i].reg);
        sig_put(e + 20, el[i].mask);
        const unsigned len = (unsigned)strlen(el[i].name) + 1u;
        memcpy(out + at, el[i].name, len);
        at += len;
    }
    while (at % 4u != 0u)
        out[at++] = 0;
    return at;
}

/* stage: 0 pixel, 1 vertex. Returns the container's size; `out` holds 4 KiB. */
static unsigned dxbc_build(unsigned char out[4096], unsigned stage, const SigEl* in, unsigned n_in, const SigEl* outs,
                           unsigned n_out, const unsigned* body, unsigned words)
{
    memset(out, 0, 4096);
    memcpy(out, "DXBC", 4);
    sig_put(out + 20, 1);
    sig_put(out + 28, 3);
    unsigned at = 32u + 3u * 4u;
    for (unsigned c = 0; c < 3u; ++c)
    {
        sig_put(out + 32 + c * 4u, at);
        unsigned size;
        if (c == 2u)
        {
            memcpy(out + at, "SHEX", 4);
            sig_put(out + at + 8, (stage << 16) | 0x50u);
            sig_put(out + at + 12, words + 2u);
            memcpy(out + at + 16, body, (size_t)words * 4u);
            size = (words + 2u) * 4u;
        }
        else
        {
            memcpy(out + at, c == 0u ? "ISGN" : "OSGN", 4);
            size = c == 0u ? sig_chunk(out + at + 8, in, n_in) : sig_chunk(out + at + 8, outs, n_out);
        }
        sig_put(out + at + 4, size);
        at += 8u + size;
    }
    sig_put(out + 24, at);
    return at;
}

#endif /* DUETOS_DXBC_BUILD_H */
