/*
 * DuetOS — PE <-> ELF kernel-pipe interop wire protocol.
 *
 * Shared freestanding C/C++ framing contract used by:
 *   - userland/apps/interop_elf_pe/elf_producer.c  (Linux ELF64 stdout -> pipe)
 *   - userland/apps/interop_elf_pe/pe_consumer.c   (Windows PE64 pipe -> stdin)
 *   - userland/apps/interop_elf_pe/pe_producer.c   (Windows PE64 stdout -> pipe)
 *   - userland/apps/interop_elf_pe/elf_consumer.c  (Linux ELF64 pipe -> stdin)
 *   - tests/host/test_pe_elf_interop_contract.cpp  (hosted ASan+UBSan contract)
 *
 * Wire layout:
 *   [header_line]     ASCII magic line ending in '\n' (40 B L2W / 39 B W2L)
 *   [payload]         5120 bytes (20 x 256 B) of deterministic 8-bit binary data
 *                     (> 4096-byte kernel pipe ring, proving wraparound & blocking)
 *   [trailer_hash]    8-byte little-endian FNV-1a 64-bit hash of header || payload
 *   [trailer_len]     4-byte little-endian byte count of header || payload
 *
 * Strictly freestanding: no libc, no Win32 headers, no Linux headers, no kernel
 * headers.
 */
#ifndef DUETOS_INTEROP_PROTOCOL_H
#define DUETOS_INTEROP_PROTOCOL_H

#define DUETOS_INTEROP_DIR_L2W 0u
#define DUETOS_INTEROP_DIR_W2L 1u

#define DUETOS_INTEROP_L2W_HEADER "DUETOS-INTEROP-L2W:hello-from-linux-elf\n"
#define DUETOS_INTEROP_L2W_HEADER_LEN 40u

#define DUETOS_INTEROP_W2L_HEADER "DUETOS-INTEROP-W2L:hello-from-win32-pe\n"
#define DUETOS_INTEROP_W2L_HEADER_LEN 39u

#define DUETOS_INTEROP_PAYLOAD_CHUNKS 20u
#define DUETOS_INTEROP_PAYLOAD_CHUNK_BYTES 256u
#define DUETOS_INTEROP_PAYLOAD_BYTES (DUETOS_INTEROP_PAYLOAD_CHUNKS * DUETOS_INTEROP_PAYLOAD_CHUNK_BYTES)
#define DUETOS_INTEROP_TRAILER_BYTES 12u

#define DUETOS_INTEROP_FNV_OFFSET_BASIS 0xCBF29CE484222325ULL
#define DUETOS_INTEROP_FNV_PRIME 0x00000100000001B3ULL

static inline unsigned int duetos_interop_header_len(unsigned int dir)
{
    return (dir == DUETOS_INTEROP_DIR_L2W) ? DUETOS_INTEROP_L2W_HEADER_LEN : DUETOS_INTEROP_W2L_HEADER_LEN;
}

static inline const char* duetos_interop_header_str(unsigned int dir)
{
    return (dir == DUETOS_INTEROP_DIR_L2W) ? DUETOS_INTEROP_L2W_HEADER : DUETOS_INTEROP_W2L_HEADER;
}

static inline unsigned int duetos_interop_body_len(unsigned int dir)
{
    return duetos_interop_header_len(dir) + DUETOS_INTEROP_PAYLOAD_BYTES;
}

static inline unsigned int duetos_interop_total_len(unsigned int dir)
{
    return duetos_interop_body_len(dir) + DUETOS_INTEROP_TRAILER_BYTES;
}

static inline unsigned char duetos_interop_payload_byte(unsigned int dir, unsigned int payload_index)
{
    if (dir == DUETOS_INTEROP_DIR_L2W)
    {
        return (unsigned char)(((payload_index * 31u) + 0x5Au) & 0xFFu);
    }
    return (unsigned char)(((payload_index * 37u) + 0xA3u) & 0xFFu);
}

static inline unsigned char duetos_interop_body_byte(unsigned int dir, unsigned int offset)
{
    const unsigned int hdr_len = duetos_interop_header_len(dir);
    if (offset < hdr_len)
    {
        return (unsigned char)(duetos_interop_header_str(dir)[offset]);
    }
    return duetos_interop_payload_byte(dir, offset - hdr_len);
}

static inline unsigned long long duetos_interop_fnv1a_step(unsigned long long hash, unsigned char byte)
{
    hash ^= (unsigned long long)byte;
    hash *= DUETOS_INTEROP_FNV_PRIME;
    return hash;
}

static inline unsigned long long duetos_interop_compute_body_hash(unsigned int dir)
{
    const unsigned int body_len = duetos_interop_body_len(dir);
    unsigned long long hash = DUETOS_INTEROP_FNV_OFFSET_BASIS;
    unsigned int i = 0;
    for (i = 0; i < body_len; ++i)
    {
        hash = duetos_interop_fnv1a_step(hash, duetos_interop_body_byte(dir, i));
    }
    return hash;
}

static inline unsigned char duetos_interop_wire_byte(unsigned int dir, unsigned long long body_hash,
                                                     unsigned int offset)
{
    const unsigned int body_len = duetos_interop_body_len(dir);
    if (offset < body_len)
    {
        return duetos_interop_body_byte(dir, offset);
    }
    const unsigned int t = offset - body_len;
    if (t < 8u)
    {
        return (unsigned char)((body_hash >> (t * 8u)) & 0xFFULL);
    }
    if (t < 12u)
    {
        return (unsigned char)((body_len >> ((t - 8u) * 8u)) & 0xFFu);
    }
    return 0u;
}

static inline unsigned int duetos_interop_fill_chunk(unsigned int dir, unsigned long long body_hash,
                                                     unsigned int offset, unsigned char* dst, unsigned int max_len)
{
    const unsigned int total = duetos_interop_total_len(dir);
    if (offset >= total || max_len == 0u)
    {
        return 0u;
    }
    unsigned int count = total - offset;
    if (count > max_len)
    {
        count = max_len;
    }
    unsigned int i = 0;
    for (i = 0; i < count; ++i)
    {
        dst[i] = duetos_interop_wire_byte(dir, body_hash, offset + i);
    }
    return count;
}

typedef struct DuetosInteropVerifier
{
    unsigned int dir;
    unsigned int header_len;
    unsigned int body_len;
    unsigned int total_len;
    unsigned int bytes_seen;
    unsigned int mismatch;
    unsigned long long fnv_hash;
    unsigned char trailer[DUETOS_INTEROP_TRAILER_BYTES];
} DuetosInteropVerifier;

static inline void duetos_interop_verifier_init(DuetosInteropVerifier* v, unsigned int dir)
{
    unsigned int i = 0;
    v->dir = dir;
    v->header_len = duetos_interop_header_len(dir);
    v->body_len = duetos_interop_body_len(dir);
    v->total_len = duetos_interop_total_len(dir);
    v->bytes_seen = 0u;
    v->mismatch = 0u;
    v->fnv_hash = DUETOS_INTEROP_FNV_OFFSET_BASIS;
    for (i = 0; i < DUETOS_INTEROP_TRAILER_BYTES; ++i)
    {
        v->trailer[i] = 0u;
    }
}

static inline void duetos_interop_verifier_feed(DuetosInteropVerifier* v, const unsigned char* data, unsigned int len)
{
    unsigned int i = 0;
    for (i = 0; i < len; ++i)
    {
        const unsigned char b = data[i];
        if (v->bytes_seen < v->body_len)
        {
            const unsigned char expected = duetos_interop_body_byte(v->dir, v->bytes_seen);
            if (b != expected)
            {
                v->mismatch = 1u;
            }
            v->fnv_hash = duetos_interop_fnv1a_step(v->fnv_hash, b);
            ++v->bytes_seen;
        }
        else if (v->bytes_seen < v->total_len)
        {
            v->trailer[v->bytes_seen - v->body_len] = b;
            ++v->bytes_seen;
        }
        else
        {
            v->mismatch = 1u;
            if (v->bytes_seen <= v->total_len)
            {
                ++v->bytes_seen;
            }
        }
    }
}

static inline int duetos_interop_verifier_finish(const DuetosInteropVerifier* v)
{
    if (v->mismatch != 0u || v->bytes_seen != v->total_len)
    {
        return 0;
    }
    unsigned long long trailer_hash = 0ULL;
    unsigned int i = 0;
    for (i = 0; i < 8u; ++i)
    {
        trailer_hash |= ((unsigned long long)v->trailer[i]) << (i * 8u);
    }
    unsigned int trailer_len = 0u;
    for (i = 0; i < 4u; ++i)
    {
        trailer_len |= ((unsigned int)v->trailer[8u + i]) << (i * 8u);
    }
    if (trailer_hash != v->fnv_hash || trailer_len != v->body_len)
    {
        return 0;
    }
    return 1;
}

#endif /* DUETOS_INTEROP_PROTOCOL_H */
