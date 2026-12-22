/*
 * userland/libs/common/duet_waveout.h
 *
 * The waveOut device behind winmm.dll (x64) and its PE32 twin winmm_32: open
 * handles, their queues of WAVEHDRs and the callbacks, on top of
 * duet_audio_engine.h.
 *
 * A header stays in its handle's queue (WHDR_INQUEUE, linked through the
 * driver-owned lpNext) until its last frame has left the kernel's ring. Then
 * WHDR_DONE is set and WOM_DONE delivered on the engine thread, outside the
 * lock, so the callback may write the next buffer. waveOutOpen, waveOutReset
 * and waveOutClose deliver their messages on the calling thread before they
 * return. Everything in g_duet_wo is guarded by duet_ae_lock.
 */

#ifndef DUETOS_COMMON_DUET_WAVEOUT_H
#define DUETOS_COMMON_DUET_WAVEOUT_H

#include "duet_audio_engine.h"

/* WAVEHDR of mmsystem.h: 48 bytes on x64, 32 on x86. */
typedef struct DuetWaveHdr
{
    char* data;
    DuetAeU32 length;
    DuetAeU32 recorded;
    DuetAePtr user;
    DuetAeU32 flags;
    DuetAeU32 loops;
    struct DuetWaveHdr* next; /* driver-owned: the header behind this one */
    DuetAePtr reserved;       /* driver-owned: low 32 bits of the engine time it ends at */
} DuetWaveHdr;
_Static_assert(sizeof(DuetWaveHdr) == (sizeof(void*) == 8 ? 48 : 32), "WAVEHDR size");

#define DUET_WHDR_DONE 0x01u
#define DUET_WHDR_PREPARED 0x02u
#define DUET_WHDR_BEGINLOOP 0x04u
#define DUET_WHDR_ENDLOOP 0x08u
#define DUET_WHDR_INQUEUE 0x10u

#define DUET_MMERR_OK 0u
#define DUET_MMERR_BADDEVICEID 2u
#define DUET_MMERR_ALLOCATED 4u
#define DUET_MMERR_INVALHANDLE 5u
#define DUET_MMERR_NODRIVER 6u
#define DUET_MMERR_NOMEM 7u
#define DUET_MMERR_INVALFLAG 10u
#define DUET_MMERR_INVALPARAM 11u
#define DUET_WAVERR_BADFORMAT 32u
#define DUET_WAVERR_STILLPLAYING 33u
#define DUET_WAVERR_UNPREPARED 34u

#define DUET_WAVE_FORMAT_QUERY 0x1u
#define DUET_CALLBACK_TYPEMASK 0x70000u
#define DUET_CALLBACK_WINDOW 0x10000u
#define DUET_CALLBACK_THREAD 0x20000u
#define DUET_CALLBACK_FUNCTION 0x30000u
#define DUET_CALLBACK_EVENT 0x50000u

#define DUET_WOM_OPEN 0x3BBu
#define DUET_WOM_CLOSE 0x3BCu
#define DUET_WOM_DONE 0x3BDu

#define DUET_WO_STREAMS 16u
#define DUET_WO_HANDLE_BASE 0x0A1A0000u /* | generation << 8 | slot + 1 */

typedef void(DUET_AE_CALLBACK* DuetWaveOutProc)(DuetAePtr hwo, DuetAeU32 msg, DuetAePtr instance, DuetAePtr p1,
                                                DuetAePtr p2);

typedef struct DuetWaveOut
{
    int open;
    int paused;
    DuetAeU32 generation;
    DuetAeU32 fmt, ch, rate, align;
    DuetAeU32 callback_type;
    DuetAePtr callback;
    DuetAePtr instance;
    DuetWaveHdr* head; /* oldest header not reported done */
    DuetWaveHdr* tail;
    DuetWaveHdr* cur; /* next header to mix; NULL = everything queued is mixed */
    DuetAeU32 cur_frame;
    DuetAeU32 loops_left;
    DuetAudioStreamState resample;
    DuetAeU32 frames_mixed; /* source frames taken since open / reset */
    DuetAeU64 end;          /* engine time at which the last of them has been heard */
} DuetWaveOut;

static DuetWaveOut g_duet_wo[DUET_WO_STREAMS];
static DuetAeU32 g_duet_wo_volume = 0xFFFFFFFFu; /* the device's: low 16 = L, high 16 = R */

static DuetAePtr duet_wo_handle(DuetAeU32 slot)
{
    return (DuetAePtr)(DUET_WO_HANDLE_BASE | (g_duet_wo[slot].generation & 0xFFu) << 8 | (slot + 1u));
}
/* Under the lock. NULL when the handle is not (or no longer) open. */
static DuetWaveOut* duet_wo_find(DuetAePtr h)
{
    const DuetAeU32 slot = (DuetAeU32)(h & 0xFFu) - 1u;
    if (slot >= DUET_WO_STREAMS || !g_duet_wo[slot].open || duet_wo_handle(slot) != h)
        return (DuetWaveOut*)0;
    return &g_duet_wo[slot];
}

/* No lock held: a function callback may call waveOut again. */
static void duet_wo_notify(DuetAeU32 type, DuetAePtr callback, DuetAePtr h, DuetAeU32 msg, DuetAePtr instance,
                           DuetWaveHdr* hdr)
{
    if (callback == 0)
        return;
    if (type == DUET_CALLBACK_FUNCTION)
        ((DuetWaveOutProc)callback)(h, msg, instance, (DuetAePtr)hdr, 0);
    else if (type == DUET_CALLBACK_EVENT)
        duet_ae_sys_event_set(callback);
    else if (type == DUET_CALLBACK_WINDOW)
        duet_ae_sys_post(callback, msg, h, (DuetAePtr)hdr);
    else if (type == DUET_CALLBACK_THREAD)
        duet_ae_sys_post(0x80000000u | callback, msg, h, (DuetAePtr)hdr); /* thread-message tag, as in user32.c */
}

static DuetAeU32 duet_ae_client_mix(short* block, DuetAeU32 frames, DuetAeU64 start)
{
    DuetAeU32 longest = 0u;
    duet_ae_lock();
    for (DuetAeU32 i = 0u; i < DUET_WO_STREAMS; ++i)
    {
        DuetWaveOut* s = &g_duet_wo[i];
        if (!s->open || s->paused || s->cur == (DuetWaveHdr*)0)
            continue;
        DuetAudioMixParams mp;
        duet_audio_params_init_default(&mp);
        mp.src_format = s->fmt;
        mp.src_channels = s->ch;
        mp.src_sample_rate = s->rate;
        mp.use_matrix = 1;
        mp.matrix_q15[0] = duet_audio_u16vol_to_q15(g_duet_wo_volume & 0xFFFFu);
        mp.matrix_q15[s->ch == 1u ? 1u : s->ch + 1u] = duet_audio_u16vol_to_q15(g_duet_wo_volume >> 16);

        DuetAeU32 at = 0u;
        while (at < frames && s->cur != (DuetWaveHdr*)0)
        {
            DuetWaveHdr* hdr = s->cur;
            const DuetAeU32 total = hdr->data ? hdr->length / s->align : 0u;
            if (s->cur_frame < total)
            {
                DuetAeU32 used = 0u;
                at += duet_audio_stream_mix(&s->resample, hdr->data + (DuetAePtr)s->cur_frame * s->align,
                                            total - s->cur_frame, &used, &mp, block + at * 2u, frames - at, 1);
                s->cur_frame += used;
                s->frames_mixed += used;
                continue;
            }
            // GAP: a loop from a WHDR_BEGINLOOP header to a later WHDR_ENDLOOP header plays once -- revisit when a program queues one; a header with both flags repeats.
            if (total != 0u && (hdr->flags & DUET_WHDR_BEGINLOOP) != 0u && (hdr->flags & DUET_WHDR_ENDLOOP) != 0u &&
                s->loops_left > 1u)
            {
                --s->loops_left;
                s->cur_frame = 0u;
                continue;
            }
            hdr->reserved = (DuetAePtr)(DuetAeU32)(start + at);
            s->cur = hdr->next;
            s->cur_frame = 0u;
            s->loops_left = s->cur ? s->cur->loops : 0u;
        }
        if (at != 0u)
            s->end = start + at;
        if (at > longest)
            longest = at;
    }
    duet_ae_unlock();
    return longest;
}

static int duet_ae_client_service(DuetAeU64 played)
{
    int waiting = 0;
    for (DuetAeU32 i = 0u; i < DUET_WO_STREAMS; ++i)
    {
        DuetWaveOut* s = &g_duet_wo[i];
        for (;;)
        {
            duet_ae_lock();
            DuetWaveHdr* hdr = s->open ? s->head : (DuetWaveHdr*)0;
            if (hdr == (DuetWaveHdr*)0 || hdr == s->cur || (int)((DuetAeU32)played - (DuetAeU32)hdr->reserved) < 0)
            {
                waiting |= hdr != (DuetWaveHdr*)0 && !s->paused;
                duet_ae_unlock();
                break;
            }
            const DuetAePtr h = duet_wo_handle(i);
            const DuetAeU32 type = s->callback_type;
            const DuetAePtr callback = s->callback;
            const DuetAePtr instance = s->instance;
            s->head = hdr->next;
            if (s->head == (DuetWaveHdr*)0)
                s->tail = (DuetWaveHdr*)0;
            /* From here on the header is the program's again (it may free it). */
            __atomic_store_n(&hdr->flags, (hdr->flags & ~DUET_WHDR_INQUEUE) | DUET_WHDR_DONE, __ATOMIC_RELEASE);
            duet_ae_unlock();
            duet_wo_notify(type, callback, h, DUET_WOM_DONE, instance, hdr);
        }
    }
    return waiting;
}

static DuetAeU32 duet_wo_device_count(void)
{
    const long long n = duet_ae_sys_info(0u);
    return n > 0 ? (DuetAeU32)n : 0u;
}

/* PCM or IEEE float with a sample size, channel count and rate the mixer takes. */
static int duet_wo_format_ok(const unsigned char* w)
{
    DuetAeU32 tag = (DuetAeU32)w[0] | (DuetAeU32)w[1] << 8;
    const DuetAeU32 ch = (DuetAeU32)w[2] | (DuetAeU32)w[3] << 8;
    const DuetAeU32 rate =
        (DuetAeU32)w[4] | (DuetAeU32)w[5] << 8 | (DuetAeU32)w[6] << 16 | (DuetAeU32)w[7] << 24;
    const DuetAeU32 bits = (DuetAeU32)w[14] | (DuetAeU32)w[15] << 8;
    if (tag == 0xFFFEu)
        tag = (DuetAeU32)w[24] | (DuetAeU32)w[25] << 8;
    if (ch < 1u || ch > DUET_AUDIO_MAX_CHANNELS || rate < 4000u || rate > 192000u)
        return 0;
    if (tag == 3u)
        return bits == 32u;
    return tag == 1u && (bits == 8u || bits == 16u || bits == 24u || bits == 32u);
}

static DuetAeU32 duet_wo_open(DuetAePtr* out, DuetAeU32 device, const void* fmt, DuetAePtr callback,
                              DuetAePtr instance, DuetAeU32 flags)
{
    const DuetAeU32 type = flags & DUET_CALLBACK_TYPEMASK;
    const DuetAeU32 devices = duet_wo_device_count();
    if (out && (flags & DUET_WAVE_FORMAT_QUERY) == 0u)
        *out = 0;
    if (devices == 0u)
        return DUET_MMERR_NODRIVER;
    if (device != 0xFFFFFFFFu /* WAVE_MAPPER */ && device >= devices)
        return DUET_MMERR_BADDEVICEID;
    if (fmt == (const void*)0)
        return DUET_MMERR_INVALPARAM;
    if (!duet_wo_format_ok((const unsigned char*)fmt))
        return DUET_WAVERR_BADFORMAT;
    if ((flags & DUET_WAVE_FORMAT_QUERY) != 0u)
        return DUET_MMERR_OK; /* a question about the format: nothing is opened */
    if (out == (DuetAePtr*)0)
        return DUET_MMERR_INVALPARAM;
    if (type != 0u && type != DUET_CALLBACK_WINDOW && type != DUET_CALLBACK_THREAD && type != DUET_CALLBACK_FUNCTION &&
        type != DUET_CALLBACK_EVENT)
        return DUET_MMERR_INVALFLAG;
    if (!duet_ae_acquire())
        return DUET_MMERR_NOMEM; /* no thread to play it: fail instead of a dead handle */

    DuetAePtr h = 0;
    duet_ae_lock();
    for (DuetAeU32 i = 0u; i < DUET_WO_STREAMS; ++i)
    {
        DuetWaveOut* s = &g_duet_wo[i];
        if (s->open)
            continue;
        DuetAeU32 bits = 0u;
        (void)duet_audio_parse_waveformat(fmt, &s->fmt, &s->ch, &s->rate, &bits, &s->align);
        ++s->generation;
        s->paused = 0;
        s->callback_type = type;
        s->callback = callback;
        s->instance = instance;
        s->head = s->tail = s->cur = (DuetWaveHdr*)0;
        s->cur_frame = 0u;
        s->loops_left = 0u;
        duet_audio_stream_reset(&s->resample);
        s->frames_mixed = 0u;
        s->end = 0u;
        s->open = 1;
        h = duet_wo_handle(i);
        break;
    }
    duet_ae_unlock();
    if (h == 0)
    {
        duet_ae_release();
        return DUET_MMERR_ALLOCATED;
    }
    *out = h;
    duet_wo_notify(type, callback, h, DUET_WOM_OPEN, instance, (DuetWaveHdr*)0);
    return DUET_MMERR_OK;
}

static DuetAeU32 duet_wo_close(DuetAePtr h)
{
    duet_ae_lock();
    DuetWaveOut* s = duet_wo_find(h);
    if (s == (DuetWaveOut*)0 || s->head != (DuetWaveHdr*)0)
    {
        duet_ae_unlock();
        return s == (DuetWaveOut*)0 ? DUET_MMERR_INVALHANDLE : DUET_WAVERR_STILLPLAYING;
    }
    const DuetAeU32 type = s->callback_type;
    const DuetAePtr callback = s->callback;
    const DuetAePtr instance = s->instance;
    s->open = 0;
    duet_ae_unlock();
    duet_ae_quiesce(); /* the last WOM_DONE has returned before WOM_CLOSE */
    duet_wo_notify(type, callback, h, DUET_WOM_CLOSE, instance, (DuetWaveHdr*)0);
    duet_ae_release();
    return DUET_MMERR_OK;
}

static DuetAeU32 duet_wo_prepare(DuetAePtr h, DuetWaveHdr* hdr, DuetAeU32 size)
{
    if (hdr == (DuetWaveHdr*)0 || size < sizeof(DuetWaveHdr))
        return DUET_MMERR_INVALPARAM;
    duet_ae_lock();
    const int known = duet_wo_find(h) != (DuetWaveOut*)0;
    if (known && (hdr->flags & DUET_WHDR_PREPARED) == 0u)
        hdr->flags = (hdr->flags & ~(DUET_WHDR_DONE | DUET_WHDR_INQUEUE)) | DUET_WHDR_PREPARED;
    duet_ae_unlock();
    return known ? DUET_MMERR_OK : DUET_MMERR_INVALHANDLE;
}

static DuetAeU32 duet_wo_unprepare(DuetAePtr h, DuetWaveHdr* hdr, DuetAeU32 size)
{
    if (hdr == (DuetWaveHdr*)0 || size < sizeof(DuetWaveHdr))
        return DUET_MMERR_INVALPARAM;
    DuetAeU32 rc = DUET_MMERR_OK;
    duet_ae_lock();
    if (duet_wo_find(h) == (DuetWaveOut*)0)
        rc = DUET_MMERR_INVALHANDLE;
    else if ((hdr->flags & DUET_WHDR_INQUEUE) != 0u)
        rc = DUET_WAVERR_STILLPLAYING;
    else
        hdr->flags &= ~DUET_WHDR_PREPARED;
    duet_ae_unlock();
    return rc;
}

static DuetAeU32 duet_wo_write(DuetAePtr h, DuetWaveHdr* hdr, DuetAeU32 size)
{
    if (hdr == (DuetWaveHdr*)0 || size < sizeof(DuetWaveHdr))
        return DUET_MMERR_INVALPARAM;
    DuetAeU32 rc = DUET_MMERR_OK;
    duet_ae_lock();
    DuetWaveOut* s = duet_wo_find(h);
    if (s == (DuetWaveOut*)0)
        rc = DUET_MMERR_INVALHANDLE;
    else if ((hdr->flags & DUET_WHDR_PREPARED) == 0u)
        rc = DUET_WAVERR_UNPREPARED;
    else if ((hdr->flags & DUET_WHDR_INQUEUE) != 0u)
        rc = DUET_WAVERR_STILLPLAYING;
    if (rc == DUET_MMERR_OK)
    {
        hdr->flags = (hdr->flags & ~DUET_WHDR_DONE) | DUET_WHDR_INQUEUE;
        hdr->next = (DuetWaveHdr*)0;
        if (s->tail)
            s->tail->next = hdr;
        else
            s->head = hdr;
        s->tail = hdr;
        if (s->cur == (DuetWaveHdr*)0)
        {
            s->cur = hdr;
            s->cur_frame = 0u;
            s->loops_left = hdr->loops;
        }
    }
    duet_ae_unlock();
    if (rc == DUET_MMERR_OK)
        duet_ae_kick();
    return rc;
}

/* What is already in the kernel's ring (up to 50 ms) still sounds. */
static DuetAeU32 duet_wo_reset(DuetAePtr h)
{
    duet_ae_lock();
    DuetWaveOut* s = duet_wo_find(h);
    if (s == (DuetWaveOut*)0)
    {
        duet_ae_unlock();
        return DUET_MMERR_INVALHANDLE;
    }
    const DuetAeU32 type = s->callback_type;
    const DuetAePtr callback = s->callback;
    const DuetAePtr instance = s->instance;
    DuetWaveHdr* hdr = s->head;
    s->head = s->tail = s->cur = (DuetWaveHdr*)0;
    s->cur_frame = 0u;
    s->paused = 0;
    duet_audio_stream_reset(&s->resample);
    s->frames_mixed = 0u;
    s->end = 0u;
    duet_ae_unlock();
    while (hdr != (DuetWaveHdr*)0)
    {
        DuetWaveHdr* next = hdr->next;
        __atomic_store_n(&hdr->flags, (hdr->flags & ~DUET_WHDR_INQUEUE) | DUET_WHDR_DONE, __ATOMIC_RELEASE);
        duet_wo_notify(type, callback, h, DUET_WOM_DONE, instance, hdr);
        hdr = next;
    }
    return DUET_MMERR_OK;
}

static DuetAeU32 duet_wo_pause(DuetAePtr h, int paused)
{
    duet_ae_lock();
    DuetWaveOut* s = duet_wo_find(h);
    if (s != (DuetWaveOut*)0)
        s->paused = paused;
    duet_ae_unlock();
    if (s == (DuetWaveOut*)0)
        return DUET_MMERR_INVALHANDLE;
    duet_ae_kick();
    return DUET_MMERR_OK;
}

/* MMTIME: wType, then the value. TIME_MS / TIME_SAMPLES / TIME_BYTES in the
 * stream's own format; any other type is answered in bytes, as documented. */
static DuetAeU32 duet_wo_position(DuetAePtr h, DuetAeU32* mmt, DuetAeU32 size)
{
    if (mmt == (DuetAeU32*)0 || size < 8u)
        return DUET_MMERR_INVALPARAM;
    duet_ae_lock();
    const DuetWaveOut* s = duet_wo_find(h);
    if (s == (const DuetWaveOut*)0)
    {
        duet_ae_unlock();
        return DUET_MMERR_INVALHANDLE;
    }
    DuetAeU32 frames = s->frames_mixed;
    const DuetAeU32 rate = s->rate;
    const DuetAeU32 align = s->align;
    if (s->end > g_duet_ae.played)
    {
        /* At most a ring and a block ahead: the product fits 32 bits. */
        const DuetAeU32 unheard = (DuetAeU32)(s->end - g_duet_ae.played) * (rate / 100u) / 480u;
        frames -= unheard < frames ? unheard : frames;
    }
    duet_ae_unlock();
    if (mmt[0] == 1u /* TIME_MS */)
    {
        mmt[1] = frames / rate * 1000u + frames % rate * 1000u / rate;
    }
    else if (mmt[0] == 2u /* TIME_SAMPLES */)
    {
        mmt[1] = frames;
    }
    else
    {
        mmt[0] = 4u; /* TIME_BYTES */
        mmt[1] = frames * align;
    }
    return DUET_MMERR_OK;
}

#endif /* DUETOS_COMMON_DUET_WAVEOUT_H */
