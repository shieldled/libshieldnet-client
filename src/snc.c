/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * One I/O thread per context drives every device. Everything below the public calls runs
 * under ctx->mu except poll() and the user callbacks, so the loop is the only caller of
 * sn_client_* and a blocked caller's request is never touched after it completes.
 */
#include "snc_proto.h"
#ifdef SNC_TESTING
#include "snc_test.h"
#endif
#include "disc.h"
#include "plat.h"

#include "shieldnet/command.h"
#include "shieldnet/command_encode.h"
#include "shieldnet/response_decode.h"
#include "shieldnet/sn_app_frame.h"
#include "shieldnet/sn_pts.h"
#include "shieldnet/sn_source.h"

#include <sodium.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef SNC_TESTING
#include <time.h>
#endif

#define APP_BUF            (SN_CS_MSG_MAX + 64)
#define CARRY_BUF          (2 * (APP_BUF + 20))
/* Per device: four app buffers, the carry buffer, the compress buffer, and the two frame
 * buffers of the mailbox (one the pushers fill, one the loop sends from). */
#define FRAME_OFF          (4u * APP_BUF + CARRY_BUF + SN_CLIENT_COMPRESS_BUF_MIN)
#define DEV_BUF_LEN        (FRAME_OFF + 2u * APP_BUF)
/* The largest typed reply kept. A longer reply keeps its first SNC_MAX_TYPED_REPLY bytes
 * (sled 7.3 rule 1, 7.6 rule 3). */
/* Longer than any handshake attempt can last (transport 10.3): three INITs at up to
 * INIT_RETRY_MS + 20 % jitter, the FINISH phase, and the wait for the first PUSH's
 * acknowledgement, plus 500 ms for the DEVICE_INFO reply and timer granularity. The
 * attempt's own outcome is what the caller sees. */
#define DEFAULT_CONNECT_MS (SN_INIT_TRANSMISSIONS * SN_INIT_RETRY_MS * 6u / 5u + \
                            SN_FINISH_PHASE_MS + SN_PUSH_ACK_TIMEOUT_MS + 500u)
#define POLL_MS            10
/* Datagrams read per pass, at most. The client reads until the socket is empty before
 * it ticks (transport 10.3 rule 4), so discarded datagrams cannot crowd out a valid
 * one. With a default receive buffer the socket empties well before the bound; on a
 * host with a larger buffer, under a flood, the rest waits for the next pass. The
 * bound stops a flood from holding the loop (and every other device) for ever. */
#define RECV_BATCH         4096
#define NTP_SEND_MS        2000 /* snc_set_ntp_server has no timeout argument */

/* Set while a user callback runs on any context's loop thread. */
static _Thread_local int in_cb;

enum { DEV_CONNECTING, DEV_ESTABLISHED, DEV_ENDED };

/* One blocking request. It lives on the caller's stack and is linked into its device's
 * queue (or is dev->cur) until it completes; completion unlinks it, sets done and
 * signals cv, all under ctx->mu, after which the loop must not touch it. */
typedef struct snc_req snc_req;
enum { ROUTE_PLAIN, ROUTE_PAD, ROUTE_COMPRESS };

/* The matching ACK, copied out so the caller can read it after the request completes. */
typedef struct {
    int      have;
    uint8_t  kind, status;
    uint64_t num;
    uint16_t detail_len;
    uint8_t  detail[SNC_ACK_DETAIL_MAX];
} ack_cap;

struct snc_req {
    snc_req        *next;
    uint8_t         kind;
    const uint8_t  *body;
    size_t          len;
    int             route;       /* ROUTE_* */
    int             no_reply;    /* complete once the send is accepted */
    uint8_t         expect_kind; /* 0: none */
    snc_reply_fn    on_typed;    /* run on the loop thread, no lock held */
    void           *on_typed_ud;
    int             cut_ok;      /* a cut typed reply is acceptable: the library decodes it by a known prefix */
    int             deliver_ready; /* the typed reply is kept and on_typed has not run */
    int             delivering;    /* on_typed is running: nobody else may complete this */
    int             late_err;      /* a failure that arrived while on_typed ran */
    ack_cap         ack;
    uint64_t        deadline;    /* ctx clock, ms */
    uint64_t        tx_num;      /* MessageNum of the sent request; 0 until sent */
    int             sent;
    int             done;
    int             result;
    unsigned        gen;         /* nonzero: send only if d->gen still equals it (the session the checks ran against) */
    plat_cond      *cv;
};

struct snc_ctx {
    plat_mutex   *mu;
    plat_cond    *cv;   /* loop started; a device was reaped */
    plat_wake     wake;
    plat_thread  *thr;
    plat_tid      loop_tid;
    int           started, stopping, dead;
    int           detached;  /* freed by the loop thread itself once it has torn down */
    plat_pollbuf  pb;
    snc_device   *devs;
    plat_sock    *socks; /* loop-only poll set */
    int          *readable;
    size_t        socks_cap;
    _Atomic int64_t clk_off_ms;
    _Atomic int     real_pinned; /* SNC_TESTING: snc_test_set_real_ns pins real_ns */
    _Atomic int64_t real_pin_ns;
    /* Discovery: one browse at a time. The caller installs dj and waits for dj_done; the
     * loop pumps it, frees it and sets dj_done. dj_cb, dj_ud and dj_deadline are the
     * caller's, read by the loop only after it saw dj. */
    snc_disc     *dj;
    int           dj_busy, dj_done, dj_res;
    snc_found_fn  dj_cb;
    void         *dj_ud;
    uint64_t      dj_deadline;
#ifdef SNC_TESTING
    plat_sock     td_socks[8];  /* snc_test_discover_socks: used by the next browse */
    char          td_names[8][64];
    size_t        td_n;
    int           td_queries;
    uint16_t      td_port;
    disc_stats    td_stats;  /* the last finished browse */
    int           skip_src_check;
    sn_prefix     test_prefix[4];
    size_t        test_prefix_n;
    int           test_prefix_set;
    uint32_t      exit_delay_ms;
    uint32_t      pump_delay_ms;
    void        (*before_call)(void *); /* snc_test_before_call: runs once, then clears */
    void         *before_call_ud;
    unsigned      before_call_skip;
#endif
};

struct snc_device {
    snc_ctx      *ctx;
    snc_device   *next;
    uint8_t       device_id[8];
    uint8_t       ip[4];        /* the device's address, port and the connect flags, for */
    uint16_t      port;         /* snc_reconnect; constant */
    unsigned      flags;
    plat_sock     sock;         /* the loop's once the device is listed */
    sn_client     cl;
    uint8_t      *buf;
    int           state;
    int           exposed;      /* the first connect succeeded and the handle was returned */
    int           want_start;   /* the loop should begin a take-control */
    int           abort_client; /* the loop should end the current attempt */
    int           forced_end;   /* an sn_client_end_reason to apply, or 0 */
    int           closing;
    int           closed_fired;
    int          *closer_done;  /* the closing thread's flag, set when the device is reaped */
    int           inflight;     /* blocking calls from other threads */
    int           end_err;
    int           end_reason;   /* SNC_END_* */
    int           ev_dead;
    /* The frame mailbox. Everything between here and fgate_open is guarded by fmu, a lock
     * taken only for a few loads, stores and one memcpy: never ctx->mu, which the loop
     * holds for a whole pump, and never across a send. Lock order: ctx->mu before fmu.
     * fbuf[0] is the slot pushers fill; fbuf[1] is the loop's: it swaps them to take a
     * frame, so no pusher touches the bytes the loop is sealing. The slot counts as
     * occupied (SNC_EBUSY) from push until the send is accepted, staged or not. */
    plat_mutex   *fmu;
    int           f_err;     /* SNC_OK, or what snc_push_frame returns now */
    size_t        f_maxlen;  /* strips * leds * 4 */
    int           f_pixel;   /* fmu: the device advertised "pixel" */
    size_t        f_cap;     /* 28 + len must not exceed this */
    int           f_full;    /* a frame is queued: in fbuf[0], or fbuf[1] if f_staged */
    int           f_staged;  /* the frame is in fbuf[1] (a send got QUEUE_FULL) */
    uint8_t      *fbuf[2];
    size_t        f_len[2];
    int           fgate_open; /* ctx->mu: f_err is SNC_OK */
    _Atomic int   pushing;    /* snc_push_frame calls inside this device; reap waits */
    int           has_pts;      /* the full DEVICE_INFO lists "pts" (caps may be cut short) */
    unsigned      gen;          /* bumped by every accepted DEVICE_INFO (new session) */
#ifdef SNC_TESTING
    unsigned      qfull;
#endif
    unsigned      max_reads;    /* most datagrams read before one tick (test seam) */
    snc_req      *cur, *qhead, *qtail;
    uint8_t       typed[SNC_MAX_TYPED_REPLY];
    size_t        typed_len;
    int           typed_have;
    int           typed_cut; /* the kept reply is the first SNC_MAX_TYPED_REPLY bytes of a longer one */
    snc_device_info info;
    uint8_t       info_raw[SLED_DEVICE_INFO_MAX_BYTES];
    size_t        info_raw_len;
    snc_event_fn  cb;
    void         *cb_ud;
};

/* ---- clock ------------------------------------------------------------ */

static uint64_t ctx_mono_ms(snc_ctx *c)
{
    return plat_mono_ms() + (uint64_t)atomic_load(&c->clk_off_ms);
}

static int on_loop_thread(snc_ctx *c)
{
    return c->loop_tid == plat_thread_self();
}

/* True where blocking would deadlock: inside any callback, on any context. */
static int must_not_block(snc_ctx *c)
{
    return in_cb || on_loop_thread(c);
}

static int64_t ctx_real_ns(snc_ctx *c)
{
    if (atomic_load(&c->real_pinned)) return atomic_load(&c->real_pin_ns);
    return plat_real_ns() + atomic_load(&c->clk_off_ms) * INT64_C(1000000);
}

/* ---- frame mailbox ---------------------------------------------------- */

static void end_session(snc_device *d);

/* Refuse pushes with err and drop any queued frame. ctx->mu held. */
static void frame_gate(snc_device *d, int err)
{
    plat_mutex_lock(d->fmu);
    d->f_err = err;
    d->f_full = 0;
    d->f_staged = 0;
    plat_mutex_unlock(d->fmu);
    d->fgate_open = 0;
}

/* The session is established: accept pushes up to what DEVICE_INFO and the send queue
 * allow. Loop thread, ctx->mu held, client ESTABLISHED (max_app_body is 0 before ADMIT). */
static void frame_open(snc_device *d)
{
    size_t cap = sn_client_max_app_body(&d->cl);
    size_t env = d->info.envelope > 16 ? d->info.envelope - 16 : 0;
    if (env < cap) cap = env;
    if (cap > APP_BUF) cap = APP_BUF;
    plat_mutex_lock(d->fmu);
    d->f_pixel = d->info.has_pixel;
    d->f_maxlen = d->info.has_pixel ? (size_t)d->info.strips * d->info.leds * 4 : 0;
    d->f_cap = cap;
    d->f_full = 0;
    d->f_staged = 0;
    d->f_err = SNC_OK;
    plat_mutex_unlock(d->fmu);
    d->fgate_open = 1;
}

/* Send the queued frame, if any. Loop thread, ctx->mu held, ESTABLISHED. */
static void frame_drain(snc_device *d, uint32_t now32)
{
    plat_mutex_lock(d->fmu);
    if (!d->f_full) {
        plat_mutex_unlock(d->fmu);
        return;
    }
    if (!d->f_staged) {
        uint8_t *t = d->fbuf[0];
        d->fbuf[0] = d->fbuf[1];
        d->fbuf[1] = t;
        d->f_len[1] = d->f_len[0];
        d->f_staged = 1;
    }
    size_t len = d->f_len[1];
    plat_mutex_unlock(d->fmu); /* seal and send without it: pushers must not wait on that */
    int rc = sn_client_send_app_compressed(&d->cl, SLED_CMD_PIXEL_FRAME, d->fbuf[1], len, now32);
    if (rc == SN_CS_QUEUE_FULL) return; /* stays staged and is retried next iteration */
    if (rc != SN_CS_OK && sn_client_get_state(&d->cl) != SN_CLIENT_ESTABLISHED) {
        end_session(d); /* gates the mailbox */
        return;
    }
    /* Sent, or refused for a reason that retrying cannot fix: either way the slot frees. */
    plat_mutex_lock(d->fmu);
    d->f_full = 0;
    d->f_staged = 0;
    plat_mutex_unlock(d->fmu);
}

/* ---- requests (ctx->mu held) ------------------------------------------ */

_Static_assert(SNC_MAX_TYPED_REPLY == 10714u, "typed reply cap");
_Static_assert(SNC_DISCOVER_SERVICES_MAX == DISC_SERVICES_MAX, "one browse's service limit");
_Static_assert(offsetof(snc_status, ext) == offsetof(snc_status, output_enabled) + 2,
               "snc_status.ext keeps its offset (docs/abi.md)");
_Static_assert(offsetof(snc_status, brightness) == offsetof(snc_status, ext) + 44,
               "snc_status.brightness follows ext");
_Static_assert(offsetof(snc_status, target_fps) == offsetof(snc_status, brightness) + 1,
               "snc_status.target_fps follows brightness");
#if defined(__i386__)
_Static_assert(offsetof(snc_status, brightness) == 80, "snc_status.brightness keeps its offset (docs/abi.md)");
#else
_Static_assert(offsetof(snc_status, brightness) == 84, "snc_status.brightness keeps its offset (docs/abi.md)");
#endif
_Static_assert(DEFAULT_CONNECT_MS > SN_INIT_TRANSMISSIONS * SN_INIT_RETRY_MS * 6u / 5u
                                    + SN_FINISH_PHASE_MS + SN_PUSH_ACK_TIMEOUT_MS,
               "the default connect deadline outlasts any attempt");

static size_t pad_class(size_t len)
{
    size_t cls = SN_PAD_FLOOR;
    while (cls < len) cls <<= 1;
    return cls;
}

/* The size r's body will be sealed at under cap: a padded body is sealed at its class
 * when the class fits cap, and unpadded otherwise (sled 3.6; message layer 6.2). */
static size_t sealed_len(const snc_req *r, size_t cap)
{
    size_t sz = r->len;
    if (r->route == ROUTE_PAD && sz <= SN_PAD_MAX_CLASS) {
        size_t cls = pad_class(sz);
        if (cls <= cap) sz = cls;
    }
    return sz;
}
static int too_large(const snc_req *r, size_t cap) { return sealed_len(r, cap) > cap; }

static void req_complete(snc_device *d, snc_req *r, int res)
{
    if (r->delivering) { /* the loop finishes it when on_typed returns, with this error */
        if (res != SNC_ETIMEOUT && !r->late_err) r->late_err = res;
        return;
    }
    if (d->cur == r) {
        d->cur = NULL;
    } else {
        snc_req **pp = &d->qhead, *prev = NULL;
        while (*pp && *pp != r) {
            prev = *pp;
            pp = &prev->next;
        }
        if (*pp) {
            *pp = r->next;
            if (d->qtail == r) d->qtail = prev;
        }
    }
    r->result = res;
    r->done = 1;
    plat_cond_signal(r->cv);
}

static void fail_all(snc_device *d, int err)
{
    if (d->cur) req_complete(d, d->cur, err);
    while (d->qhead) req_complete(d, d->qhead, err);
}

static void req_enqueue(snc_device *d, snc_req *r)
{
    r->next = NULL;
    if (d->qtail) d->qtail->next = r;
    else d->qhead = r;
    d->qtail = r;
}

static void abandon_attempt(snc_device *d);

/* Wait for the loop to finish r, but no longer than its own deadline: a stalled loop
 * (a slow callback) must not hold the caller past it. On expiry the request is removed
 * (or detached if it is the one in flight, so a late ACK is ignored), and a connect
 * attempt it belonged to is abandoned. */
static void req_wait(snc_ctx *c, snc_device *d, snc_req *r)
{
    while (!r->done) {
        uint64_t now = ctx_mono_ms(c);
        if (now >= r->deadline && !r->delivering) {
            req_complete(d, r, SNC_ETIMEOUT);
            if (d->state == DEV_CONNECTING) abandon_attempt(d);
            break;
        }
        uint64_t left = now < r->deadline ? r->deadline - now : 100;
        plat_cond_timedwait(r->cv, c->mu, left < 100 ? left : 100);
    }
}

/* ---- inbound application messages (loop thread, mu held) -------------- */

/* Accept the DEVICE_INFO kept for the connect request. */
static int accept_device_info(snc_device *d)
{
    sled_geometry_t g;
    if (d->typed_len > sizeof d->info_raw) return SNC_EPROTO;
    if (!sled_decode_geometry(d->typed, d->typed_len, &g)) return SNC_EPROTO;
    snc_device_info *i = &d->info;
    memset(i, 0, sizeof *i);
    i->struct_size = sizeof *i;
    i->envelope = g.envelope;
    i->strips = (uint16_t)g.strips;
    i->leds = (uint16_t)g.leds;
    i->bpp = g.bpp;
    size_t off = 0, n = 0;
    int full = 0;
    sled_device_info_field_t f;
    d->has_pts = 0;
    while (sled_device_info_next(d->typed, d->typed_len, &off, &f)) {
        int pts = sled_device_info_name_is(&f, "pts");
        int pix = sled_device_info_name_is(&f, "pixel");
        if (pts) d->has_pts = i->has_pts = 1;
        if (pix) i->has_pixel = 1;
        if (f.value_len != 0 && !pts && !pix)
            continue; /* a capability is an empty-valued field, or one the spec names */
        size_t need = f.name_len + (n ? 1u : 0u);
        if (full || n + need >= sizeof i->caps) {
            full = 1; /* the public copy is cut short; keep scanning for the flags */
            continue;
        }
        if (n) i->caps[n++] = ',';
        memcpy(i->caps + n, f.name, f.name_len);
        n += f.name_len;
    }
    i->caps_truncated = (uint8_t)full;
    memcpy(d->info_raw, d->typed, d->typed_len);
    d->info_raw_len = d->typed_len;
    d->state = DEV_ESTABLISHED;
    d->exposed = 1;
    d->gen++;
    return SNC_OK;
}

static void ack_matched(snc_device *d, snc_req *r, const sled_ack_t *a)
{
    int connecting = d->state == DEV_CONNECTING;
    int res = SNC_OK;
    if (!connecting) {
        r->ack.have = 1;
        r->ack.kind = a->orig_kind;
        r->ack.status = a->status;
        r->ack.num = a->orig_message_num;
        r->ack.detail_len = a->detail_len < SNC_ACK_DETAIL_MAX ? a->detail_len : SNC_ACK_DETAIL_MAX;
        if (r->ack.detail_len) memcpy(r->ack.detail, a->detail, r->ack.detail_len);
    }
    if (a->status != SLED_ACK_OK) res = SNC_EDEVICE;
    else if (r->expect_kind && (!d->typed_have || (d->typed_cut && !r->cut_ok))) res = SNC_EPROTO;
    else if (connecting) res = accept_device_info(d);
    else if (r->expect_kind && r->on_typed) {
        r->deliver_ready = 1; /* completed by deliver_typed, after on_typed ran */
        return;
    }
    if (connecting && res != SNC_OK) d->abort_client = 1;
    req_complete(d, r, res);
}

/* Keep the latest typed reply of the awaited kind and finish the request on the ACK
 * that carries its MessageNum. Other ACKs are skipped and do not discard the kept
 * reply (spec, Query framing); send_cur clears it when the next request is sent. */
static void on_app(void *p, uint32_t message_type, const uint8_t *body, size_t len)
{
    snc_device *d = p;
    uint8_t kind = (uint8_t)message_type; /* the kind is the low byte */
    snc_req *r = d->cur;
    if (r && r->deliver_ready) return; /* this request is answered; nothing else counts */
    if (kind != SLED_RESP_ACK) {
        if (r && r->expect_kind && r->expect_kind == kind) {
            d->typed_have = 1;
            d->typed_cut = len > SNC_MAX_TYPED_REPLY;
            d->typed_len = d->typed_cut ? SNC_MAX_TYPED_REPLY : len;
            memcpy(d->typed, body, d->typed_len);
        }
        return;
    }
    sled_ack_t a;
    if (!sled_decode_ack(body, len, &a)) return;
    /* The promoting message is #1 (sn_client.h); it is sealed at ADMIT, after this
     * request was created, so its number is read when its answer arrives. */
    if (r && d->state == DEV_CONNECTING && !r->tx_num) r->tx_num = sn_client_last_tx_num(&d->cl);
    if (r && r->tx_num && a.orig_message_num == r->tx_num) ack_matched(d, r, &a);
}

static void dev_send(void *p, const uint8_t *dg, size_t len)
{
    snc_device *d = p;
    (void)plat_send(d->sock, dg, len);
}

/* ---- session lifecycle (loop thread, mu held) ------------------------- */

static int end_reason_to_snc(int why)
{
    switch (why) {
    case SN_CLIENT_END_DEAD:          return SNC_END_LIVENESS;
    case SN_CLIENT_END_DESYNC:        return SNC_END_DESYNC;
    case SN_CLIENT_END_BROKEN:        return SNC_END_BROKEN;
    case SN_CLIENT_END_SEQ_EXHAUSTED: return SNC_END_SEQ_EXHAUSTED;
    default:                          return SNC_END_INTERNAL;
    }
}

/* The client left ESTABLISHED (or a test forced it): apply the session-end rule. */
static void end_session(snc_device *d)
{
    int why = d->forced_end ? d->forced_end : (int)sn_client_get_end_reason(&d->cl);
    if (sn_client_get_state(&d->cl) != SN_CLIENT_IDLE) sn_client_close(&d->cl);
    d->forced_end = 0;
    d->state = DEV_ENDED;
    d->end_err = why == SN_CLIENT_END_DESYNC ? SNC_EDESYNC : SNC_ESESSION_DEAD;
    d->end_reason = end_reason_to_snc(why);
    fail_all(d, d->end_err);
    frame_gate(d, d->ctx->dead ? SNC_EIO : d->end_err); /* as dev_state_err */
    d->typed_have = 0;
    d->ev_dead = 1;
}

/* A connect or reconnect attempt is over without an established session. A device that
 * was never handed to the caller is discarded; an exposed one can be reconnected. */
static void abandon_attempt(snc_device *d)
{
    int started = !d->want_start; /* dev_pump clears want_start when it begins the attempt */
    int ferr = SNC_ENOT_CONNECTED;
    if (sn_client_get_state(&d->cl) != SN_CLIENT_IDLE) sn_client_close(&d->cl);
    d->forced_end = 0;
    d->abort_client = 0;
    d->want_start = 0;
    d->typed_have = 0;
    if (d->exposed) {
        d->state = DEV_ENDED;
        if (started) d->end_err = SNC_ENOT_CONNECTED; /* the old session's error no longer applies */
        else ferr = d->ctx->dead ? SNC_EIO : d->end_err; /* nothing was sent: it still applies */
    } else {
        d->closing = 1;
    }
    frame_gate(d, ferr);
}

static void send_cur(snc_device *d, uint32_t now32)
{
    snc_req *r = d->cur;
    /* Size refusals are made here, before a MessageNum is spent: a body over the
     * envelope (the device drops it) or over the send queue. */
    size_t cap = sn_client_max_app_body(&d->cl);
    if (d->info.envelope > 16 && d->info.envelope - 16 < cap) cap = d->info.envelope - 16;
    if (too_large(r, cap)) {
        req_complete(d, r, SNC_ETOO_LARGE);
        return;
    }
    int rc;
    int pad = r->route == ROUTE_PAD && r->len <= SN_PAD_MAX_CLASS && pad_class(r->len) <= cap;
    if (pad)
        rc = sn_client_send_app_padded(&d->cl, r->kind, r->body, r->len, now32);
    else if (r->route == ROUTE_COMPRESS)
        rc = sn_client_send_app_compressed(&d->cl, r->kind, r->body, r->len, now32);
    else
        rc = sn_client_send_app(&d->cl, r->kind, r->body, r->len, now32);
    if (rc == SN_CS_OK) {
        r->tx_num = sn_client_last_tx_num(&d->cl);
        r->sent = 1;
        d->typed_have = 0;
        if (r->no_reply) req_complete(d, r, SNC_OK);
    } else if (rc == SN_CS_QUEUE_FULL) {
#ifdef SNC_TESTING
        d->qfull++;
#endif
        return; /* kept as cur and retried next iteration */
    } else if (sn_client_get_state(&d->cl) != SN_CLIENT_ESTABLISHED) {
        end_session(d);
    } else {
        req_complete(d, r, SNC_EIO);
    }
}

static void dev_settle(snc_device *d, uint64_t now)
{
    if (d->state == DEV_CONNECTING) {
        if (d->abort_client || d->forced_end ||
            sn_client_get_state(&d->cl) == SN_CLIENT_IDLE) {
            if (d->cur) req_complete(d, d->cur, SNC_EADMISSION);
            abandon_attempt(d);
        } else if (d->cur && now >= d->cur->deadline) {
            req_complete(d, d->cur, SNC_ETIMEOUT);
            abandon_attempt(d);
        }
        return;
    }
    if (d->state != DEV_ESTABLISHED) return;
    if (d->forced_end || sn_client_get_state(&d->cl) != SN_CLIENT_ESTABLISHED) {
        end_session(d);
        return;
    }
    if (!d->fgate_open) frame_open(d);
    if (d->cur && now >= d->cur->deadline) req_complete(d, d->cur, SNC_ETIMEOUT);
    for (snc_req *r = d->qhead, *nx; r; r = nx) {
        nx = r->next;
        if (now >= r->deadline) req_complete(d, r, SNC_ETIMEOUT);
    }
    if (!d->cur && d->qhead) {
        d->cur = d->qhead;
        d->qhead = d->cur->next;
        if (!d->qhead) d->qtail = NULL;
        d->cur->next = NULL;
    }
    if (d->cur && !d->cur->sent) send_cur(d, (uint32_t)now);
    /* Requests first, then the mailbox, so a steady frame stream cannot starve them. */
    /* A request still waiting for send-queue room blocks the mailbox: smaller frames would
     * keep taking the space it needs and starve it. Frames back off with SNC_EBUSY. */
    if (d->state == DEV_ESTABLISHED && !(d->cur && !d->cur->sent)) frame_drain(d, (uint32_t)now);
}

/* Give the device a new socket, connected to it, and write the canonical_source a RETRY
 * must carry back. The old socket is closed first; on failure the device has none. */
static int dev_open_sock(snc_device *d, uint8_t own_source[18])
{
    uint8_t lip[4];
    uint16_t lport;
    plat_sock_close(d->sock);
    d->sock = plat_udp_open();
    if (d->sock == PLAT_BAD_SOCK || plat_udp_connect4(d->sock, d->ip, d->port) != 0 ||
        plat_udp_local4(d->sock, lip, &lport) != 0) {
        plat_sock_close(d->sock);
        d->sock = PLAT_BAD_SOCK;
        return -1;
    }
    uint8_t own[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, lip[0], lip[1], lip[2], lip[3] };
    sn_canonical_source(own, lport, own_source);
    return 0;
}

static void dev_pump(snc_device *d, uint64_t now)
{
    uint32_t now32 = (uint32_t)now;
    if (d->closing) return;
    if (d->want_start) {
        /* A socket stays tied to the host's address it was connected from, so a reconnect
         * gets a new one. Here, because the loop may be polling the old one until now. */
        if (d->exposed && dev_open_sock(d, d->cl.cfg.own_source) != 0) {
            if (d->cur) req_complete(d, d->cur, SNC_EIO);
            abandon_attempt(d); /* want_start is set: the ended session's error stays */
            return;
        }
        d->want_start = 0;
        if (sn_client_take_control_app_padded(&d->cl, SLED_CMD_GET_DEVICE_INFO, NULL, 0,
                                              now32) != SN_CLIENT_IN_PROGRESS) {
            if (d->cur) req_complete(d, d->cur, SNC_EADMISSION);
            abandon_attempt(d);
            return;
        }
    }
    if (d->state == DEV_ENDED) return;
    uint8_t buf[2048];
    int reads = 0;
    for (int i = 0; i < RECV_BATCH; i++) {
        long n = plat_recv(d->sock, buf, sizeof buf);
        if (n < 0) {
            if (n == PLAT_ERR) {
                /* Closed behind our back: the number may be the application's by now, so it
                 * is not used or closed again. */
                d->sock = PLAT_BAD_SOCK;
                if (!d->forced_end) d->forced_end = SN_CLIENT_END_INTERNAL;
            }
            break;
        }
        reads++;
        (void)sn_client_input(&d->cl, buf, (size_t)n, now32);
        if (sn_client_get_state(&d->cl) == SN_CLIENT_IDLE) break;
    }
    if (sn_client_get_state(&d->cl) != SN_CLIENT_IDLE) {
        if ((unsigned)reads > d->max_reads) d->max_reads = (unsigned)reads; /* reads done before this tick */
        (void)sn_client_tick(&d->cl, now32);
    }
    dev_settle(d, now);
}

/* ---- the loop --------------------------------------------------------- */

/* Run on_typed for each request whose reply was kept, with no lock held, then complete
 * the request. Nobody else may complete it meanwhile (see req_complete). */
static void deliver_typed(snc_ctx *c)
{
    for (;;) {
        snc_device *d;
        snc_req *r = NULL;
        snc_reply_fn cb = NULL;
        void *ud = NULL;
        uint8_t kind = 0, buf[SNC_MAX_TYPED_REPLY];
        size_t len = 0;
        plat_mutex_lock(c->mu);
        for (d = c->devs; d; d = d->next) {
            if (d->cur && d->cur->deliver_ready) {
                r = d->cur;
                break;
            }
        }
        if (r) {
            r->deliver_ready = 0;
            r->delivering = 1;
            cb = r->on_typed;
            ud = r->on_typed_ud;
            kind = r->expect_kind;
            len = d->typed_len;
            memcpy(buf, d->typed, len);
        }
        plat_mutex_unlock(c->mu);
        if (!r) return;
        in_cb = 1;
        cb(ud, kind, buf, len);
        in_cb = 0;
        plat_mutex_lock(c->mu);
        r->delivering = 0;
        req_complete(d, r, r->late_err ? r->late_err : SNC_OK);
        plat_mutex_unlock(c->mu);
    }
}

static void dev_destroy(snc_device *d)
{
    sn_client_free(&d->cl); /* wipes the PSK and every derived key */
    plat_sock_close(d->sock);
    if (d->buf) {
        sodium_memzero(d->buf, DEV_BUF_LEN);
        free(d->buf);
    }
    plat_mutex_free(d->fmu);
    sodium_memzero(d, sizeof *d);
    free(d);
}

/* Deliver pending events with no lock held. A callback may call snc_close, which only
 * marks the device: it is freed by reap(), after every callback has returned. */
static void fire_events(snc_ctx *c)
{
    for (;;) {
        snc_device *d;
        snc_event_fn cb = NULL;
        void *ud = NULL;
        int ev = 0, reason = SNC_END_NONE;
        plat_mutex_lock(c->mu);
        for (d = c->devs; d; d = d->next) {
            if (d->ev_dead && d->cb) { /* with no callback it waits for one */
                d->ev_dead = 0;
                ev = SNC_EV_SESSION_DEAD;
                reason = d->end_reason;
                break;
            }
            if (d->closing && d->exposed && !d->closed_fired) {
                d->closed_fired = 1;
                ev = SNC_EV_CLOSED;
                break;
            }
        }
        if (d) {
            cb = d->cb;
            ud = d->cb_ud;
        }
        plat_mutex_unlock(c->mu);
        if (!d) return;
        if (cb) {
            in_cb = 1;
            cb(ud, d, ev, reason);
            in_cb = 0;
        }
    }
}

/* Free the closing devices whose events were delivered and that no other thread is
 * still inside (all of them when force is set), then release their closers. */
static void reap(snc_ctx *c, int force)
{
    snc_device *dead = NULL, **pp;
    plat_mutex_lock(c->mu);
    for (pp = &c->devs; *pp;) {
        snc_device *d = *pp;
        if (d->closing && (force || (d->inflight == 0 && atomic_load(&d->pushing) == 0)) &&
            (!d->exposed || d->closed_fired)) {
            *pp = d->next;
            d->next = dead;
            dead = d;
            if (d->closer_done) *d->closer_done = 1;
        } else {
            pp = &d->next;
        }
    }
    if (dead) plat_cond_broadcast(c->cv);
    plat_mutex_unlock(c->mu);
    while (dead) {
        snc_device *d = dead;
        dead = d->next;
        dev_destroy(d);
    }
}

/* The wake socket is unusable, or poll failed with EFAULT (it retries every other error,
 * see plat_poll): every pending call fails with SNC_EIO and later ones too. The loop keeps
 * running only to serve snc_close and snc_ctx_free. */
static void ctx_fatal(snc_ctx *c)
{
    plat_mutex_lock(c->mu);
    c->dead = 1;
    for (snc_device *d = c->devs; d; d = d->next) {
        fail_all(d, SNC_EIO);
        frame_gate(d, SNC_EIO);
        if (!d->exposed) {
            d->closing = 1;
        } else if (d->state == DEV_ESTABLISHED && !d->closing) {
            d->forced_end = SN_CLIENT_END_INTERNAL;
            end_session(d);
        }
    }
    plat_mutex_unlock(c->mu);
}

#ifdef SNC_TESTING
static _Atomic unsigned ctx_destroys; /* snc_test_ctx_destroy_count: global, c is freed */
#endif

static void ctx_destroy(snc_ctx *c)
{
#ifdef SNC_TESTING
    atomic_fetch_add(&ctx_destroys, 1);
#endif
    plat_wake_close(&c->wake);
    plat_cond_free(c->cv);
    plat_mutex_free(c->mu);
    plat_net_cleanup();
    plat_pollbuf_free(&c->pb);
    free(c->socks);
    free(c->readable);
    free(c);
}

/* ---- discovery (loop thread) ------------------------------------------ */

static void disc_emit(void *ud, const snc_found *f)
{
    snc_ctx *c = ud;
    in_cb = 1;
    c->dj_cb(c->dj_ud, f);
    in_cb = 0;
}

/* Detach and free the browse, then release its caller. mu not held. */
static void disc_finish(snc_ctx *c, snc_disc *d, int res)
{
    plat_mutex_lock(c->mu);
#ifdef SNC_TESTING
    disc_get_stats(d, &c->td_stats);
#endif
    c->dj = NULL;
    plat_mutex_unlock(c->mu);
    disc_free(d);
    plat_mutex_lock(c->mu);
    c->dj_res = res;
    c->dj_done = 1;
    plat_cond_broadcast(c->cv);
    plat_mutex_unlock(c->mu);
}

static void disc_step(snc_ctx *c)
{
    plat_mutex_lock(c->mu);
    snc_disc *d = c->dj;
    int dead = c->dead, stopping = c->stopping;
    uint64_t deadline = c->dj_deadline;
    plat_mutex_unlock(c->mu);
    if (!d) return;
    if (dead || stopping) {
        disc_finish(c, d, dead ? SNC_EIO : SNC_ENOT_CONNECTED);
        return;
    }
    uint64_t now = ctx_mono_ms(c);
    disc_pump(d, now);
    if (now >= deadline) disc_finish(c, d, SNC_OK);
}

static void loop_main(void *arg)
{
    snc_ctx *c = arg;
    plat_mutex_lock(c->mu);
    c->loop_tid = plat_thread_self();
    c->started = 1;
    plat_cond_broadcast(c->cv);
    plat_mutex_unlock(c->mu);

    for (;;) {
        size_t n = 0;
        int dead;
        plat_mutex_lock(c->mu);
        if (c->stopping) {
            plat_mutex_unlock(c->mu);
            break;
        }
        dead = c->dead;
        if (!dead) {
            /* A browse's slot has two sockets: its own port's and 5353's. */
            size_t want = 1 + (c->dj ? 2 * disc_nsocks(c->dj) : 0);
            for (snc_device *d = c->devs; d; d = d->next) want++;
            if (want > c->socks_cap) {
                plat_sock *s = realloc(c->socks, want * sizeof *s);
                int *r = realloc(c->readable, want * sizeof *r);
                if (s) c->socks = s;
                if (r) c->readable = r;
                if (s && r) c->socks_cap = want;
            }
            if (want <= c->socks_cap && plat_pollbuf_reserve(&c->pb, want) == 0) {
                c->socks[n++] = c->wake.rx;
                for (snc_device *d = c->devs; d; d = d->next)
                    if (!d->closing && d->state != DEV_ENDED && d->sock != PLAT_BAD_SOCK)
                        c->socks[n++] = d->sock;
                if (c->dj)
                    for (size_t i = 0; i < disc_nsocks(c->dj); i++) {
                        if (disc_sock(c->dj, i) != PLAT_BAD_SOCK) c->socks[n++] = disc_sock(c->dj, i);
                        if (disc_member_sock(c->dj, i) != PLAT_BAD_SOCK)
                            c->socks[n++] = disc_member_sock(c->dj, i);
                    }
            }
        }
        plat_mutex_unlock(c->mu);

        if (dead || n == 0) {
            (void)plat_poll(NULL, 0, POLL_MS, NULL);
        } else {
            /* A post lands before or after this poll; either way its wake datagram is
             * queued on c->wake.rx until drained below, so poll returns at once. */
            int r = plat_poll_buf(&c->pb, c->socks, (int)n, POLL_MS, c->readable);
            if (r < 0) {
                ctx_fatal(c);
                continue;
            }
            if (c->readable[0]) {
                uint8_t b[64];
                for (int i = 0; i < 64; i++) {
                    long w = plat_recv(c->wake.rx, b, sizeof b);
                    if (w >= 0) continue;
                    if (w == PLAT_ERR) {
                        ctx_fatal(c);
                        /* Closed behind our back: the number may be the application's by
                         * now, and ctx_destroy must not close it. */
                        plat_mutex_lock(c->mu);
                        c->wake.rx = PLAT_BAD_SOCK;
                        plat_mutex_unlock(c->mu);
                    }
                    break;
                }
            }
        }

        plat_mutex_lock(c->mu);
        if (!c->dead) {
            uint64_t now = ctx_mono_ms(c);
            for (snc_device *d = c->devs; d; d = d->next) dev_pump(d, now);
#ifdef SNC_TESTING
            if (c->pump_delay_ms) {
                struct timespec ts = { c->pump_delay_ms / 1000, (c->pump_delay_ms % 1000) * 1000000L };
                nanosleep(&ts, NULL); /* the loop busy in a pump, mu held */
            }
#endif
        }
        plat_mutex_unlock(c->mu);
        disc_step(c);
        deliver_typed(c);
        fire_events(c);
        reap(c, 0);
    }
    disc_step(c); /* stopping: ends a browse in progress */

    plat_mutex_lock(c->mu);
    for (snc_device *d = c->devs; d; d = d->next) {
        d->closing = 1;
        fail_all(d, SNC_ENOT_CONNECTED);
        frame_gate(d, SNC_ENOT_CONNECTED);
    }
    plat_mutex_unlock(c->mu);
    fire_events(c);
    reap(c, 1);
    plat_mutex_lock(c->mu);
    int detached = c->detached;
    plat_mutex_unlock(c->mu);
    if (detached) ctx_destroy(c);
}

#define STR_(x) #x
#define STR(x) STR_(x)

const char *snc_version(void)
{
    return STR(SNC_VERSION_MAJOR) "." STR(SNC_VERSION_MINOR) "." STR(SNC_VERSION_PATCH);
}

const char *snc_strerror(int err)
{
    switch (err) {
    case SNC_OK:             return "ok";
    case SNC_EARG:           return "bad argument";
    case SNC_ENOMEM:         return "out of memory";
    case SNC_EIO:            return "I/O error";
    case SNC_ETIMEOUT:       return "timed out";
    case SNC_EADMISSION:     return "admission failed";
    case SNC_ESESSION_DEAD:  return "session ended";
    case SNC_ENOT_CONNECTED: return "not connected";
    case SNC_EBUSY:          return "busy";
    case SNC_ETOO_LARGE:     return "message too large";
    case SNC_EDESYNC:        return "stream desynchronised";
    case SNC_EDEVICE:        return "device refused the command";
    case SNC_EPROTO:         return "protocol error";
    case SNC_EDEADLK:        return "blocking call from a callback";
    case SNC_ENOTSUP:        return "not supported";
    case SNC_ENOTIMPL:       return "not implemented";
    default:                 return "unknown error";
    }
}

/* ---- public: context -------------------------------------------------- */

snc_ctx *snc_ctx_new(const snc_ctx_opts *opts)
{
    (void)opts;
    snc_ctx *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->wake.rx = c->wake.tx = PLAT_BAD_SOCK;
    if (plat_net_init() != 0) {
        free(c);
        return NULL;
    }
    c->mu = plat_mutex_new();
    c->cv = plat_cond_new();
    if (!c->mu || !c->cv || plat_wake_open(&c->wake) != 0) goto fail;
    c->thr = plat_thread_start(loop_main, c);
    if (!c->thr) goto fail;
    plat_mutex_lock(c->mu);
    while (!c->started) plat_cond_timedwait(c->cv, c->mu, 1000);
    plat_mutex_unlock(c->mu);
    return c;
fail:
    plat_wake_close(&c->wake);
    plat_cond_free(c->cv);
    plat_mutex_free(c->mu);
    plat_net_cleanup();
    free(c);
    return NULL;
}

void snc_ctx_free(snc_ctx *c)
{
    if (!c) return;
    int self = must_not_block(c);
    plat_mutex_lock(c->mu);
    if (c->stopping) { /* a second call, from a callback during the teardown: a no-op */
        plat_mutex_unlock(c->mu);
        return;
    }
    c->stopping = 1;
    c->detached = self;
    /* Inside a callback: the loop finishes this pass, tears down as usual and frees the
     * context on its own thread. It cannot do that before it takes mu and sees stopping,
     * so c->thr is detached (a non-blocking call) while mu is still held. */
    if (self) plat_thread_detach(c->thr);
    plat_wake_send(&c->wake);
    plat_mutex_unlock(c->mu);
    if (self) return;
    plat_thread_join(c->thr);
    ctx_destroy(c);
}

/* ---- public: connection ----------------------------------------------- */

/* Post a request on a connecting device and wait for the loop to finish it. mu held. */
static int req_arm(snc_ctx *c, snc_req *r, uint32_t timeout_ms)
{
    r->cv = plat_cond_new();
    if (!r->cv) return SNC_ENOMEM;
    r->deadline = ctx_mono_ms(c) + timeout_ms;
    return SNC_OK;
}

/* The source rule for the device's address: SNC_OK, SNC_EARG when it is refused, or why it
 * could not be checked. mu not held: listing the interfaces takes system calls. */
static int check_source(snc_ctx *c, const uint8_t ip[4], unsigned flags)
{
    (void)c; /* only the test hooks use it */
    /* Transport section 7.2, before an attempt sends anything, against the host's addresses
     * at that time. SAME_HOST drops only the own-address part: loopback, multicast and every
     * local subnet broadcast stay rejected (and a local subnet's network address is now
     * refused with the flag, a harmless side effect). */
    uint8_t a16[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, ip[0], ip[1], ip[2], ip[3] };
    size_t n_local = 0;
    sn_prefix *local = NULL;
#ifdef SNC_TESTING
    plat_mutex_lock(c->mu);
    int injected = c->test_prefix_set;
    if (injected) {
        n_local = c->test_prefix_n;
        local = malloc((n_local ? n_local : 1) * sizeof *local);
        if (local && n_local) memcpy(local, c->test_prefix, n_local * sizeof *local);
    }
    plat_mutex_unlock(c->mu);
    if (injected) {
        if (!local) return SNC_ENOMEM;
    } else
#endif
        local = plat_local_prefixes(&n_local);
    if (!local) return SNC_EIO;
    if (flags & SNC_CONNECT_SAME_HOST) {
        /* Drop only the own-address test: a v4 prefix keeps its network address (the
         * broadcast is derived from it), and a /31 or /32, which has no broadcast, goes. */
        size_t k = 0;
        for (size_t i = 0; i < n_local; i++) {
            sn_prefix p = local[i];
            if (!p.is_v4) continue;
            if (p.bits >= 31 && p.bits <= 32) continue;
            if (p.bits >= 0 && p.bits < 31) {
                uint32_t m = p.bits ? 0xffffffffu << (32 - p.bits) : 0;
                uint32_t a = ((uint32_t)p.a16[12] << 24) | ((uint32_t)p.a16[13] << 16)
                           | ((uint32_t)p.a16[14] << 8) | p.a16[15];
                a &= m;
                p.a16[12] = (uint8_t)(a >> 24); p.a16[13] = (uint8_t)(a >> 16);
                p.a16[14] = (uint8_t)(a >> 8);  p.a16[15] = (uint8_t)a;
            }
            local[k++] = p; /* out-of-range bits stay as they are: fail closed */
        }
        n_local = k;
    }
    int rejected = 0;
#ifdef SNC_TESTING
    plat_mutex_lock(c->mu);
    int skip = c->skip_src_check;
    plat_mutex_unlock(c->mu);
    if (!skip)
#endif
        rejected = sn_source_rejected(1, a16, local, n_local);
    free(local);
    return rejected ? SNC_EARG : SNC_OK;
}

int snc_connect(snc_ctx *c, const snc_connect_opts *o, snc_device **out)
{
    if (!c) return SNC_EARG;
    if (must_not_block(c)) return SNC_EDEADLK;
    if (!o || !out || o->struct_size < sizeof *o || !o->addr || o->port == 0) return SNC_EARG;

    uint8_t ip[4];
    int fam = plat_parse_ip(o->addr, ip);
    if (fam == 6) return SNC_ENOTSUP;
    if (fam != 4) return SNC_EARG;

    int rc = check_source(c, ip, o->flags);
    if (rc != SNC_OK) return rc;

    snc_device *d = calloc(1, sizeof *d);
    if (!d) return SNC_ENOMEM;
    d->ctx = c;
    d->sock = PLAT_BAD_SOCK;
    memcpy(d->device_id, o->device_id, sizeof d->device_id);
    memcpy(d->ip, ip, sizeof d->ip);
    d->port = o->port;
    d->flags = o->flags;
    d->buf = calloc(1, DEV_BUF_LEN);
    d->fmu = plat_mutex_new();
    rc = SNC_ENOMEM;
    if (!d->buf || !d->fmu) goto fail;
    d->fbuf[0] = d->buf + FRAME_OFF;
    d->fbuf[1] = d->buf + FRAME_OFF + APP_BUF;
    d->f_err = SNC_ENOT_CONNECTED;

    sn_client_config cfg;
    memset(&cfg, 0, sizeof cfg);
    rc = SNC_EIO;
    if (dev_open_sock(d, cfg.own_source) != 0) goto fail;
    memcpy(cfg.psk, o->psk, sizeof cfg.psk);
    memcpy(cfg.device_id, o->device_id, sizeof cfg.device_id);
    int irc = sn_client_init(&d->cl, &cfg); /* copies the PSK */
    sodium_memzero(&cfg, sizeof cfg);
    if (irc != SN_CLIENT_OK) goto fail;

    uint8_t *b = d->buf;
    sn_client_set_send(&d->cl, dev_send, d);
    sn_client_set_app_buffers(&d->cl, b + 4u * APP_BUF, CARRY_BUF, b, APP_BUF,
                              b + APP_BUF, APP_BUF, b + 2u * APP_BUF, APP_BUF,
                              b + 3u * APP_BUF, APP_BUF);
    sn_client_set_compress_buffer(&d->cl, b + 4u * APP_BUF + CARRY_BUF,
                                  SN_CLIENT_COMPRESS_BUF_MIN);
    sn_client_set_on_app(&d->cl, on_app, d);

    snc_req r;
    memset(&r, 0, sizeof r);
    r.kind = SLED_CMD_GET_DEVICE_INFO;
    r.expect_kind = SLED_RESP_DEVICE_INFO;
    plat_mutex_lock(c->mu);
    rc = c->dead ? SNC_EIO : req_arm(c, &r, o->timeout_ms ? o->timeout_ms : DEFAULT_CONNECT_MS);
    if (rc != SNC_OK) {
        plat_mutex_unlock(c->mu);
        goto fail;
    }
    d->state = DEV_CONNECTING;
    d->want_start = 1;
    d->cur = &r;
    d->next = c->devs;
    c->devs = d;
    plat_wake_send(&c->wake);
    req_wait(c, d, &r);
    rc = r.result;
    plat_mutex_unlock(c->mu);
    plat_cond_free(r.cv);
    /* On failure the loop owns d and discards it. */
    if (rc == SNC_OK) *out = d;
    return rc;
fail:
    dev_destroy(d);
    return rc;
}

int snc_device_id(const snc_device *d, uint8_t out[8])
{
    if (!d || !out) return SNC_EARG;
    memcpy(out, d->device_id, sizeof d->device_id);
    return SNC_OK;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int snc_device_id_from_instance(const char *instance, uint8_t out[8])
{
    if (!instance || !out) return SNC_EARG;
    for (int i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (instance[i] != '-') return SNC_EARG;
        } else if (hex_nibble(instance[i]) < 0) {
            return SNC_EARG;
        }
    }
    if (instance[36]) return SNC_EARG;
    for (int i = 0; i < 6; i++)
        out[i] = (uint8_t)(hex_nibble(instance[24 + 2 * i]) << 4 | hex_nibble(instance[25 + 2 * i]));
    out[6] = out[7] = 0;
    return SNC_OK;
}

int snc_reconnect(snc_device *d, uint32_t timeout_ms)
{
    if (!d) return SNC_EARG;
    snc_ctx *c = d->ctx;
    if (must_not_block(c)) return SNC_EDEADLK;
    snc_req r;
    memset(&r, 0, sizeof r);
    r.kind = SLED_CMD_GET_DEVICE_INFO;
    r.expect_kind = SLED_RESP_DEVICE_INFO;
    plat_mutex_lock(c->mu);
    int rc = req_arm(c, &r, timeout_ms);
    if (rc != SNC_OK) {
        plat_mutex_unlock(c->mu);
        return rc;
    }
    d->inflight++; /* a snc_close waits for this call while mu is released */
    plat_mutex_unlock(c->mu);
    rc = check_source(c, d->ip, d->flags);
    plat_mutex_lock(c->mu);
    if (c->dead) rc = SNC_EIO;
    else if (d->closing) rc = SNC_ENOT_CONNECTED;
    else if (d->state != DEV_ENDED) rc = SNC_EARG;
    if (rc == SNC_OK) {
        d->state = DEV_CONNECTING;
        d->ev_dead = 0; /* an undelivered SESSION_DEAD is about the session being replaced */
        frame_gate(d, SNC_ENOT_CONNECTED);
        d->want_start = 1;
        d->cur = &r;
        plat_wake_send(&c->wake);
        req_wait(c, d, &r);
        rc = r.result;
    }
    d->inflight--;
    plat_mutex_unlock(c->mu);
    plat_cond_free(r.cv);
    return rc;
}

void snc_close(snc_device *d)
{
    if (!d) return;
    snc_ctx *c = d->ctx;
    int on_loop = must_not_block(c);
    int reaped = 0;
    plat_mutex_lock(c->mu);
    if (d->closing) {
        plat_mutex_unlock(c->mu);
        return;
    }
    d->closing = 1;
    fail_all(d, SNC_ENOT_CONNECTED);
    frame_gate(d, SNC_ENOT_CONNECTED);
    /* From a callback the loop is the caller: it frees the device once the callback
     * returns. From another thread, wait for the loop to do that, which it does only
     * after every call still inside this device has returned. */
    if (!on_loop) {
        d->closer_done = &reaped;
        plat_wake_send(&c->wake);
        while (!reaped) plat_cond_timedwait(c->cv, c->mu, 1000);
    }
    plat_mutex_unlock(c->mu);
}

int snc_set_event_cb(snc_device *d, snc_event_fn cb, void *ud)
{
    if (!d) return SNC_EARG;
    snc_ctx *c = d->ctx;
    plat_mutex_lock(c->mu);
    int rc = d->closing ? SNC_ENOT_CONNECTED : SNC_OK;
    if (rc == SNC_OK) {
        d->cb = cb;
        d->cb_ud = ud;
    }
    plat_mutex_unlock(c->mu);
    return rc;
}

/* ---- public: queries -------------------------------------------------- */

#ifdef SNC_TESTING
/* snc_test_before_call's hook point. No lock held. */
static void test_hook(snc_ctx *c)
{
    plat_mutex_lock(c->mu);
    void (*fn)(void *) = c->before_call;
    void *ud = c->before_call_ud;
    if (fn && c->before_call_skip) {
        c->before_call_skip--;
        fn = NULL;
    } else {
        c->before_call = NULL;
    }
    plat_mutex_unlock(c->mu);
    if (fn) fn(ud);
}
#define TEST_HOOK(c) test_hook(c)
#else
#define TEST_HOOK(c) ((void)0)
#endif

/* Why a call on d cannot start now, or SNC_OK. mu held. */
static int dev_state_err(snc_device *d)
{
    return d->ctx->dead ? SNC_EIO : d->closing ? SNC_ENOT_CONNECTED
         : d->state == DEV_ENDED ? d->end_err
         : d->state != DEV_ESTABLISHED ? SNC_ENOT_CONNECTED : SNC_OK;
}

/* One blocking request on an established device, from a non-loop thread. */
static int dev_call(snc_device *d, snc_req *r, uint32_t timeout_ms)
{
    snc_ctx *c = d->ctx;
    if (must_not_block(c)) return SNC_EDEADLK;
    TEST_HOOK(c);
    plat_mutex_lock(c->mu);
    int rc = dev_state_err(d);
    if (rc == SNC_OK && r->gen && r->gen != d->gen)
        rc = SNC_ESESSION_DEAD; /* checked against a session that has since ended */
    /* Refused here too, so an oversized call queued behind a long one does not time out. */
    if (rc == SNC_OK && too_large(r, d->info.envelope > 16 ? d->info.envelope - 16 : 0))
        rc = SNC_ETOO_LARGE;
    if (rc == SNC_OK) rc = req_arm(c, r, timeout_ms);
    if (rc != SNC_OK) {
        plat_mutex_unlock(c->mu);
        return rc;
    }
    req_enqueue(d, r);
    d->inflight++;
    plat_wake_send(&c->wake);
    req_wait(c, d, r);
    rc = r->result;
#ifdef SNC_TESTING
    for (uint64_t end = plat_mono_ms() + c->exit_delay_ms; plat_mono_ms() < end;)
        plat_cond_timedwait(r->cv, c->mu, c->exit_delay_ms);
#endif
    d->inflight--;
    if (d->closing) plat_wake_send(&c->wake);
    plat_mutex_unlock(c->mu);
    plat_cond_free(r->cv);
    return rc;
}

int snc_ping(snc_device *d, uint32_t timeout_ms)
{
    if (!d) return SNC_EARG;
    snc_req r;
    memset(&r, 0, sizeof r);
    r.kind = SLED_CMD_PING;
    r.route = ROUTE_PAD;
    return dev_call(d, &r, timeout_ms);
}

/* ---- test hooks ------------------------------------------------------- */

#ifdef SNC_TESTING
void snc_test_advance(snc_ctx *c, uint32_t ms)
{
    atomic_fetch_add(&c->clk_off_ms, (int64_t)ms);
    plat_mutex_lock(c->mu);
    plat_wake_send(&c->wake);
    plat_mutex_unlock(c->mu);
}

void snc_test_set_real_ns(snc_ctx *c, int64_t value)
{
    atomic_store(&c->real_pin_ns, value < 0 ? 0 : value);
    atomic_store(&c->real_pinned, value >= 0);
}

unsigned snc_test_ctx_destroy_count(void)
{
    return atomic_load(&ctx_destroys);
}

void snc_test_set_pump_delay(snc_ctx *c, uint32_t ms)
{
    plat_mutex_lock(c->mu);
    c->pump_delay_ms = ms;
    plat_mutex_unlock(c->mu);
}

void snc_test_skip_source_check(snc_ctx *c)
{
    plat_mutex_lock(c->mu);
    c->skip_src_check = 1;
    plat_mutex_unlock(c->mu);
}

void snc_test_set_local_prefixes(snc_ctx *c, const sn_prefix *p, size_t n)
{
    plat_mutex_lock(c->mu);
    if (n == 0) {
        c->test_prefix_set = 0;
        c->test_prefix_n = 0;
    } else {
        if (n > 4) n = 4;
        memcpy(c->test_prefix, p, n * sizeof *p);
        c->test_prefix_n = n;
        c->test_prefix_set = 1;
    }
    plat_mutex_unlock(c->mu);
}

void snc_test_inject_end(snc_device *d, int why)
{
    plat_mutex_lock(d->ctx->mu);
    d->forced_end = why;
    plat_wake_send(&d->ctx->wake);
    plat_mutex_unlock(d->ctx->mu);
}

int snc_test_cached_info(snc_device *d, snc_device_info *out)
{
    plat_mutex_lock(d->ctx->mu);
    *out = d->info;
    plat_mutex_unlock(d->ctx->mu);
    return SNC_OK;
}

unsigned snc_test_queue_full_count(snc_device *d)
{
    plat_mutex_lock(d->ctx->mu);
    unsigned n = d->qfull;
    plat_mutex_unlock(d->ctx->mu);
    return n;
}

int snc_test_head_sent(snc_device *d)
{
    plat_mutex_lock(d->ctx->mu);
    int s = d->cur && d->cur->sent;
    plat_mutex_unlock(d->ctx->mu);
    return s;
}

unsigned snc_test_max_reads(snc_device *d)
{
    plat_mutex_lock(d->ctx->mu);
    unsigned n = d->max_reads;
    plat_mutex_unlock(d->ctx->mu);
    return n;
}

plat_sock snc_test_dev_sock(snc_device *d)
{
    plat_mutex_lock(d->ctx->mu);
    plat_sock s = d->sock;
    plat_mutex_unlock(d->ctx->mu);
    return s;
}

plat_sock snc_test_wake_sock(snc_ctx *c)
{
    plat_mutex_lock(c->mu);
    plat_sock s = c->wake.rx;
    plat_mutex_unlock(c->mu);
    return s;
}

void snc_test_discover_socks(snc_ctx *c, const plat_sock *socks, const char *const *ifnames, size_t n,
                             int send_queries, uint16_t src_port)
{
    plat_mutex_lock(c->mu);
    if (n > 8) n = 8;
    for (size_t i = 0; i < n; i++) {
        c->td_socks[i] = socks[i];
        snprintf(c->td_names[i], sizeof c->td_names[i], "%s", ifnames[i]);
    }
    c->td_n = n;
    c->td_queries = send_queries;
    c->td_port = src_port;
    plat_mutex_unlock(c->mu);
}

void snc_test_disc_stats(snc_ctx *c, disc_stats *out)
{
    plat_mutex_lock(c->mu);
    *out = c->td_stats;
    plat_mutex_unlock(c->mu);
}

void snc_test_set_exit_delay(snc_ctx *c, uint32_t ms)
{
    plat_mutex_lock(c->mu);
    c->exit_delay_ms = ms;
    plat_mutex_unlock(c->mu);
}

void snc_test_before_call(snc_ctx *c, unsigned skip, void (*fn)(void *ud), void *ud)
{
    plat_mutex_lock(c->mu);
    c->before_call = fn;
    c->before_call_ud = ud;
    c->before_call_skip = skip;
    plat_mutex_unlock(c->mu);
}
#endif

/* A browsable service type: "_<name>._udp", the name 1-15 letters, digits, '-' or '_'
 * (RFC 6335's length; '_' because the ShieldLED types use it), "_udp" in any case. */
static int service_ok(const char *s)
{
    if (!s || s[0] != '_') return 0;
    size_t n = 0;
    while (s[1 + n] && s[1 + n] != '.') {
        char ch = s[1 + n];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
              ch == '-' || ch == '_'))
            return 0;
        n++;
    }
    if (n < 1 || n > 15) return 0;
    const char *t = s + 1 + n;
    return strlen(t) == 5 && t[0] == '.' && t[1] == '_' && (t[2] | 0x20) == 'u' &&
           (t[3] | 0x20) == 'd' && (t[4] | 0x20) == 'p';
}

/* Browsed whether or not the enumeration names them (sled 8), with the enumerated ones. */
static const char *const k_default_services[] = { "_sled_s1._udp", "_sled_l1._udp", "_sled_x1._udp" };

static int discover(snc_ctx *c, const char *const *services, size_t count, uint32_t timeout_ms,
                    snc_found_fn cb, void *ud, int enumerate);

int snc_discover(snc_ctx *c, uint32_t timeout_ms, snc_found_fn cb, void *ud)
{
    return discover(c, k_default_services, sizeof k_default_services / sizeof *k_default_services,
                    timeout_ms, cb, ud, 1);
}

int snc_discover_services(snc_ctx *c, const char *const *services, size_t count, uint32_t timeout_ms,
                          snc_found_fn cb, void *ud)
{
    return discover(c, services, count, timeout_ms, cb, ud, 0);
}

static int discover(snc_ctx *c, const char *const *services, size_t count, uint32_t timeout_ms,
                    snc_found_fn cb, void *ud, int enumerate)
{
    if (!c) return SNC_EARG;
    if (must_not_block(c)) return SNC_EDEADLK;
    if (!cb || !services || count == 0 || count > SNC_DISCOVER_SERVICES_MAX) return SNC_EARG;
    for (size_t i = 0; i < count; i++)
        if (!service_ok(services[i])) return SNC_EARG;
    plat_mutex_lock(c->mu);
    int rc = c->dead ? SNC_EIO : c->stopping ? SNC_ENOT_CONNECTED : c->dj_busy ? SNC_EBUSY : SNC_OK;
    if (rc == SNC_OK) c->dj_busy = 1;
#ifdef SNC_TESTING
    plat_sock tsock[8];
    char tname[8][64];
    size_t tn = c->td_n; /* consumed only when the browse starts */
    int tq = c->td_queries;
    uint16_t tport = c->td_port;
    memcpy(tsock, c->td_socks, sizeof tsock);
    memcpy(tname, c->td_names, sizeof tname);
#endif
    plat_mutex_unlock(c->mu);
    if (rc != SNC_OK) return rc;

    int test_socks = 0;
    int nsock = 0;
    snc_disc *d = NULL;
#ifdef SNC_TESTING
    test_socks = tn > 0;
#endif
    int queries = 1;
    uint16_t sport = 5353;
#ifdef SNC_TESTING
    if (test_socks) {
        queries = tq;
        sport = tport;
    }
#endif
    d = disc_new(disc_emit, c, queries, sport, services, count);
    if (d && enumerate) disc_enumerate(d);
    if (!d) {
        rc = SNC_ENOMEM;
    } else if (test_socks) {
#ifdef SNC_TESTING
        for (size_t i = 0; i < tn; i++)
            if (disc_add_sock(d, tsock[i], tname[i], 0) == 0) nsock++;
#endif
    } else {
        nsock = disc_open_ifaces(d);
    }
    if (rc == SNC_OK && nsock == 0) rc = SNC_EIO; /* no interface to browse on */
    plat_mutex_lock(c->mu);
    if (rc == SNC_OK && (c->dead || c->stopping)) rc = c->dead ? SNC_EIO : SNC_ENOT_CONNECTED;
    if (rc != SNC_OK) {
        c->dj_busy = 0;
        plat_mutex_unlock(c->mu);
        disc_free(d);
        return rc;
    }
#ifdef SNC_TESTING
    if (test_socks) c->td_n = 0;
#endif
    c->dj_cb = cb;
    c->dj_ud = ud;
    c->dj_deadline = ctx_mono_ms(c) + timeout_ms;
    c->dj_done = 0;
    c->dj = d;
    plat_wake_send(&c->wake);
    while (!c->dj_done) plat_cond_timedwait(c->cv, c->mu, 100);
    rc = c->dj_res;
    c->dj_busy = 0;
    plat_mutex_unlock(c->mu);
    return rc;
}

/* ---- public: typed queries and commands -------------------------------- */

#define ENTRY(d)                                          \
    do {                                                  \
        if (!(d)) return SNC_EARG;                        \
        if (must_not_block((d)->ctx)) return SNC_EDEADLK; \
    } while (0)

/* An output struct is accepted only if the caller's struct_size reaches the 0.1.0 size
 * (today's sizeof). It gets min(struct_size, sizeof) bytes and never its struct_size. */
#define OUT_OK(o) ((o)->struct_size >= sizeof *(o))

static void out_write(void *out, size_t out_size, const void *src, size_t sz)
{
    size_t n = out_size < sz ? out_size : sz;
    if (n > sizeof(size_t))
        memcpy((uint8_t *)out + sizeof(size_t), (const uint8_t *)src + sizeof(size_t),
               n - sizeof(size_t));
}

static void ack_write(snc_ack *out, const snc_req *r, int rc)
{
    if (!out || !r->ack.have || (rc != SNC_OK && rc != SNC_EDEVICE)) return;
    snc_ack t;
    memset(&t, 0, sizeof t);
    t.orig_kind = r->ack.kind;
    t.status = r->ack.status;
    t.orig_message_num = r->ack.num;
    t.detail_len = r->ack.detail_len;
    memcpy(t.detail, r->ack.detail, r->ack.detail_len);
    out_write(out, out->struct_size, &t, sizeof t);
}

static void req_init(snc_req *r, uint8_t kind, const uint8_t *body, size_t len, int route)
{
    memset(r, 0, sizeof *r);
    r->kind = kind;
    r->body = body;
    r->len = len;
    r->route = route;
}

/* A command that waits for its ACK and returns it. */
static int cmd_call(snc_device *d, unsigned gen, uint8_t kind, const uint8_t *body, size_t len, int route,
                    snc_ack *ack, uint32_t timeout_ms)
{
    if (ack && !OUT_OK(ack)) return SNC_EARG;
    snc_req r;
    req_init(&r, kind, body, len, route);
    r.gen = gen;
    int rc = dev_call(d, &r, timeout_ms);
    ack_write(ack, &r, rc);
    return rc;
}

/* A cached DEVICE_INFO read: the session must still be usable. */
int snc_get_device_info(snc_device *d, snc_device_info *out, uint32_t timeout_ms)
{
    (void)timeout_ms;
    if (!d || !out || !OUT_OK(out)) return SNC_EARG;
    snc_ctx *c = d->ctx;
    plat_mutex_lock(c->mu);
    int rc = dev_state_err(d);
    snc_device_info t = d->info;
    plat_mutex_unlock(c->mu);
    if (rc == SNC_OK) out_write(out, out->struct_size, &t, sizeof t);
    return rc;
}

int snc_has_capability(snc_device *d, const char *name)
{
    if (!d || !name) return SNC_EARG;
    snc_ctx *c = d->ctx;
    plat_mutex_lock(c->mu);
    int rc = dev_state_err(d);
    if (rc == SNC_OK) rc = sled_device_info_has(d->info_raw, d->info_raw_len, name) ? 1 : 0;
    plat_mutex_unlock(c->mu);
    return rc;
}

int snc_get_device_info_raw(snc_device *d, uint8_t *buf, size_t cap, size_t *len)
{
    if (!d || !len || (cap && !buf)) return SNC_EARG;
    snc_ctx *c = d->ctx;
    plat_mutex_lock(c->mu);
    int rc = dev_state_err(d);
    if (rc == SNC_OK) {
        *len = d->info_raw_len;
        if (cap >= d->info_raw_len) memcpy(buf, d->info_raw, d->info_raw_len);
        else rc = SNC_ETOO_LARGE;
    }
    plat_mutex_unlock(c->mu);
    return rc;
}

typedef struct {
    int ok;
    union {
        snc_status st;
    } u;
} typed_out;

static void status_cb(void *ud, uint8_t kind, const uint8_t *body, size_t len)
{
    typed_out *o = ud;
    sled_status_resp_fields_t f;
    (void)kind;
    if (!sled_decode_status_resp(body, len, &f)) return;
    snc_status *s = &o->u.st;
    memset(s, 0, sizeof *s);
    s->frame_count = f.frame_count;
    s->command_count = f.command_count;
    s->pixel_frames_dropped = f.pixel_frames_dropped;
    s->led_refresh_errors = f.led_refresh_errors;
    s->mode = f.mode;
    s->connected = f.connected;
    s->output_enabled = f.output_enabled;
    memcpy(s->ext, f.ext, sizeof s->ext);
    s->brightness = f.brightness;
    s->target_fps = f.target_fps;
    o->ok = 1;
}

/* One query whose answer is a typed reply followed by the ACK. */
static int query_call(snc_device *d, unsigned gen, uint8_t kind, const uint8_t *body, size_t len,
                      uint8_t expect, snc_reply_fn cb, typed_out *o, uint32_t timeout_ms)
{
    snc_req r;
    req_init(&r, kind, body, len, ROUTE_PAD);
    r.gen = gen;
    r.expect_kind = expect;
    r.on_typed = cb;
    r.on_typed_ud = o;
    r.cut_ok = 1;
    int rc = dev_call(d, &r, timeout_ms);
    if (rc == SNC_OK && !o->ok) rc = SNC_EPROTO; /* the reply did not decode */
    return rc;
}

int snc_get_status(snc_device *d, snc_status *out, uint32_t timeout_ms)
{
    ENTRY(d);
    if (!out || !OUT_OK(out)) return SNC_EARG;
    typed_out o;
    memset(&o, 0, sizeof o);
    int rc = query_call(d, 0, SLED_CMD_GET_STATUS, NULL, 0, SLED_RESP_STATUS, status_cb, &o,
                        timeout_ms);
    if (rc == SNC_OK) out_write(out, out->struct_size, &o.u.st, sizeof o.u.st);
    return rc;
}

int snc_get_mode(snc_device *d, uint8_t *mode, uint8_t *output_enabled, uint32_t timeout_ms)
{
    ENTRY(d);
    if (!mode || !output_enabled) return SNC_EARG;
    snc_req r;
    req_init(&r, SLED_CMD_GET_MODE, NULL, 0, ROUTE_PAD);
    int rc = dev_call(d, &r, timeout_ms);
    if (rc != SNC_OK) return rc;
    /* GET_MODE answers with an ACK whose detail is [mode][output_enabled]. */
    if (!r.ack.have || r.ack.detail_len < 2) return SNC_EPROTO;
    *mode = r.ack.detail[0];
    *output_enabled = r.ack.detail[1];
    return SNC_OK;
}

int snc_set_brightness(snc_device *d, uint8_t value, snc_ack *ack, uint32_t timeout_ms)
{
    ENTRY(d);
    shieldnet_set_brightness_req_t req = { value };
    uint8_t b[1];
    if (!shieldnet_encode_set_brightness(&req, b, sizeof b)) return SNC_EARG;
    return cmd_call(d, 0, SLED_CMD_SET_BRIGHTNESS, b, sizeof b, ROUTE_PAD, ack, timeout_ms);
}

int snc_set_fps(snc_device *d, uint8_t fps, snc_ack *ack, uint32_t timeout_ms)
{
    ENTRY(d);
    shieldnet_set_fps_req_t req = { fps };
    uint8_t b[1];
    if (!shieldnet_encode_set_fps(&req, b, sizeof b)) return SNC_EARG;
    return cmd_call(d, 0, SLED_CMD_SET_FPS, b, sizeof b, ROUTE_PAD, ack, timeout_ms);
}

int snc_set_mode(snc_device *d, uint8_t wire_mode, snc_ack *ack, uint32_t timeout_ms)
{
    ENTRY(d);
    shieldnet_set_mode_req_t req = { wire_mode };
    uint8_t b[1];
    if (!shieldnet_encode_set_mode(&req, b, sizeof b)) return SNC_EARG;
    return cmd_call(d, 0, SLED_CMD_SET_MODE, b, sizeof b, ROUTE_PAD, ack, timeout_ms);
}

int snc_power_on(snc_device *d, snc_ack *ack, uint32_t timeout_ms)
{
    ENTRY(d);
    return cmd_call(d, 0, SLED_CMD_ON, NULL, 0, ROUTE_PAD, ack, timeout_ms);
}

int snc_power_off(snc_device *d, snc_ack *ack, uint32_t timeout_ms)
{
    ENTRY(d);
    return cmd_call(d, 0, SLED_CMD_OFF, NULL, 0, ROUTE_PAD, ack, timeout_ms);
}

int snc_set_ntp_server(snc_device *d, uint8_t addr_type, const uint8_t *addr, uint8_t addr_len,
                       uint16_t port)
{
    ENTRY(d);
    snc_ctx *c = d->ctx;
    plat_mutex_lock(c->mu);
    int rc = dev_state_err(d);
    int pts = d->has_pts;
    unsigned gen = d->gen;
    plat_mutex_unlock(c->mu);
    TEST_HOOK(c);
    if (rc != SNC_OK) return rc;
    if (!pts) return SNC_ENOTSUP;
    shieldnet_ntp_server_req_t req = { addr_type, addr_len, port, addr };
    uint8_t b[4 + 255];
    size_t n = shieldnet_encode_ntp_server(&req, b, sizeof b);
    if (!n) return SNC_EARG;
    snc_req r;
    req_init(&r, SLED_CMD_NTP_SERVER, b, n, ROUTE_PAD);
    r.no_reply = 1;
    r.gen = gen;
    return dev_call(d, &r, NTP_SEND_MS);
}

int snc_push_frame(snc_device *dev, uint64_t frame_no, const uint8_t *px, size_t len,
                   int64_t not_before_ns, int64_t not_after_ns)
{
    if (!dev || !px || len == 0 || len % 4 != 0 || len > UINT32_MAX) return SNC_EARG;
    /* pushing keeps reap() from freeing dev while this call is inside it, except at
     * context teardown (reap(c, 1) frees regardless). It cannot cover a push that
     * starts while snc_close runs: the caller must stop pushing first (header).
     * Beyond that this takes fmu and nothing else. In particular not ctx->mu: the
     * loop holds that for a whole pump. */
    atomic_fetch_add(&dev->pushing, 1);
    plat_mutex_lock(dev->fmu);
    int rc = dev->f_err;
    if (rc == SNC_OK) {
        if (!dev->f_pixel) rc = SNC_ENOTSUP;
        else if (len > dev->f_maxlen) rc = SNC_EARG;
        else if (SHIELDNET_PIXEL_FRAME_HEADER_LEN + len > dev->f_cap) rc = SNC_ETOO_LARGE;
        else if (dev->f_full) rc = SNC_EBUSY; /* nothing touched: a queued frame is never replaced */
        else {
            uint8_t *b = dev->fbuf[0];
            shieldnet_encode_pixel_frame_header(frame_no, not_before_ns, not_after_ns,
                                                (uint32_t)len, b);
            memcpy(b + SHIELDNET_PIXEL_FRAME_HEADER_LEN, px, len);
            dev->f_len[0] = SHIELDNET_PIXEL_FRAME_HEADER_LEN + len;
            dev->f_full = 1;
        }
    }
    plat_mutex_unlock(dev->fmu);
    if (rc == SNC_OK) plat_wake_send(&dev->ctx->wake); /* the loop need not wait out its poll */
    atomic_fetch_sub(&dev->pushing, 1);
    return rc;
}

int snc_frame_max_len(snc_device *dev, size_t *max_len)
{
    if (!dev || !max_len) return SNC_EARG;
    atomic_fetch_add(&dev->pushing, 1);
    plat_mutex_lock(dev->fmu);
    int rc = dev->f_err;
    if (rc == SNC_OK && !dev->f_pixel) rc = SNC_ENOTSUP;
    if (rc == SNC_OK) {
        size_t m = dev->f_cap > SHIELDNET_PIXEL_FRAME_HEADER_LEN
                       ? dev->f_cap - SHIELDNET_PIXEL_FRAME_HEADER_LEN : 0;
        if (m > dev->f_maxlen) m = dev->f_maxlen;
        if (m > UINT32_MAX) m = UINT32_MAX;
        *max_len = m & ~(size_t)3;
    }
    plat_mutex_unlock(dev->fmu);
    atomic_fetch_sub(&dev->pushing, 1);
    return rc;
}

int snc_frame_busy(snc_device *dev)
{
    if (!dev) return SNC_EARG;
    atomic_fetch_add(&dev->pushing, 1);
    plat_mutex_lock(dev->fmu);
    int rc = dev->f_err;
    if (rc == SNC_OK && !dev->f_pixel) rc = SNC_ENOTSUP;
    if (rc == SNC_OK) rc = dev->f_full ? 1 : 0;
    plat_mutex_unlock(dev->fmu);
    atomic_fetch_sub(&dev->pushing, 1);
    return rc;
}

int snc_frame_times(snc_ctx *ctx, int64_t lead_ns, int64_t window_ns, int64_t *not_before_ns,
                    int64_t *not_after_ns)
{
    if (!ctx || !not_before_ns || !not_after_ns || lead_ns < 0 || window_ns < 0) return SNC_EARG;
    int64_t real = ctx_real_ns(ctx);
    if (real <= 0) {
        *not_before_ns = *not_after_ns = 0;
        return SNC_OK;
    }
    int64_t lead = lead_ns < SN_PTS_MAX_LEAD_NS ? lead_ns : SN_PTS_MAX_LEAD_NS;
    int64_t nb = real > INT64_MAX - lead ? INT64_MAX : real + lead; /* saturates */
    *not_before_ns = nb;
    *not_after_ns = window_ns == 0 ? 0 : nb > INT64_MAX - window_ns ? INT64_MAX : nb + window_ns;
    return SNC_OK;
}

int snc_request(snc_device *d, uint8_t kind, const uint8_t *body, size_t len, uint32_t flags,
                uint8_t expect_kind, snc_reply_fn on_typed, void *ud, snc_ack *ack,
                uint32_t timeout_ms)
{
    ENTRY(d);
    if ((flags & ~(uint32_t)(SNC_PAD | SNC_COMPRESS | SNC_NO_REPLY)) ||
        (flags & (SNC_PAD | SNC_COMPRESS)) == (SNC_PAD | SNC_COMPRESS))
        return SNC_EARG;
    if (!body && len) return SNC_EARG;
    int no_reply = (flags & SNC_NO_REPLY) != 0;
    if (!no_reply && ack && !OUT_OK(ack)) return SNC_EARG;
    /* PIXEL_FRAME and NTP_SERVER are never answered; the ACK kind is not a typed reply. */
    if ((kind == SLED_CMD_PIXEL_FRAME || kind == SLED_CMD_NTP_SERVER) && !(flags & SNC_NO_REPLY))
        return SNC_EARG;
    if (!no_reply && expect_kind == SLED_RESP_ACK) return SNC_EARG;
    snc_req r;
    req_init(&r, kind, body, len,
             flags & SNC_PAD ? ROUTE_PAD : flags & SNC_COMPRESS ? ROUTE_COMPRESS : ROUTE_PLAIN);
    r.no_reply = (flags & SNC_NO_REPLY) != 0;
    if (!r.no_reply) {
        r.expect_kind = expect_kind;
        r.on_typed = on_typed;
        r.on_typed_ud = ud;
    }
    int rc = dev_call(d, &r, timeout_ms);
    ack_write(ack, &r, rc);
    return rc;
}
