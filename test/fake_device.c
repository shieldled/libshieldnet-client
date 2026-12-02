/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
#include "fake_device.h"
#include "test_net.h"

#include "shieldnet/payload_encode_policy.h"
#include "shieldnet/sn_agent_dispatch.h"
#include "shieldnet/sn_demux.h"
#include "shieldnet/sn_device.h"
#include "shieldnet/sn_kdf.h"

#include <pthread.h>
#include <sodium.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SCRIPT_MAX 12288
#define FAKE_BUF   33024 /* at least SN_CS_MSG_MAX + 64 */
#define LOG_MAX    1024

struct fake_dev {
    int           fd;
    uint16_t      port;
    fake_cfg      cfg;
    sn_device     dev;
    sn_prefix     local[1];
    sn_agent      ag;
    int           bound;       /* agent thread only */
    shieldnet_device_ops_t ops;
    uint8_t       raw[FAKE_BUF], dec[FAKE_BUF], decomp[FAKE_BUF], enc[FAKE_BUF];
    uint8_t       scratch[1100];
    pthread_t     rx_th, agent_th;
    atomic_int    stop;
    atomic_int    silent, stale_ack, omit_typed, stale_typed, double_typed, unsolicited, trailing_typed;
    atomic_int    mode, output_on, mode_err;
    atomic_int    promo_delay_ms; /* fake_set_promo_delay */
    atomic_int    ack_orig, ack_status; /* fake_set_ack_status */
    uint8_t       lt_kind, lt_body[SCRIPT_MAX]; /* agent thread only: the last typed reply */
    size_t        lt_len;
    atomic_int    datagrams;
    atomic_int    requests[256];
    atomic_int    raw_count[256]; /* every dispatched message, by kind, ACKed or not */
    atomic_int    nlog;
    uint8_t       log[LOG_MAX];
    uint8_t      *last_body[256]; /* under mu: the latest message of each kind */
    size_t        last_len[256];
    uint32_t      last_type[256], last_wire[256], last_orig[256];
    pthread_mutex_t mu;
    void        (*sink)(void *, const uint8_t *, size_t); /* under mu: see fake_set_pixel_sink */
    void         *sink_ud;
    int           want_bind;   /* a promotion happened; under mu */
    struct sockaddr_in peer;   /* under mu: the last client whose envelope datagram arrived */
    int           have_peer;   /* under mu */
    uint8_t       script[256][SCRIPT_MAX];
    size_t        script_len[256];
};

/* Seal-and-send sink: the datagram goes to the primary's canonical_source. */
static void fake_send_to(void *ctx, const uint8_t *buf, size_t len, const uint8_t dst[18])
{
    fake_dev *f = ctx;
    struct sockaddr_in to;
    memset(&to, 0, sizeof to);
    to.sin_family = AF_INET;
    memcpy(&to.sin_addr.s_addr, dst + 12, 4);
    to.sin_port = htons((uint16_t)((dst[16] << 8) | dst[17]));
    (void)sendto(f->fd, (const char *)buf, (int)len, 0, (struct sockaddr *)&to, sizeof to);
}

static uint32_t now32(void) { return shieldnet_os_now_ms(); }

static void fake_get_geometry(void *ctx, shieldnet_device_geometry_t *out)
{
    fake_dev *f = ctx;
    out->num_strips = f->cfg.strips ? f->cfg.strips : 2;
    out->leds_per_strip = f->cfg.leds ? f->cfg.leds : 10;
    out->led_bpp = f->cfg.bpp ? f->cfg.bpp : 3;
    out->max_payload = f->cfg.envelope ? f->cfg.envelope : 8256;
}

static void fake_get_tx_scratch(void *ctx, uint8_t **buf, size_t *cap)
{
    fake_dev *f = ctx;
    *buf = f->scratch;
    *cap = sizeof f->scratch;
}

static void op_brightness(void *c, uint8_t v) { (void)c; (void)v; }
/* The fake extension: capability x-test, ACKs private kind 0x60, accepts mode 2. */
static const char *const ext_caps[] = { "x-test" };
static int ext_handle(void *ctx, const shieldnet_device_ops_t *dev, uint8_t kind, uint64_t msgnum,
                      const uint8_t *payload, size_t len)
{
    (void)ctx; (void)payload; (void)len;
    if (kind != 0x60) return SHIELDNET_EXT_UNHANDLED;
    return shieldnet_send_ack(dev, kind, msgnum, 0, NULL, 0);
}
static bool ext_has_mode(void *ctx, uint8_t mode) { (void)ctx; return mode == 2; }
static const shieldnet_device_ext_t fake_ext = {
    .caps = ext_caps, .cap_count = 1, .handle = ext_handle, .has_mode = ext_has_mode,
};

static int op_mode(void *c, uint8_t m)
{
    fake_dev *f = c;
    int e = atomic_load(&f->mode_err);
    if (e) return e;
    atomic_store(&f->mode, m);
    return 0;
}
static int op_output(void *c, bool e) { (void)c; (void)e; return 0; }
static bool op_publish(void *c, const uint8_t *p, int n) { (void)c; (void)p; (void)n; return true; }
static void op_dropped(void *c) { (void)c; }
static void op_event(void *c, shieldnet_device_event_t e, uint8_t s) { (void)c; (void)e; (void)s; }
static void op_status(void *c, shieldnet_device_status_t *out)
{
    fake_dev *f = c;
    memset(out, 0, sizeof *out);
    out->mode = (uint8_t)atomic_load(&f->mode);
    out->output_enabled = atomic_load(&f->output_on) != 0;
}

int __real_shieldnet_command_dispatch(const shieldnet_device_ops_t *dev,
                                      const protocol_msg_header_t *hdr, const uint8_t *payload,
                                      size_t payload_len);

/* Linked with --wrap: every message the agent decrypted, before the command handler sees it,
 * so the tests can read its kind, flags, wire size and exact payload. */
int __wrap_shieldnet_command_dispatch(const shieldnet_device_ops_t *dev,
                                      const protocol_msg_header_t *hdr, const uint8_t *payload,
                                      size_t payload_len)
{
    fake_dev *f = dev->ctx;
    uint8_t kind = (uint8_t)(hdr->message_type & 0xFF);
    pthread_mutex_lock(&f->mu);
    uint8_t *nb = realloc(f->last_body[kind], payload_len ? payload_len : 1);
    if (nb) {
        f->last_body[kind] = nb;
        if (payload_len) memcpy(nb, payload, payload_len);
        f->last_len[kind] = payload_len;
        f->last_type[kind] = hdr->message_type;
        f->last_wire[kind] = hdr->size;
        f->last_orig[kind] = hdr->original_size;
    }
    int n = atomic_load(&f->nlog);
    if (n < LOG_MAX) f->log[n] = kind;
    void (*sink)(void *, const uint8_t *, size_t) = f->sink;
    void *sink_ud = f->sink_ud;
    pthread_mutex_unlock(&f->mu);
    if (sink && kind == 0) sink(sink_ud, payload, payload_len);
    atomic_fetch_add(&f->nlog, 1);
    atomic_fetch_add(&f->raw_count[kind], 1);
    return __real_shieldnet_command_dispatch(dev, hdr, payload, payload_len);
}

static int fake_send_response(void *ctx, uint8_t kind, const uint8_t *body, size_t len)
{
    fake_dev *f = ctx;
    uint8_t scripted[SCRIPT_MAX];
    pthread_mutex_lock(&f->mu);
    size_t sl = f->script_len[kind];
    if (sl) memcpy(scripted, f->script[kind], sl);
    pthread_mutex_unlock(&f->mu);
    if (sl) {
        body = scripted;
        len = sl;
    }
    if (kind == SLED_RESP_ACK) {
        int un = atomic_load(&f->unsolicited);
        if (un) {
            static const uint8_t junk[3] = { 1, 2, 3 };
            sn_agent_respond(&f->ag, now32(), (uint8_t)un, junk, sizeof junk);
        }
        if (len > 0) atomic_fetch_add(&f->requests[body[0]], 1);
        int st = atomic_load(&f->ack_status);
        if (st && len >= 2 && len <= SCRIPT_MAX && body[0] == (uint8_t)atomic_load(&f->ack_orig)) {
            memcpy(scripted, body, len);
            scripted[1] = (uint8_t)st;
            body = scripted;
        }
    } else {
        if (atomic_load(&f->omit_typed)) return 0;
        if (atomic_load(&f->stale_typed)) {
            /* This reply, then an ACK for another message, then the request's own ACK: the
             * client skips the other ACK and keeps the reply. */
            uint8_t stale[SLED_ACK_HEADER_SIZE] = { SLED_CMD_PING, SLED_ACK_OK };
            memset(stale + 4, 0xee, 8);
            int rc = sn_agent_respond(&f->ag, now32(), kind, body, len);
            sn_agent_respond(&f->ag, now32(), SLED_RESP_ACK, stale, sizeof stale);
            return rc;
        }
        if (atomic_load(&f->double_typed) && len) {
            uint8_t first[SCRIPT_MAX];
            memcpy(first, body, len);
            first[len - 1] ^= 0xff; /* differs from the real reply in its last byte */
            sn_agent_respond(&f->ag, now32(), kind, first, len);
        }
        if (atomic_load(&f->stale_ack)) {
            uint8_t stale[SLED_ACK_HEADER_SIZE] = { SLED_CMD_PING, SLED_ACK_OK };
            memset(stale + 4, 0xee, 8); /* a MessageNum no request carries */
            sn_agent_respond(&f->ag, now32(), SLED_RESP_ACK, stale, sizeof stale);
        }
    }
    if (kind != SLED_RESP_ACK && len <= SCRIPT_MAX) {
        f->lt_kind = kind;
        memcpy(f->lt_body, body, len);
        f->lt_len = len;
    }
    int rc = sn_agent_respond(&f->ag, now32(), kind, body, len);
    if (kind == SLED_RESP_ACK && atomic_load(&f->trailing_typed) && f->lt_len) {
        f->lt_body[f->lt_len - 1] ^= 0xff; /* a second reply that differs in its last byte */
        sn_agent_respond(&f->ag, now32(), f->lt_kind, f->lt_body, f->lt_len);
        f->lt_len = 0;
    }
    return rc;
}

static void *rx_main(void *p)
{
    fake_dev *f = p;
    uint8_t buf[2048];
    uint32_t last_tick = 0;
    while (!atomic_load(&f->stop)) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        long n = recvfrom(f->fd, (char *)buf, sizeof buf, 0, (struct sockaddr *)&from, &fl);
        /* The device's own maintenance tick, here rather than sn_device_start_tick, which
         * is one per process and so cannot serve two fake devices. */
        uint32_t t = now32();
        if (t - last_tick >= 15) {
            last_tick = t;
            sn_device_tick(&f->dev, t, shieldnet_os_now_ms64());
        }
        if (n <= 0) continue;
        atomic_fetch_add(&f->datagrams, 1);
        if (atomic_load(&f->silent)) continue;
        uint8_t a16[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        memcpy(a16 + 12, &from.sin_addr.s_addr, 4);
        uint16_t port = ntohs(from.sin_port);
        uint64_t now = shieldnet_os_now_ms64();
        switch (sn_classify_datagram(SN_ROLE_DEVICE, buf, (size_t)n)) {
        case SN_CLASS_INIT: {
            uint8_t out[SN_RETRY_LEN];
            if (sn_handle_init(&f->dev, buf, (size_t)n, a16, port, now, out) == SN_RETRY_LEN)
                sendto(f->fd, (const char *)out, SN_RETRY_LEN, 0, (struct sockaddr *)&from, fl);
            break;
        }
        case SN_CLASS_FINISH: {
            uint8_t out[SN_ADMIT_LEN];
            if (sn_handle_finish(&f->dev, buf, (size_t)n, a16, port, now, out) == SN_ADMIT_LEN)
                sendto(f->fd, (const char *)out, SN_ADMIT_LEN, 0, (struct sockaddr *)&from, fl);
            break;
        }
        case SN_CLASS_ENVELOPE:
            if (sn_handle_envelope(&f->dev, buf, (size_t)n, a16, port, now) == SN_ENV_PROMOTED) {
                int delay = atomic_load(&f->promo_delay_ms);
                if (delay > 0) shieldnet_os_sleep_ms((uint32_t)delay);
                pthread_mutex_lock(&f->mu);
                f->want_bind = 1;
                pthread_mutex_unlock(&f->mu);
            }
            pthread_mutex_lock(&f->mu);
            f->peer = from;
            f->have_peer = 1;
            pthread_mutex_unlock(&f->mu);
            break;
        default:
            break;
        }
    }
    return NULL;
}

void fake_send_junk(fake_dev *f, int n)
{
    struct sockaddr_in to;
    pthread_mutex_lock(&f->mu);
    int ok = f->have_peer;
    to = f->peer;
    pthread_mutex_unlock(&f->mu);
    if (!ok) return;
    uint8_t j[24];
    memset(j, 0xA5, sizeof j);
    for (int i = 0; i < n; i++) (void)sendto(f->fd, (const char *)j, sizeof j, 0, (struct sockaddr *)&to, sizeof to);
}

int fake_send_junk_len(fake_dev *f, size_t len)
{
    static uint8_t j[65507];
    struct sockaddr_in to;
    pthread_mutex_lock(&f->mu);
    int ok = f->have_peer;
    to = f->peer;
    pthread_mutex_unlock(&f->mu);
    if (!ok || len > sizeof j) return 0;
    return sendto(f->fd, (const char *)j, len, 0, (struct sockaddr *)&to, sizeof to) == (long)len;
}

/* Binds an agent to each new primary, once, and steps it until that session ends, as the
 * device firmware's agent task binds (unlike it, any step error here is fatal,
 * SN_AGENT_REFUSED included). A step error ends the agent and waits for the next promotion.
 * Binding anywhere else races the promotion: an agent bound to the new session before
 * want_bind is seen would then be ended by the rebind below. One window remains: if a
 * second promotion lands after want_bind is set but before the sn_agent_init that
 * answers it, the agent binds the newer session and the second want_bind then ends it.
 * No test drives two promotions that close together. */
static void *agent_main(void *p)
{
    fake_dev *f = p;
    while (!atomic_load(&f->stop)) {
        pthread_mutex_lock(&f->mu);
        int rebind = f->want_bind;
        f->want_bind = 0;
        pthread_mutex_unlock(&f->mu);
        if (rebind) {
            if (f->bound) sn_agent_end(&f->ag);
            f->bound = sn_agent_init(&f->ag, &f->dev, &f->ops, f->raw, sizeof f->raw, f->dec,
                                     sizeof f->dec, f->decomp, sizeof f->decomp, f->enc,
                                     sizeof f->enc) == 0;
        }
        if (!f->bound) {
            shieldnet_os_sleep_ms(2);
            continue;
        }
        int src = sn_agent_step(&f->ag, now32(), 20);
        if (src < 0) {
            fprintf(stderr, "fake_device: sn_agent_step failed (%d); ending the session\n", src);
            sn_agent_end(&f->ag);
            f->bound = 0;
        }
    }
    if (f->bound) sn_agent_end(&f->ag);
    return NULL;
}

fake_dev *fake_start(const fake_cfg *cfg)
{
    fake_dev *f = calloc(1, sizeof *f);
    if (!f) return NULL;
    f->cfg = *cfg;
    atomic_store(&f->mode, 1);
    atomic_store(&f->output_on, 1);
    pthread_mutex_init(&f->mu, NULL);
    uint8_t cookie[32], epoch[8];
    randombytes_buf(cookie, sizeof cookie);
    randombytes_buf(epoch, sizeof epoch);
    epoch[0] = 0;
    f->local[0].a16[10] = f->local[0].a16[11] = 0xff;
    f->local[0].a16[12] = 127;
    f->local[0].a16[15] = 1;
    f->local[0].is_v4 = 1;
    f->local[0].bits = 8;
    uint8_t k_dev[32];
    sn_derive_kdev(cfg->psk, cfg->device_id, k_dev);
    int irc = sn_device_init_kdev(&f->dev, k_dev, cfg->device_id, cookie, epoch, f->local, 1,
                                  shieldnet_os_now_ms64());
    sodium_memzero(k_dev, sizeof k_dev);
    sodium_memzero(cookie, sizeof cookie);
    if (irc != 0) {
        free(f);
        return NULL;
    }
    sn_device_locks_init(&f->dev);
    sn_device_set_source_check(&f->dev, 0);
    f->ops.ctx = f;
    f->ops.get_geometry = fake_get_geometry;
    f->ops.get_tx_scratch = fake_get_tx_scratch;
    f->ops.send_response = fake_send_response;
    f->ops.set_brightness = op_brightness;
    f->ops.set_fps = op_brightness;
    f->ops.set_mode = op_mode;
    f->ops.set_output_enabled = op_output;
    f->ops.publish_pixel_frame = op_publish;
    f->ops.note_frame_dropped = op_dropped;
    f->ops.emit_event = op_event;
    f->ops.get_status = op_status;
    if (cfg->use_ext) f->ops.ext = &fake_ext;

    f->fd = (int)socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    uint8_t zero[4] = { 0 };
    if (memcmp(cfg->bind_ip, zero, 4) == 0) sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    else memcpy(&sa.sin_addr, cfg->bind_ip, 4);
    socklen_t sl = sizeof sa;
    if (f->fd < 0 || test_sock_rcvtimeo(f->fd, 10) != 0 ||
        bind(f->fd, (struct sockaddr *)&sa, sizeof sa) != 0 ||
        getsockname(f->fd, (struct sockaddr *)&sa, &sl) != 0) {
        free(f);
        return NULL;
    }
    f->port = ntohs(sa.sin_port);
    sn_device_set_send_to(&f->dev, fake_send_to, f);
    pthread_create(&f->rx_th, NULL, rx_main, f);
    pthread_create(&f->agent_th, NULL, agent_main, f);
    return f;
}

void fake_stop(fake_dev *f)
{
    if (!f) return;
    atomic_store(&f->stop, 1);
    pthread_join(f->rx_th, NULL);
    pthread_join(f->agent_th, NULL);
    sn_device_release_primary(&f->dev);
    sn_device_wipe(&f->dev);
    sn_device_locks_free(&f->dev);
    test_sock_close(f->fd);
    pthread_mutex_destroy(&f->mu);
    for (int i = 0; i < 256; i++) free(f->last_body[i]);
    free(f);
}

uint16_t fake_port(fake_dev *f) { return f->port; }
int fake_datagrams(fake_dev *f) { return atomic_load(&f->datagrams); }
int fake_requests(fake_dev *f, uint8_t kind) { return atomic_load(&f->requests[kind]); }
void fake_set_silent(fake_dev *f, int v) { atomic_store(&f->silent, v); }
void fake_set_stale_ack(fake_dev *f, int v) { atomic_store(&f->stale_ack, v); }
void fake_set_ack_status(fake_dev *f, uint8_t orig_kind, uint8_t status)
{
    atomic_store(&f->ack_orig, orig_kind);
    atomic_store(&f->ack_status, status);
}
void fake_set_omit_typed(fake_dev *f, int v) { atomic_store(&f->omit_typed, v); }
void fake_set_promo_delay(fake_dev *f, int ms) { atomic_store(&f->promo_delay_ms, ms); }

void fake_script_response(fake_dev *f, uint8_t kind, const uint8_t *body, size_t len)
{
    pthread_mutex_lock(&f->mu);
    if (len > SCRIPT_MAX) len = 0;
    if (len) memcpy(f->script[kind], body, len);
    f->script_len[kind] = len;
    pthread_mutex_unlock(&f->mu);
}
void fake_set_stale_typed(fake_dev *f, int v) { atomic_store(&f->stale_typed, v); }
void fake_set_double_typed(fake_dev *f, int v) { atomic_store(&f->double_typed, v); }
void fake_set_mode(fake_dev *f, uint8_t mode) { atomic_store(&f->mode, mode); }
void fake_set_output(fake_dev *f, int on) { atomic_store(&f->output_on, on ? 1 : 0); }
void fake_set_mode_err(fake_dev *f, int err) { atomic_store(&f->mode_err, err); }
int fake_mode(fake_dev *f) { return atomic_load(&f->mode); }
int fake_raw(fake_dev *f, uint8_t kind) { return atomic_load(&f->raw_count[kind]); }
int fake_log_len(fake_dev *f) { return atomic_load(&f->nlog); }

int fake_log_kind(fake_dev *f, int i)
{
    pthread_mutex_lock(&f->mu);
    int k = i >= 0 && i < LOG_MAX ? f->log[i] : -1;
    pthread_mutex_unlock(&f->mu);
    return k;
}

int fake_last(fake_dev *f, uint8_t kind, uint8_t *body, size_t cap, size_t *len,
              uint32_t *message_type, uint32_t *wire_size, uint32_t *original_size)
{
    int ok = 0;
    pthread_mutex_lock(&f->mu);
    if (f->last_body[kind] && f->last_len[kind] <= cap) {
        memcpy(body, f->last_body[kind], f->last_len[kind]);
        *len = f->last_len[kind];
        *message_type = f->last_type[kind];
        *wire_size = f->last_wire[kind];
        *original_size = f->last_orig[kind];
        ok = 1;
    }
    pthread_mutex_unlock(&f->mu);
    return ok;
}
void fake_set_pixel_sink(fake_dev *f, void (*fn)(void *, const uint8_t *, size_t), void *ud)
{
    pthread_mutex_lock(&f->mu);
    f->sink = fn;
    f->sink_ud = ud;
    pthread_mutex_unlock(&f->mu);
}

void fake_set_unsolicited(fake_dev *f, int kind) { atomic_store(&f->unsolicited, kind); }
void fake_set_trailing_typed(fake_dev *f, int v) { atomic_store(&f->trailing_typed, v); }

void fake_cfg_use_ext(fake_cfg *c) { c->use_ext = 1; }
