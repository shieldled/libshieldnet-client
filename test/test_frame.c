/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
#include "snc_proto.h"
#include "snc_test.h"
#include "fake_device.h"
#include "plat.h"

#include "shieldnet/command.h"
#include "shieldnet/command_encode.h"
#include "shieldnet/sn_client.h"

#include <sodium.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #c); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

#define FLAG_COMPRESSED 0x80000000u
#define HDR             SHIELDNET_PIXEL_FRAME_HEADER_LEN

static void sleep_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

static int64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static int wait_raw(fake_dev *f, uint8_t kind, int at_least, long ms)
{
    for (long t = 0; t < ms; t += 2) {
        if (fake_raw(f, kind) >= at_least) return 1;
        sleep_ms(2);
    }
    return fake_raw(f, kind) >= at_least;
}

typedef struct {
    snc_ctx *ctx;
    fake_dev *fake;
    fake_cfg cfg;
    snc_device *dev;
} env;

static int env_start_x(env *e, uint16_t strips, uint16_t leds, uint32_t envelope, int ext)
{
    memset(e, 0, sizeof *e);
    if (ext) fake_cfg_use_ext(&e->cfg);
    memset(e->cfg.psk, 0x11, sizeof e->cfg.psk);
    for (int i = 0; i < 8; i++) e->cfg.device_id[i] = (uint8_t)(i + 1);
    e->cfg.strips = strips;
    e->cfg.leds = leds;
    e->cfg.envelope = envelope;
    e->ctx = snc_ctx_new(NULL);
    if (!e->ctx) return 1;
    snc_test_skip_source_check(e->ctx);
    e->fake = fake_start(&e->cfg);
    return e->fake ? 0 : 1;
}

static int env_start(env *e, uint16_t strips, uint16_t leds, uint32_t envelope)
{
    return env_start_x(e, strips, leds, envelope, 0);
}

static int connect_one(snc_ctx *ctx, fake_dev *fake, const fake_cfg *cfg, snc_device **dev)
{
    snc_connect_opts o;
    memset(&o, 0, sizeof o);
    o.struct_size = sizeof o;
    o.addr = "127.0.0.1";
    o.port = fake_port(fake);
    memcpy(o.device_id, cfg->device_id, 8);
    memset(o.psk, 0x11, sizeof o.psk);
    o.timeout_ms = 10000;
    if (snc_connect(ctx, &o, dev) != SNC_OK) return 1;
    return snc_set_mode(*dev, 1, NULL, 5000) != SNC_OK; /* the device drops frames otherwise */
}

static int env_up(env *e, uint16_t strips, uint16_t leds, uint32_t envelope)
{
    return env_start(e, strips, leds, envelope) || connect_one(e->ctx, e->fake, &e->cfg, &e->dev);
}

/* A device with the fake extension, which ACKs private kind 0x60 (a large bulk send). */
static int env_up_ext(env *e, uint16_t strips, uint16_t leds, uint32_t envelope)
{
    return env_start_x(e, strips, leds, envelope, 1) || connect_one(e->ctx, e->fake, &e->cfg, &e->dev);
}

static void env_down(env *e)
{
    if (e->dev) snc_close(e->dev);
    snc_ctx_free(e->ctx);
    fake_stop(e->fake);
}

static uint8_t g_buf[40000];
static uint8_t g_px[40000];

/* Push len bytes and wait until the device has received it, so the next push finds the
 * slot empty. */
static int push_wait(env *e, uint64_t no, size_t len)
{
    int before = fake_raw(e->fake, 0);
    int rc = snc_push_frame(e->dev, no, g_px, len, 0, 0);
    if (rc == SNC_OK && !wait_raw(e->fake, 0, before + 1, 3000)) return -1000;
    return rc;
}

static int frame_bytes(void)
{
    env e;
    CHECK(env_up(&e, 2, 10, 0) == 0);
    uint8_t px[16], exp[HDR + 16];
    randombytes_buf(px, sizeof px);
    shieldnet_encode_pixel_frame_header(7, 1000, 2000, 16, exp);
    memcpy(exp + HDR, px, 16);
    CHECK(snc_push_frame(e.dev, 7, px, 16, 1000, 2000) == SNC_OK);
    CHECK(wait_raw(e.fake, 0, 1, 2000));
    size_t len;
    uint32_t mt, wire, orig;
    CHECK(fake_last(e.fake, 0, g_buf, sizeof g_buf, &len, &mt, &wire, &orig));
    CHECK(len == sizeof exp && memcmp(g_buf, exp, len) == 0);
    env_down(&e);
    return 0;
}

static int frame_size_rules(void)
{
    env e;
    CHECK(env_up(&e, 2, 10, 0) == 0); /* bpp 3: the stride is still 4 */
    randombytes_buf(g_px, 100);
    CHECK(push_wait(&e, 1, 80) == SNC_OK);
    CHECK(push_wait(&e, 2, 60) == SNC_OK); /* partial */
    CHECK(snc_push_frame(e.dev, 3, g_px, 84, 0, 0) == SNC_EARG);
    CHECK(snc_push_frame(e.dev, 4, g_px, 62, 0, 0) == SNC_EARG);
    CHECK(snc_push_frame(e.dev, 5, g_px, 0, 0, 0) == SNC_EARG);
    CHECK(snc_push_frame(e.dev, 6, NULL, 8, 0, 0) == SNC_EARG);
    CHECK(fake_raw(e.fake, 0) == 2);
    env_down(&e);
    return 0;
}

static int frame_too_large(void)
{
    env e;
    CHECK(env_up(&e, 1, 10000, 65536) == 0); /* 40 000 bytes of pixels fit the geometry */
    randombytes_buf(g_px, 40000);
    CHECK(snc_push_frame(e.dev, 1, g_px, 32484, 0, 0) == SNC_ETOO_LARGE); /* 28+len = 32512 */
    CHECK(fake_raw(e.fake, 0) == 0);
    CHECK(push_wait(&e, 2, 32480) == SNC_OK); /* 28+len = 32508 = max_app_body */
    env_down(&e);
    return 0;
}

static int frame_too_large_envelope(void)
{
    env e;
    CHECK(env_up(&e, 2, 1000, 1024) == 0); /* envelope - 16 = 1008 */
    randombytes_buf(g_px, 2000);
    CHECK(snc_push_frame(e.dev, 1, g_px, 984, 0, 0) == SNC_ETOO_LARGE); /* 1012 */
    CHECK(push_wait(&e, 2, 980) == SNC_OK);                              /* 1008 */
    env_down(&e);
    return 0;
}

static int frame_busy(void)
{
    env e;
    CHECK(env_up(&e, 2, 4096, 32768) == 0);
    randombytes_buf(g_px, 32480);
    fake_set_silent(e.fake, 1); /* no ACKs: the first frame fills the send queue */
    CHECK(snc_push_frame(e.dev, 1, g_px, 32480, 0, 0) == SNC_OK);
    sleep_ms(100);
    CHECK(snc_push_frame(e.dev, 2, g_px, 32480, 0, 0) == SNC_OK); /* in the slot, queue full */
    sleep_ms(100);
    int busy = 0;
    for (int i = 0; i < 20; i++) {
        int64_t t0 = now_ns();
        int rc = snc_push_frame(e.dev, 3 + (uint64_t)i, g_px, 32480, 0, 0);
        CHECK(now_ns() - t0 < 5 * 1000000);
        CHECK(rc == SNC_OK || rc == SNC_EBUSY);
        busy += rc == SNC_EBUSY;
        sleep_ms(2);
    }
    CHECK(busy >= 1);
    fake_set_silent(e.fake, 0);
    env_down(&e);
    return 0;
}

static uint64_t be64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = v << 8 | p[i];
    return v;
}

static int frame_queued_not_replaced(void)
{
    env e;
    CHECK(env_up(&e, 2, 4096, 32768) == 0);
    randombytes_buf(g_px, 32480);
    fake_set_silent(e.fake, 1);
    CHECK(snc_push_frame(e.dev, 101, g_px, 32480, 0, 0) == SNC_OK);
    sleep_ms(100);
    CHECK(snc_push_frame(e.dev, 102, g_px, 32480, 0, 0) == SNC_OK); /* stuck in the slot */
    sleep_ms(100);
    for (uint64_t n = 103; n < 108; n++) CHECK(snc_push_frame(e.dev, n, g_px, 32480, 0, 0) == SNC_EBUSY);
    fake_set_silent(e.fake, 0);
    CHECK(wait_raw(e.fake, 0, 2, 15000)); /* both queued frames arrive... */
    sleep_ms(300);
    CHECK(fake_raw(e.fake, 0) == 2); /* ...and nothing that was refused does */
    size_t len;
    uint32_t mt, wire, orig;
    CHECK(fake_last(e.fake, 0, g_buf, sizeof g_buf, &len, &mt, &wire, &orig));
    CHECK(be64(g_buf) == 102);
    CHECK(snc_push_frame(e.dev, 200, g_px, 32480, 0, 0) == SNC_OK); /* the slot is free again */
    env_down(&e);
    return 0;
}

static int frame_compression(void)
{
    env e;
    CHECK(env_up(&e, 2, 4096, 32768) == 0);
    size_t len;
    uint32_t mt, wire, orig;
    memset(g_px, 0, 4096); /* shrinks: compressed */
    CHECK(push_wait(&e, 1, 4096) == SNC_OK);
    CHECK(fake_last(e.fake, 0, g_buf, sizeof g_buf, &len, &mt, &wire, &orig));
    CHECK(len == HDR + 4096 && orig == HDR + 4096);
    CHECK((mt & FLAG_COMPRESSED) && wire < HDR + 4096 + 16);
    /* Does not shrink (header fields all nonzero, pixels random): sent as is, never padded. */
    randombytes_buf(g_px, 100);
    int before = fake_raw(e.fake, 0);
    CHECK(snc_push_frame(e.dev, UINT64_C(0x0102030405060708), g_px, 100,
                         INT64_C(0x1112131415161718), INT64_C(0x2122232425262728)) == SNC_OK);
    CHECK(wait_raw(e.fake, 0, before + 1, 3000));
    CHECK(fake_last(e.fake, 0, g_buf, sizeof g_buf, &len, &mt, &wire, &orig));
    CHECK(len == HDR + 100 && !(mt & FLAG_COMPRESSED) && wire == HDR + 100 + 16 && orig == len);
    env_down(&e);
    return 0;
}

static int frame_times(void)
{
    snc_ctx *c = snc_ctx_new(NULL);
    CHECK(c);
    int64_t nb = -1, na = -1;
    snc_test_set_real_ns(c, INT64_C(5000000000000000000));
    CHECK(snc_frame_times(c, INT64_C(5000000000), 0, &nb, &na) == SNC_OK);
    CHECK(nb == INT64_C(5000000000000000000) + INT64_C(1000000000)); /* lead clamped to 1 s */
    CHECK(na == 0);
    CHECK(snc_frame_times(c, INT64_C(500000000), INT64_C(3000000000), &nb, &na) == SNC_OK);
    CHECK(nb == INT64_C(5000000000000000000) + INT64_C(500000000));
    CHECK(na == nb + INT64_C(3000000000));
    snc_test_set_real_ns(c, 0);
    CHECK(snc_frame_times(c, INT64_C(500000000), INT64_C(3000000000), &nb, &na) == SNC_OK);
    CHECK(nb == 0 && na == 0);
    snc_test_set_real_ns(c, -1); /* unpinned: the host clock, plus the test offset */
    CHECK(snc_frame_times(c, 0, 0, &nb, &na) == SNC_OK);
    CHECK(nb > INT64_C(1700000000000000000));
    int64_t before = nb;
    snc_test_advance(c, 5000);
    CHECK(snc_frame_times(c, 0, 0, &nb, &na) == SNC_OK);
    CHECK(nb - before >= INT64_C(5000000000));
    CHECK(snc_frame_times(NULL, 0, 0, &nb, &na) == SNC_EARG);
    CHECK(snc_frame_times(c, -1, 0, &nb, &na) == SNC_EARG);
    CHECK(snc_frame_times(c, 0, -1, &nb, &na) == SNC_EARG);
    CHECK(snc_frame_times(c, INT64_MIN, INT64_MIN, &nb, &na) == SNC_EARG);
    snc_test_set_real_ns(c, INT64_MAX - 5);
    CHECK(snc_frame_times(c, INT64_MAX, INT64_MAX, &nb, &na) == SNC_OK);
    CHECK(nb == INT64_MAX && na == INT64_MAX);
    snc_test_set_real_ns(c, INT64_C(5000000000000000000));
    CHECK(snc_frame_times(c, 0, INT64_MAX, &nb, &na) == SNC_OK);
    CHECK(nb == INT64_C(5000000000000000000) && na == INT64_MAX);
    snc_ctx_free(c);
    return 0;
}

static int frame_session_end_drops_queue(void)
{
    env e;
    CHECK(env_up(&e, 2, 4096, 32768) == 0);
    randombytes_buf(g_px, 32480);
    fake_set_silent(e.fake, 1);
    CHECK(snc_push_frame(e.dev, 1, g_px, 32480, 0, 0) == SNC_OK);
    sleep_ms(100);
    CHECK(snc_push_frame(e.dev, 2, g_px, 32480, 0, 0) == SNC_OK); /* staged behind a full queue */
    sleep_ms(100);
    CHECK(snc_push_frame(e.dev, 3, g_px, 32480, 0, 0) == SNC_EBUSY);
    snc_test_inject_end(e.dev, SN_CLIENT_END_BROKEN);
    int rc = SNC_OK;
    for (int i = 0; i < 500 && rc == SNC_OK; i++) {
        sleep_ms(2);
        rc = snc_push_frame(e.dev, 4, g_px, 32480, 0, 0);
    }
    CHECK(rc == SNC_ESESSION_DEAD);
    fake_set_silent(e.fake, 0);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    CHECK(snc_set_mode(e.dev, 1, NULL, 5000) == SNC_OK);
    int before = fake_raw(e.fake, 0);
    CHECK(snc_push_frame(e.dev, 5, g_px, 32480, 0, 0) == SNC_OK); /* not EBUSY: the old frame is gone */
    CHECK(wait_raw(e.fake, 0, before + 1, 3000));
    sleep_ms(200);
    size_t len;
    uint32_t mt, wire, orig;
    CHECK(fake_last(e.fake, 0, g_buf, sizeof g_buf, &len, &mt, &wire, &orig));
    CHECK(be64(g_buf) == 5);
    env_down(&e);
    return 0;
}

/* ---- the loop busy, pushes unaffected ---------------------------------- */

typedef struct {
    snc_device *dev;
    atomic_int stop;
} load_arg;

static void load_thread(void *p)
{
    load_arg *a = p;
    static const uint8_t blob[512] = { 1 };
    while (!atomic_load(&a->stop)) (void)snc_request(a->dev, 0x60, blob, sizeof blob, SNC_COMPRESS, 0, NULL, NULL, NULL, 500);
}

static int frame_push_nonblocking_under_load(void)
{
    env e;
    CHECK(env_up_ext(&e, 2, 10, 0) == 0);
    snc_test_set_pump_delay(e.ctx, 60); /* every pump holds ctx->mu 60 ms more */
    load_arg a = { e.dev, 0 };
    plat_thread *t[2];
    for (int i = 0; i < 2; i++) CHECK((t[i] = plat_thread_start(load_thread, &a)));
    sleep_ms(50);
    uint8_t px[40];
    randombytes_buf(px, sizeof px);
    int64_t worst = 0;
    int ok = 0, busy = 0;
    for (int i = 0; i < 1000; i++) {
        int64_t t0 = now_ns();
        int rc = snc_push_frame(e.dev, (uint64_t)i, px, sizeof px, 0, 0);
        int64_t dt = now_ns() - t0;
        if (dt > worst) worst = dt;
        if (dt >= 10000000) { /* a push waiting on ctx->mu would take tens of ms */
            fprintf(stderr, "push %d took %lld us\n", i, (long long)(dt / 1000));
            return 1;
        }
        ok += rc == SNC_OK;
        busy += rc == SNC_EBUSY;
        CHECK(rc == SNC_OK || rc == SNC_EBUSY);
        sleep_ms(1);
    }
    atomic_store(&a.stop, 1);
    for (int i = 0; i < 2; i++) plat_thread_join(t[i]);
    fprintf(stderr, "worst push %lld us, %d ok, %d busy\n", (long long)(worst / 1000), ok, busy);
    CHECK(ok > 0);
    env_down(&e);
    return 0;
}


typedef struct {
    snc_device *dev;
    atomic_int  stop;
} push_arg;

static void pusher_thread(void *p)
{
    push_arg *a = p;
    static uint8_t px[4096];
    randombytes_buf(px, sizeof px);
    uint64_t n = 0;
    while (!atomic_load(&a->stop)) {
        if (snc_push_frame(a->dev, n, px, sizeof px, 0, 0) == SNC_OK) n++;
        else sleep_ms(0);
    }
}

static int frame_does_not_starve_requests(void)
{
    env e;
    CHECK(env_up_ext(&e, 2, 8192, 65536) == 0);
    push_arg a = { e.dev, 0 };
    plat_thread *t = plat_thread_start(pusher_thread, &a);
    CHECK(t);
    sleep_ms(100); /* the mailbox is saturated */
    static uint8_t blob[24000];
    randombytes_buf(blob, sizeof blob);
    int rc = snc_request(e.dev, 0x60, blob, sizeof blob, SNC_COMPRESS, 0, NULL, NULL, NULL, 3000);
    atomic_store(&a.stop, 1);
    plat_thread_join(t);
    CHECK(rc == SNC_OK);
    env_down(&e);
    return 0;
}

/* ---- 4 devices at 60 fps ----------------------------------------------- */

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define UNDER_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) || \
    __has_feature(undefined_behavior_sanitizer)
#define UNDER_SANITIZER 1
#endif
#endif

#define NDEV   4
#define FPS    60
#define SECS   30
#define FRAMES (FPS * SECS)

typedef struct {
    _Atomic uint32_t n;
    uint32_t         us[FRAMES + 16];
} lat;

static void lat_sink(void *ud, const uint8_t *payload, size_t len)
{
    lat *l = ud;
    if (len < HDR + 8) return;
    int64_t sent;
    memcpy(&sent, payload + HDR, 8);
    int64_t d = (now_ns() - sent) / 1000;
    uint32_t i = atomic_load(&l->n);
    if (i < FRAMES + 16) l->us[i] = (uint32_t)(d < 0 ? 0 : d);
    atomic_store(&l->n, i + 1);
}

static int cmp_u32(const void *a, const void *b)
{
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y;
}

static int frame_4dev_60fps(void)
{
#ifdef UNDER_SANITIZER
    return 77;
#else
    static lat lats[NDEV];
    fake_dev *fk[NDEV];
    fake_cfg cfg[NDEV];
    snc_device *dev[NDEV];
    snc_ctx *ctx = snc_ctx_new(NULL);
    CHECK(ctx);
    snc_test_skip_source_check(ctx);
    for (int i = 0; i < NDEV; i++) {
        memset(&cfg[i], 0, sizeof cfg[i]);
        memset(cfg[i].psk, 0x11, sizeof cfg[i].psk);
        for (int k = 0; k < 8; k++) cfg[i].device_id[k] = (uint8_t)(i * 16 + k + 1);
        cfg[i].strips = 2;
        cfg[i].leds = 1024; /* 8192 bytes of pixels */
        fk[i] = fake_start(&cfg[i]);
        CHECK(fk[i]);
        fake_set_pixel_sink(fk[i], lat_sink, &lats[i]);
        CHECK(connect_one(ctx, fk[i], &cfg[i], &dev[i]) == 0);
    }
    static uint8_t px[4096];
    randombytes_buf(px, sizeof px);
    unsigned busy = 0, pushed = 0;
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    for (int f = 0; f < FRAMES; f++) {
        next.tv_nsec += 1000000000L / FPS;
        while (next.tv_nsec >= 1000000000L) {
            next.tv_nsec -= 1000000000L;
            next.tv_sec++;
        }
#ifdef _WIN32
        /* winpthreads' clock_nanosleep has no TIMER_ABSTIME on CLOCK_MONOTONIC. */
        int64_t left = ((int64_t)next.tv_sec * 1000000000 + next.tv_nsec) - now_ns();
        if (left > 0) sleep_ms((long)((left + 999999) / 1000000));
#else
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);
#endif
        for (int i = 0; i < NDEV; i++) {
            int64_t t = now_ns();
            memcpy(px, &t, 8);
            int rc = snc_push_frame(dev[i], (uint64_t)f, px, sizeof px, 0, 0);
            pushed++;
            busy += rc == SNC_EBUSY;
            CHECK(rc == SNC_OK || rc == SNC_EBUSY);
        }
    }
    sleep_ms(500);
    static uint32_t all[NDEV * (FRAMES + 16)];
    size_t n = 0;
    for (int i = 0; i < NDEV; i++) {
        uint32_t m = atomic_load(&lats[i].n);
        for (uint32_t k = 0; k < m && k < FRAMES + 16; k++) all[n++] = lats[i].us[k];
    }
    qsort(all, n, sizeof *all, cmp_u32);
    fprintf(stderr, "frame_4dev_60fps: %u pushes, %u EBUSY (%.4f%%), %zu received, p99 %u us, max %u us\n",
            pushed, busy, 100.0 * busy / pushed, n, n ? all[n * 99 / 100] : 0, n ? all[n - 1] : 0);
    CHECK(busy * 1000 <= pushed); /* <= 0.1 % */
    for (int i = 0; i < NDEV; i++) snc_close(dev[i]);
    snc_ctx_free(ctx);
    for (int i = 0; i < NDEV; i++) fake_stop(fk[i]);
    return 0;
#endif
}

/* ---- snc_frame_max_len ------------------------------------------------- */

static int frame_max_len_after_connect(void)
{
    env e;
    CHECK(env_start(&e, 2, 10, 0) == 0);
    e.dev = NULL;
    snc_connect_opts o;
    memset(&o, 0, sizeof o);
    o.struct_size = sizeof o;
    o.addr = "127.0.0.1";
    o.port = fake_port(e.fake);
    memcpy(o.device_id, e.cfg.device_id, 8);
    memset(o.psk, 0x11, sizeof o.psk);
    o.timeout_ms = 10000;
    CHECK(snc_connect(e.ctx, &o, &e.dev) == SNC_OK);
    size_t m = 12345;
    CHECK(snc_frame_max_len(e.dev, &m) == SNC_OK);
    CHECK(m == 80);
    env_down(&e);
    return 0;
}

static int frame_max_len_bounds(void)
{
    static const struct {
        uint16_t strips, leds;
        uint32_t envelope;
        size_t expect;
        int over_err;
    } t[] = {
        { 2, 10, 0, 80, SNC_EARG },
        { 1, 10000, 65536, 32480, SNC_ETOO_LARGE },
        { 2, 1000, 1024, 980, SNC_ETOO_LARGE },
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        env e;
        CHECK(env_up(&e, t[i].strips, t[i].leds, t[i].envelope) == 0);
        randombytes_buf(g_px, 40000);
        size_t m = 0;
        CHECK(snc_frame_max_len(e.dev, &m) == SNC_OK);
        CHECK(m == t[i].expect);
        CHECK(push_wait(&e, 1, m) == SNC_OK);
        CHECK(snc_push_frame(e.dev, 2, g_px, m + 4, 0, 0) == t[i].over_err);
        env_down(&e);
    }
    return 0;
}

static int frame_max_len_rounds_down(void)
{
    env e;
    CHECK(env_up(&e, 2, 1000, 1026) == 0);
    randombytes_buf(g_px, 40000);
    size_t m = 0;
    CHECK(snc_frame_max_len(e.dev, &m) == SNC_OK);
    CHECK(m == 980); /* 1026 - 16 - 28 = 982, rounded down */
    CHECK(push_wait(&e, 1, 980) == SNC_OK);
    env_down(&e);
    return 0;
}

static int frame_max_len_session_end(void)
{
    env e;
    CHECK(env_up(&e, 2, 10, 0) == 0);
    size_t m = 12345;
    snc_test_inject_end(e.dev, SN_CLIENT_END_BROKEN);
    int rc = SNC_OK;
    for (int i = 0; i < 500 && rc == SNC_OK; i++) {
        sleep_ms(2);
        m = 12345;
        rc = snc_frame_max_len(e.dev, &m);
    }
    CHECK(rc == SNC_ESESSION_DEAD);
    CHECK(m == 12345);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    CHECK(snc_frame_max_len(e.dev, &m) == SNC_OK);
    CHECK(m == 80);
    env_down(&e);
    return 0;
}

static int frame_max_len_args(void)
{
    env e;
    CHECK(env_up(&e, 2, 10, 0) == 0);
    size_t m = 0;
    CHECK(snc_frame_max_len(NULL, &m) == SNC_EARG);
    CHECK(snc_frame_max_len(e.dev, NULL) == SNC_EARG);
    env_down(&e);
    return 0;
}

static int frame_busy_reports_slot(void)
{
    env e;
    CHECK(env_up(&e, 2, 10, 0) == 0);
    CHECK(snc_frame_busy(e.dev) == 0);
    snc_test_set_pump_delay(e.ctx, 300);
    sleep_ms(50);
    CHECK(snc_push_frame(e.dev, 1, g_px, 80, 0, 0) == SNC_OK);
    CHECK(snc_frame_busy(e.dev) == 1);
    snc_test_set_pump_delay(e.ctx, 0);
    int free_ = 0;
    for (int i = 0; i < 1000 && !free_; i++) {
        free_ = snc_frame_busy(e.dev) == 0;
        if (!free_) sleep_ms(2);
    }
    CHECK(free_);
    CHECK(snc_frame_busy(NULL) == SNC_EARG);
    env_down(&e);
    return 0;
}

static int frame_max_len_nonblocking_under_load(void)
{
    env e;
    CHECK(env_up_ext(&e, 2, 10, 0) == 0);
    snc_test_set_pump_delay(e.ctx, 60); /* every pump holds ctx->mu 60 ms more */
    load_arg a = { e.dev, 0 };
    plat_thread *t[2];
    for (int i = 0; i < 2; i++) CHECK((t[i] = plat_thread_start(load_thread, &a)));
    sleep_ms(50);
    for (int i = 0; i < 1000; i++) {
        size_t m = 0;
        int64_t t0 = now_ns();
        int rc = snc_frame_max_len(e.dev, &m);
        int64_t dt = now_ns() - t0;
        if (dt >= 10000000) { /* a call waiting on ctx->mu would take tens of ms */
            fprintf(stderr, "snc_frame_max_len %d took %lld us\n", i, (long long)(dt / 1000));
            return 1;
        }
        CHECK(rc == SNC_OK);
        CHECK(m == 80);
        sleep_ms(1);
    }
    atomic_store(&a.stop, 1);
    for (int i = 0; i < 2; i++) plat_thread_join(t[i]);
    env_down(&e);
    return 0;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "frame_bytes", frame_bytes },
        { "frame_size_rules", frame_size_rules },
        { "frame_too_large", frame_too_large },
        { "frame_too_large_envelope", frame_too_large_envelope },
        { "frame_busy", frame_busy },
        { "frame_queued_not_replaced", frame_queued_not_replaced },
        { "frame_compression", frame_compression },
        { "frame_times", frame_times },
        { "frame_session_end_drops_queue", frame_session_end_drops_queue },
        { "frame_push_nonblocking_under_load", frame_push_nonblocking_under_load },
        { "frame_does_not_starve_requests", frame_does_not_starve_requests },
        { "frame_4dev_60fps", frame_4dev_60fps },
        { "frame_max_len_after_connect", frame_max_len_after_connect },
        { "frame_max_len_bounds", frame_max_len_bounds },
        { "frame_max_len_rounds_down", frame_max_len_rounds_down },
        { "frame_max_len_session_end", frame_max_len_session_end },
        { "frame_max_len_args", frame_max_len_args },
        { "frame_max_len_nonblocking_under_load", frame_max_len_nonblocking_under_load },
        { "frame_busy_reports_slot", frame_busy_reports_slot },
    };
    if (argc == 2)
        for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
            if (strcmp(argv[1], cases[i].name) == 0) return cases[i].fn();
    fprintf(stderr, "usage: %s <case>\n", argv[0]);
    return 2;
}
