/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
#include "snc_proto.h"
#include "snc_test.h"
#include "fake_device.h"
#include "plat.h"

#include "shieldnet/command.h"
#include "shieldnet/command_encode.h"
#include "shieldnet/payload_encode_policy.h"
#include "shieldnet/response_decode.h"

#include <sodium.h>
#include <stdatomic.h>
#include <stdio.h>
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

static void sleep_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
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

static int env_connect(env *e)
{
    snc_connect_opts o;
    memset(&o, 0, sizeof o);
    o.struct_size = sizeof o;
    o.addr = "127.0.0.1";
    o.port = fake_port(e->fake);
    memcpy(o.device_id, e->cfg.device_id, 8);
    memset(o.psk, 0x11, sizeof o.psk);
    o.timeout_ms = 10000;
    return snc_connect(e->ctx, &o, &e->dev) != SNC_OK;
}

static int env_up(env *e, uint16_t strips, uint16_t leds, uint32_t envelope)
{
    return env_start(e, strips, leds, envelope) || env_connect(e);
}

/* A device with the fake extension (capability x-test, private kind 0x60). */
static int env_up_ext(env *e, uint16_t strips, uint16_t leds, uint32_t envelope)
{
    return env_start_x(e, strips, leds, envelope, 1) || env_connect(e);
}

static void env_down(env *e)
{
    if (e->dev) snc_close(e->dev);
    snc_ctx_free(e->ctx);
    fake_stop(e->fake);
}

static uint8_t g_buf[40000];

/* The latest message of a kind equals exp. */
static int last_eq(env *e, uint8_t kind, const uint8_t *exp, size_t n)
{
    size_t len;
    uint32_t mt, wire, orig;
    if (!fake_last(e->fake, kind, g_buf, sizeof g_buf, &len, &mt, &wire, &orig)) return 0;
    return len == n && (n == 0 || memcmp(g_buf, exp, n) == 0);
}

static shieldnet_device_geometry_t geo_of(uint16_t strips, uint16_t leds)
{
    shieldnet_device_geometry_t g;
    memset(&g, 0, sizeof g);
    g.num_strips = strips;
    g.leds_per_strip = leds;
    g.led_bpp = 3;
    return g;
}

/* ---- request bodies ------------------------------------------------------- */

static int req_bytes_match_encoder(void)
{
    env e;
    CHECK(env_up(&e, 2, 1000, 0) == 0);
    uint8_t exp[4096];
    size_t n;

    {
        shieldnet_set_brightness_req_t r = { 77 };
        n = shieldnet_encode_set_brightness(&r, exp, sizeof exp);
        CHECK(n && snc_set_brightness(e.dev, 77, NULL, 2000) == SNC_OK);
        CHECK(last_eq(&e, SLED_CMD_SET_BRIGHTNESS, exp, n));
    }
    {
        shieldnet_set_fps_req_t r = { 30 };
        n = shieldnet_encode_set_fps(&r, exp, sizeof exp);
        CHECK(n && snc_set_fps(e.dev, 30, NULL, 2000) == SNC_OK);
        CHECK(last_eq(&e, SLED_CMD_SET_FPS, exp, n));
    }
    {
        shieldnet_set_mode_req_t r = { 1 };
        n = shieldnet_encode_set_mode(&r, exp, sizeof exp);
        CHECK(n && snc_set_mode(e.dev, 1, NULL, 2000) == SNC_OK);
        CHECK(last_eq(&e, SLED_CMD_SET_MODE, exp, n));
    }
    for (unsigned m = 0; m <= 255; m += 255) { /* any byte goes out as is; the device refuses a mode it lacks */
        shieldnet_set_mode_req_t r = { (uint8_t)m };
        snc_ack ack;
        memset(&ack, 0, sizeof ack);
        ack.struct_size = sizeof ack;
        n = shieldnet_encode_set_mode(&r, exp, sizeof exp);
        CHECK(n && snc_set_mode(e.dev, (uint8_t)m, &ack, 2000) == SNC_EDEVICE);
        CHECK(last_eq(&e, SLED_CMD_SET_MODE, exp, n));
    }
    env_down(&e);
    return 0;
}

static int req_empty_bodies(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    snc_status st;
    uint8_t mode = 9, en = 9;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_ping(e.dev, 2000) == SNC_OK);
    CHECK(snc_power_on(e.dev, NULL, 2000) == SNC_OK);
    CHECK(snc_power_off(e.dev, NULL, 2000) == SNC_OK);
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_OK);
    CHECK(snc_get_mode(e.dev, &mode, &en, 2000) == SNC_OK);
    CHECK(mode == 1 && en == 1);
    static const uint8_t kinds[] = { SLED_CMD_PING, SLED_CMD_ON, SLED_CMD_OFF,
                                     SLED_CMD_GET_STATUS, SLED_CMD_GET_MODE,
                                     SLED_CMD_GET_DEVICE_INFO };
    for (size_t i = 0; i < sizeof kinds; i++) {
        size_t len = 99;
        uint32_t mt, wire, orig;
        CHECK(fake_last(e.fake, kinds[i], g_buf, sizeof g_buf, &len, &mt, &wire, &orig));
        CHECK(len == 0 && orig == 0);
    }
    env_down(&e);
    return 0;
}

/* ---- typed replies and ACKs ------------------------------------------------ */

static int req_typed_then_ack(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);

    sled_status_resp_fields_t f;
    memset(&f, 0, sizeof f);
    f.frame_count = 0x0102030405060708ull;
    f.command_count = 0x1112131415161718ull;
    f.pixel_frames_dropped = 0x2122232425262728ull;
    f.led_refresh_errors = 0x31323334;
    f.mode = 1;
    f.connected = true;
    f.output_enabled = true;
    f.brightness = 200;
    f.target_fps = 60;
    uint8_t sb[SLED_STATUS_RESP_SIZE];
    sled_encode_status_resp(&f, sb);
    fake_script_response(e.fake, SLED_RESP_STATUS, sb, sizeof sb);

    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_OK);
    CHECK(st.frame_count == f.frame_count && st.command_count == f.command_count);
    CHECK(st.pixel_frames_dropped == f.pixel_frames_dropped);
    CHECK(st.led_refresh_errors == f.led_refresh_errors && st.mode == 1);
    CHECK(st.connected == 1 && st.output_enabled == 1);
    CHECK(st.brightness == 200 && st.target_fps == 60);
    env_down(&e);
    return 0;
}

static int req_ack_nonok(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    fake_set_ack_status(e.fake, SLED_CMD_SET_FPS, 1);
    snc_ack ack;
    memset(&ack, 0, sizeof ack);
    ack.struct_size = sizeof ack;
    CHECK(snc_set_fps(e.dev, 30, &ack, 2000) == SNC_EDEVICE);
    CHECK(ack.status == 1 && ack.orig_kind == SLED_CMD_SET_FPS && ack.orig_message_num != 0);
    env_down(&e);
    return 0;
}

static void count_cb(void *ud, uint8_t kind, const uint8_t *body, size_t len)
{
    (void)kind; (void)body; (void)len;
    ++*(int *)ud;
}

static int req_query_nonok_no_typed(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    fake_set_ack_status(e.fake, SLED_CMD_GET_STATUS, 1);
    snc_ack ack;
    memset(&ack, 0, sizeof ack);
    ack.struct_size = sizeof ack;
    int called = 0;
    CHECK(snc_request(e.dev, SLED_CMD_GET_STATUS, NULL, 0, SNC_PAD, SLED_RESP_STATUS, count_cb,
                      &called, &ack, 2000) == SNC_EDEVICE);
    CHECK(ack.status == 1 && called == 0);
    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_EDEVICE);
    env_down(&e);
    return 0;
}

static int req_ack_stale_skipped(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    fake_set_stale_ack(e.fake, 1);
    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_OK);
    CHECK(st.mode == 1 && st.output_enabled == 1);
    env_down(&e);
    return 0;
}

static int req_typed_kept_across_skipped_ack(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    /* an ACK for another message is skipped and does not discard the captured reply
     * (spec, Query framing). */
    fake_set_stale_typed(e.fake, 1);
    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_OK);
    CHECK(st.mode == 1 && st.output_enabled == 1);
    env_down(&e);
    return 0;
}

static int req_typed_not_carried_over(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_OK);
    fake_set_omit_typed(e.fake, 1);
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_EPROTO);
    env_down(&e);
    return 0;
}

static int req_typed_latest_wins(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    fake_set_double_typed(e.fake, 1);
    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_OK);
    CHECK(st.target_fps == 0); /* the second copy; the first ends in 0xff */
    env_down(&e);
    return 0;
}

static int req_unknown_kind_skipped(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    fake_set_unsolicited(e.fake, 0x9F);
    CHECK(snc_ping(e.dev, 2000) == SNC_OK);
    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_OK);
    env_down(&e);
    return 0;
}

/* ---- routing and size limits ------------------------------------------------ */

static int req_bulk_over_envelope(void)
{
    env e;
    CHECK(env_up_ext(&e, 0, 0, 8256) == 0);
    static uint8_t art[9000];
    CHECK(snc_request(e.dev, 0x60, art, sizeof art, SNC_COMPRESS, 0, NULL, NULL, NULL, 2000) ==
          SNC_ETOO_LARGE);
    sleep_ms(100);
    CHECK(fake_raw(e.fake, 0x60) == 0);

    /* Compressible and within the envelope: sent, and compressed. */
    CHECK(snc_request(e.dev, 0x60, art, 8000, SNC_COMPRESS, 0, NULL, NULL, NULL, 2000) == SNC_OK);
    size_t len;
    uint32_t mt, wire, orig;
    CHECK(fake_last(e.fake, 0x60, g_buf, sizeof g_buf, &len, &mt, &wire, &orig));
    CHECK((mt & FLAG_COMPRESSED) && len == 8000 && wire < len);
    env_down(&e);
    return 0;
}

typedef struct {
    snc_device *dev;
    int rc;
} bright_arg;

static void bright_thread(void *p)
{
    bright_arg *a = p;
    a->rc = snc_set_brightness(a->dev, 9, NULL, 2000);
}

static int req_retry_on_queue_full(void)
{
    env e;
    CHECK(env_up(&e, 2, 4096, 32768) == 0);
    static uint8_t frame[28 + 32480];
    shieldnet_encode_pixel_frame_header(1, 0, 0, 32480, frame);
    randombytes_buf(frame + 28, 32480);

    fake_set_silent(e.fake, 1);
    CHECK(snc_request(e.dev, SLED_CMD_PIXEL_FRAME, frame, sizeof frame,
                      SNC_COMPRESS | SNC_NO_REPLY, 0, NULL, NULL, NULL, 2000) == SNC_OK);
    CHECK(snc_test_queue_full_count(e.dev) == 0);

    bright_arg a = { e.dev, -1 };
    plat_thread *t = plat_thread_start(bright_thread, &a);
    CHECK(t);
    int seen = 0;
    for (int i = 0; i < 1000 && !(seen = snc_test_queue_full_count(e.dev) >= 1); i++) sleep_ms(1);
    fake_set_silent(e.fake, 0);
    plat_thread_join(t);
    CHECK(seen);
    CHECK(a.rc == SNC_OK);
    CHECK(wait_raw(e.fake, SLED_CMD_SET_BRIGHTNESS, 1, 1000));
    env_down(&e);
    return 0;
}

static int req_control_padded_not_compressed(void)
{
    env e;
    CHECK(env_up_ext(&e, 0, 0, 0) == 0);
    uint8_t body[132] = { 0 }; /* identical bytes: very compressible */
    CHECK(snc_request(e.dev, 0x60, body, sizeof body, SNC_PAD, 0, NULL, NULL, NULL, 2000) == SNC_OK);
    size_t len;
    uint32_t mt, wire, orig;
    CHECK(fake_last(e.fake, 0x60, g_buf, sizeof g_buf, &len, &mt, &wire, &orig));
    CHECK(!(mt & FLAG_COMPRESSED));
    CHECK(len == sizeof body && orig == len && wire == 256 + 16);
    env_down(&e);
    return 0;
}

static int req_pad_over_class_sent_unpadded(void)
{
    env e;
    CHECK(env_up_ext(&e, 0, 0, 0) == 0);
    uint8_t body[600] = { 0 };
    size_t len_p, len;
    uint32_t mt_p, wire_p, orig_p, mt, wire, orig;
    int rc_plain = snc_request(e.dev, 0x60, body, sizeof body, 0, 0, NULL, NULL,
                               NULL, 2000);
    CHECK(fake_last(e.fake, 0x60, g_buf, sizeof g_buf, &len_p, &mt_p, &wire_p,
                    &orig_p));
    int rc_pad = snc_request(e.dev, 0x60, body, sizeof body, SNC_PAD, 0, NULL, NULL,
                             NULL, 2000);
    CHECK(fake_last(e.fake, 0x60, g_buf, sizeof g_buf, &len, &mt, &wire, &orig));
    CHECK(rc_pad != SNC_ETOO_LARGE);
    CHECK(rc_pad == rc_plain);
    CHECK(fake_raw(e.fake, 0x60) == 2);
    CHECK(len == 600 && orig == 600);
    CHECK(wire == wire_p);
    CHECK(!(mt & FLAG_COMPRESSED));
    /* Flags that contradict each other are refused outright. */
    CHECK(snc_request(e.dev, SLED_CMD_PING, NULL, 0, SNC_PAD | SNC_COMPRESS, 0, NULL, NULL, NULL,
                      2000) == SNC_EARG);
    env_down(&e);
    return 0;
}

/* ---- NTP_SERVER ------------------------------------------------------------- */

static void script_info(env *e, int with_pts)
{
    static const char *const with[] = { "x-test", "pixel", "pts" };
    static const char *const without[] = { "x-test", "pixel" };
    sled_device_info_fields_t f;
    memset(&f, 0, sizeof f);
    f.envelope = 8256;
    f.strips = 2;
    f.leds = 10;
    f.bpp = 3;
    f.capabilities = with_pts ? with : without;
    f.capability_count = with_pts ? 3 : 2;
    uint8_t b[256];
    size_t n = 0;
    if (sled_encode_device_info(&f, b, sizeof b, &n)) fake_script_response(e->fake, SLED_RESP_DEVICE_INFO, b, n);
}

static int req_ntp_without_pts(void)
{
    env e;
    CHECK(env_start(&e, 0, 0, 0) == 0);
    script_info(&e, 0);
    CHECK(env_connect(&e) == 0);
    const uint8_t ip[4] = { 192, 0, 2, 1 };
    CHECK(snc_set_ntp_server(e.dev, SLED_NTP_ADDR_IPV4, ip, 4, 123) == SNC_ENOTSUP);
    sleep_ms(100);
    CHECK(fake_raw(e.fake, SLED_CMD_NTP_SERVER) == 0);
    env_down(&e);
    return 0;
}

static int req_ntp_with_pts(void)
{
    env e;
    CHECK(env_start(&e, 0, 0, 0) == 0);
    script_info(&e, 1);
    CHECK(env_connect(&e) == 0);
    const uint8_t ip[4] = { 192, 0, 2, 1 };
    CHECK(snc_set_ntp_server(e.dev, SLED_NTP_ADDR_IPV4, ip, 4, 123) == SNC_OK);
    CHECK(wait_raw(e.fake, SLED_CMD_NTP_SERVER, 1, 1000));
    shieldnet_ntp_server_req_t r = { SLED_NTP_ADDR_IPV4, 4, 123, ip };
    uint8_t exp[16];
    size_t n = shieldnet_encode_ntp_server(&r, exp, sizeof exp);
    CHECK(n && last_eq(&e, SLED_CMD_NTP_SERVER, exp, n));
    env_down(&e);
    return 0;
}

/* ---- struct_size ------------------------------------------------------------- */

static int req_struct_size_small(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    snc_status st;
    snc_status st0;
    memset(&st, 0xAB, sizeof st);
    st.struct_size = sizeof st - 1;
    st0 = st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_EARG);
    CHECK(memcmp(&st, &st0, sizeof st) == 0);

    snc_device_info in, in0;
    memset(&in, 0xAB, sizeof in);
    in.struct_size = sizeof in - 1;
    in0 = in;
    CHECK(snc_get_device_info(e.dev, &in, 2000) == SNC_EARG);
    CHECK(memcmp(&in, &in0, sizeof in) == 0);

    snc_ack ack, ack0;
    memset(&ack, 0xAB, sizeof ack);
    ack.struct_size = sizeof ack - 1;
    ack0 = ack;
    CHECK(snc_set_brightness(e.dev, 5, &ack, 2000) == SNC_EARG);
    CHECK(memcmp(&ack, &ack0, sizeof ack) == 0);
    CHECK(snc_request(e.dev, SLED_CMD_PING, NULL, 0, SNC_PAD, 0, NULL, NULL, &ack, 2000) == SNC_EARG);
    CHECK(memcmp(&ack, &ack0, sizeof ack) == 0);

    sleep_ms(100);
    CHECK(fake_raw(e.fake, SLED_CMD_GET_STATUS) == 0);
    CHECK(fake_raw(e.fake, SLED_CMD_SET_BRIGHTNESS) == 0);
    CHECK(fake_raw(e.fake, SLED_CMD_PING) == 0);
    env_down(&e);
    return 0;
}

static int req_struct_size_large(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    struct {
        snc_status s;
        uint8_t tail[64];
    } w;
    memset(&w, 0, sizeof w);
    memset(w.tail, 0xCD, sizeof w.tail);
    w.s.struct_size = sizeof w;
    CHECK(snc_get_status(e.dev, &w.s, 2000) == SNC_OK);
    CHECK(w.s.struct_size == sizeof w && w.s.mode == 1);
    for (size_t i = 0; i < sizeof w.tail; i++) CHECK(w.tail[i] == 0xCD);

    struct {
        snc_ack a;
        uint8_t tail[32];
    } wa;
    memset(&wa, 0, sizeof wa);
    memset(wa.tail, 0xCD, sizeof wa.tail);
    wa.a.struct_size = sizeof wa;
    CHECK(snc_set_brightness(e.dev, 5, &wa.a, 2000) == SNC_OK);
    CHECK(wa.a.struct_size == sizeof wa && wa.a.orig_kind == SLED_CMD_SET_BRIGHTNESS);
    CHECK(wa.a.status == 0 && wa.a.orig_message_num != 0);
    for (size_t i = 0; i < sizeof wa.tail; i++) CHECK(wa.tail[i] == 0xCD);
    env_down(&e);
    return 0;
}

/* ---- delivery, close and raw-request rules ---------------------------------- */

typedef struct {
    atomic_int done;
    int close_in_cb;
    snc_device *dev;
} slow;

static void slow_cb(void *ud, uint8_t kind, const uint8_t *body, size_t len)
{
    slow *s = ud;
    (void)kind; (void)body; (void)len;
    if (s->close_in_cb) snc_close(s->dev);
    sleep_ms(300);
    atomic_store(&s->done, 1);
}

static int slow_request(env *e, slow *s, uint32_t timeout_ms)
{
    return snc_request(e->dev, SLED_CMD_GET_STATUS, NULL, 0, SNC_PAD, SLED_RESP_STATUS, slow_cb, s,
                       NULL, timeout_ms);
}

static int req_slow_typed_callback_outlives_timeout(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    slow s = { 0, 0, e.dev };
    /* The reply is in and its callback is running when the 100 ms deadline passes: the
     * call must wait for the callback, whose arguments live on this stack. */
    int rc = slow_request(&e, &s, 100);
    CHECK(atomic_load(&s.done));
    CHECK(rc == SNC_OK);
    env_down(&e);
    return 0;
}

static int req_close_in_typed_callback(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    slow s = { 0, 1, e.dev };
    int rc = slow_request(&e, &s, 5000);
    CHECK(atomic_load(&s.done));
    CHECK(rc == SNC_ENOT_CONNECTED);
    e.dev = NULL;
    env_down(&e);
    return 0;
}

typedef struct {
    snc_device *dev;
} closer_arg;

static void closer_thread(void *p)
{
    closer_arg *a = p;
    sleep_ms(100);
    snc_close(a->dev);
}

static int req_close_from_thread_during_delivery(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    slow s = { 0, 0, e.dev };
    closer_arg a = { e.dev };
    plat_thread *t = plat_thread_start(closer_thread, &a);
    CHECK(t);
    int rc = slow_request(&e, &s, 5000);
    CHECK(atomic_load(&s.done));
    CHECK(rc == SNC_ENOT_CONNECTED);
    plat_thread_join(t);
    e.dev = NULL;
    env_down(&e);
    return 0;
}

static int req_trailing_message_during_delivery(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    fake_set_trailing_typed(e.fake, 1);
    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_OK);
    CHECK(st.target_fps == 0); /* the reply the ACK belongs to, not the later copy (0xff) */
    env_down(&e);
    return 0;
}

static int req_request_arg_checks(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    uint8_t body[8] = { 0 };
    CHECK(snc_request(e.dev, SLED_CMD_PIXEL_FRAME, body, sizeof body, SNC_COMPRESS, 0, NULL, NULL,
                      NULL, 500) == SNC_EARG);
    CHECK(snc_request(e.dev, SLED_CMD_NTP_SERVER, body, sizeof body, SNC_PAD, 0, NULL, NULL, NULL,
                      500) == SNC_EARG);
    CHECK(snc_request(e.dev, SLED_CMD_PING, NULL, 0, SNC_PAD, SLED_RESP_ACK, NULL, NULL, NULL,
                      500) == SNC_EARG);
    sleep_ms(100);
    CHECK(fake_raw(e.fake, SLED_CMD_PIXEL_FRAME) == 0 && fake_raw(e.fake, SLED_CMD_NTP_SERVER) == 0);
    CHECK(fake_raw(e.fake, SLED_CMD_PING) == 0);
    env_down(&e);
    return 0;
}

static int req_request_no_reply_ignores_reply_args(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    snc_ack ack, ack0;
    memset(&ack, 0xAB, sizeof ack);
    ack.struct_size = 0; /* invalid, but ignored with SNC_NO_REPLY */
    ack0 = ack;
    int pings = fake_raw(e.fake, SLED_CMD_PING);
    CHECK(snc_request(e.dev, SLED_CMD_PING, NULL, 0, SNC_PAD | SNC_NO_REPLY, SLED_RESP_ACK, NULL,
                      NULL, &ack, 2000) == SNC_OK);
    CHECK(memcmp(&ack, &ack0, sizeof ack) == 0);
    CHECK(wait_raw(e.fake, SLED_CMD_PING, pings + 1, 1000));
    env_down(&e);
    return 0;
}

static size_t status_tier_body(uint8_t *b, size_t total)
{
    sled_status_resp_fields_t f;
    memset(&f, 0, sizeof f);
    f.brightness = 200;
    f.target_fps = 60;
    f.frame_count = 0x01020304;
    memset(b, 0, total);
    sled_encode_status_resp(&f, b);
    return total;
}

static int req_status_tier_over_1024(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    uint8_t sb[1100];
    fake_script_response(e.fake, SLED_RESP_STATUS, sb, status_tier_body(sb, sizeof sb));
    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_OK);
    CHECK(st.brightness == 200 && st.target_fps == 60 && st.frame_count == 0x01020304);
    env_down(&e);
    return 0;
}

static int req_request_cut_reply_eproto(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    static uint8_t sb[11000];
    fake_script_response(e.fake, SLED_RESP_STATUS, sb, status_tier_body(sb, sizeof sb));
    snc_ack ack;
    memset(&ack, 0, sizeof ack);
    ack.struct_size = sizeof ack;
    int calls = 0;
    CHECK(snc_request(e.dev, SLED_CMD_GET_STATUS, NULL, 0, SNC_PAD, SLED_RESP_STATUS, count_cb,
                      &calls, &ack, 2000) == SNC_EPROTO);
    CHECK(calls == 0);
    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_OK);
    CHECK(st.brightness == 200);
    env_down(&e);
    return 0;
}

static int req_ack_untouched_on_eproto(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    fake_set_omit_typed(e.fake, 1); /* the device ACKs with no typed reply */
    snc_ack ack, ack0;
    memset(&ack, 0xAB, sizeof ack);
    ack.struct_size = sizeof ack;
    ack0 = ack;
    CHECK(snc_request(e.dev, SLED_CMD_GET_STATUS, NULL, 0, SNC_PAD, SLED_RESP_STATUS, count_cb,
                      &(int){ 0 }, &ack, 2000) == SNC_EPROTO);
    CHECK(memcmp(&ack, &ack0, sizeof ack) == 0);
    env_down(&e);
    return 0;
}

static void ping_thread(void *p)
{
    bright_arg *a = p;
    a->rc = snc_ping(a->dev, 1500);
}

static int req_oversize_behind_long_call(void)
{
    env e;
    CHECK(env_up_ext(&e, 0, 0, 8256) == 0);
    fake_set_silent(e.fake, 1);
    bright_arg a = { e.dev, -1 };
    plat_thread *t = plat_thread_start(ping_thread, &a);
    CHECK(t);
    sleep_ms(50);
    static uint8_t art[9000];
    int rc = snc_request(e.dev, 0x60, art, sizeof art, SNC_COMPRESS, 0, NULL, NULL, NULL, 300);
    fake_set_silent(e.fake, 0);
    plat_thread_join(t);
    CHECK(rc == SNC_ETOO_LARGE); /* not SNC_ETIMEOUT while the ping holds the device */
    env_down(&e);
    return 0;
}

static int req_padded_class_over_envelope_sent_unpadded(void)
{
    env e;
    CHECK(env_up_ext(&e, 0, 0, 100) == 0);
    /* 70 bytes fit 100 - 16, but the padded body would be 128: sent unpadded instead. */
    uint8_t body[70] = { 0 };
    size_t len_p, len;
    uint32_t mt_p, wire_p, orig_p, mt, wire, orig;
    int rc_plain = snc_request(e.dev, 0x60, body, sizeof body, 0, 0, NULL, NULL,
                               NULL, 2000);
    CHECK(fake_last(e.fake, 0x60, g_buf, sizeof g_buf, &len_p, &mt_p, &wire_p,
                    &orig_p));
    int rc_pad = snc_request(e.dev, 0x60, body, sizeof body, SNC_PAD, 0, NULL, NULL,
                             NULL, 2000);
    CHECK(fake_last(e.fake, 0x60, g_buf, sizeof g_buf, &len, &mt, &wire, &orig));
    CHECK(rc_pad != SNC_ETOO_LARGE);
    CHECK(rc_pad == rc_plain);
    CHECK(fake_raw(e.fake, 0x60) == 2);
    CHECK(len == 70 && orig == 70);
    CHECK(wire == wire_p);
    CHECK(snc_ping(e.dev, 2000) == SNC_OK); /* class 64 fits */
    env_down(&e);
    return 0;
}

static int req_pts_past_caps_cut(void)
{
    env e;
    CHECK(env_start(&e, 0, 0, 0) == 0);
    static char names[26][20];
    static const char *caps[26];
    for (int i = 0; i < 25; i++) {
        snprintf(names[i], sizeof names[i], "x-capability-%02d", i);
        caps[i] = names[i];
    }
    caps[25] = "pts";
    sled_device_info_fields_t f;
    memset(&f, 0, sizeof f);
    f.envelope = 8256;
    f.strips = 2;
    f.leds = 10;
    f.bpp = 3;
    f.capabilities = caps;
    f.capability_count = 26;
    uint8_t b[1024];
    size_t n = 0;
    CHECK(sled_encode_device_info(&f, b, sizeof b, &n));
    fake_script_response(e.fake, SLED_RESP_DEVICE_INFO, b, n);
    CHECK(env_connect(&e) == 0);
    snc_device_info in;
    memset(&in, 0, sizeof in);
    in.struct_size = sizeof in;
    CHECK(snc_get_device_info(e.dev, &in, 0) == SNC_OK);
    CHECK(strstr(in.caps, "pts") == NULL && strlen(in.caps) > 200); /* cut short */
    CHECK(in.caps_truncated == 1 && in.has_pts == 1);
    CHECK(snc_has_capability(e.dev, "x-capability-24") == 1); /* the cut-off tail is still there */
    const uint8_t ip[4] = { 192, 0, 2, 1 };
    CHECK(snc_set_ntp_server(e.dev, SLED_NTP_ADDR_IPV4, ip, 4, 123) == SNC_OK);
    CHECK(wait_raw(e.fake, SLED_CMD_NTP_SERVER, 1, 1000));
    env_down(&e);
    return 0;
}

static int req_frame_refused_without_pixel(void)
{
    env e;
    CHECK(env_start(&e, 0, 0, 0) == 0);
    uint8_t b[128];
    size_t off = 0;
    CHECK(sled_field_put(b, sizeof b, &off, "envelope", "8256"));
    CHECK(sled_field_put(b, sizeof b, &off, "strips", "2"));
    CHECK(sled_field_put(b, sizeof b, &off, "leds", "10"));
    CHECK(sled_field_put(b, sizeof b, &off, "bpp", "3"));
    CHECK(sled_field_put(b, sizeof b, &off, "x-test", NULL));
    fake_script_response(e.fake, SLED_RESP_DEVICE_INFO, b, off);
    CHECK(env_connect(&e) == 0);
    uint8_t px[80] = { 0 };
    size_t m = 0;
    CHECK(snc_push_frame(e.dev, 0, px, 80, 0, 0) == SNC_ENOTSUP);
    CHECK(snc_frame_max_len(e.dev, &m) == SNC_ENOTSUP);
    CHECK(snc_frame_busy(e.dev) == SNC_ENOTSUP);
    sleep_ms(100);
    CHECK(fake_raw(e.fake, SLED_CMD_PIXEL_FRAME) == 0);
    env_down(&e);
    return 0;
}

/* Script the DEVICE_INFO the next handshake reports. */
static void script_caps(env *e, const char *strips, const char *leds, int xt, int pts)
{
    uint8_t b[160];
    size_t off = 0;
    int ok = sled_field_put(b, sizeof b, &off, "envelope", "8256") &&
             sled_field_put(b, sizeof b, &off, "strips", strips) &&
             sled_field_put(b, sizeof b, &off, "leds", leds) &&
             sled_field_put(b, sizeof b, &off, "bpp", "3") &&
             (!xt || sled_field_put(b, sizeof b, &off, "x-test", NULL)) &&
             (!pts || sled_field_put(b, sizeof b, &off, "pts", NULL));
    if (ok) fake_script_response(e->fake, SLED_RESP_DEVICE_INFO, b, off);
}

/* Run by snc_test_before_call: end the session and admit a new one with these caps. */
typedef struct {
    env *e;
    const char *strips, *leds;
    int xt, pts;
    int fired, rc;
} swap_arg;

static void swap_session(void *ud)
{
    swap_arg *a = ud;
    a->fired++;
    snc_test_inject_end(a->e->dev, SN_CLIENT_END_BROKEN);
    for (int i = 0; i < 500 && snc_ping(a->e->dev, 200) == SNC_OK; i++) sleep_ms(2);
    script_caps(a->e, a->strips, a->leds, a->xt, a->pts);
    a->rc = snc_reconnect(a->e->dev, 5000);
}

static int req_ungated_not_pinned_after_reconnect(void)
{
    env e;
    CHECK(env_start(&e, 0, 0, 0) == 0);
    script_caps(&e, "2", "10", 1, 0);
    CHECK(env_connect(&e) == 0);
    /* A call that is not capability-checked is not pinned to a session: it goes to the new one. */
    swap_arg b = { &e, "2", "10", 1, 0, 0, 0 };
    snc_test_before_call(e.ctx, 0, swap_session, &b);
    int rc_p = snc_ping(e.dev, 2000);
    CHECK(b.fired == 1 && b.rc == SNC_OK);
    CHECK(rc_p == SNC_OK);
    env_down(&e);
    return 0;
}

static int req_checks_stale_after_reconnect(void)
{
    env e;
    CHECK(env_start(&e, 0, 0, 0) == 0);
    script_caps(&e, "2", "10", 1, 1);
    CHECK(env_connect(&e) == 0);

    /* NTP: pts when checked, none when sent. */
    const uint8_t ip[4] = { 192, 0, 2, 1 };
    swap_arg t = { &e, "1", "5", 1, 0, 0, 0 };
    snc_test_before_call(e.ctx, 0, swap_session, &t);
    int rc_ntp = snc_set_ntp_server(e.dev, SLED_NTP_ADDR_IPV4, ip, 4, 123);
    CHECK(t.fired == 1 && t.rc == SNC_OK);
    CHECK(rc_ntp == SNC_ESESSION_DEAD);
    sleep_ms(100);
    CHECK(fake_raw(e.fake, SLED_CMD_NTP_SERVER) == 0);
    CHECK(snc_set_ntp_server(e.dev, SLED_NTP_ADDR_IPV4, ip, 4, 123) == SNC_ENOTSUP);
    env_down(&e);
    return 0;
}

static int req_core_mode_brightness_without_vm(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0); /* the fake advertises pixel and nothing else */
    CHECK(snc_has_capability(e.dev, "pixel") == 1);
    CHECK(snc_has_capability(e.dev, "x-test") == 0);
    uint8_t mode = 9, en = 9;
    CHECK(snc_set_brightness(e.dev, 77, NULL, 2000) == SNC_OK);
    CHECK(snc_set_mode(e.dev, 1, NULL, 2000) == SNC_OK);
    CHECK(snc_get_mode(e.dev, &mode, &en, 2000) == SNC_OK);
    CHECK(mode == 1 && en == 1);
    CHECK(fake_raw(e.fake, SLED_CMD_SET_BRIGHTNESS) == 1);
    CHECK(fake_raw(e.fake, SLED_CMD_SET_MODE) == 1);
    CHECK(fake_raw(e.fake, SLED_CMD_GET_MODE) == 1);
    env_down(&e);
    return 0;
}

static int req_status_ext_block_verbatim(void)
{
    env e;
    CHECK(env_up(&e, 0, 0, 0) == 0);
    sled_status_resp_fields_t f;
    memset(&f, 0, sizeof f);
    for (int i = 0; i < 44; i++) f.ext[i] = (uint8_t)(0xa0 + i); /* a0 a1 ... cb */
    f.brightness = 0x90;
    f.target_fps = 0x1e;
    uint8_t sb[SLED_STATUS_RESP_SIZE];
    sled_encode_status_resp(&f, sb);
    fake_script_response(e.fake, SLED_RESP_STATUS, sb, sizeof sb);
    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_OK);
    CHECK(st.ext[0] == 0xa0 && st.ext[1] == 0xa1 && st.ext[43] == 0xcb);
    CHECK(memcmp(st.ext, f.ext, sizeof st.ext) == 0);
    CHECK(st.brightness == 0x90 && st.target_fps == 0x1e);
    env_down(&e);
    return 0;
}

/* ---- ACK details, undecodable replies, connect arguments ------------------ */

/* The next ACK the device sends answers message num of kind, with dl octets of detail. */
static void script_ack(env *e, uint8_t kind, uint64_t num, size_t dl)
{
    uint8_t b[SLED_ACK_HEADER_SIZE + 300];
    memset(b, 0, sizeof b);
    b[0] = kind;
    for (int i = 0; i < 8; i++) b[4 + i] = (uint8_t)(num >> (8 * (7 - i)));
    b[12] = (uint8_t)(dl >> 8);
    b[13] = (uint8_t)dl;
    for (size_t i = 0; i < dl; i++) b[SLED_ACK_HEADER_SIZE + i] = (uint8_t)(i + 2);
    fake_script_response(e->fake, SLED_RESP_ACK, b, SLED_ACK_HEADER_SIZE + dl);
}

/* An ACK detail longer than snc_ack.detail is cut to 256 octets, never copied whole. */
static int req_ack_detail_capped(void)
{
    env e;
    CHECK(env_up(&e, 2, 10, 0) == 0);
    snc_ack ack;
    memset(&ack, 0, sizeof ack);
    ack.struct_size = sizeof ack;
    script_ack(&e, SLED_CMD_SET_BRIGHTNESS, 2, 257);
    CHECK(snc_set_brightness(e.dev, 10, &ack, 2000) == SNC_OK);
    CHECK(ack.detail_len == 256);
    CHECK(ack.detail[0] == 2);
    CHECK(ack.detail[254] == 0 && ack.detail[255] == 1);
    script_ack(&e, SLED_CMD_SET_BRIGHTNESS, 3, 300);
    CHECK(snc_set_brightness(e.dev, 11, &ack, 2000) == SNC_OK);
    CHECK(ack.detail_len == 256);
    env_down(&e);
    return 0;
}

/* GET_MODE's ACK needs two octets of detail; one is a protocol error and sets nothing. */
static int req_get_mode_short_detail(void)
{
    env e;
    CHECK(env_up(&e, 2, 10, 0) == 0);
    script_ack(&e, SLED_CMD_GET_MODE, 2, 1);
    uint8_t mode = 0x5a, en = 0x5a;
    CHECK(snc_get_mode(e.dev, &mode, &en, 2000) == SNC_EPROTO);
    CHECK(mode == 0x5a && en == 0x5a);
    env_down(&e);
    return 0;
}

/* A status reply that does not decode is a protocol error and leaves the caller's struct alone. */
static int req_status_undecodable(void)
{
    env e;
    CHECK(env_up(&e, 2, 10, 0) == 0);
    static const uint8_t one[1] = { 0x01 };
    fake_script_response(e.fake, SLED_RESP_STATUS, one, sizeof one);
    snc_status st, st0;
    memset(&st, 0x5a, sizeof st);
    st.struct_size = sizeof st;
    st0 = st;
    CHECK(snc_get_status(e.dev, &st, 2000) == SNC_EPROTO);
    CHECK(memcmp(&st, &st0, sizeof st) == 0);
    env_down(&e);
    return 0;
}

/* timeout_ms 0 means the default, which outlasts the INIT phase of a silent device. */
static int req_connect_default_outlasts_init(void)
{
    env e;
    CHECK(env_start(&e, 2, 10, 0) == 0);
    fake_set_silent(e.fake, 1);
    snc_connect_opts o;
    memset(&o, 0, sizeof o);
    o.struct_size = sizeof o;
    o.addr = "127.0.0.1";
    o.port = fake_port(e.fake);
    memcpy(o.device_id, e.cfg.device_id, 8);
    memset(o.psk, 0x11, sizeof o.psk);
    o.timeout_ms = 0;
    snc_device *d = NULL;
    CHECK(snc_connect(e.ctx, &o, &d) == SNC_EADMISSION);
    env_down(&e);
    return 0;
}

/* Port 0 is refused as an argument. */
static int req_connect_port_zero(void)
{
    env e;
    CHECK(env_start(&e, 2, 10, 0) == 0);
    snc_connect_opts o;
    memset(&o, 0, sizeof o);
    o.struct_size = sizeof o;
    o.addr = "127.0.0.1";
    o.port = fake_port(e.fake);
    memcpy(o.device_id, e.cfg.device_id, 8);
    memset(o.psk, 0x11, sizeof o.psk);
    o.timeout_ms = 5000;
    CHECK(snc_connect(e.ctx, &o, &e.dev) != SNC_EARG);
    o.port = 0;
    o.timeout_ms = 200;
    snc_device *d = NULL;
    CHECK(snc_connect(e.ctx, &o, &d) == SNC_EARG);
    env_down(&e);
    return 0;
}

/* A reconnect that fails on a bad DEVICE_INFO leaves the device able to reconnect again. */
static int req_reconnect_after_bad_device_info(void)
{
    env e;
    CHECK(env_up(&e, 2, 10, 0) == 0);
    snc_test_inject_end(e.dev, SN_CLIENT_END_DEAD);
    for (int i = 0; i < 1500 && snc_ping(e.dev, 100) == SNC_OK; i++) sleep_ms(2);
    CHECK(snc_ping(e.dev, 100) != SNC_OK);
    fake_set_omit_typed(e.fake, 1);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_EPROTO);
    fake_set_omit_typed(e.fake, 0);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    CHECK(snc_ping(e.dev, 2000) == SNC_OK);
    env_down(&e);
    return 0;
}

/* A frame length above 32 bits is an argument error, whatever state the session is in. */
static int req_push_len_over_u32(void)
{
#if SIZE_MAX > UINT32_MAX
    env e;
    CHECK(env_up(&e, 2, 10, 0) == 0);
    snc_test_inject_end(e.dev, SN_CLIENT_END_DEAD);
    for (int i = 0; i < 1500 && snc_ping(e.dev, 100) == SNC_OK; i++) sleep_ms(2);
    CHECK(snc_ping(e.dev, 100) != SNC_OK);
    uint8_t px[4] = { 0 };
    CHECK(snc_push_frame(e.dev, 1, px, 4, 0, 0) != SNC_EARG);
    CHECK(snc_push_frame(e.dev, 1, px, (size_t)UINT32_MAX + 1, 0, 0) == SNC_EARG);
    env_down(&e);
#endif
    return 0;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "req_bytes_match_encoder", req_bytes_match_encoder },
        { "req_empty_bodies", req_empty_bodies },
        { "req_typed_then_ack", req_typed_then_ack },
        { "req_status_tier_over_1024", req_status_tier_over_1024 },
        { "req_request_cut_reply_eproto", req_request_cut_reply_eproto },
        { "req_ack_nonok", req_ack_nonok },
        { "req_query_nonok_no_typed", req_query_nonok_no_typed },
        { "req_bulk_over_envelope", req_bulk_over_envelope },
        { "req_retry_on_queue_full", req_retry_on_queue_full },
        { "req_ack_stale_skipped", req_ack_stale_skipped },
        { "req_typed_kept_across_skipped_ack", req_typed_kept_across_skipped_ack },
        { "req_typed_not_carried_over", req_typed_not_carried_over },
        { "req_typed_latest_wins", req_typed_latest_wins },
        { "req_unknown_kind_skipped", req_unknown_kind_skipped },
        { "req_control_padded_not_compressed", req_control_padded_not_compressed },
        { "req_pad_over_class_sent_unpadded", req_pad_over_class_sent_unpadded },
        { "req_ntp_without_pts", req_ntp_without_pts },
        { "req_ntp_with_pts", req_ntp_with_pts },
        { "req_struct_size_small", req_struct_size_small },
        { "req_struct_size_large", req_struct_size_large },
        { "req_slow_typed_callback_outlives_timeout", req_slow_typed_callback_outlives_timeout },
        { "req_close_in_typed_callback", req_close_in_typed_callback },
        { "req_close_from_thread_during_delivery", req_close_from_thread_during_delivery },
        { "req_trailing_message_during_delivery", req_trailing_message_during_delivery },
        { "req_request_arg_checks", req_request_arg_checks },
        { "req_request_no_reply_ignores_reply_args", req_request_no_reply_ignores_reply_args },
        { "req_ack_untouched_on_eproto", req_ack_untouched_on_eproto },
        { "req_oversize_behind_long_call", req_oversize_behind_long_call },
        { "req_padded_class_over_envelope_sent_unpadded", req_padded_class_over_envelope_sent_unpadded },
        { "req_pts_past_caps_cut", req_pts_past_caps_cut },
        { "req_frame_refused_without_pixel", req_frame_refused_without_pixel },
        { "req_ungated_not_pinned_after_reconnect", req_ungated_not_pinned_after_reconnect },
        { "req_checks_stale_after_reconnect", req_checks_stale_after_reconnect },
        { "req_core_mode_brightness_without_vm", req_core_mode_brightness_without_vm },
        { "req_status_ext_block_verbatim", req_status_ext_block_verbatim },
        { "req_ack_detail_capped", req_ack_detail_capped },
        { "req_get_mode_short_detail", req_get_mode_short_detail },
        { "req_status_undecodable", req_status_undecodable },
        { "req_connect_default_outlasts_init", req_connect_default_outlasts_init },
        { "req_connect_port_zero", req_connect_port_zero },
        { "req_reconnect_after_bad_device_info", req_reconnect_after_bad_device_info },
        { "req_push_len_over_u32", req_push_len_over_u32 },
    };
    if (argc == 2)
        for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
            if (strcmp(argv[1], cases[i].name) == 0) return cases[i].fn();
    fprintf(stderr, "usage: %s <case>\n", argv[0]);
    return 2;
}
