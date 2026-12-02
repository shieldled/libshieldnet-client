/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* The examples' real main against fake devices. snc-fill is compiled in through
 * snc_fill_entry.c. */
#include "snc_test.h"
#include "fake_device.h"
#include "test_net.h"
#include "../examples/common.h"

#include "shieldnet/command.h"
#include "shieldnet/payload_encode_policy.h"

#include <fcntl.h>
#include <pthread.h>
#include <shieldnet_client.h>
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

int snc_fill_main(int argc, char **argv);
snc_ctx *snc_fill_ctx_new(const snc_ctx_opts *o)
{
    snc_ctx *c = snc_ctx_new(o);
    if (c) snc_test_skip_source_check(c);
    return c;
}

typedef struct {
    fake_dev  *f;
    atomic_int frames;
    atomic_int frames_in_pixel;
} sink_ud;

static void sink(void *ud, const uint8_t *payload, size_t len)
{
    sink_ud *s = ud;
    (void)payload;
    (void)len;
    atomic_fetch_add(&s->frames, 1);
    if (fake_mode(s->f) == 1) atomic_fetch_add(&s->frames_in_pixel, 1);
}

typedef struct {
    pthread_mutex_t mu;
    int64_t last_nb[2], last_na[2];
    int nframes;
    int any_nb;
} ts_rec;

static uint64_t rd_be64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = v << 8 | p[i];
    return v;
}

static void ts_sink(void *ud, const uint8_t *payload, size_t len)
{
    ts_rec *r = ud;
    if (len < 28) return;
    int64_t nb = (int64_t)rd_be64(payload + 8), na = (int64_t)rd_be64(payload + 16);
    pthread_mutex_lock(&r->mu);
    r->last_nb[0] = r->last_nb[1];
    r->last_na[0] = r->last_na[1];
    r->last_nb[1] = nb;
    r->last_na[1] = na;
    r->nframes++;
    if (nb != 0) r->any_nb = 1;
    pthread_mutex_unlock(&r->mu);
}

static void sleep_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

/* Runs snc-fill against the fakes. Returns its exit code, or -1 on a setup failure
 * (no CHECK in here: CHECK returns 1, which is snc-fill's own failure code). */
static int run_fill(fake_dev **fk, int n, int secs)
{
    char path[512];
    int w = snprintf(path, sizeof path, "%s/snc-fill-psk-XXXXXX", test_tmpdir());
    if (w < 0 || (size_t)w >= sizeof path) return -1;
    int fd = mkstemp(path);
    if (fd < 0) return -1;
    char key[65];
    memset(key, '1', 64);
    key[64] = '\n';
    if (write(fd, key, 65) != 65) { close(fd); unlink(path); return -1; }
    if (close(fd) != 0) { unlink(path); return -1; }
    if (test_setenv("SHIELDNET_PSK_FILE", path) != 0) { unlink(path); return -1; }
    char secs_s[16];
    char specs[8][64];
    char *argv[3 + 8 + 1];
    if (n < 1 || n > 8 || snprintf(secs_s, sizeof secs_s, "%d", secs) >= (int)sizeof secs_s) {
        unlink(path);
        return -1;
    }
    int argc = 0;
    argv[argc++] = "snc-fill";
    argv[argc++] = "ff0000";
    argv[argc++] = secs_s;
    for (int i = 0; i < n; i++) {
        if (snprintf(specs[i], sizeof specs[i], "127.0.0.1:%u:0102030405060708",
                     (unsigned)fake_port(fk[i])) >= (int)sizeof specs[i]) {
            unlink(path);
            return -1;
        }
        argv[argc++] = specs[i];
    }
    argv[argc] = NULL;
    int rc = snc_fill_main(argc, argv);
    unlink(path);
    return rc;
}

static int first_index(fake_dev *f, int kind)
{
    int n = fake_log_len(f);
    for (int i = 0; i < n; i++)
        if (fake_log_kind(f, i) == kind) return i;
    return -1;
}

/* ext: the device has the fake extension, which accepts mode 2. */
static fake_dev *start_x(fake_cfg *cfg, uint16_t strips, uint16_t leds, uint32_t envelope, int mode,
                         int ext)
{
    memset(cfg, 0, sizeof *cfg);
    if (ext) fake_cfg_use_ext(cfg);
    memset(cfg->psk, 0x11, sizeof cfg->psk);
    for (int i = 0; i < 8; i++) cfg->device_id[i] = (uint8_t)(i + 1);
    cfg->strips = strips;
    cfg->leds = leds;
    cfg->envelope = envelope;
    fake_dev *f = fake_start(cfg);
    if (f) fake_set_mode(f, (uint8_t)mode);
    return f;
}

static fake_dev *start(fake_cfg *cfg, uint16_t strips, uint16_t leds, uint32_t envelope, int mode)
{
    return start_x(cfg, strips, leds, envelope, mode, 0);
}

static int ex_fill_switches_and_restores(void)
{
    fake_cfg cfg;
    fake_dev *fk = start_x(&cfg, 2, 10, 0, 2, 1);
    CHECK(fk);
    sink_ud s = { fk, 0, 0 };
    fake_set_pixel_sink(fk, sink, &s);
    CHECK(run_fill(&fk, 1, 1) == 0);
    CHECK(fake_raw(fk, SLED_CMD_SET_MODE) == 2);
    CHECK(fake_mode(fk) == 2);
    CHECK(atomic_load(&s.frames_in_pixel) > 0);
    CHECK(first_index(fk, SLED_CMD_SET_MODE) >= 0);
    CHECK(first_index(fk, SLED_CMD_SET_MODE) < first_index(fk, SLED_CMD_PIXEL_FRAME));
    fake_stop(fk);
    return 0;
}

static int ex_fill_already_pixel(void)
{
    fake_cfg cfg;
    fake_dev *fk = start(&cfg, 2, 10, 0, 1);
    CHECK(fk);
    sink_ud s = { fk, 0, 0 };
    fake_set_pixel_sink(fk, sink, &s);
    CHECK(run_fill(&fk, 1, 1) == 0);
    CHECK(fake_raw(fk, SLED_CMD_SET_MODE) == 0);
    for (int t = 0; t < 1000 && atomic_load(&s.frames) == 0; t += 2) sleep_ms(2);
    CHECK(atomic_load(&s.frames) > 0);
    CHECK(fake_mode(fk) == 1);
    fake_stop(fk);
    return 0;
}

static int ex_fill_output_disabled(void)
{
    fake_cfg cfg;
    fake_dev *fk = start(&cfg, 2, 10, 0, 0);
    CHECK(fk);
    fake_set_output(fk, 0);
    CHECK(run_fill(&fk, 1, 1) == 1);
    CHECK(fake_raw(fk, SLED_CMD_GET_STATUS) == 1);
    CHECK(fake_raw(fk, SLED_CMD_SET_MODE) == 0);
    CHECK(fake_raw(fk, SLED_CMD_PIXEL_FRAME) == 0);
    CHECK(fake_mode(fk) == 0);
    fake_stop(fk);
    return 0;
}

static int ex_fill_restores_on_error(void)
{
    fake_cfg cfg[2];
    fake_dev *fk[2];
    for (int i = 0; i < 2; i++) {
        fk[i] = start_x(&cfg[i], 2, 10, 0, 2, 1);
        CHECK(fk[i]);
    }
    fake_set_mode_err(fk[1], 1);
    CHECK(run_fill(fk, 2, 1) == 1);
    CHECK(fake_raw(fk[0], SLED_CMD_SET_MODE) == 2);
    CHECK(fake_mode(fk[0]) == 2);
    CHECK(fake_raw(fk[1], SLED_CMD_SET_MODE) == 1);
    CHECK(fake_mode(fk[1]) == 2);
    CHECK(fake_raw(fk[0], SLED_CMD_PIXEL_FRAME) == 0);
    CHECK(fake_raw(fk[1], SLED_CMD_PIXEL_FRAME) == 0);
    for (int i = 0; i < 2; i++) fake_stop(fk[i]);
    return 0;
}

static int ex_fill_too_large(void)
{
    fake_cfg cfg;
    fake_dev *fk = start(&cfg, 1, 8121, 65536, 0); /* 32 484 bytes */
    CHECK(fk);
    CHECK(run_fill(&fk, 1, 1) == 1);
    CHECK(fake_raw(fk, SLED_CMD_GET_STATUS) == 0);
    CHECK(fake_raw(fk, SLED_CMD_SET_MODE) == 0);
    CHECK(fake_raw(fk, SLED_CMD_PIXEL_FRAME) == 0);
    CHECK(fake_mode(fk) == 0);
    fake_stop(fk);
    return 0;
}

static int ex_fill_fits_at_limit(void)
{
    fake_cfg cfg;
    fake_dev *fk = start_x(&cfg, 1, 8120, 65536, 2, 1); /* exactly 32 480 bytes */
    CHECK(fk);
    sink_ud s = { fk, 0, 0 };
    fake_set_pixel_sink(fk, sink, &s);
    CHECK(run_fill(&fk, 1, 1) == 0);
    CHECK(atomic_load(&s.frames) > 0);
    CHECK(fake_mode(fk) == 2);
    fake_stop(fk);
    return 0;
}

static void put_info(fake_dev *fk, int pts)
{
    uint8_t b[128];
    size_t off = 0;
    sled_field_put(b, sizeof b, &off, "envelope", "8256");
    sled_field_put(b, sizeof b, &off, "strips", "2");
    sled_field_put(b, sizeof b, &off, "leds", "10");
    sled_field_put(b, sizeof b, &off, "bpp", "3");
    sled_field_put(b, sizeof b, &off, "x-test", NULL);
    sled_field_put(b, sizeof b, &off, "pixel", NULL);
    if (pts) sled_field_put(b, sizeof b, &off, "pts", NULL);
    fake_script_response(fk, SLED_RESP_DEVICE_INFO, b, off);
}

static int ex_fill_mixed_pts_zero(void)
{
    fake_cfg cfg[2];
    fake_dev *fk[2];
    ts_rec r[2];
    for (int i = 0; i < 2; i++) {
        fk[i] = start(&cfg[i], 2, 10, 0, 1);
        CHECK(fk[i]);
        memset(&r[i], 0, sizeof r[i]);
        pthread_mutex_init(&r[i].mu, NULL);
        fake_set_pixel_sink(fk[i], ts_sink, &r[i]);
    }
    put_info(fk[0], 1);
    int rc = run_fill(fk, 2, 1);
    for (int i = 0; i < 2; i++) fake_stop(fk[i]);
    CHECK(rc == 0);
    for (int i = 0; i < 2; i++) {
        CHECK(r[i].nframes > 0);
        CHECK(!r[i].any_nb);
    }
    return 0;
}

static int ex_fill_all_pts_lead_then_zero(void)
{
    fake_cfg cfg[2];
    fake_dev *fk[2];
    ts_rec r[2];
    for (int i = 0; i < 2; i++) {
        fk[i] = start(&cfg[i], 2, 10, 0, 1);
        CHECK(fk[i]);
        memset(&r[i], 0, sizeof r[i]);
        pthread_mutex_init(&r[i].mu, NULL);
        fake_set_pixel_sink(fk[i], ts_sink, &r[i]);
        put_info(fk[i], 1);
    }
    int rc = run_fill(fk, 2, 1);
    for (int i = 0; i < 2; i++) fake_stop(fk[i]);
    CHECK(rc == 0);
    for (int i = 0; i < 2; i++) {
        CHECK(r[i].nframes >= 2);
        CHECK(r[i].any_nb);
        CHECK(r[i].last_nb[1] == 0 && r[i].last_na[1] == 0);
        CHECK(r[i].last_nb[0] != 0);
    }
    return 0;
}

/* The examples print network strings through ex_escape. */
static int ex_escape_controls(void)
{
    char o[64];
    CHECK(strcmp(ex_escape(o, sizeof o, "Kitchen strip"), "Kitchen strip") == 0);
    CHECK(strcmp(ex_escape(o, sizeof o, "a\tb"), "a\\x09b") == 0);
    CHECK(strcmp(ex_escape(o, sizeof o, "\x1b[31mred\n"), "\\x1b[31mred\\x0a") == 0);
    CHECK(strcmp(ex_escape(o, sizeof o, "back\\slash"), "back\\\\slash") == 0);
    CHECK(strcmp(ex_escape(o, sizeof o, "K\xc3\xbc" "che\x7f"), "K\\xc3\\xbcche\\x7f") == 0);
    CHECK(strcmp(ex_escape(o, 6, "ab\x01" "cd"), "ab") == 0); /* the 4-byte escape does not fit */
    CHECK(strcmp(ex_escape(o, 1, "abc"), "") == 0);
    return 0;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "ex_fill_switches_and_restores", ex_fill_switches_and_restores },
        { "ex_fill_already_pixel", ex_fill_already_pixel },
        { "ex_fill_output_disabled", ex_fill_output_disabled },
        { "ex_fill_restores_on_error", ex_fill_restores_on_error },
        { "ex_fill_too_large", ex_fill_too_large },
        { "ex_fill_fits_at_limit", ex_fill_fits_at_limit },
        { "ex_fill_mixed_pts_zero", ex_fill_mixed_pts_zero },
        { "ex_fill_all_pts_lead_then_zero", ex_fill_all_pts_lead_then_zero },
        { "ex_escape_controls", ex_escape_controls },
    };
    if (argc == 2)
        for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
            if (strcmp(argv[1], cases[i].name) == 0) return cases[i].fn();
    fprintf(stderr, "usage: %s <case>\n", argv[0]);
    return 2;
}
