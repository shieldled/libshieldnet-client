/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* Fill N devices with one solid colour for a number of seconds, using the same
 * frame times for every device in each frame.
 * usage: SHIELDNET_PSK_FILE=<file> snc-fill <rrggbb> <seconds> <ipv4:port:device-id-hex-16>...
 * One PSK (the file's) is used for every device. Pixels are R,G,B,W bytes.
 * Every device is connected and checked first (frame fits, output enabled); only
 * then is any device switched to PIXEL mode. On exit each switched device is put
 * back to the mode it was in. */
#define _POSIX_C_SOURCE 200809L
#include <shieldnet_client.h>
#include <stdio.h>
#include <time.h>

#include "common.h"

#define MAX_DEV 16
#define FPS 30

typedef struct dev {
    snc_device *h;
    uint8_t *px;
    size_t len;
    uint8_t prev_mode;
    int has_pixel;
    int has_pts;
    int switched;
} dev;

static int parse_spec(const char *spec, snc_connect_opts *o, char *addr, size_t addr_sz)
{
    char tmp[128];
    unsigned long port;
    if (strlen(spec) >= sizeof tmp) return -1;
    strcpy(tmp, spec);
    char *c1 = strchr(tmp, ':');
    char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
    if (c1 == NULL || c2 == NULL) return -1;
    *c1 = *c2 = '\0';
    if (strlen(tmp) >= addr_sz || ex_valid_ipv4(tmp) != 0) return -1;
    if (ex_parse_ulong(c1 + 1, 1, 65535, &port) != 0) return -1;
    if (ex_unhex(c2 + 1, o->device_id, 8) != 0) return -1;
    strcpy(addr, tmp);
    o->port = (uint16_t)port;
    return 0;
}

int main(int argc, char **argv)
{
    unsigned long secs;
    dev d[MAX_DEV];
    int nd = 0, ret = 1;
    snc_ctx *ctx = NULL;
    uint8_t psk[32];

    if (argc < 4 || argc - 3 > MAX_DEV) {
        fprintf(stderr,
                "usage: SHIELDNET_PSK_FILE=<file> %s <rrggbb> <seconds> <ipv4:port:id16>... (max %d)\n",
                argv[0], MAX_DEV);
        return 2;
    }
    uint8_t col[3];
    if (ex_unhex(argv[1], col, 3) != 0) {
        fprintf(stderr, "bad colour: want 6 hex digits\n");
        return 2;
    }
    if (ex_parse_ulong(argv[2], 1, 3600, &secs) != 0) {
        fprintf(stderr, "bad seconds: want 1..3600\n");
        return 2;
    }
    int n = argc - 3;
    snc_connect_opts specs[MAX_DEV];
    char addrs[MAX_DEV][16];
    memset(specs, 0, sizeof specs);
    for (int i = 0; i < n; i++) {
        specs[i].struct_size = sizeof specs[i];
        if (parse_spec(argv[3 + i], &specs[i], addrs[i], sizeof addrs[i]) != 0) {
            fprintf(stderr, "bad device '%s': want ipv4:port:device-id-hex-16\n", argv[3 + i]);
            return 2;
        }
        specs[i].addr = addrs[i];
        specs[i].timeout_ms = 0; /* 0: the default, longer than any handshake attempt */
    }
    if (ex_load_psk(psk) != 0) return 2;

    ctx = snc_ctx_new(NULL);
    if (ctx == NULL) { fprintf(stderr, "snc_ctx_new failed\n"); goto out; }
    memset(d, 0, sizeof d);

    /* Pass 1: connect and check every device. Nothing is changed on any device. */
    for (int i = 0; i < n; i++) {
        memcpy(specs[i].psk, psk, sizeof psk);
        int rc = snc_connect(ctx, &specs[i], &d[i].h);
        ex_wipe(specs[i].psk, sizeof specs[i].psk);
        if (rc != SNC_OK) { fprintf(stderr, "connect %s: %s\n", addrs[i], snc_strerror(rc)); goto out; }
        nd = i + 1;
        snc_device_info info;
        memset(&info, 0, sizeof info);
        info.struct_size = sizeof info;
        rc = snc_get_device_info(d[i].h, &info, 5000);
        if (rc != SNC_OK) { fprintf(stderr, "info %s: %s\n", addrs[i], snc_strerror(rc)); goto out; }
        /* Stride is always 4 bytes, whatever info.bpp says. */
        d[i].len = (size_t)info.strips * info.leds * 4;
        d[i].has_pixel = info.has_pixel;
        d[i].has_pts = info.has_pts;
        size_t cap;
        rc = snc_frame_max_len(d[i].h, &cap);
        if (rc != SNC_OK) { fprintf(stderr, "frame limit %s: %s\n", addrs[i], snc_strerror(rc)); goto out; }
        if (d[i].len == 0 || d[i].len > cap) {
            fprintf(stderr, "%s: a full frame of %u x %u LEDs does not fit (needs %zu bytes of pixels, "
                    "limit %zu); device left untouched\n", addrs[i], (unsigned)info.strips,
                    (unsigned)info.leds, d[i].len, cap);
            goto out;
        }
        snc_status st;
        memset(&st, 0, sizeof st);
        st.struct_size = sizeof st;
        rc = snc_get_status(d[i].h, &st, 5000);
        if (rc != SNC_OK) { fprintf(stderr, "status %s: %s\n", addrs[i], snc_strerror(rc)); goto out; }
        if (!st.output_enabled) {
            fprintf(stderr, "%s: output is not enabled (Art-Net may have taken over); "
                    "device left untouched\n", addrs[i]);
            goto out;
        }
        d[i].prev_mode = st.mode;
        d[i].px = malloc(d[i].len);
        if (d[i].px == NULL) { fprintf(stderr, "out of memory\n"); goto out; }
        for (size_t p = 0; p < d[i].len; p += 4) {
            d[i].px[p] = col[0];
            d[i].px[p + 1] = col[1];
            d[i].px[p + 2] = col[2];
            d[i].px[p + 3] = 0;
        }
    }

    /* Pass 2: the device drops frames outside PIXEL mode. */
    for (int i = 0; i < nd; i++) {
        if (d[i].has_pixel && d[i].prev_mode != 1) {
            int rc = snc_set_mode(d[i].h, 1, NULL, 5000);
            if (rc != SNC_OK) { fprintf(stderr, "set mode %s: %s\n", addrs[i], snc_strerror(rc)); goto out; }
            d[i].switched = 1;
        }
    }

    /* sled 6.4.9: a display that mixes devices with and without pts gets 0/0 on every
     * device. With every device advertising pts the example assumes the host clock is
     * NTP-synced; a sender whose clock is not synced MUST send 0/0 (sled 6.4.5). */
    int all_pts = 1;
    for (int i = 0; i < nd; i++) all_pts &= d[i].has_pts;

    uint64_t frame_no = 0;
    int stamped = 0;
    unsigned long total = secs * FPS;
    for (unsigned long f = 0; f < total; f++) {
        /* A display drops a frame for every device or for none (sled 6.4.5). */
        int busy = 0;
        for (int i = 0; i < nd; i++) {
            int b = snc_frame_busy(d[i].h);
            if (b < 0) { fprintf(stderr, "frame %s: %s\n", addrs[i], snc_strerror(b)); goto out; }
            busy |= b;
        }
        if (!busy) {
            int64_t nb = 0, na = 0;
            /* Once per frame, shared by every device; lead of one frame period. */
            if (all_pts && snc_frame_times(ctx, 1000000000LL / FPS, 0, &nb, &na) != SNC_OK) { nb = na = 0; }
            for (int i = 0; i < nd; i++) {
                int rc = snc_push_frame(d[i].h, frame_no, d[i].px, d[i].len, nb, na);
                if (rc != SNC_OK) {
                    fprintf(stderr, "push %s: %s\n", addrs[i], snc_strerror(rc));
                    goto out;
                }
            }
            stamped = nb != 0;
            frame_no++;
        }
        ex_sleep_ns(1000000000L / FPS);
    }
    /* sled 6.4.5: a sender that stops repeats its last frame with both timestamps 0. */
    if (frame_no > 0 && stamped) {
        for (int i = 0; i < nd; i++) {
            for (int t = 0; t < 40; t++) {
                if (snc_push_frame(d[i].h, frame_no, d[i].px, d[i].len, 0, 0) != SNC_EBUSY) break;
                ex_sleep_ns(5000000L);
            }
        }
        /* The repeat only reaches the send queue; the ping's ACK follows it on the stream. */
        for (int i = 0; i < nd; i++) {
            for (int t = 0; t < 40 && snc_frame_busy(d[i].h) == 1; t++) {
                ex_sleep_ns(5000000L);
            }
            snc_ping(d[i].h, 500);
        }
    }
    ret = 0;
out:
    ex_wipe(psk, sizeof psk);
    for (int i = 0; i < nd; i++) {
        if (d[i].h != NULL) {
            if (d[i].switched) snc_set_mode(d[i].h, d[i].prev_mode, NULL, 2000);
            snc_close(d[i].h);
        }
        free(d[i].px);
    }
    snc_ctx_free(ctx);
    return ret;
}
