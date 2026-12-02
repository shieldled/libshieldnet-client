/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
#include "shieldnet_client.h"

#include <stdio.h>
#include <string.h>

static int smoke_version_ctx(void)
{
    if (strcmp(snc_version(), "1.0.1") != 0) {
        fprintf(stderr, "version %s\n", snc_version());
        return 1;
    }
    if (strcmp(snc_strerror(SNC_ETIMEOUT), "timed out") != 0) return 1;
    if (strcmp(snc_strerror(SNC_ENOTIMPL), "not implemented") != 0) return 1;
    if (strcmp(snc_strerror(-9999), "unknown error") != 0) return 1;

    snc_ctx_opts o = { sizeof(o) };
    snc_ctx *ctx = snc_ctx_new(&o);
    if (!ctx) return 1;
    if (snc_get_status(NULL, NULL, 0) != SNC_EARG) return 1;
    snc_ctx_free(ctx);

    ctx = snc_ctx_new(NULL);
    if (!ctx) return 1;
    snc_ctx_free(ctx);
    snc_ctx_free(NULL);
    return 0;
}

#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #c); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

static int smoke_device_id_from_instance(void)
{
    static const char good[] = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";
    static const char upper[] = "0F1E2D3C-4B5A-6978-8796-A5B4C3D2E1F0";
    static const uint8_t want[8] = { 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0, 0, 0 };
    uint8_t out[8];
    memset(out, 0xEE, sizeof out);
    CHECK(snc_device_id_from_instance(good, out) == SNC_OK);
    CHECK(memcmp(out, want, 8) == 0);
    memset(out, 0xEE, sizeof out);
    CHECK(snc_device_id_from_instance(upper, out) == SNC_OK);
    CHECK(memcmp(out, want, 8) == 0);

    char bad_dash[sizeof good], bad_hex[sizeof good], bad_tail[sizeof good + 1];
    memcpy(bad_dash, good, sizeof good);
    bad_dash[13] = 'x';
    memcpy(bad_hex, good, sizeof good);
    bad_hex[30] = 'g';
    memcpy(bad_tail, good, sizeof good);
    bad_tail[36] = '0';
    bad_tail[37] = 0;
    const char *bad[] = { "sled", bad_dash, bad_hex, bad_tail, NULL };
    uint8_t pre[8];
    memset(pre, 0xEE, sizeof pre);
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        memset(out, 0xEE, sizeof out);
        CHECK(snc_device_id_from_instance(bad[i], out) == SNC_EARG);
        CHECK(memcmp(out, pre, 8) == 0);
    }
    CHECK(snc_device_id_from_instance(good, NULL) == SNC_EARG);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "smoke_version_ctx") == 0) return smoke_version_ctx();
    if (argc == 2 && strcmp(argv[1], "smoke_device_id_from_instance") == 0)
        return smoke_device_id_from_instance();
    fprintf(stderr, "usage: %s smoke_version_ctx|smoke_device_id_from_instance\n", argv[0]);
    return 2;
}
