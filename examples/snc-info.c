/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* Connect to one device and print DEVICE_INFO and STATUS.
 * usage: SHIELDNET_PSK_FILE=<file> snc-info <ipv4> <port> <device-id-hex-16> */
#define _POSIX_C_SOURCE 200809L
#include <inttypes.h>
#include <shieldnet_client.h>
#include <stdio.h>

#include "common.h"

int main(int argc, char **argv)
{
    unsigned long port;
    snc_connect_opts o;
    memset(&o, 0, sizeof o);
    o.struct_size = sizeof o;
    if (argc != 4) {
        fprintf(stderr, "usage: SHIELDNET_PSK_FILE=<file> %s <ipv4> <port> <device-id-hex-16>\n",
                argv[0]);
        return 2;
    }
    if (ex_parse_ulong(argv[2], 1, 65535, &port) != 0) {
        fprintf(stderr, "bad port: want 1..65535\n");
        return 2;
    }
    if (ex_valid_ipv4(argv[1]) != 0) {
        fprintf(stderr, "bad address: want a dotted-decimal IPv4 address\n");
        return 2;
    }
    if (ex_unhex(argv[3], o.device_id, 8) != 0) {
        fprintf(stderr, "bad device id: want exactly 16 hex characters\n");
        return 2;
    }
    if (ex_load_psk(o.psk) != 0) return 2;
    o.addr = argv[1];
    o.port = (uint16_t)port;
    o.timeout_ms = 0; /* 0: the default, longer than any handshake attempt */

    int ret = 1;
    snc_ctx *ctx = snc_ctx_new(NULL);
    snc_device *dev = NULL;
    if (ctx == NULL) { fprintf(stderr, "snc_ctx_new failed\n"); goto out; }
    int rc = snc_connect(ctx, &o, &dev);
    ex_wipe(o.psk, sizeof o.psk);
    if (rc != SNC_OK) { fprintf(stderr, "connect: %s\n", snc_strerror(rc)); goto out; }

    snc_device_info info;
    memset(&info, 0, sizeof info);
    info.struct_size = sizeof info;
    rc = snc_get_device_info(dev, &info, 5000);
    if (rc != SNC_OK) { fprintf(stderr, "device info: %s\n", snc_strerror(rc)); goto out; }
    char caps[4 * sizeof info.caps + 1];
    printf("envelope %" PRIu32 "  strips %u  leds %u  bpp %u\ncaps %s\n", info.envelope,
           (unsigned)info.strips, (unsigned)info.leds, (unsigned)info.bpp,
           ex_escape(caps, sizeof caps, info.caps));
    printf("pixel %u  pts %u%s\n", (unsigned)info.has_pixel, (unsigned)info.has_pts,
           info.caps_truncated ? " (caps cut short)" : "");

    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    rc = snc_get_status(dev, &st, 5000);
    if (rc != SNC_OK) { fprintf(stderr, "status: %s\n", snc_strerror(rc)); goto out; }
    printf("mode %u  output_enabled %u  brightness %u  target_fps %u\n"
           "frames %" PRIu64 "  commands %" PRIu64 "  pixel_frames_dropped %" PRIu64 "\n",
           (unsigned)st.mode, (unsigned)st.output_enabled, (unsigned)st.brightness,
           (unsigned)st.target_fps, st.frame_count, st.command_count, st.pixel_frames_dropped);
    ret = 0;
out:
    ex_wipe(o.psk, sizeof o.psk);
    if (dev != NULL) snc_close(dev);
    snc_ctx_free(ctx);
    return ret;
}
