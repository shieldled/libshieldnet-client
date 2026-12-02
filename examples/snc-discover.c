/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* List ShieldLED devices found by mDNS. usage: snc-discover [timeout_ms [service...]]
 * (default 3000 ms and snc_discover's service types; services such as _acme-led._udp
 * browse those instead, with snc_discover_services) */
#define _POSIX_C_SOURCE 200809L
#include <shieldnet_client.h>
#include <stdio.h>

#include "common.h"

static void on_found(void *ud, const snc_found *f)
{
    (void)ud;
    char in[4 * sizeof f->instance + 1], sv[4 * sizeof f->service + 1],
        ifn[4 * sizeof f->ifname + 1], lb[4 * sizeof f->label + 1], cp[4 * sizeof f->caps + 1];
    printf("%s\t%s:%u\t%s\tif=%s\tlabel=%s\tcaps=%s\n", ex_escape(in, sizeof in, f->instance),
           f->addr, (unsigned)f->port, ex_escape(sv, sizeof sv, f->service),
           ex_escape(ifn, sizeof ifn, f->ifname), ex_escape(lb, sizeof lb, f->label),
           ex_escape(cp, sizeof cp, f->caps));
}

int main(int argc, char **argv)
{
    unsigned long timeout = 3000;
    int nservices = argc > 2 ? argc - 2 : 0;
    if ((argc >= 2 && ex_parse_ulong(argv[1], 1, 600000, &timeout) != 0) ||
        nservices > SNC_DISCOVER_SERVICES_MAX) {
        fprintf(stderr, "usage: %s [timeout_ms 1..600000 [service...]] (at most %d services, "
                        "each _<name>._udp)\n", argv[0], SNC_DISCOVER_SERVICES_MAX);
        return 2;
    }
    snc_ctx *ctx = snc_ctx_new(NULL);
    if (ctx == NULL) { fprintf(stderr, "snc_ctx_new failed\n"); return 1; }
    int rc = nservices > 0
        ? snc_discover_services(ctx, (const char *const *)(argv + 2), (size_t)nservices,
                                (uint32_t)timeout, on_found, NULL)
        : snc_discover(ctx, (uint32_t)timeout, on_found, NULL);
    if (rc == SNC_EARG && nservices > 0) {
        fprintf(stderr, "bad service type: want _<name>._udp, the name 1-15 letters, digits, - or _\n");
        snc_ctx_free(ctx);
        return 2;
    }
    if (rc != SNC_OK) fprintf(stderr, "discover: %s\n", snc_strerror(rc));
    snc_ctx_free(ctx);
    return rc == SNC_OK ? 0 : 1;
}
