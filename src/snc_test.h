/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/* Test hooks. Compiled only with -DSNC_TESTING and never declared in the public header. */
#ifndef SNC_TEST_H
#define SNC_TEST_H

#ifndef SNC_TESTING
#error "snc_test.h is for SNC_TESTING builds only"
#endif

#include "plat.h"
#include "snc_proto.h"
#include "disc.h"

/* Add ms to the context clock (real time plus an offset, never frozen). */
void snc_test_advance(snc_ctx *ctx, uint32_t ms);
/* Pin real_ns to value (>= 0, 0 included), or unpin it with -1. mono_ms is never pinned. */
void snc_test_set_real_ns(snc_ctx *ctx, int64_t value_or_minus_1);
/* Make the loop sleep ms inside every pump, with ctx->mu held (a busy loop). */
void snc_test_set_pump_delay(snc_ctx *ctx, uint32_t ms);
/* Skip the transport 7.2 source check (it rejects 127.0.0.1). */
void snc_test_skip_source_check(snc_ctx *ctx);
/* The source check uses these n (at most 4) prefixes instead of the host's. n 0 restores the host's. */
void snc_test_set_local_prefixes(snc_ctx *ctx, const sn_prefix *p, size_t n);
/* Make the loop treat the device's client as having left ESTABLISHED with this
 * sn_client_end_reason. */
void snc_test_inject_end(snc_device *dev, int sn_client_end_reason);
/* The DEVICE_INFO cached by the last successful connect or reconnect. */
int snc_test_cached_info(snc_device *dev, snc_device_info *out);
/* How many request sends on this device got SN_CS_QUEUE_FULL. */
unsigned snc_test_queue_full_count(snc_device *dev);
/* Whether the request at the head of the device's queue has been handed to the
 * transport: a caller blocked in it is inside the device. */
int snc_test_head_sent(snc_device *dev);
/* The most datagrams a dev_pump pass had read when it called sn_client_tick. */
unsigned snc_test_max_reads(snc_device *dev);
plat_sock snc_test_dev_sock(snc_device *dev);
plat_sock snc_test_wake_sock(snc_ctx *ctx);
/* The next snc_discover that starts reads these UDP sockets (non-blocking, owned by the
 * caller, seen as ifnames[i]) instead of opening mDNS sockets. Datagrams must come from
 * src_port. With send_queries it also builds and sends its queries (the production path). */
void snc_test_discover_socks(snc_ctx *ctx, const plat_sock *socks, const char *const *ifnames,
                             size_t n, int send_queries, uint16_t src_port);
/* The counters of the last snc_discover that finished (see disc_stats in disc.h). */
void snc_test_disc_stats(snc_ctx *ctx, disc_stats *out);
/* Hold every blocking call for ms after it completes, before it leaves the device. */
void snc_test_set_exit_delay(snc_ctx *ctx, uint32_t ms);
/* Run fn(ud) once, on the caller's thread with no lock held, at the (skip+1)-th hook point
 * reached: right after a capability check unlocks (ext_gate, snc_set_ntp_server), or on
 * entry to a blocking send before it takes ctx->mu. fn NULL clears it. */
void snc_test_before_call(snc_ctx *ctx, unsigned skip, void (*fn)(void *ud), void *ud);

/* How many contexts this process has destroyed (ctx_destroy entries). */
unsigned snc_test_ctx_destroy_count(void);

#endif
