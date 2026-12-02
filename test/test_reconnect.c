/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * snc_reconnect after the host's addresses have changed. The linker wraps the
 * platform calls (--wrap). The host's address is the loopback address 127.0.0.<host>: a
 * device socket is bound to it when it connects, and a send from the device socket fails
 * once the host has another address, as the kernel's does.
 */
#include "snc_proto.h"
#include "snc_test.h"
#include "fake_device.h"
#include "test_net.h"

#include "shieldnet/command.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #c); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

/* ---- the platform calls ------------------------------------------------ */

static atomic_int host;       /* the host's address is 127.0.0.<host>, 0: any */
static atomic_int open_fails; /* what fails while it is set */
static atomic_int connect_fails, local_fails, list_fails;
static atomic_int sock_host; /* host when the device socket was connected */
static atomic_int opens, closes; /* sockets opened and closed */
static atomic_int refused;       /* sends refused: the address is gone */
static atomic_int sent;          /* the other sends */
static atomic_int stall, entered, go; /* the next interface list waits for go */
static atomic_int lists;

plat_sock __real_plat_udp_open(void);
plat_sock __wrap_plat_udp_open(void);
plat_sock __wrap_plat_udp_open(void)
{
    if (atomic_load(&open_fails)) return PLAT_BAD_SOCK;
    plat_sock s = __real_plat_udp_open();
    if (s != PLAT_BAD_SOCK) atomic_fetch_add(&opens, 1);
    return s;
}

void __real_plat_sock_close(plat_sock s);
void __wrap_plat_sock_close(plat_sock s);
void __wrap_plat_sock_close(plat_sock s)
{
    if (s != PLAT_BAD_SOCK) atomic_fetch_add(&closes, 1);
    __real_plat_sock_close(s);
}

int __real_plat_udp_connect4(plat_sock s, const uint8_t ip[4], uint16_t port);
int __wrap_plat_udp_connect4(plat_sock s, const uint8_t ip[4], uint16_t port);
int __wrap_plat_udp_connect4(plat_sock s, const uint8_t ip[4], uint16_t port)
{
    uint8_t h[4] = { 127, 0, 0, (uint8_t)atomic_load(&host) };
    if (atomic_load(&connect_fails)) return -1;
    if (h[3] && plat_udp_bind4(s, h, 0) != 0) return -1;
    atomic_store(&sock_host, h[3]);
    return __real_plat_udp_connect4(s, ip, port);
}

int __real_plat_udp_local4(plat_sock s, uint8_t ip[4], uint16_t *port);
int __wrap_plat_udp_local4(plat_sock s, uint8_t ip[4], uint16_t *port);
int __wrap_plat_udp_local4(plat_sock s, uint8_t ip[4], uint16_t *port)
{
    return atomic_load(&local_fails) ? -1 : __real_plat_udp_local4(s, ip, port);
}

long __real_plat_send(plat_sock s, const void *buf, size_t len);
long __wrap_plat_send(plat_sock s, const void *buf, size_t len);
long __wrap_plat_send(plat_sock s, const void *buf, size_t len)
{
    if (atomic_load(&host) != atomic_load(&sock_host)) {
        atomic_fetch_add(&refused, 1);
        return -1;
    }
    atomic_fetch_add(&sent, 1);
    return __real_plat_send(s, buf, len);
}

static void sleep_ms(uint32_t ms)
{
    plat_mutex *m = plat_mutex_new();
    plat_cond *c = plat_cond_new();
    plat_mutex_lock(m);
    for (uint64_t end = plat_mono_ms() + ms; plat_mono_ms() < end;) plat_cond_timedwait(c, m, ms);
    plat_mutex_unlock(m);
    plat_cond_free(c);
    plat_mutex_free(m);
}

sn_prefix *__real_plat_local_prefixes(size_t *n);
sn_prefix *__wrap_plat_local_prefixes(size_t *n);
sn_prefix *__wrap_plat_local_prefixes(size_t *n)
{
    atomic_fetch_add(&lists, 1);
    if (atomic_exchange(&stall, 0)) {
        atomic_store(&entered, 1);
        while (!atomic_load(&go)) sleep_ms(1);
    }
    if (atomic_load(&list_fails)) {
        *n = 0;
        return NULL;
    }
    return __real_plat_local_prefixes(n);
}

/* ---- helpers ----------------------------------------------------------- */

static int wait_for(atomic_int *v, int at_least, uint32_t ms)
{
    for (uint64_t end = plat_mono_ms() + ms; plat_mono_ms() < end; sleep_ms(2))
        if (atomic_load(v) >= at_least) return 1;
    return atomic_load(v) >= at_least;
}

typedef struct {
    atomic_int dead, closed, reason;
} evrec;

static void on_event(void *ud, snc_device *d, int ev, int reason)
{
    evrec *e = ud;
    (void)d;
    if (ev == SNC_EV_SESSION_DEAD) {
        atomic_store(&e->reason, reason);
        atomic_fetch_add(&e->dead, 1);
    }
    if (ev == SNC_EV_CLOSED) atomic_fetch_add(&e->closed, 1);
}

typedef struct {
    snc_ctx *ctx;
    fake_dev *fake;
    fake_cfg cfg;
    snc_device *dev;
    evrec ev;
} env;

/* A fake device at ip (NULL: loopback, the source check skipped) and a session with it.
 * p, np: the prefixes the source check sees (np 0: the host's). */
static int env_up(env *e, const uint8_t ip[4], unsigned flags, const sn_prefix *p, size_t np)
{
    memset(e, 0, sizeof *e);
    memset(e->cfg.psk, 0x11, sizeof e->cfg.psk);
    for (int i = 0; i < 8; i++) e->cfg.device_id[i] = (uint8_t)(i + 1);
    if (ip) memcpy(e->cfg.bind_ip, ip, 4);
    e->ctx = snc_ctx_new(NULL);
    if (!e->ctx) return -1;
    if (!ip) snc_test_skip_source_check(e->ctx);
    if (np) snc_test_set_local_prefixes(e->ctx, p, np);
    e->fake = fake_start(&e->cfg);
    if (!e->fake) return -1;
    char addr[16] = "127.0.0.1";
    if (ip) snprintf(addr, sizeof addr, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    snc_connect_opts o;
    memset(&o, 0, sizeof o);
    o.struct_size = sizeof o;
    o.addr = addr;
    o.port = fake_port(e->fake);
    memcpy(o.device_id, e->cfg.device_id, 8);
    memcpy(o.psk, e->cfg.psk, sizeof o.psk);
    o.timeout_ms = 10000;
    o.flags = flags;
    if (snc_connect(e->ctx, &o, &e->dev) != SNC_OK) return -1;
    memset(&o, 0, sizeof o); /* the library keeps nothing that points into it */
    memset(addr, 0, sizeof addr);
    return 0;
}

static void env_down(env *e)
{
    snc_close(e->dev);
    snc_ctx_free(e->ctx);
    fake_stop(e->fake);
}

/* End the session; the event is delivered only if a callback is set. */
static int end_now(env *e)
{
    snc_test_inject_end(e->dev, SN_CLIENT_END_BROKEN);
    for (uint64_t end = plat_mono_ms() + 3000; plat_mono_ms() < end; sleep_ms(2))
        if (snc_ping(e->dev, 200) == SNC_ESESSION_DEAD) return 1;
    return 0;
}

static uint16_t dev_port(env *e, uint8_t ip[4])
{
    uint16_t port = 0;
    return __real_plat_udp_local4(snc_test_dev_sock(e->dev), ip, &port) == 0 ? port : 0;
}

typedef struct {
    snc_device *dev;
    uint32_t timeout;
    int rc;
    atomic_int done;
} call_arg;

static void ping_thread(void *p)
{
    call_arg *a = p;
    a->rc = snc_ping(a->dev, a->timeout);
    atomic_store(&a->done, 1);
}

static void reconnect_thread(void *p)
{
    call_arg *a = p;
    a->rc = snc_reconnect(a->dev, a->timeout);
    atomic_store(&a->done, 1);
}

static void close_thread(void *p)
{
    call_arg *a = p;
    snc_close(a->dev);
    atomic_store(&a->done, 1);
}

/* A ping that gets no answer ends the session by liveness. */
static int end_by_liveness(env *e, int ends)
{
    call_arg a = { .dev = e->dev, .timeout = 60000 };
    plat_thread *t = plat_thread_start(ping_thread, &a);
    if (!t) return 0;
    for (uint64_t end = plat_mono_ms() + 3000;
         !snc_test_head_sent(e->dev) && plat_mono_ms() < end;)
        sleep_ms(2);
    snc_test_advance(e->ctx, 10001);
    plat_thread_join(t);
    return a.rc == SNC_ESESSION_DEAD && wait_for(&e->ev.dead, ends, 3000) &&
           atomic_load(&e->ev.reason) == SNC_END_LIVENESS;
}

/* ---- the cases --------------------------------------------------------- */

/* Whether a socket bound to 127.0.0.2 has that address once connected: Wine makes it
 * 127.0.0.1. */
static int loopback_addrs(void)
{
    static const uint8_t one[4] = { 127, 0, 0, 1 }, two[4] = { 127, 0, 0, 2 };
    uint8_t ip[4] = { 0 };
    uint16_t port;
    plat_sock s = __real_plat_udp_open();
    int ok = s != PLAT_BAD_SOCK && plat_udp_bind4(s, two, 0) == 0 &&
             __real_plat_udp_connect4(s, one, 9) == 0 &&
             __real_plat_udp_local4(s, ip, &port) == 0 && ip[3] == 2;
    __real_plat_sock_close(s);
    return ok;
}

/* Claims 1 and 2: the address is replaced while the session is up. The session ends, the
 * same handle reconnects from the new address, and that session carries requests and frames
 * and ends like any other; the same again after a second change. */
static int rec_issue6_address_replaced(void)
{
    env e;
    uint8_t ip[4];
    int named = loopback_addrs();
#ifndef _WIN32
    CHECK(named);
#endif
    atomic_store(&host, 1);
    CHECK(env_up(&e, NULL, 0, NULL, 0) == 0);
    CHECK(snc_set_event_cb(e.dev, on_event, &e.ev) == SNC_OK);
    CHECK(snc_ping(e.dev, 5000) == SNC_OK);
    for (int i = 2; i <= 3; i++) {
        sleep_ms(300); /* the device's own data is acknowledged by then: none is resent */
        atomic_store(&host, i);
        CHECK(end_by_liveness(&e, i - 1));
        CHECK(atomic_load(&refused) > 0);
        CHECK(snc_reconnect(e.dev, 8000) == SNC_OK);
        CHECK(dev_port(&e, ip) != 0 && ip[0] == 127 && ip[3] == (named ? i : 1));
        int before = atomic_load(&refused);
        CHECK(snc_ping(e.dev, 5000) == SNC_OK);
        snc_status st = { .struct_size = sizeof st };
        CHECK(snc_get_status(e.dev, &st, 5000) == SNC_OK);
        uint8_t px[80] = { 0 };
        int frames = fake_raw(e.fake, SLED_CMD_PIXEL_FRAME);
        CHECK(snc_push_frame(e.dev, 1, px, sizeof px, 0, 0) == SNC_OK);
        for (uint64_t end = plat_mono_ms() + 3000; snc_frame_busy(e.dev) == 1 && plat_mono_ms() < end;)
            sleep_ms(2);
        CHECK(snc_ping(e.dev, 5000) == SNC_OK);
        CHECK(fake_raw(e.fake, SLED_CMD_PIXEL_FRAME) == frames + 1);
        CHECK(atomic_load(&refused) == before);
    }
    sleep_ms(300);
    fake_set_silent(e.fake, 1);
    CHECK(end_by_liveness(&e, 3));
    env_down(&e);
    return 0;
}

/* Claim 3: a device whose address has become the host's own is refused, nothing is sent and
 * no socket is opened, and the undelivered SESSION_DEAD stays; it reconnects once the
 * address is not the host's any more. */
static int rec_issue6_source_check_again(void)
{
    uint8_t ip[4];
    if (test_routed_addr(ip) != 0) return 77;
    sn_prefix other, own;
    memset(&other, 0, sizeof other);
    other.a16[10] = other.a16[11] = 0xff;
    other.is_v4 = 1;
    other.bits = 32;
    own = other;
    memcpy(other.a16 + 12, ip, 4);
    other.a16[15] ^= 1;
    memcpy(own.a16 + 12, ip, 4);
    env e;
    CHECK(env_up(&e, ip, 0, &other, 1) == 0);
    CHECK(end_now(&e));
    sleep_ms(50);
    snc_test_set_local_prefixes(e.ctx, &own, 1);
    int n = atomic_load(&sent), o = atomic_load(&opens);
    CHECK(snc_reconnect(e.dev, 3000) == SNC_EARG);
    sleep_ms(200);
    CHECK(atomic_load(&sent) == n && atomic_load(&opens) == o);
    CHECK(snc_ping(e.dev, 500) == SNC_ESESSION_DEAD);
    /* So is one that cannot be checked. */
    snc_test_set_local_prefixes(e.ctx, NULL, 0);
    atomic_store(&list_fails, 1);
    int rc = snc_reconnect(e.dev, 3000);
    atomic_store(&list_fails, 0);
    CHECK(rc == SNC_EIO && atomic_load(&opens) == o && atomic_load(&sent) == n);
    CHECK(snc_ping(e.dev, 500) == SNC_ESESSION_DEAD);
    CHECK(snc_set_event_cb(e.dev, on_event, &e.ev) == SNC_OK);
    CHECK(wait_for(&e.ev.dead, 1, 2000));
    snc_test_set_local_prefixes(e.ctx, &other, 1);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    CHECK(snc_ping(e.dev, 5000) == SNC_OK);
    env_down(&e);
    return 0;
}

/* Claim 4: no socket. Each way it can fail gives SNC_EIO at once, leaves the old session's
 * error and the device reconnectable, and leaks nothing. An undelivered SESSION_DEAD is
 * dropped, as for any reconnect that was accepted. */
static int rec_issue6_no_socket(void)
{
    atomic_int *fails[] = { &open_fails, &connect_fails, &local_fails };
    env e;
    CHECK(env_up(&e, NULL, 0, NULL, 0) == 0);
    for (int i = 0; i < 3; i++) {
        CHECK(end_now(&e));
        sleep_ms(50);
        int n = atomic_load(&sent);
        atomic_store(fails[i], 1);
        for (int k = 0; k < 2; k++) {
            uint64_t t0 = plat_mono_ms();
            int rc = snc_reconnect(e.dev, 5000);
            if (rc != SNC_EIO) atomic_store(fails[i], 0);
            CHECK(rc == SNC_EIO);
            CHECK(plat_mono_ms() - t0 < 2000);
            CHECK(snc_ping(e.dev, 500) == SNC_ESESSION_DEAD);
            size_t m;
            CHECK(snc_frame_max_len(e.dev, &m) == SNC_ESESSION_DEAD);
        }
        /* A reconnect that times out before it starts has no socket either. */
        CHECK(snc_reconnect(e.dev, 0) == SNC_ETIMEOUT);
        sleep_ms(50);
        atomic_store(fails[i], 0);
        CHECK(atomic_load(&sent) == n && atomic_load(&refused) == 0);
        CHECK(snc_set_event_cb(e.dev, on_event, &e.ev) == SNC_OK);
        sleep_ms(100);
        CHECK(atomic_load(&e.ev.dead) == 0);
        CHECK(snc_set_event_cb(e.dev, NULL, NULL) == SNC_OK);
        CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
        CHECK(snc_ping(e.dev, 5000) == SNC_OK);
    }
    env_down(&e);
    CHECK(atomic_load(&opens) == atomic_load(&closes));
    return 0;
}

/* Claim 5 (guard): a device on this host, with SNC_CONNECT_SAME_HOST. */
static int rec_issue6_same_host(void)
{
    uint8_t ip[4];
    if (test_routed_addr(ip) != 0) return 77;
    env e;
    CHECK(env_up(&e, ip, SNC_CONNECT_SAME_HOST, NULL, 0) == 0);
    CHECK(end_now(&e));
    int n = atomic_load(&lists);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    CHECK(atomic_load(&lists) == n + 1); /* checked against the interfaces of now */
    CHECK(snc_ping(e.dev, 5000) == SNC_OK);
    env_down(&e);
    return 0;
}

/* Claim 6 (guard): with the address unchanged a reconnect works, each on one new socket, the
 * old one closed. A reconnect that is refused or never starts opens none, and an
 * established session keeps its socket. */
static int rec_issue6_address_unchanged(void)
{
    env e;
    uint8_t ip[4];
    CHECK(env_up(&e, NULL, 0, NULL, 0) == 0);
    uint16_t port = dev_port(&e, ip);
    int o = atomic_load(&opens), c = atomic_load(&closes);
    CHECK(o == 1 && c == 0); /* snc_connect's own */
    CHECK(snc_reconnect(e.dev, 5000) == SNC_EARG);
    CHECK(snc_ping(e.dev, 5000) == SNC_OK);
    CHECK(dev_port(&e, ip) == port);
    CHECK(end_now(&e));
    CHECK(snc_reconnect(e.dev, 0) == SNC_ETIMEOUT);
    sleep_ms(50);
    CHECK(dev_port(&e, ip) == port);
    CHECK(atomic_load(&opens) == o && atomic_load(&closes) == c);
    for (int i = 1; i <= 5; i++) {
        CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
        CHECK(snc_ping(e.dev, 5000) == SNC_OK);
        CHECK(atomic_load(&opens) == o + i && atomic_load(&closes) == c + i);
        CHECK(end_now(&e));
    }
    env_down(&e);
    CHECK(atomic_load(&opens) == atomic_load(&closes));
    return 0;
}

/* Reconnects given up by the caller, whose socket the loop may be polling, and the next
 * one: the loop alone replaces the socket. (For ThreadSanitizer.) */
static int rec_issue6_after_timeouts(void)
{
    env e;
    CHECK(env_up(&e, NULL, 0, NULL, 0) == 0);
    CHECK(end_now(&e));
    fake_set_silent(e.fake, 1);
    for (int i = 0; i < 40; i++) CHECK(snc_reconnect(e.dev, (uint32_t)(i % 8)) == SNC_ETIMEOUT);
    fake_set_silent(e.fake, 0);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    CHECK(snc_ping(e.dev, 5000) == SNC_OK);
    env_down(&e);
    CHECK(atomic_load(&opens) == atomic_load(&closes));
    return 0;
}

/* snc_close while a reconnect is reading the interface list: the close waits for it, and it
 * is refused without opening a socket. */
static int rec_issue6_close_during_check(void)
{
    env e;
    CHECK(env_up(&e, NULL, 0, NULL, 0) == 0);
    CHECK(snc_set_event_cb(e.dev, on_event, &e.ev) == SNC_OK);
    CHECK(end_now(&e));
    int o = atomic_load(&opens);
    atomic_store(&stall, 1);
    call_arg ra = { .dev = e.dev, .timeout = 5000 }, ca = { .dev = e.dev };
    plat_thread *tr = plat_thread_start(reconnect_thread, &ra);
    CHECK(tr);
    CHECK(wait_for(&entered, 1, 3000));
    atomic_store(&list_fails, 1); /* the close is what it reports, not this */
    plat_thread *tc = plat_thread_start(close_thread, &ca);
    CHECK(tc);
    CHECK(wait_for(&e.ev.closed, 1, 3000)); /* the lock is free meanwhile */
    sleep_ms(200);
    CHECK(!atomic_load(&ca.done));
    atomic_store(&go, 1);
    plat_thread_join(tr);
    plat_thread_join(tc);
    CHECK(ra.rc == SNC_ENOT_CONNECTED);
    CHECK(atomic_load(&opens) == o);
    snc_ctx_free(e.ctx);
    fake_stop(e.fake);
    CHECK(atomic_load(&opens) == atomic_load(&closes));
    return 0;
}

/* Two reconnects at once: the second to get through the check is refused, the session the
 * first set up stays. */
static int rec_issue6_concurrent(void)
{
    env e;
    uint8_t ip[4];
    CHECK(env_up(&e, NULL, 0, NULL, 0) == 0);
    CHECK(end_now(&e));
    atomic_store(&stall, 1);
    call_arg ra = { .dev = e.dev, .timeout = 5000 };
    plat_thread *tr = plat_thread_start(reconnect_thread, &ra);
    CHECK(tr);
    CHECK(wait_for(&entered, 1, 3000));
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    uint16_t port = dev_port(&e, ip);
    atomic_store(&go, 1);
    plat_thread_join(tr);
    CHECK(ra.rc == SNC_EARG);
    CHECK(snc_ping(e.dev, 5000) == SNC_OK);
    CHECK(dev_port(&e, ip) == port);
    env_down(&e);
    return 0;
}

/* A context that has ended, before the call or during the check: SNC_EIO. */
static int rec_issue6_ended_context(void)
{
    env e;
    CHECK(env_up(&e, NULL, 0, NULL, 0) == 0);
    CHECK(end_now(&e));
    int o = atomic_load(&opens);
    atomic_store(&stall, 1);
    call_arg ra = { .dev = e.dev, .timeout = 3000 };
    plat_thread *tr = plat_thread_start(reconnect_thread, &ra);
    CHECK(tr);
    CHECK(wait_for(&entered, 1, 3000));
    atomic_store(&plat_test_recv_sock, snc_test_wake_sock(e.ctx));
    atomic_store(&plat_test_recv_errno, EBADF);
    snc_test_advance(e.ctx, 0); /* a wake datagram, so the loop reads the broken socket */
    int ended = 0;
    for (uint64_t end = plat_mono_ms() + 3000; !ended && plat_mono_ms() < end; sleep_ms(2))
        ended = snc_ping(e.dev, 200) == SNC_EIO;
    atomic_store(&plat_test_recv_errno, 0);
    atomic_store(&plat_test_recv_sock, PLAT_BAD_SOCK);
    atomic_store(&go, 1);
    plat_thread_join(tr);
    CHECK(ended);
    CHECK(ra.rc == SNC_EIO);
    CHECK(snc_reconnect(e.dev, 3000) == SNC_EIO);
    CHECK(atomic_load(&opens) == o);
    env_down(&e);
    return 0;
}

/* The timeout covers the source check: when it passes meanwhile, nothing is opened or sent. */
static int rec_issue6_deadline_covers_check(void)
{
    env e;
    CHECK(env_up(&e, NULL, 0, NULL, 0) == 0);
    CHECK(end_now(&e));
    int o = atomic_load(&opens), n = atomic_load(&sent);
    atomic_store(&stall, 1);
    call_arg ra = { .dev = e.dev, .timeout = 5000 };
    plat_thread *tr = plat_thread_start(reconnect_thread, &ra);
    CHECK(tr);
    CHECK(wait_for(&entered, 1, 3000));
    snc_test_advance(e.ctx, 5001);
    atomic_store(&go, 1);
    plat_thread_join(tr);
    CHECK(ra.rc == SNC_ETIMEOUT);
    sleep_ms(50);
    CHECK(atomic_load(&opens) == o && atomic_load(&sent) == n);
    CHECK(snc_ping(e.dev, 500) == SNC_ESESSION_DEAD);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    env_down(&e);
    return 0;
}

#ifndef _WIN32
/* A device socket closed behind the library, its number the application's by now (a pipe):
 * the session ends, and neither a reconnect nor snc_close takes or closes the number. */
static int rec_issue6_reused_number(void)
{
    for (int again = 0; again < 2; again++) {
        env e;
        int p[2];
        char b = 0;
        CHECK(env_up(&e, NULL, 0, NULL, 0) == 0);
        CHECK(snc_set_event_cb(e.dev, on_event, &e.ev) == SNC_OK);
        int fd = (int)snc_test_dev_sock(e.dev);
        CHECK(pipe(p) == 0 && dup2(p[1], fd) == fd);
        CHECK(wait_for(&e.ev.dead, 1, 3000));
        CHECK(atomic_load(&e.ev.reason) == SNC_END_INTERNAL);
        if (again) {
            CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
            CHECK(snc_ping(e.dev, 5000) == SNC_OK);
            CHECK((int)snc_test_dev_sock(e.dev) != fd);
        }
        CHECK(write(fd, "x", 1) == 1 && read(p[0], &b, 1) == 1 && b == 'x');
        env_down(&e);
        CHECK(write(fd, "y", 1) == 1 && read(p[0], &b, 1) == 1 && b == 'y');
        close(fd);
        close(p[0]);
        close(p[1]);
    }
    return 0;
}
#endif

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "rec_issue6_address_replaced", rec_issue6_address_replaced },
        { "rec_issue6_source_check_again", rec_issue6_source_check_again },
        { "rec_issue6_no_socket", rec_issue6_no_socket },
        { "rec_issue6_same_host", rec_issue6_same_host },
        { "rec_issue6_address_unchanged", rec_issue6_address_unchanged },
        { "rec_issue6_after_timeouts", rec_issue6_after_timeouts },
        { "rec_issue6_close_during_check", rec_issue6_close_during_check },
        { "rec_issue6_concurrent", rec_issue6_concurrent },
        { "rec_issue6_ended_context", rec_issue6_ended_context },
        { "rec_issue6_deadline_covers_check", rec_issue6_deadline_covers_check },
#ifndef _WIN32
        { "rec_issue6_reused_number", rec_issue6_reused_number },
#endif
    };
    if (argc == 2)
        for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
            if (strcmp(argv[1], cases[i].name) == 0) return cases[i].fn();
    fprintf(stderr, "usage: %s <case>\n", argv[0]);
    return 2;
}
