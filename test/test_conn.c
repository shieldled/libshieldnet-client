/* Copyright (c) 2025-2026 BlackShield LDA
 * SPDX-License-Identifier: Apache-2.0 */
#include "snc_proto.h"
#include "snc_test.h"
#include "fake_device.h"
#include "plat.h"

#include "shieldnet/command.h"
#include "shieldnet/payload_encode_policy.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#define CHECK(c)                                                                  \
    do {                                                                          \
        if (!(c)) {                                                               \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #c); \
            return 1;                                                             \
        }                                                                         \
    } while (0)

#define LOOPBACK "127.0.0.1"

static void sleep_ms(uint32_t ms)
{
    plat_mutex *m = plat_mutex_new();
    plat_cond *c = plat_cond_new();
    plat_mutex_lock(m);
    for (uint64_t end = plat_mono_ms() + ms; plat_mono_ms() < end;)
        plat_cond_timedwait(c, m, ms);
    plat_mutex_unlock(m);
    plat_cond_free(c);
    plat_mutex_free(m);
}

static int wait_for(atomic_int *v, int at_least, uint32_t ms)
{
    for (uint64_t end = plat_mono_ms() + ms; plat_mono_ms() < end; sleep_ms(2))
        if (atomic_load(v) >= at_least) return 1;
    return atomic_load(v) >= at_least;
}

/* Wait up to ms for the fake to count a datagram beyond base. */
static int wait_datagram(fake_dev *f, int base, uint32_t ms)
{
    for (uint64_t end = plat_mono_ms() + ms; plat_mono_ms() < end; sleep_ms(2))
        if (fake_datagrams(f) != base) return 1;
    return fake_datagrams(f) != base;
}

/* A thread's call is on the wire: handed to the transport, and a datagram has reached
 * the device since base. A datagram alone is not enough: it can be a transport
 * acknowledgement sent before the call started. */
static int wait_call_sent(snc_device *d, fake_dev *f, int base, uint32_t ms)
{
    uint64_t end = plat_mono_ms() + ms;
    while (!snc_test_head_sent(d) && plat_mono_ms() < end) sleep_ms(2);
    return snc_test_head_sent(d) && wait_datagram(f, base, (uint32_t)(end > plat_mono_ms() ? end - plat_mono_ms() : 0));
}

static void fill_cfg(fake_cfg *c, uint8_t psk_byte)
{
    memset(c, 0, sizeof *c);
    memset(c->psk, psk_byte, sizeof c->psk);
    for (int i = 0; i < 8; i++) c->device_id[i] = (uint8_t)(i + 1);
}

static void fill_opts(snc_connect_opts *o, const fake_cfg *c, const char *addr, uint16_t port,
                      uint8_t psk_byte)
{
    memset(o, 0, sizeof *o);
    o->struct_size = sizeof *o;
    o->addr = addr;
    o->port = port;
    memcpy(o->device_id, c->device_id, 8);
    memset(o->psk, psk_byte, sizeof o->psk);
    o->timeout_ms = 10000;
}

typedef struct {
    atomic_int dead, closed, reason;
    snc_device *dev, *ping_target;
    snc_ctx *free_ctx;
    int close_in_cb, ping_in_cb, sleep_in_cb;
    int free_on_closed; /* also call snc_ctx_free(free_ctx) from the CLOSED callback */
    atomic_int ping_rc, ping_ms, cb_done, entered;
} evrec;

static void on_event(void *ud, snc_device *d, int ev, int reason)
{
    evrec *e = ud;
    if (ev == SNC_EV_SESSION_DEAD) {
        atomic_store(&e->reason, reason);
        atomic_store(&e->entered, 1);
        if (e->sleep_in_cb) sleep_ms((uint32_t)e->sleep_in_cb);
        if (e->ping_in_cb) {
            uint64_t t0 = plat_mono_ms();
            atomic_store(&e->ping_rc, snc_ping(e->ping_target ? e->ping_target : d, 5000));
            atomic_store(&e->ping_ms, (int)(plat_mono_ms() - t0));
        }
        if (e->close_in_cb) snc_close(d);
        if (e->free_ctx) snc_ctx_free(e->free_ctx);
        atomic_fetch_add(&e->dead, 1);
    } else if (ev == SNC_EV_CLOSED) {
        if (e->close_in_cb) snc_close(d); /* already closing: a no-op */
        if (e->free_on_closed && e->free_ctx) snc_ctx_free(e->free_ctx);
        atomic_fetch_add(&e->closed, 1);
    }
    atomic_store(&e->cb_done, 1);
}

typedef struct {
    snc_ctx *ctx;
    fake_dev *fake;
    fake_cfg cfg;
    snc_device *dev;
    evrec ev;
} env;

/* A context with the section 4.3 check skipped, a fake device and a connected handle. */
static int env_up(env *e, int connect)
{
    memset(e, 0, sizeof *e);
    fill_cfg(&e->cfg, 0x11);
    e->ctx = snc_ctx_new(NULL);
    if (!e->ctx) return 1;
    snc_test_skip_source_check(e->ctx);
    e->fake = fake_start(&e->cfg);
    if (!e->fake) return 1;
    if (!connect) return 0;
    snc_connect_opts o;
    fill_opts(&o, &e->cfg, LOOPBACK, fake_port(e->fake), 0x11);
    if (snc_connect(e->ctx, &o, &e->dev) != SNC_OK) return 1;
    e->ev.dev = e->dev;
    return snc_set_event_cb(e->dev, on_event, &e->ev) != SNC_OK;
}

static void env_down(env *e)
{
    if (e->dev && !e->ev.close_in_cb) snc_close(e->dev);
    snc_ctx_free(e->ctx);
    fake_stop(e->fake);
}

typedef struct {
    snc_device *dev;
    uint32_t timeout;
    int rc;
} ping_arg;

static void ping_thread(void *p)
{
    ping_arg *a = p;
    a->rc = snc_ping(a->dev, a->timeout);
}

static int conn_ok(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    snc_device_info i;
    CHECK(snc_test_cached_info(e.dev, &i) == SNC_OK);
    CHECK(i.envelope == 8256 && i.strips == 2 && i.leds == 10 && i.bpp == 3);
    CHECK(strcmp(i.caps, "pixel") == 0);
    uint8_t id[8];
    CHECK(snc_device_id(e.dev, id) == SNC_OK && memcmp(id, e.cfg.device_id, 8) == 0);
    CHECK(snc_ping(e.dev, 2000) == SNC_OK);
    CHECK(fake_requests(e.fake, SLED_CMD_GET_DEVICE_INFO) == 1);
    env_down(&e);
    return 0;
}

static int conn_stale_ack_skipped(void)
{
    env e;
    CHECK(env_up(&e, 0) == 0);
    fake_set_stale_ack(e.fake, 1);
    snc_connect_opts o;
    fill_opts(&o, &e.cfg, LOOPBACK, fake_port(e.fake), 0x11);
    CHECK(snc_connect(e.ctx, &o, &e.dev) == SNC_OK);
    CHECK(snc_ping(e.dev, 2000) == SNC_OK);
    env_down(&e);
    return 0;
}

static int conn_missing_device_info(void)
{
    env e;
    CHECK(env_up(&e, 0) == 0);
    fake_set_omit_typed(e.fake, 1);
    snc_connect_opts o;
    fill_opts(&o, &e.cfg, LOOPBACK, fake_port(e.fake), 0x11);
    CHECK(snc_connect(e.ctx, &o, &e.dev) == SNC_EPROTO);
    e.dev = NULL;
    env_down(&e);
    return 0;
}

static int conn_wrong_psk(void)
{
    env e;
    CHECK(env_up(&e, 0) == 0);
    snc_connect_opts o;
    fill_opts(&o, &e.cfg, LOOPBACK, fake_port(e.fake), 0x22);
    uint64_t t0 = plat_mono_ms();
    CHECK(snc_connect(e.ctx, &o, &e.dev) == SNC_EADMISSION);
    CHECK(plat_mono_ms() - t0 <= 4000);
    e.dev = NULL;
    env_down(&e);
    return 0;
}

static int conn_rejected_source(void)
{
    env e;
    CHECK(env_up(&e, 0) == 0);
    /* env_up skips the source check; use a context that does not. */
    snc_ctx *strict = snc_ctx_new(NULL);
    CHECK(strict);
    snc_connect_opts o;
    fill_opts(&o, &e.cfg, LOOPBACK, fake_port(e.fake), 0x11);
    snc_device *d = NULL;
    CHECK(snc_connect(strict, &o, &d) == SNC_EARG);
    sleep_ms(300);
    CHECK(fake_datagrams(e.fake) == 0);
    snc_ctx_free(strict);
    env_down(&e);
    return 0;
}

static int fields_connect(int k, snc_device_info *in)
{
    env e;
    if (env_up(&e, 0) != 0) return -1000;
    uint8_t body[512];
    size_t off = 0;
    int ok = sled_field_put(body, sizeof body, &off, "envelope", "8256");
    for (int i = 0; ok && i < k; i++) {
        char name[16];
        snprintf(name, sizeof name, "x-f%02d", i);
        ok = sled_field_put(body, sizeof body, &off, name, NULL);
    }
    if (!ok) return -1001;
    fake_script_response(e.fake, SLED_RESP_DEVICE_INFO, body, off);
    snc_connect_opts o;
    fill_opts(&o, &e.cfg, LOOPBACK, fake_port(e.fake), 0x11);
    int rc = snc_connect(e.ctx, &o, &e.dev);
    if (rc == SNC_OK) {
        memset(in, 0, sizeof *in);
        in->struct_size = sizeof *in;
        if (snc_get_device_info(e.dev, in, 0) != SNC_OK) rc = -1002;
    } else {
        e.dev = NULL;
    }
    env_down(&e);
    return rc;
}

static int conn_device_info_32_fields(void)
{
    snc_device_info in;
    CHECK(fields_connect(31, &in) == SNC_OK);
    CHECK(in.caps_truncated == 0);
    return 0;
}

static int conn_device_info_33_fields(void)
{
    snc_device_info in;
    CHECK(fields_connect(32, &in) == SNC_EPROTO);
    return 0;
}

static int conn_bad_geometry(void)
{
    env e;
    CHECK(env_up(&e, 0) == 0);
    uint8_t body[128];
    size_t off = 0;
    CHECK(sled_field_put(body, sizeof body, &off, "envelope", "8256"));
    CHECK(sled_field_put(body, sizeof body, &off, "strips", "2"));
    CHECK(sled_field_put(body, sizeof body, &off, "leds", "10"));
    CHECK(sled_field_put(body, sizeof body, &off, "bpp", "5"));
    CHECK(sled_field_put(body, sizeof body, &off, "x-test", NULL));
    fake_script_response(e.fake, SLED_RESP_DEVICE_INFO, body, off);
    snc_connect_opts o;
    fill_opts(&o, &e.cfg, LOOPBACK, fake_port(e.fake), 0x11);
    CHECK(snc_connect(e.ctx, &o, &e.dev) == SNC_EPROTO);
    e.dev = NULL;
    env_down(&e);
    return 0;
}

static int valued_caps_connect(env *e, uint8_t *body, size_t cap, size_t *off)
{
    CHECK(env_up(e, 0) == 0);
    *off = 0;
    CHECK(sled_field_put(body, cap, off, "envelope", "8256"));
    CHECK(sled_field_put(body, cap, off, "strips", "2"));
    CHECK(sled_field_put(body, cap, off, "leds", "10"));
    CHECK(sled_field_put(body, cap, off, "bpp", "3"));
    CHECK(sled_field_put(body, cap, off, "x-test", "1"));
    CHECK(sled_field_put(body, cap, off, "pixel", "1"));
    CHECK(sled_field_put(body, cap, off, "pts", "1"));
    fake_script_response(e->fake, SLED_RESP_DEVICE_INFO, body, *off);
    snc_connect_opts o;
    fill_opts(&o, &e->cfg, LOOPBACK, fake_port(e->fake), 0x11);
    CHECK(snc_connect(e->ctx, &o, &e->dev) == SNC_OK);
    return 0;
}

static int conn_caps_flags_default(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    snc_device_info i;
    memset(&i, 0, sizeof i);
    i.struct_size = sizeof i;
    CHECK(snc_get_device_info(e.dev, &i, 0) == SNC_OK);
    CHECK(i.has_pixel == 1);
    CHECK(i.has_pts == 0);
    CHECK(i.caps_truncated == 0);
    env_down(&e);
    return 0;
}

static int conn_caps_valued_capability(void)
{
    env e;
    uint8_t body[128];
    size_t off;
    CHECK(valued_caps_connect(&e, body, sizeof body, &off) == 0);
    snc_device_info in;
    memset(&in, 0, sizeof in);
    in.struct_size = sizeof in;
    CHECK(snc_get_device_info(e.dev, &in, 0) == SNC_OK);
    CHECK(in.has_pixel == 1);
    CHECK(in.has_pts == 1);
    CHECK(strstr(in.caps, "pixel") != NULL);
    CHECK(strstr(in.caps, "pts") != NULL);
    CHECK(strstr(in.caps, "x-test") == NULL); /* a valued field that is not a named capability */
    CHECK(snc_has_capability(e.dev, "x-test") == 1);
    CHECK(strstr(in.caps, "envelope") == NULL);
    env_down(&e);
    return 0;
}

static int conn_has_capability(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0); /* the fake advertises pixel and nothing else */
    CHECK(snc_has_capability(e.dev, "pixel") == 1);
    CHECK(snc_has_capability(e.dev, "pixe") == 0); /* a whole name, never a prefix */
    CHECK(snc_has_capability(e.dev, "x-absent") == 0);
    CHECK(snc_has_capability(e.dev, "envelope") == 1); /* a valued field is a field */
    CHECK(snc_has_capability(e.dev, NULL) == SNC_EARG);
    CHECK(snc_has_capability(NULL, "pixel") == SNC_EARG);
    snc_test_inject_end(e.dev, SN_CLIENT_END_BROKEN);
    for (int i = 0; i < 500 && snc_ping(e.dev, 200) == SNC_OK; i++) sleep_ms(2);
    snc_status st;
    memset(&st, 0, sizeof st);
    st.struct_size = sizeof st;
    int dead = snc_get_status(e.dev, &st, 2000);
    CHECK(dead < 0);
    CHECK(snc_has_capability(e.dev, "pixel") == dead);
    CHECK(snc_has_capability(e.dev, "x-absent") == dead);
    env_down(&e);
    return 0;
}

static int conn_device_info_raw(void)
{
    env e;
    uint8_t body[128];
    size_t off;
    CHECK(valued_caps_connect(&e, body, sizeof body, &off) == 0);
    size_t len = 0;
    CHECK(snc_get_device_info_raw(e.dev, NULL, 0, &len) == SNC_ETOO_LARGE);
    CHECK(len == off);
    uint8_t buf[128];
    CHECK(snc_get_device_info_raw(e.dev, buf, len, &len) == SNC_OK);
    CHECK(len == off && memcmp(buf, body, len) == 0);
    env_down(&e);
    return 0;
}

/* Connect to a device whose DEVICE_INFO is scripted; returns the connect result. */
static int info_connect(const char *envelope, int xt)
{
    env e;
    if (env_up(&e, 0) != 0) return -1000;
    uint8_t body[128];
    size_t off = 0;
    int ok = sled_field_put(body, sizeof body, &off, "envelope", envelope) &&
             sled_field_put(body, sizeof body, &off, "strips", "2") &&
             sled_field_put(body, sizeof body, &off, "leds", "10") &&
             sled_field_put(body, sizeof body, &off, "bpp", "3") &&
             (!xt || sled_field_put(body, sizeof body, &off, "x-test", NULL));
    if (!ok) return -1001;
    fake_script_response(e.fake, SLED_RESP_DEVICE_INFO, body, off);
    snc_connect_opts o;
    fill_opts(&o, &e.cfg, LOOPBACK, fake_port(e.fake), 0x11);
    int rc = snc_connect(e.ctx, &o, &e.dev);
    if (rc != SNC_OK) e.dev = NULL;
    env_down(&e);
    return rc;
}

static int conn_envelope_below_floor(void)
{
    CHECK(info_connect("79", 1) == SNC_EPROTO);
    return 0;
}

static int conn_dead_when_outstanding(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    fake_set_silent(e.fake, 1);
    int base = fake_datagrams(e.fake);
    ping_arg a = { e.dev, 60000, 0 };
    plat_thread *t = plat_thread_start(ping_thread, &a);
    CHECK(t);
    /* The ping is on the wire (the silent device still counts it) before time moves. */
    CHECK(wait_call_sent(e.dev, e.fake, base, 3000));
    snc_test_advance(e.ctx, 10001);
    plat_thread_join(t);
    CHECK(a.rc == SNC_ESESSION_DEAD);
    CHECK(wait_for(&e.ev.cb_done, 1, 2000));
    CHECK(atomic_load(&e.ev.dead) == 1 && atomic_load(&e.ev.reason) == SNC_END_LIVENESS);
    env_down(&e);
    return 0;
}

static int conn_idle_survives(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    snc_test_advance(e.ctx, 60000);
    sleep_ms(200);
    CHECK(atomic_load(&e.ev.dead) == 0);
    CHECK(snc_ping(e.dev, 2000) == SNC_OK);
    CHECK(atomic_load(&e.ev.dead) == 0);
    env_down(&e);
    return 0;
}

static int conn_reconnect_requeries(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    fake_set_silent(e.fake, 1);
    int base = fake_datagrams(e.fake);
    ping_arg a = { e.dev, 60000, 0 };
    plat_thread *t = plat_thread_start(ping_thread, &a);
    CHECK(t);
    CHECK(wait_call_sent(e.dev, e.fake, base, 3000));
    snc_test_advance(e.ctx, 10001);
    plat_thread_join(t);
    CHECK(a.rc == SNC_ESESSION_DEAD);
    CHECK(snc_ping(e.dev, 1000) == SNC_ESESSION_DEAD);
    fake_set_silent(e.fake, 0);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    CHECK(fake_requests(e.fake, SLED_CMD_GET_DEVICE_INFO) == 2);
    CHECK(snc_ping(e.dev, 2000) == SNC_OK);
    env_down(&e);
    return 0;
}

static int conn_reconnect_no_stale_device_info(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    snc_test_inject_end(e.dev, SN_CLIENT_END_BROKEN);
    int dead = 0;
    for (uint64_t end = plat_mono_ms() + 1000; !dead && plat_mono_ms() < end; sleep_ms(2))
        dead = snc_ping(e.dev, 200) == SNC_ESESSION_DEAD;
    CHECK(dead);
    fake_set_omit_typed(e.fake, 1);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_EPROTO);
    env_down(&e);
    return 0;
}

static int conn_deadlk_in_callback(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    e.ev.ping_in_cb = 1;
    snc_test_inject_end(e.dev, SN_CLIENT_END_DEAD);
    CHECK(wait_for(&e.ev.cb_done, 1, 2000));
    CHECK(atomic_load(&e.ev.ping_rc) == SNC_EDEADLK);
    CHECK(atomic_load(&e.ev.ping_ms) < 100);
    env_down(&e);
    return 0;
}

static int conn_close_in_callback(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    e.ev.close_in_cb = 1;
    snc_test_inject_end(e.dev, SN_CLIENT_END_DEAD);
    CHECK(wait_for(&e.ev.closed, 1, 2000));
    sleep_ms(100);
    CHECK(atomic_load(&e.ev.closed) == 1);
    CHECK(atomic_load(&e.ev.dead) == 1);
    env_down(&e);
    return 0;
}

static int conn_close_concurrent(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    fake_set_silent(e.fake, 1);
    snc_test_set_exit_delay(e.ctx, 150);
    int base = fake_datagrams(e.fake);
    ping_arg a = { e.dev, 60000, 0 };
    plat_thread *t = plat_thread_start(ping_thread, &a);
    CHECK(t);
    CHECK(wait_call_sent(e.dev, e.fake, base, 3000));
    /* A is blocked in snc_ping. B's close fails it at once, but returns only after A has
     * left the device, which the hook holds back by 150 ms. */
    uint64_t t0 = plat_mono_ms();
    snc_close(e.dev);
    CHECK(plat_mono_ms() - t0 >= 100);
    plat_thread_join(t);
    CHECK(a.rc == SNC_ENOT_CONNECTED);
    e.dev = NULL;
    env_down(&e);
    return 0;
}

static int conn_ctx_free_in_callback(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    e.ev.free_ctx = e.ctx;
    snc_test_inject_end(e.dev, SN_CLIENT_END_DEAD);
    CHECK(wait_for(&e.ev.cb_done, 1, 2000));
    sleep_ms(500); /* the loop finishes the pass, tears down and frees the context */
    CHECK(atomic_load(&e.ev.dead) == 1 && atomic_load(&e.ev.closed) == 1);
    fake_stop(e.fake);
    return 0;
}

/* The SESSION_DEAD callback frees the context and the teardown's CLOSED callback frees it
 * again: the second call is a no-op. */
static int conn_ctx_free_twice_in_callbacks(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    e.ev.free_ctx = e.ctx;
    e.ev.free_on_closed = 1;
    unsigned base = snc_test_ctx_destroy_count();
    snc_test_inject_end(e.dev, SN_CLIENT_END_DEAD);
    CHECK(wait_for(&e.ev.closed, 1, 2000));
    /* the loop finishes tearing down and frees the context */
    for (int i = 0; i < 2500 && snc_test_ctx_destroy_count() == base; i++) sleep_ms(2);
    sleep_ms(100); /* time for a second destroy, if there were one */
    CHECK(snc_test_ctx_destroy_count() == base + 1);
    CHECK(atomic_load(&e.ev.dead) == 1 && atomic_load(&e.ev.closed) == 1);
    fake_stop(e.fake);
    return 0;
}

/* A session that ends before a callback is registered is reported to the callback
 * registered later, unless snc_reconnect started a new attempt first. */
static int conn_dead_before_event_cb(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    CHECK(snc_set_event_cb(e.dev, NULL, NULL) == SNC_OK);
    snc_test_inject_end(e.dev, SN_CLIENT_END_BROKEN);
    for (int i = 0; i < 500 && snc_ping(e.dev, 200) == SNC_OK; i++) sleep_ms(2);
    CHECK(snc_ping(e.dev, 200) == SNC_ESESSION_DEAD);
    sleep_ms(100); /* the loop has run its event pass with no callback */
    CHECK(snc_set_event_cb(e.dev, on_event, &e.ev) == SNC_OK);
    CHECK(wait_for(&e.ev.dead, 1, 2000));
    CHECK(atomic_load(&e.ev.reason) == SNC_END_BROKEN);

    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    CHECK(snc_set_event_cb(e.dev, NULL, NULL) == SNC_OK);
    snc_test_inject_end(e.dev, SN_CLIENT_END_BROKEN);
    for (int i = 0; i < 500 && snc_ping(e.dev, 200) == SNC_OK; i++) sleep_ms(2);
    sleep_ms(100);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK); /* drops the pending event */
    CHECK(snc_set_event_cb(e.dev, on_event, &e.ev) == SNC_OK);
    sleep_ms(200);
    CHECK(atomic_load(&e.ev.dead) == 1);
    env_down(&e);
    return 0;
}

typedef struct {
    snc_ctx *ctx;
    atomic_int done;
} free_arg;

static void free_thread(void *p)
{
    free_arg *a = p;
    snc_ctx_free(a->ctx);
    atomic_store(&a->done, 1);
}

/* An app thread frees the context while the teardown's CLOSED callback frees it too: the
 * callback's call is a no-op and the context is destroyed exactly once. */
static int conn_ctx_free_while_closed_cb_frees(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    e.ev.free_ctx = e.ctx;
    e.ev.free_on_closed = 1;
    unsigned base = snc_test_ctx_destroy_count();
    free_arg a = { e.ctx, 0 };
    plat_thread *t = plat_thread_start(free_thread, &a);
    CHECK(t);
    CHECK(wait_for(&a.done, 1, 5000)); /* before the fix the join can hang */
    plat_thread_join(t);
    CHECK(snc_test_ctx_destroy_count() == base + 1);
    CHECK(atomic_load(&e.ev.closed) == 1 && atomic_load(&e.ev.dead) == 0);
    fake_stop(e.fake);
    return 0;
}

/* timeout_ms 0 expires before anything is sent, snc_reconnect included. A
 * reconnect that never started leaves the ended session's error in place. */
static int conn_zero_timeout(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    snc_test_inject_end(e.dev, SN_CLIENT_END_BROKEN);
    for (int i = 0; i < 500 && snc_ping(e.dev, 200) == SNC_OK; i++) sleep_ms(2);
    int infos = fake_raw(e.fake, SLED_CMD_GET_DEVICE_INFO);
    CHECK(snc_reconnect(e.dev, 0) == SNC_ETIMEOUT);
    CHECK(snc_ping(e.dev, 200) == SNC_ESESSION_DEAD);
    size_t m = 0;
    CHECK(snc_frame_max_len(e.dev, &m) == SNC_ESESSION_DEAD);
    sleep_ms(100);
    CHECK(fake_raw(e.fake, SLED_CMD_GET_DEVICE_INFO) == infos);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    int pings = fake_raw(e.fake, SLED_CMD_PING);
    CHECK(snc_ping(e.dev, 0) == SNC_ETIMEOUT);
    sleep_ms(100);
    CHECK(fake_raw(e.fake, SLED_CMD_PING) == pings);
    env_down(&e);
    return 0;
}

/* A callback on ctx2 frees ctx1: ctx1's loop tears down and frees itself while the
 * caller is still inside snc_ctx_free. */
static int conn_ctx_free_cross_ctx_callback(void)
{
    /* One env per iteration: the freed context's loop thread may still be writing to its
     * event record while the next iteration starts. */
    static env ea[50], eb[50];
    for (int i = 0; i < 50; i++) {
        env *a = &ea[i], *b = &eb[i];
        CHECK(env_up(a, 1) == 0);
        CHECK(env_up(b, 1) == 0);
        b->ev.free_ctx = a->ctx;
        snc_test_inject_end(b->dev, SN_CLIENT_END_DEAD);
        CHECK(wait_for(&b->ev.cb_done, 1, 3000));
        CHECK(wait_for(&a->ev.closed, 1, 3000)); /* ctx1 tore down its device */
        env_down(b);
        fake_stop(a->fake);
    }
    return 0;
}

static int conn_deadlk_cross_ctx(void)
{
    env a, b;
    CHECK(env_up(&a, 1) == 0);
    CHECK(env_up(&b, 1) == 0);
    a.ev.ping_in_cb = b.ev.ping_in_cb = 1;
    a.ev.ping_target = b.dev;
    b.ev.ping_target = a.dev;
    snc_test_inject_end(a.dev, SN_CLIENT_END_DEAD);
    snc_test_inject_end(b.dev, SN_CLIENT_END_DEAD);
    CHECK(wait_for(&a.ev.cb_done, 1, 3000) && wait_for(&b.ev.cb_done, 1, 3000));
    CHECK(atomic_load(&a.ev.ping_rc) == SNC_EDEADLK && atomic_load(&a.ev.ping_ms) < 100);
    CHECK(atomic_load(&b.ev.ping_rc) == SNC_EDEADLK && atomic_load(&b.ev.ping_ms) < 100);
    env_down(&a);
    env_down(&b);
    return 0;
}

static int conn_timeout_when_loop_stalled(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    fake_cfg c2;
    fill_cfg(&c2, 0x11);
    fake_dev *f2 = fake_start(&c2);
    CHECK(f2);
    snc_connect_opts o;
    fill_opts(&o, &c2, LOOPBACK, fake_port(f2), 0x11);
    snc_device *d2 = NULL;
    CHECK(snc_connect(e.ctx, &o, &d2) == SNC_OK);
    /* A callback holds the loop for 2 s; a call on the other device must still time out. */
    e.ev.sleep_in_cb = 2000;
    snc_test_inject_end(e.dev, SN_CLIENT_END_DEAD);
    CHECK(wait_for(&e.ev.entered, 1, 2000));
    uint64_t t0 = plat_mono_ms();
    CHECK(snc_ping(d2, 300) == SNC_ETIMEOUT);
    CHECK(plat_mono_ms() - t0 < 800);
    CHECK(wait_for(&e.ev.cb_done, 1, 4000));
    snc_close(d2);
    env_down(&e);
    fake_stop(f2);
    return 0;
}

typedef struct {
    snc_ctx   *ctx;
    fake_dev  *fake;
    int        base;
} expire_arg;

/* Once the (silent) fake has seen the attempt's first datagram, the attempt has started:
 * move the context clock past the reconnect's deadline. */
static void expire_after_first_datagram(void *p)
{
    expire_arg *a = p;
    for (int i = 0; i < 5000 && fake_datagrams(a->fake) <= a->base; i++) sleep_ms(1);
    snc_test_advance(a->ctx, 60000);
}

static int conn_reconnect_failure(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    snc_test_inject_end(e.dev, SN_CLIENT_END_DEAD);
    CHECK(wait_for(&e.ev.dead, 1, 2000));
    CHECK(snc_ping(e.dev, 1000) == SNC_ESESSION_DEAD);
    fake_set_silent(e.fake, 1);
    /* The attempt must have started before it times out (a reconnect that never started
     * keeps the old error: conn_zero_timeout). Expire it from the clock, not wall time. */
    expire_arg a = { e.ctx, e.fake, fake_datagrams(e.fake) };
    plat_thread *t = plat_thread_start(expire_after_first_datagram, &a);
    CHECK(t);
    int rc = snc_reconnect(e.dev, 60000);
    plat_thread_join(t); /* before any CHECK: the helper reads a, on this stack */
    CHECK(rc == SNC_ETIMEOUT);
    CHECK(fake_datagrams(e.fake) > a.base);
    /* The old session's error no longer applies. */
    CHECK(snc_ping(e.dev, 1000) == SNC_ENOT_CONNECTED);
    fake_set_silent(e.fake, 0);
    CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
    CHECK(snc_ping(e.dev, 2000) == SNC_OK);
    env_down(&e);
    return 0;
}

/* The fake device binds its agent once per new session, as the firmware does. When the
 * promotion reaches the agent thread late, that thread must not end the session it has
 * just bound. */
static int conn_reconnect_slow_promotion(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    fake_set_promo_delay(e.fake, 5);
    for (int i = 0; i < 3; i++) {
        snc_test_inject_end(e.dev, SN_CLIENT_END_BROKEN);
        CHECK(wait_for(&e.ev.dead, i + 1, 2000));
        CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
        CHECK(snc_ping(e.dev, 2000) == SNC_OK);
    }
    env_down(&e);
    return 0;
}

static int conn_end_reason_mapping(void)
{
    static const struct {
        int why, err, reason;
    } cases[] = {
        { SN_CLIENT_END_DESYNC, SNC_EDESYNC, SNC_END_DESYNC },
        { SN_CLIENT_END_DEAD, SNC_ESESSION_DEAD, SNC_END_LIVENESS },
        { SN_CLIENT_END_BROKEN, SNC_ESESSION_DEAD, SNC_END_BROKEN },
        { SN_CLIENT_END_SEQ_EXHAUSTED, SNC_ESESSION_DEAD, SNC_END_SEQ_EXHAUSTED },
    };
    env e;
    CHECK(env_up(&e, 1) == 0);
    for (int i = 0; i < 4; i++) {
        snc_test_inject_end(e.dev, cases[i].why);
        CHECK(wait_for(&e.ev.dead, i + 1, 2000));
        CHECK(snc_ping(e.dev, 1000) == cases[i].err);
        CHECK(atomic_load(&e.ev.reason) == cases[i].reason);
        CHECK(snc_reconnect(e.dev, 5000) == SNC_OK);
        CHECK(snc_ping(e.dev, 2000) == SNC_OK);
        CHECK(atomic_load(&e.ev.dead) == i + 1);
    }
    env_down(&e);
    return 0;
}

static int conn_sock_error_ends_session(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    atomic_store(&plat_test_recv_sock, snc_test_dev_sock(e.dev));
    atomic_store(&plat_test_recv_errno, EBADF);
    int seen = wait_for(&e.ev.dead, 1, 2000);
    atomic_store(&plat_test_recv_errno, 0);
    atomic_store(&plat_test_recv_sock, PLAT_BAD_SOCK);
    CHECK(seen);
    CHECK(atomic_load(&e.ev.reason) == SNC_END_INTERNAL);
    CHECK(snc_ping(e.dev, 1000) == SNC_ESESSION_DEAD);
    env_down(&e);
    return 0;
}

static int conn_wake_error_fails_calls(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    fake_set_silent(e.fake, 1);
    int base = fake_datagrams(e.fake);
    ping_arg a = { e.dev, 60000, 0 };
    plat_thread *t = plat_thread_start(ping_thread, &a);
    CHECK(t);
    CHECK(wait_call_sent(e.dev, e.fake, base, 3000));
    atomic_store(&plat_test_recv_sock, snc_test_wake_sock(e.ctx));
    atomic_store(&plat_test_recv_errno, EBADF);
    snc_test_advance(e.ctx, 0); /* a wake datagram, so the loop reads the broken socket */
    plat_thread_join(t);
    atomic_store(&plat_test_recv_errno, 0);
    atomic_store(&plat_test_recv_sock, PLAT_BAD_SOCK);
    CHECK(a.rc == SNC_EIO);
    CHECK(snc_ping(e.dev, 1000) == SNC_EIO);
    {
        uint8_t px[8] = { 0 };
        CHECK(snc_push_frame(e.dev, 1, px, sizeof px, 0, 0) == SNC_EIO); /* like every other call */
    }
    CHECK(wait_for(&e.ev.dead, 1, 2000));
    CHECK(atomic_load(&e.ev.reason) == SNC_END_INTERNAL);
    env_down(&e); /* snc_close and snc_ctx_free still work */
    return 0;
}

static int conn_v6_refused(void)
{
    env e;
    CHECK(env_up(&e, 0) == 0);
    snc_connect_opts o;
    fill_opts(&o, &e.cfg, "::1", 4000, 0x11);
    snc_device *d = NULL;
    CHECK(snc_connect(e.ctx, &o, &d) == SNC_ENOTSUP);
    env_down(&e);
    return 0;
}

/* The host's own non-loopback IPv4, or 0 when it has none. */
static int own_ip(uint8_t ip[4])
{
    size_t n;
    sn_prefix *p = plat_local_prefixes(&n);
    int found = 0;
    for (size_t i = 0; p && i < n; i++)
        if (p[i].a16[12] != 127) {
            memcpy(ip, p[i].a16 + 12, 4);
            found = 1;
            break;
        }
    free(p);
    return found;
}

static int conn_rejected_own_ip(void)
{
    uint8_t ip[4];
    if (!own_ip(ip)) return 77;
    env e;
    fill_cfg(&e.cfg, 0x11);
    memcpy(e.cfg.bind_ip, ip, 4);
    e.fake = fake_start(&e.cfg);
    CHECK(e.fake);
    e.ctx = snc_ctx_new(NULL);
    CHECK(e.ctx);
    char addr[16];
    snprintf(addr, sizeof addr, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    snc_connect_opts o;
    fill_opts(&o, &e.cfg, addr, fake_port(e.fake), 0x11);
    snc_device *d = NULL;
    CHECK(snc_connect(e.ctx, &o, &d) == SNC_EARG);
    sleep_ms(300);
    CHECK(fake_datagrams(e.fake) == 0);
    snc_ctx_free(e.ctx);
    fake_stop(e.fake);
    return 0;
}

static int conn_same_host_flag(void)
{
    uint8_t ip[4];
    if (!own_ip(ip)) return 77;
    env e;
    fill_cfg(&e.cfg, 0x11);
    memcpy(e.cfg.bind_ip, ip, 4);
    e.fake = fake_start(&e.cfg);
    CHECK(e.fake);
    e.ctx = snc_ctx_new(NULL);
    CHECK(e.ctx);
    char addr[16];
    snprintf(addr, sizeof addr, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    snc_connect_opts o;
    fill_opts(&o, &e.cfg, addr, fake_port(e.fake), 0x11);
    o.flags = SNC_CONNECT_SAME_HOST;
    snc_device *d = NULL;
    CHECK(snc_connect(e.ctx, &o, &d) == SNC_OK);
    CHECK(snc_ping(d, 2000) == SNC_OK);
    snc_close(d);
    /* Loopback stays rejected whatever the flag says. */
    fill_opts(&o, &e.cfg, LOOPBACK, fake_port(e.fake), 0x11);
    o.flags = SNC_CONNECT_SAME_HOST;
    o.timeout_ms = 500;
    CHECK(snc_connect(e.ctx, &o, &d) == SNC_EARG);
    snc_ctx_free(e.ctx);
    fake_stop(e.fake);
    return 0;
}

static int conn_device_info_nonok_ack(void)
{
    env e;
    CHECK(env_up(&e, 0) == 0);
    fake_set_ack_status(e.fake, SLED_CMD_GET_DEVICE_INFO, SLED_ACK_ERR_INVALID_ARG);
    snc_connect_opts o;
    fill_opts(&o, &e.cfg, LOOPBACK, fake_port(e.fake), 0x11);
    CHECK(snc_connect(e.ctx, &o, &e.dev) == SNC_EDEVICE);
    e.dev = NULL;
    env_down(&e);
    return 0;
}

static int conn_drain_before_tick(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    CHECK(snc_ping(e.dev, 2000) == SNC_OK);
    snc_test_set_pump_delay(e.ctx, 1000);
    sleep_ms(200);
    fake_send_junk(e.fake, 100);
    sleep_ms(1300);
    snc_test_set_pump_delay(e.ctx, 0);
    sleep_ms(100);
    CHECK(snc_test_max_reads(e.dev) >= 100);
    CHECK(snc_ping(e.dev, 2000) == SNC_OK);
    env_down(&e);
    return 0;
}

/* A datagram longer than the receive buffer (2048 octets), from the device's own address,
 * does not end the session. */
static int conn_oversize_datagram(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    static const size_t len[] = { 2049, 65507 };
    for (size_t i = 0; i < sizeof len / sizeof *len; i++) {
        CHECK(fake_send_junk_len(e.fake, len[i]));
        CHECK(snc_ping(e.dev, 5000) == SNC_OK);
    }
    CHECK(atomic_load(&e.ev.dead) == 0);
    env_down(&e);
    return 0;
}

static void v4_prefix(sn_prefix *p, uint8_t a, uint8_t b, uint8_t c, uint8_t d, int bits)
{
    memset(p, 0, sizeof *p);
    p->a16[10] = 0xff;
    p->a16[11] = 0xff;
    p->a16[12] = a;
    p->a16[13] = b;
    p->a16[14] = c;
    p->a16[15] = d;
    p->is_v4 = 1;
    p->bits = bits;
}

static int conn_source_check_injected(void)
{
    fake_cfg cfg;
    fill_cfg(&cfg, 0x11);
    snc_ctx *ctx = snc_ctx_new(NULL);
    CHECK(ctx);
    sn_prefix pf[2];
    v4_prefix(&pf[0], 192, 0, 2, 7, 24);
    v4_prefix(&pf[1], 198, 51, 100, 9, 32);
    snc_test_set_local_prefixes(ctx, pf, 2);
    static const struct { const char *addr; unsigned flags; int earg; } t[] = {
        { "192.0.2.7", 0, 1 },
        { "192.0.2.255", 0, 1 },
        { "192.0.2.255", SNC_CONNECT_SAME_HOST, 1 },
        { "192.0.2.7", SNC_CONNECT_SAME_HOST, 0 },
        { "198.51.100.9", 0, 1 },
        { "198.51.100.9", SNC_CONNECT_SAME_HOST, 0 },
    };
    for (size_t i = 0; i < sizeof t / sizeof *t; i++) {
        snc_connect_opts o;
        fill_opts(&o, &cfg, t[i].addr, 4000, 0x11);
        o.timeout_ms = 300;
        o.flags = t[i].flags;
        snc_device *d = NULL;
        int rc = snc_connect(ctx, &o, &d);
        if (rc == SNC_OK) snc_close(d);
        CHECK((rc == SNC_EARG) == t[i].earg);
    }
    snc_ctx_free(ctx);
    return 0;
}

static int conn_same_host_broadcast_refused(void)
{
    size_t n;
    sn_prefix *p = plat_local_prefixes(&n);
    uint8_t bc[4];
    int found = 0;
    for (size_t i = 0; p && i < n && !found; i++) {
        if (!p[i].is_v4 || p[i].a16[12] == 127 || p[i].bits < 1 || p[i].bits > 30) continue;
        uint32_t m = 0xffffffffu << (32 - p[i].bits);
        uint32_t a = ((uint32_t)p[i].a16[12] << 24) | ((uint32_t)p[i].a16[13] << 16)
                   | ((uint32_t)p[i].a16[14] << 8) | p[i].a16[15];
        a = (a & m) | ~m;
        bc[0] = (uint8_t)(a >> 24); bc[1] = (uint8_t)(a >> 16);
        bc[2] = (uint8_t)(a >> 8);  bc[3] = (uint8_t)a;
        found = 1;
    }
    free(p);
    if (!found) return 77;
    char addr[16];
    snprintf(addr, sizeof addr, "%u.%u.%u.%u", bc[0], bc[1], bc[2], bc[3]);
    fake_cfg cfg;
    fill_cfg(&cfg, 0x11);
    snc_ctx *ctx = snc_ctx_new(NULL);
    CHECK(ctx);
    snc_connect_opts o;
    fill_opts(&o, &cfg, addr, 4000, 0x11);
    o.flags = SNC_CONNECT_SAME_HOST;
    o.timeout_ms = 500;
    snc_device *d = NULL;
    CHECK(snc_connect(ctx, &o, &d) == SNC_EARG);
    snc_ctx_free(ctx);
    return 0;
}

typedef struct {
    atomic_int n, ev[8];
    snc_device *b;
} evlog;

static void log_event(void *ud, snc_device *d, int ev, int reason)
{
    evlog *l = ud;
    (void)d;
    (void)reason;
    int i = atomic_fetch_add(&l->n, 1);
    if (i < 8) atomic_store(&l->ev[i], ev);
}

/* When A's session ends, its handler sets a callback on B (whose own SESSION_DEAD is
 * still pending) and closes B. */
static void close_b_on_a_dead(void *ud, snc_device *d, int ev, int reason)
{
    evlog *l = ud;
    (void)d;
    (void)reason;
    if (ev != SNC_EV_SESSION_DEAD) return;
    snc_set_event_cb(l->b, log_event, l);
    snc_close(l->b);
}

/* A device closed while its SESSION_DEAD is still pending gets that event first and
 * CLOSED last; nothing follows CLOSED. */
static int conn_closed_is_last_event(void)
{
    env e;
    CHECK(env_up(&e, 1) == 0);
    CHECK(snc_set_event_cb(e.dev, NULL, NULL) == SNC_OK);
    fake_cfg c2;
    fill_cfg(&c2, 0x11);
    fake_dev *f2 = fake_start(&c2);
    CHECK(f2);
    evlog l;
    memset(&l, 0, sizeof l);
    l.b = e.dev;
    snc_connect_opts o;
    fill_opts(&o, &c2, LOOPBACK, fake_port(f2), 0x11);
    snc_device *a = NULL;
    CHECK(snc_connect(e.ctx, &o, &a) == SNC_OK);
    CHECK(snc_set_event_cb(a, close_b_on_a_dead, &l) == SNC_OK);
    snc_test_inject_end(e.dev, SN_CLIENT_END_DEAD);
    int dead = 0;
    for (uint64_t end = plat_mono_ms() + 3000; plat_mono_ms() < end && !dead; sleep_ms(2))
        dead = snc_ping(e.dev, 100) == SNC_ESESSION_DEAD;
    CHECK(dead);
    snc_test_inject_end(a, SN_CLIENT_END_DEAD);
    int closed = 0;
    for (uint64_t end = plat_mono_ms() + 3000; plat_mono_ms() < end && !closed; sleep_ms(2))
        closed = atomic_load(&l.n) >= 2;
    CHECK(closed);
    sleep_ms(200);
    CHECK(atomic_load(&l.n) == 2);
    CHECK(atomic_load(&l.ev[0]) == SNC_EV_SESSION_DEAD);
    CHECK(atomic_load(&l.ev[1]) == SNC_EV_CLOSED);
    snc_close(a);
    e.dev = NULL; /* the handler closed it */
    env_down(&e);
    fake_stop(f2);
    return 0;
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        int (*fn)(void);
    } cases[] = {
        { "conn_ok", conn_ok },
        { "conn_stale_ack_skipped", conn_stale_ack_skipped },
        { "conn_missing_device_info", conn_missing_device_info },
        { "conn_wrong_psk", conn_wrong_psk },
        { "conn_rejected_source", conn_rejected_source },
        { "conn_bad_geometry", conn_bad_geometry },
        { "conn_device_info_32_fields", conn_device_info_32_fields },
        { "conn_device_info_33_fields", conn_device_info_33_fields },
        { "conn_caps_flags_default", conn_caps_flags_default },
        { "conn_caps_valued_capability", conn_caps_valued_capability },
        { "conn_has_capability", conn_has_capability },
        { "conn_device_info_raw", conn_device_info_raw },
        { "conn_envelope_below_floor", conn_envelope_below_floor },
        { "conn_dead_when_outstanding", conn_dead_when_outstanding },
        { "conn_idle_survives", conn_idle_survives },
        { "conn_reconnect_requeries", conn_reconnect_requeries },
        { "conn_reconnect_no_stale_device_info", conn_reconnect_no_stale_device_info },
        { "conn_deadlk_in_callback", conn_deadlk_in_callback },
        { "conn_close_in_callback", conn_close_in_callback },
        { "conn_close_concurrent", conn_close_concurrent },
        { "conn_end_reason_mapping", conn_end_reason_mapping },
    { "conn_reconnect_slow_promotion", conn_reconnect_slow_promotion },
        { "conn_ctx_free_in_callback", conn_ctx_free_in_callback },
        { "conn_ctx_free_twice_in_callbacks", conn_ctx_free_twice_in_callbacks },
        { "conn_ctx_free_while_closed_cb_frees", conn_ctx_free_while_closed_cb_frees },
        { "conn_dead_before_event_cb", conn_dead_before_event_cb },
        { "conn_zero_timeout", conn_zero_timeout },
        { "conn_ctx_free_cross_ctx_callback", conn_ctx_free_cross_ctx_callback },
        { "conn_deadlk_cross_ctx", conn_deadlk_cross_ctx },
        { "conn_timeout_when_loop_stalled", conn_timeout_when_loop_stalled },
        { "conn_reconnect_failure", conn_reconnect_failure },
        { "conn_sock_error_ends_session", conn_sock_error_ends_session },
        { "conn_wake_error_fails_calls", conn_wake_error_fails_calls },
        { "conn_v6_refused", conn_v6_refused },
        { "conn_rejected_own_ip", conn_rejected_own_ip },
        { "conn_same_host_flag", conn_same_host_flag },
        { "conn_same_host_broadcast_refused", conn_same_host_broadcast_refused },
        { "conn_device_info_nonok_ack", conn_device_info_nonok_ack },
        { "conn_drain_before_tick", conn_drain_before_tick },
        { "conn_oversize_datagram", conn_oversize_datagram },
        { "conn_source_check_injected", conn_source_check_injected },
        { "conn_closed_is_last_event", conn_closed_is_last_event },
    };
    if (argc == 2)
        for (size_t i = 0; i < sizeof cases / sizeof *cases; i++)
            if (strcmp(argv[1], cases[i].name) == 0) return cases[i].fn();
    fprintf(stderr, "usage: %s <case>\n", argv[0]);
    return 2;
}
